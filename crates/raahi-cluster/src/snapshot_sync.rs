//! Primary → Worker snapshot pull, authenticated encrypted disk cache, and SSE + gossip listener.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use rand::RngCore;
use serde_json::Value;
use thiserror::Error;
use tokio::sync::{mpsc, watch};
use tracing::{debug, info, warn};

use crate::config::{
    CLUSTER_SECRET_HEADER, HEADER_CERT_VERSION, HEADER_CONFIG_VERSION, HEADER_INCARNATION,
};
use crate::gossip::{ClusterHandle, PrimaryVersionSignal};

const DEFAULT_FALLBACK_POLL_INTERVAL: Duration = Duration::from_secs(30);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const SSE_INITIAL_BACKOFF: Duration = Duration::from_millis(250);
const SSE_MAX_BACKOFF: Duration = Duration::from_secs(30);
const SSE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Default maximum age accepted for a cached snapshot on disk (24 hours).
pub const DEFAULT_MAX_CACHE_AGE: Duration = Duration::from_secs(24 * 60 * 60);

/// Maximum snapshot HTTP response body size (32 MiB).
pub const MAX_SNAPSHOT_BYTES: usize = 32 * 1024 * 1024;
/// Maximum buffered SSE line length (64 KiB).
const MAX_SSE_LINE_BYTES: usize = 64 * 1024;
/// Maximum accumulated SSE event payload size (256 KiB).
const MAX_SSE_EVENT_BYTES: usize = 256 * 1024;

const CACHE_MAGIC_V1_LEGACY: &[u8; 4] = b"RHC1";
const CACHE_MAGIC: &[u8; 4] = b"RHC2";
const CACHE_NONCE_LEN: usize = 12;
const CACHE_INNER_VERSION: u8 = 1;
const CACHE_INNER_HEADER_LEN: usize = 1 + 8; // version (1) + saved_at_unix BE (8)
const CACHE_TAG_LEN: usize = 16;
/// Maximum allowed future wall-clock skew for persisted cache timestamps (60s, R4-14).
const MAX_CACHE_FUTURE_SKEW_SECS: u64 = 60;
/// Exact byte overhead of the compact binary AEAD cache envelope (R3-4, R4-9):
/// `4 (RHC2) + 12 (nonce) + 1 (ver) + 8 (saved_at_unix) + 16 (Poly1305 tag) = 41 bytes`.
pub const CACHE_ENVELOPE_OVERHEAD: usize =
    CACHE_MAGIC.len() + CACHE_NONCE_LEN + CACHE_INNER_HEADER_LEN + CACHE_TAG_LEN;
/// Maximum allowed size of an on-disk authenticated cache file (`RHC2` compact binary).
pub const MAX_CACHE_FILE_BYTES: usize = MAX_SNAPSHOT_BYTES + CACHE_ENVELOPE_OVERHEAD;
/// Upper bound on historical `RHC1` JSON cache files where `Vec<u8>` expands ~4x in JSON
/// before decryption; decoded snapshot size is still strictly bounded by `MAX_SNAPSHOT_BYTES` (R5-3).
const MAX_LEGACY_RHC1_FILE_BYTES: usize = MAX_SNAPSHOT_BYTES * 4 + 4096;

/// Shared observable sync status exposed in `/api/v1/cluster/status` and `/readyz`.
#[derive(Debug, Default)]
pub struct SnapshotSyncStatus {
    pub consecutive_failures: AtomicU64,
    pub last_sync_unix: AtomicU64,
    pub last_snapshot_bytes: AtomicU64,
    pub last_error: RwLock<Option<String>>,
}

impl SnapshotSyncStatus {
    pub fn record_success(&self, bytes: usize) {
        self.consecutive_failures.store(0, Ordering::Release);
        self.last_sync_unix
            .store(now_unix_secs(), Ordering::Release);
        if bytes > 0 {
            self.last_snapshot_bytes
                .store(bytes as u64, Ordering::Release);
        }
        if let Ok(mut e) = self.last_error.write() {
            *e = None;
        }
    }

    pub fn record_failure(&self, err: &str) {
        self.consecutive_failures.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut e) = self.last_error.write() {
            *e = Some(err.to_string());
        }
    }
}

/// Result returned by [`SnapshotApplier::apply_snapshot_json`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AppliedSnapshot {
    pub incarnation: String,
    pub config_version: u64,
    pub cert_version: u64,
    /// `true` if runtime config, certificates, or auth actually changed.
    pub changed: bool,
}

/// Applies a JSON-encoded cluster snapshot received from the Primary (or authenticated cache).
pub trait SnapshotApplier: Send + Sync + 'static {
    fn apply_snapshot_json(&self, bytes: &[u8]) -> Result<AppliedSnapshot, String>;

    /// Apply a verified cached snapshot from disk along with its authenticated
    /// `saved_at_unix` timestamp so auth freshness reflects the cache's real age (R3-10).
    fn apply_cached_snapshot_json(
        &self,
        bytes: &[u8],
        _saved_at_unix: u64,
    ) -> Result<AppliedSnapshot, String> {
        self.apply_snapshot_json(bytes)
    }

    /// Update Worker advertised revision metadata when Primary returns `304 Not Modified`
    /// with newer revision headers (R2-13) without rebuilding runtime or purging cache.
    fn apply_not_modified_versions(
        &self,
        _incarnation: &str,
        _config_version: u64,
        _cert_version: u64,
    ) {
    }

    /// Notify the applier that the Primary authoritatively confirmed snapshot freshness
    /// (`200 OK` or `304 Not Modified`) at `confirmed_at_unix` (R3-10).
    fn confirm_authoritative_sync(&self, _confirmed_at_unix: u64) {}
}

#[derive(Debug, Error)]
pub enum SnapshotSyncError {
    #[error("http error fetching snapshot: {0}")]
    Http(#[from] reqwest::Error),
    #[error("unexpected snapshot response status {0}")]
    Status(reqwest::StatusCode),
    #[error("snapshot response exceeded maximum allowed size ({0} bytes)")]
    Oversized(usize),
    #[error("failed to apply snapshot: {0}")]
    Apply(String),
    #[error("cached snapshot rejected: {0}")]
    InvalidCache(String),
    #[error("snapshot cache io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Outcome of a single snapshot pull attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PullOutcome {
    NotModified {
        incarnation: Option<String>,
        config_version: Option<u64>,
        cert_version: Option<u64>,
    },
    Applied {
        snapshot: AppliedSnapshot,
        etag: Option<String>,
    },
}

/// Signal emitted by the SSE listener when the Primary announces a change.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SseSignal {
    Versions(PrimaryVersionSignal),
    Refresh,
}

/// Authenticated cache envelope settings binding disk caches to `(cluster_id, primary_url, key, max_age)`.
#[derive(Clone)]
pub struct CacheAuthConfig {
    pub cluster_id: String,
    pub primary_url: String,
    pub cache_key: [u8; 32],
    pub max_age: Duration,
}

fn cache_aad(cluster_id: &str, primary_url: &str) -> Vec<u8> {
    format!(
        "raahi-cache-v1:{cluster_id}:{}",
        primary_url.trim_end_matches('/')
    )
    .into_bytes()
}

/// Encrypt and authenticate `snapshot_bytes` using a compact binary plaintext
/// envelope (`[ver=1][saved_at_unix: u64 BE][raw snapshot bytes]`, zero JSON
/// byte-array expansion, R3-4) at `saved_at_unix`.
pub fn seal_cache_envelope_at(
    cfg: &CacheAuthConfig,
    snapshot_bytes: &[u8],
    saved_at_unix: u64,
) -> Result<Vec<u8>, String> {
    let mut plaintext = Vec::with_capacity(CACHE_INNER_HEADER_LEN + snapshot_bytes.len());
    plaintext.push(CACHE_INNER_VERSION);
    plaintext.extend_from_slice(&saved_at_unix.to_be_bytes());
    plaintext.extend_from_slice(snapshot_bytes);
    let mut nonce = [0u8; CACHE_NONCE_LEN];
    rand::rng().fill_bytes(&mut nonce);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&cfg.cache_key));
    let aad = cache_aad(&cfg.cluster_id, &cfg.primary_url);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| "AEAD encrypt cache envelope failed".to_string())?;
    let mut out = Vec::with_capacity(CACHE_MAGIC.len() + CACHE_NONCE_LEN + ciphertext.len());
    out.extend_from_slice(CACHE_MAGIC);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Encrypt and authenticate `snapshot_bytes` for disk persistence at the current time (R2-5, R3-4).
pub fn seal_cache_envelope(
    cfg: &CacheAuthConfig,
    snapshot_bytes: &[u8],
) -> Result<Vec<u8>, String> {
    seal_cache_envelope_at(cfg, snapshot_bytes, now_unix_secs())
}

#[derive(serde::Deserialize)]
struct LegacyCacheEnvelopeInner {
    saved_at_unix: u64,
    snapshot_bytes: Vec<u8>,
}

/// Verify and decrypt a disk cache envelope (compact `RHC2` binary format, or
/// legacy `RHC1` JSON format during rolling upgrades, R4-9), checking cluster/primary
/// binding, age, and future clock skew (R4-14). Returns `(snapshot_bytes, saved_at_unix)`.
pub fn open_cache_envelope_with_timestamp(
    cfg: &CacheAuthConfig,
    raw: &[u8],
) -> Result<(Vec<u8>, u64), String> {
    if raw.len() < CACHE_MAGIC.len() + CACHE_NONCE_LEN + CACHE_TAG_LEN {
        return Err("unauthenticated or malformed cache file (too short)".into());
    }
    let magic = &raw[..CACHE_MAGIC.len()];
    let is_legacy_v1 = if magic == CACHE_MAGIC {
        false
    } else if magic == CACHE_MAGIC_V1_LEGACY {
        true
    } else {
        return Err("unauthenticated or malformed cache file (unknown magic)".into());
    };
    let nonce = Nonce::from_slice(&raw[CACHE_MAGIC.len()..CACHE_MAGIC.len() + CACHE_NONCE_LEN]);
    let ciphertext = &raw[CACHE_MAGIC.len() + CACHE_NONCE_LEN..];
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&cfg.cache_key));
    let aad = cache_aad(&cfg.cluster_id, &cfg.primary_url);
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| {
            "cache envelope authentication failed (wrong cluster secret, cluster ID, or primary URL)"
                .to_string()
        })?;
    let (snapshot_bytes, saved_at_unix) = if is_legacy_v1 {
        // R5-3: Historical `RHC1` envelopes exist in two representations:
        //   1. Round 4 compact binary (`version=1 || saved_at_unix BE(8) || raw_json`),
        //   2. Round 3 JSON (`{"saved_at_unix": ..., "snapshot_bytes": [...]}`).
        // Distinguish them after AEAD authentication succeeds.
        if plaintext.len() >= CACHE_INNER_HEADER_LEN && plaintext[0] == CACHE_INNER_VERSION {
            let mut ts_bytes = [0u8; 8];
            ts_bytes.copy_from_slice(&plaintext[1..CACHE_INNER_HEADER_LEN]);
            let ts = u64::from_be_bytes(ts_bytes);
            let bytes = plaintext[CACHE_INNER_HEADER_LEN..].to_vec();
            if bytes.len() > MAX_SNAPSHOT_BYTES {
                return Err("legacy binary RHC1 cached snapshot exceeds MAX_SNAPSHOT_BYTES".into());
            }
            (bytes, ts)
        } else {
            let inner: LegacyCacheEnvelopeInner = serde_json::from_slice(&plaintext)
                .map_err(|e| format!("corrupt legacy RHC1 cache payload: {e}"))?;
            if inner.snapshot_bytes.len() > MAX_SNAPSHOT_BYTES {
                return Err("legacy cached snapshot exceeds MAX_SNAPSHOT_BYTES".into());
            }
            (inner.snapshot_bytes, inner.saved_at_unix)
        }
    } else {
        if plaintext.len() < CACHE_INNER_HEADER_LEN || plaintext[0] != CACHE_INNER_VERSION {
            return Err("corrupt or unsupported cache envelope version".into());
        }
        let mut ts_bytes = [0u8; 8];
        ts_bytes.copy_from_slice(&plaintext[1..CACHE_INNER_HEADER_LEN]);
        let ts = u64::from_be_bytes(ts_bytes);
        (plaintext[CACHE_INNER_HEADER_LEN..].to_vec(), ts)
    };
    let now = now_unix_secs();
    if saved_at_unix > now.saturating_add(MAX_CACHE_FUTURE_SKEW_SECS) {
        return Err(format!(
            "cached snapshot timestamp ({saved_at_unix}) is more than {MAX_CACHE_FUTURE_SKEW_SECS}s in the future"
        ));
    }
    let age_secs = now.saturating_sub(saved_at_unix);
    if age_secs > cfg.max_age.as_secs() {
        return Err(format!(
            "cached snapshot expired (age {age_secs}s exceeds max {}s)",
            cfg.max_age.as_secs()
        ));
    }
    Ok((snapshot_bytes, saved_at_unix))
}

/// Verify and decrypt a disk cache envelope, returning the raw snapshot JSON bytes.
pub fn open_cache_envelope(cfg: &CacheAuthConfig, raw: &[u8]) -> Result<Vec<u8>, String> {
    open_cache_envelope_with_timestamp(cfg, raw).map(|(bytes, _)| bytes)
}

#[derive(Default)]
struct CachePersistState {
    last_snapshot_bytes: Option<Vec<u8>>,
    last_written_unix: u64,
    write_dirty: bool,
}

/// Background service that keeps a Worker node's config/certs synced with the Primary.
pub struct SnapshotSyncService {
    primary_url: String,
    rpc_token: Option<String>,
    cache_path: Option<PathBuf>,
    cache_auth: Option<CacheAuthConfig>,
    cache_refresh_interval: Option<Duration>,
    auth_max_staleness: Option<Duration>,
    cluster: ClusterHandle,
    applier: Arc<dyn SnapshotApplier>,
    fallback_poll_interval: Duration,
    http: reqwest::Client,
    initial_state: Option<(AppliedSnapshot, Option<String>)>,
    status: Arc<SnapshotSyncStatus>,
    persist: Mutex<CachePersistState>,
}

impl SnapshotSyncService {
    pub fn new(
        primary_url: String,
        rpc_token: Option<String>,
        cache_path: Option<PathBuf>,
        cluster: ClusterHandle,
        applier: Arc<dyn SnapshotApplier>,
    ) -> Self {
        let http = reqwest::Client::builder()
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("snapshot sync reqwest client with no-redirect policy");
        Self {
            primary_url: primary_url.trim_end_matches('/').to_string(),
            rpc_token: rpc_token.filter(|s| !s.is_empty()),
            cache_path,
            cache_auth: None,
            cache_refresh_interval: None,
            auth_max_staleness: None,
            cluster,
            applier,
            fallback_poll_interval: DEFAULT_FALLBACK_POLL_INTERVAL,
            http,
            initial_state: None,
            status: Arc::new(SnapshotSyncStatus::default()),
            persist: Mutex::new(CachePersistState::default()),
        }
    }

    pub fn with_cache_auth(mut self, auth: CacheAuthConfig) -> Self {
        self.cache_auth = Some(auth);
        self
    }

    /// Override how often unchanged `304` confirmations refresh the authenticated
    /// on-disk cache timestamp (defaults to `clamp(max_age / 4, 60s, 3600s)`, R3-6).
    pub fn with_cache_refresh_interval(mut self, interval: Duration) -> Self {
        self.cache_refresh_interval = Some(interval);
        self
    }

    /// Pass state already applied during startup bootstrap so the background sync
    /// loop NEVER reloads a stale disk cache over a newer network snapshot (R2-6).
    pub fn with_initial_state(mut self, applied: AppliedSnapshot, etag: Option<String>) -> Self {
        self.initial_state = Some((applied, etag));
        self
    }

    /// Seed the in-memory last-snapshot buffer (e.g. from startup bootstrap) so
    /// subsequent `304` confirmations can refresh or retry disk persistence (R3-6).
    pub fn with_initial_snapshot_bytes(
        self,
        bytes: Vec<u8>,
        written_unix: u64,
        write_dirty: bool,
    ) -> Self {
        if let Ok(mut p) = self.persist.lock() {
            p.last_snapshot_bytes = Some(bytes);
            p.last_written_unix = written_unix;
            p.write_dirty = write_dirty;
        }
        self
    }

    /// Export current persistence state for handoff from bootstrap to background sync.
    pub fn snapshot_persist_state(&self) -> Option<(Vec<u8>, u64, bool)> {
        let p = self.persist.lock().ok()?;
        p.last_snapshot_bytes
            .clone()
            .map(|b| (b, p.last_written_unix, p.write_dirty))
    }

    pub fn with_status(mut self, status: Arc<SnapshotSyncStatus>) -> Self {
        self.status = status;
        self
    }

    pub fn with_fallback_poll_interval(mut self, interval: Duration) -> Self {
        self.fallback_poll_interval = interval;
        self
    }

    /// Coordinate periodic freshness polls with Worker authorization max staleness
    /// so healthy unchanged clusters renew authorization well before expiry (R5-6).
    pub fn with_auth_max_staleness(mut self, max_staleness: Duration) -> Self {
        if !max_staleness.is_zero() {
            self.auth_max_staleness = Some(max_staleness);
        }
        self
    }

    fn effective_cache_refresh_secs(&self) -> u64 {
        if let Some(d) = self.cache_refresh_interval {
            return d.as_secs();
        }
        match &self.cache_auth {
            // For short configured max_age (e.g. 45s), never let the refresh interval
            // exceed max_age / 4 (clamped to 1..=3600s, R4-13).
            Some(cfg) => (cfg.max_age.as_secs() / 4).clamp(1, 3600),
            None => 3600,
        }
    }

    fn effective_fallback_poll_interval(&self) -> Duration {
        let mut interval = self.fallback_poll_interval;
        if let Some(cfg) = &self.cache_auth
            && cfg.max_age.as_secs() > 0
        {
            let cap = Duration::from_secs((cfg.max_age.as_secs() / 3).max(1));
            interval = interval.min(cap);
        }
        if let Some(auth_max) = self.auth_max_staleness
            && auth_max.as_secs() > 0
        {
            let cap = Duration::from_secs((auth_max.as_secs() / 3).max(1));
            interval = interval.min(cap);
        }
        interval
    }

    fn persist_cache_bytes(&self, bytes: &[u8]) {
        let Some(path) = self.cache_path.as_deref() else {
            return;
        };
        let now = now_unix_secs();
        let to_write = match &self.cache_auth {
            Some(cfg) => seal_cache_envelope_at(cfg, bytes, now),
            None => Ok(bytes.to_vec()),
        };
        let ok = match to_write {
            Ok(encoded) => match write_atomic(path, &encoded) {
                Ok(()) => true,
                Err(err) => {
                    warn!(path = %path.display(), error = %err, "failed to write snapshot cache file");
                    false
                }
            },
            Err(err) => {
                warn!(path = %path.display(), error = %err, "failed to seal snapshot cache envelope");
                false
            }
        };
        if let Ok(mut p) = self.persist.lock() {
            p.last_snapshot_bytes = Some(bytes.to_vec());
            if ok {
                p.last_written_unix = now;
                p.write_dirty = false;
            } else {
                p.write_dirty = true;
            }
        }
    }

    fn maybe_refresh_cache_on_304(&self) {
        if self.cache_path.is_none() {
            return;
        }
        let now = now_unix_secs();
        let refresh_secs = self.effective_cache_refresh_secs();
        let maybe_bytes = {
            let Ok(p) = self.persist.lock() else {
                return;
            };
            let due = p.write_dirty || now.saturating_sub(p.last_written_unix) >= refresh_secs;
            if due {
                p.last_snapshot_bytes.clone()
            } else {
                None
            }
        };
        if let Some(bytes) = maybe_bytes {
            self.persist_cache_bytes(&bytes);
        }
    }

    /// Loads, verifies (AEAD envelope + cluster/primary binding + max age when configured),
    /// and applies the cached snapshot from disk.
    pub fn load_cached_snapshot(&self) -> Result<Option<AppliedSnapshot>, SnapshotSyncError> {
        let Some(path) = self.cache_path.as_deref() else {
            return Ok(None);
        };
        if !path.exists() {
            return Ok(None);
        }
        let meta = std::fs::metadata(path)?;
        // Peek magic bytes first so historical RHC1 JSON files (whose JSON byte-array
        // representation can exceed MAX_CACHE_FILE_BYTES) can still be read for migration,
        // while compact RHC2 files stay strictly bounded by MAX_CACHE_FILE_BYTES (R5-3).
        let is_legacy_magic = {
            use std::io::Read;
            let mut f = std::fs::File::open(path)?;
            let mut hdr = [0u8; 4];
            f.read_exact(&mut hdr).is_ok() && &hdr == CACHE_MAGIC_V1_LEGACY
        };
        let file_limit = if is_legacy_magic {
            MAX_LEGACY_RHC1_FILE_BYTES
        } else {
            MAX_CACHE_FILE_BYTES
        };
        if meta.len() as usize > file_limit {
            return Err(SnapshotSyncError::Oversized(file_limit));
        }
        let raw = std::fs::read(path)?;
        let migrated_from_legacy = raw.starts_with(CACHE_MAGIC_V1_LEGACY);
        let (json_bytes, saved_at_unix) = match &self.cache_auth {
            Some(cfg) => open_cache_envelope_with_timestamp(cfg, &raw)
                .map_err(SnapshotSyncError::InvalidCache)?,
            None => (raw, now_unix_secs()),
        };
        if json_bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err(SnapshotSyncError::Oversized(MAX_SNAPSHOT_BYTES));
        }
        let applied = self
            .applier
            .apply_cached_snapshot_json(&json_bytes, saved_at_unix)
            .map_err(SnapshotSyncError::Apply)?;
        if let Ok(mut p) = self.persist.lock() {
            p.last_snapshot_bytes = Some(json_bytes.clone());
            p.last_written_unix = saved_at_unix;
            // Rewrite legacy RHC1 caches into compact RHC2 on the next confirmation (R4-9).
            p.write_dirty = migrated_from_legacy;
        }
        self.status.record_success(json_bytes.len());
        info!(
            path = %path.display(),
            config_version = applied.config_version,
            cert_version = applied.cert_version,
            saved_at_unix,
            "loaded verified cached cluster snapshot"
        );
        Ok(Some(applied))
    }

    /// Pulls a snapshot from Primary (sending `If-None-Match` when `etag` is known),
    /// applies it if modified, and atomically persists an authenticated cache envelope.
    /// Every error path (including mid-body stream failures) is recorded in `self.status`.
    pub async fn pull_if_modified(
        &self,
        etag: Option<&str>,
    ) -> Result<PullOutcome, SnapshotSyncError> {
        match self.pull_if_modified_inner(etag).await {
            Ok(outcome) => Ok(outcome),
            Err(err) => {
                self.status.record_failure(&err.to_string());
                Err(err)
            }
        }
    }

    async fn pull_if_modified_inner(
        &self,
        etag: Option<&str>,
    ) -> Result<PullOutcome, SnapshotSyncError> {
        let url = format!("{}/internal/cluster/snapshot", self.primary_url);
        let mut req = self.http.get(&url);
        if let Some(token) = self.rpc_token.as_deref() {
            req = req.header(CLUSTER_SECRET_HEADER, token);
        }
        if let Some(tag) = etag {
            req = req.header(reqwest::header::IF_NONE_MATCH, tag);
        }
        let mut resp = req.send().await?;
        if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
            let now = now_unix_secs();
            let incarnation = resp
                .headers()
                .get(HEADER_INCARNATION)
                .and_then(|v| v.to_str().ok())
                .map(ToOwned::to_owned);
            let config_version = resp
                .headers()
                .get(HEADER_CONFIG_VERSION)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok());
            let cert_version = resp
                .headers()
                .get(HEADER_CERT_VERSION)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok());
            if let (Some(cfg_v), Some(cert_v)) = (config_version, cert_version) {
                self.applier.apply_not_modified_versions(
                    incarnation.as_deref().unwrap_or(""),
                    cfg_v,
                    cert_v,
                );
            }
            self.applier.confirm_authoritative_sync(now);
            self.status.record_success(0);
            self.maybe_refresh_cache_on_304();
            debug!("cluster snapshot unchanged (304 Not Modified)");
            return Ok(PullOutcome::NotModified {
                incarnation,
                config_version,
                cert_version,
            });
        }
        if !resp.status().is_success() {
            return Err(SnapshotSyncError::Status(resp.status()));
        }
        if let Some(len) = resp.content_length()
            && len as usize > MAX_SNAPSHOT_BYTES
        {
            return Err(SnapshotSyncError::Oversized(MAX_SNAPSHOT_BYTES));
        }
        let new_etag = resp
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);

        let mut bytes = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            if bytes.len().saturating_add(chunk.len()) > MAX_SNAPSHOT_BYTES {
                return Err(SnapshotSyncError::Oversized(MAX_SNAPSHOT_BYTES));
            }
            bytes.extend_from_slice(&chunk);
        }

        let applied = self
            .applier
            .apply_snapshot_json(&bytes)
            .map_err(SnapshotSyncError::Apply)?;
        let now = now_unix_secs();
        self.applier.confirm_authoritative_sync(now);
        self.status.record_success(bytes.len());

        let should_persist = applied.changed
            || self
                .persist
                .lock()
                .ok()
                .is_some_and(|p| p.write_dirty || p.last_snapshot_bytes.is_none());
        if should_persist {
            self.persist_cache_bytes(&bytes);
        } else if let Ok(mut p) = self.persist.lock() {
            p.last_snapshot_bytes = Some(bytes);
        }

        debug!(
            incarnation = %applied.incarnation,
            config_version = applied.config_version,
            cert_version = applied.cert_version,
            changed = applied.changed,
            "fetched cluster snapshot from primary"
        );
        Ok(PullOutcome::Applied {
            snapshot: applied,
            etag: new_etag,
        })
    }

    /// Unconditional snapshot pull returning both applied state and ETag.
    pub async fn pull_and_apply(
        &self,
    ) -> Result<(AppliedSnapshot, Option<String>), SnapshotSyncError> {
        match self.pull_if_modified(None).await? {
            PullOutcome::Applied { snapshot, etag } => Ok((snapshot, etag)),
            PullOutcome::NotModified { .. } => Ok((AppliedSnapshot::default(), None)),
        }
    }

    /// Runs the snapshot sync loop until `shutdown` signals true.
    pub async fn run(&self, mut shutdown: watch::Receiver<bool>) {
        // If startup bootstrap already applied an authoritative snapshot, keep it
        // and NEVER roll back by reloading an older disk cache (R2-6).
        let (mut applied, mut last_etag) = match &self.initial_state {
            Some((a, tag)) => (a.clone(), tag.clone()),
            None => {
                let cached = match self.load_cached_snapshot() {
                    Ok(Some(v)) => v,
                    Ok(None) => AppliedSnapshot::default(),
                    Err(err) => {
                        warn!(error = %err, "failed to load cached cluster snapshot");
                        AppliedSnapshot::default()
                    }
                };
                match self.pull_if_modified(None).await {
                    Ok(PullOutcome::Applied { snapshot, etag }) => (snapshot, etag),
                    Ok(PullOutcome::NotModified { .. }) => (cached, None),
                    Err(err) => {
                        warn!(primary_url = %self.primary_url, error = %err, "initial snapshot pull failed");
                        (cached, None)
                    }
                }
            }
        };

        let (sse_tx, mut sse_rx) = mpsc::channel::<SseSignal>(32);
        let sse_url = format!("{}/internal/cluster/events", self.primary_url);
        let sse_token = self.rpc_token.clone();
        let sse_shutdown = shutdown.clone();
        let sse_task = tokio::spawn(run_sse_listener(sse_url, sse_token, sse_tx, sse_shutdown));

        let mut gossip_versions = self.cluster.subscribe_primary_versions();
        let mut poll_tick = tokio::time::interval(self.effective_fallback_poll_interval());
        poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        poll_tick.tick().await;

        loop {
            tokio::select! {
                Some(sig) = sse_rx.recv() => {
                    let should_pull = match &sig {
                        SseSignal::Versions(v) => needs_pull(&applied, v),
                        SseSignal::Refresh => true,
                    };
                    if should_pull {
                        let send_etag = match &sig {
                            SseSignal::Versions(v) if !v.incarnation.is_empty() && v.incarnation != applied.incarnation => None,
                            _ => last_etag.as_deref(),
                        };
                        match self.pull_if_modified(send_etag).await {
                            Ok(PullOutcome::Applied { snapshot, etag }) => {
                                applied = snapshot;
                                last_etag = etag;
                            }
                            Ok(PullOutcome::NotModified { incarnation, config_version, cert_version }) => {
                                update_applied_from_304(&mut applied, incarnation, config_version, cert_version);
                            }
                            Err(err) => warn!(error = %err, "snapshot pull after SSE event failed"),
                        }
                    }
                }
                res = gossip_versions.changed() => {
                    if res.is_ok() {
                        let sig = gossip_versions.borrow_and_update().clone();
                        if needs_pull(&applied, &sig) {
                            let send_etag = if !sig.incarnation.is_empty() && sig.incarnation != applied.incarnation {
                                None
                            } else {
                                last_etag.as_deref()
                            };
                            match self.pull_if_modified(send_etag).await {
                                Ok(PullOutcome::Applied { snapshot, etag }) => {
                                    applied = snapshot;
                                    last_etag = etag;
                                }
                                Ok(PullOutcome::NotModified { incarnation, config_version, cert_version }) => {
                                    update_applied_from_304(&mut applied, incarnation, config_version, cert_version);
                                }
                                Err(err) => warn!(error = %err, "snapshot pull after gossip version update failed"),
                            }
                        }
                    }
                }
                _ = poll_tick.tick() => {
                    match self.pull_if_modified(last_etag.as_deref()).await {
                        Ok(PullOutcome::Applied { snapshot, etag }) => {
                            applied = snapshot;
                            last_etag = etag;
                        }
                        Ok(PullOutcome::NotModified { incarnation, config_version, cert_version }) => {
                            update_applied_from_304(&mut applied, incarnation, config_version, cert_version);
                        }
                        Err(err) => debug!(error = %err, "periodic snapshot poll failed"),
                    }
                }
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }

        sse_task.abort();
    }
}

fn update_applied_from_304(
    applied: &mut AppliedSnapshot,
    incarnation: Option<String>,
    config_version: Option<u64>,
    cert_version: Option<u64>,
) {
    if let Some(inc) = incarnation
        && !inc.is_empty()
    {
        applied.incarnation = inc;
    }
    if let Some(cfg_v) = config_version {
        applied.config_version = cfg_v;
    }
    if let Some(cert_v) = cert_version {
        applied.cert_version = cert_v;
    }
}

fn needs_pull(applied: &AppliedSnapshot, sig: &PrimaryVersionSignal) -> bool {
    if !sig.incarnation.is_empty() && sig.incarnation != applied.incarnation {
        return true;
    }
    sig.config_version > applied.config_version || sig.cert_version > applied.cert_version
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[async_trait]
impl BackgroundService for SnapshotSyncService {
    async fn start(&self, shutdown: ShutdownWatch) {
        self.run(shutdown).await;
    }
}

async fn run_sse_listener(
    url: String,
    rpc_token: Option<String>,
    tx: mpsc::Sender<SseSignal>,
    mut shutdown: watch::Receiver<bool>,
) {
    let client = reqwest::Client::builder()
        .connect_timeout(DEFAULT_REQUEST_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("SSE reqwest client with no-redirect policy");

    let mut backoff = SSE_INITIAL_BACKOFF;

    loop {
        if *shutdown.borrow() {
            return;
        }

        let mut req = client
            .get(&url)
            .header(reqwest::header::ACCEPT, "text/event-stream");
        if let Some(token) = rpc_token.as_deref() {
            req = req.header(CLUSTER_SECRET_HEADER, token);
        }

        // Bound header wait with DEFAULT_REQUEST_TIMEOUT so stalled headers cannot hang SSE.
        let resp_res = tokio::select! {
            r = tokio::time::timeout(DEFAULT_REQUEST_TIMEOUT, req.send()) => r,
            _ = shutdown.changed() => return,
        };

        match resp_res {
            Ok(Ok(mut resp)) if resp.status().is_success() => {
                backoff = SSE_INITIAL_BACKOFF;
                let mut buf = String::new();
                let mut data_lines: Vec<String> = Vec::new();
                let mut event_bytes = 0usize;

                loop {
                    let chunk = tokio::select! {
                        c = tokio::time::timeout(SSE_IDLE_TIMEOUT, resp.chunk()) => c,
                        _ = shutdown.changed() => return,
                    };
                    match chunk {
                        Ok(Ok(Some(bytes))) => {
                            if buf.len().saturating_add(bytes.len()) > MAX_SSE_LINE_BYTES {
                                warn!("SSE line buffer exceeded limit; reconnecting");
                                break;
                            }
                            let s = String::from_utf8_lossy(&bytes);
                            buf.push_str(&s);
                            let mut oversized = false;
                            while let Some(pos) = buf.find('\n') {
                                let line = buf[..pos].trim_end_matches('\r').to_string();
                                buf.drain(..=pos);
                                if line.is_empty() {
                                    if !data_lines.is_empty() {
                                        let payload = data_lines.join("\n");
                                        data_lines.clear();
                                        event_bytes = 0;
                                        let signal = parse_sse_signal(&payload);
                                        if tx.send(signal).await.is_err() {
                                            return;
                                        }
                                    }
                                } else if let Some(rest) = line.strip_prefix("data:") {
                                    let piece = rest.trim_start();
                                    event_bytes = event_bytes.saturating_add(piece.len() + 1);
                                    if event_bytes > MAX_SSE_EVENT_BYTES {
                                        warn!("SSE event exceeded max size; reconnecting");
                                        oversized = true;
                                        break;
                                    }
                                    data_lines.push(piece.to_string());
                                }
                            }
                            if oversized {
                                break;
                            }
                        }
                        Ok(Ok(None)) => break,
                        Ok(Err(err)) => {
                            debug!(error = %err, "SSE stream error, reconnecting");
                            break;
                        }
                        Err(_) => {
                            debug!("SSE stream idle timeout reached, reconnecting");
                            break;
                        }
                    }
                }
            }
            Ok(Ok(resp)) => {
                debug!(status = %resp.status(), "SSE endpoint returned non-2xx, backing off");
            }
            Ok(Err(err)) => {
                debug!(error = %err, "SSE connect failed, backing off");
            }
            Err(_) => {
                debug!("SSE response header timeout, backing off");
            }
        }

        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            _ = shutdown.changed() => return,
        }
        backoff = (backoff * 2).min(SSE_MAX_BACKOFF);
    }
}

fn parse_sse_signal(data: &str) -> SseSignal {
    if let Some(sig) = parse_sse_versions_with_incarnation(data) {
        SseSignal::Versions(sig)
    } else {
        SseSignal::Refresh
    }
}

pub fn parse_sse_versions_with_incarnation(data: &str) -> Option<PrimaryVersionSignal> {
    let val: Value = serde_json::from_str(data).ok()?;
    let obj = val.as_object()?;
    let incarnation = obj
        .get("incarnation")
        .or_else(|| obj.get("primary_incarnation"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let cfg = obj
        .get("config_version")
        .or_else(|| obj.get("version"))
        .and_then(Value::as_u64);
    let cert = obj.get("cert_version").and_then(Value::as_u64);
    match (cfg, cert) {
        (Some(c), Some(k)) => Some(PrimaryVersionSignal {
            incarnation,
            config_version: c,
            cert_version: k,
        }),
        (Some(c), None) => Some(PrimaryVersionSignal {
            incarnation,
            config_version: c,
            cert_version: 0,
        }),
        (None, Some(k)) => Some(PrimaryVersionSignal {
            incarnation,
            config_version: 0,
            cert_version: k,
        }),
        (None, None) if !incarnation.is_empty() => Some(PrimaryVersionSignal {
            incarnation,
            config_version: 0,
            cert_version: 0,
        }),
        (None, None) => None,
    }
}

pub fn parse_sse_versions(data: &str) -> Option<(u64, u64)> {
    let sig = parse_sse_versions_with_incarnation(data)?;
    Some((sig.config_version, sig.cert_version))
}

/// Atomically writes sensitive snapshot cache bytes with owner-only permissions
/// (`0o600` on Unix), `create_new(true)`, restrictive directory permissions, and
/// parent directory fsync (including `.` for bare filenames).
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if !parent.exists() {
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = std::fs::metadata(parent) {
                let mode = meta.permissions().mode() & 0o777;
                if mode & 0o002 != 0 {
                    warn!(
                        dir = %parent.display(),
                        mode = format!("{mode:04o}"),
                        "snapshot cache parent directory is world-writable; consider chmod 0700"
                    );
                }
            }
        }
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("snapshot.json");
    let mut rnd = [0u8; 8];
    rand::rng().fill_bytes(&mut rnd);
    let tmp_name = format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        hex::encode(rnd)
    );
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp_path, path)?;
        let dir_file = std::fs::File::open(parent)?;
        dir_file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_sse_versions_variants() {
        assert_eq!(
            parse_sse_versions(r#"{"config_version":5,"cert_version":2}"#),
            Some((5, 2))
        );
        assert_eq!(
            parse_sse_versions(r#"{"version":7,"cert_version":3}"#),
            Some((7, 3))
        );
        assert_eq!(parse_sse_versions(r#"{"version":4}"#), Some((4, 0)));
        assert_eq!(parse_sse_versions(r#"{"cert_version":9}"#), Some((0, 9)));
        assert_eq!(parse_sse_versions(r#"{"ping":true}"#), None);
        assert_eq!(parse_sse_versions("not json"), None);

        let with_inc = parse_sse_versions_with_incarnation(
            r#"{"incarnation":"abc","config_version":1,"cert_version":0}"#,
        )
        .unwrap();
        assert_eq!(with_inc.incarnation, "abc");
        assert_eq!(with_inc.config_version, 1);
    }

    #[test]
    fn cache_envelope_binds_cluster_primary_and_age() {
        let cfg_a = CacheAuthConfig {
            cluster_id: "prod".into(),
            primary_url: "https://primary-a:9080".into(),
            cache_key: [0x11; 32],
            max_age: Duration::from_secs(3600),
        };
        let sealed = seal_cache_envelope(&cfg_a, br#"{"hello":"world"}"#).unwrap();
        assert_eq!(
            open_cache_envelope(&cfg_a, &sealed).unwrap(),
            br#"{"hello":"world"}"#
        );

        // Wrong cluster_id rejected.
        let mut wrong_cluster = cfg_a.clone();
        wrong_cluster.cluster_id = "staging".into();
        assert!(open_cache_envelope(&wrong_cluster, &sealed).is_err());

        // Wrong primary_url rejected.
        let mut wrong_primary = cfg_a.clone();
        wrong_primary.primary_url = "https://primary-b:9080".into();
        assert!(open_cache_envelope(&wrong_primary, &sealed).is_err());

        // Wrong key rejected.
        let mut wrong_key = cfg_a.clone();
        wrong_key.cache_key = [0x22; 32];
        assert!(open_cache_envelope(&wrong_key, &sealed).is_err());

        // Plain unauthenticated JSON rejected.
        assert!(open_cache_envelope(&cfg_a, br#"{"hello":"world"}"#).is_err());

        // Expired cache rejected.
        let mut zero_age = cfg_a.clone();
        zero_age.max_age = Duration::from_secs(0);
        let old_raw =
            seal_cache_envelope_at(&cfg_a, b"{}", now_unix_secs().saturating_sub(100)).unwrap();
        assert!(open_cache_envelope(&zero_age, &old_raw).is_err());

        // Future-skewed cache (> 60s ahead) rejected (R4-14).
        let future_raw =
            seal_cache_envelope_at(&cfg_a, b"{}", now_unix_secs().saturating_add(300)).unwrap();
        assert!(open_cache_envelope(&cfg_a, &future_raw).is_err());

        // Legacy RHC1 JSON envelope from pre-R4 upgrades still decrypts cleanly (R4-9).
        let now = now_unix_secs();
        let legacy_plain = serde_json::to_vec(&serde_json::json!({
            "saved_at_unix": now,
            "snapshot_bytes": b"{\"legacy\":true}".to_vec(),
        }))
        .unwrap();
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&cfg_a.cache_key));
        let nonce = [0x99u8; CACHE_NONCE_LEN];
        let aad = cache_aad(&cfg_a.cluster_id, &cfg_a.primary_url);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &legacy_plain,
                    aad: &aad,
                },
            )
            .unwrap();
        let mut legacy_raw = Vec::new();
        legacy_raw.extend_from_slice(CACHE_MAGIC_V1_LEGACY);
        legacy_raw.extend_from_slice(&nonce);
        legacy_raw.extend_from_slice(&ct);
        let (opened_legacy, ts_legacy) =
            open_cache_envelope_with_timestamp(&cfg_a, &legacy_raw).unwrap();
        assert_eq!(opened_legacy, br#"{"legacy":true}"#);
        assert_eq!(ts_legacy, now);

        // Legacy RHC1 compact binary envelope (produced by Round 4 commit 56962f2)
        // must also decrypt cleanly and migrate to RHC2 (R5-3).
        let mut r4_plain = Vec::new();
        r4_plain.push(CACHE_INNER_VERSION);
        r4_plain.extend_from_slice(&now.to_be_bytes());
        r4_plain.extend_from_slice(br#"{"round4_binary":true}"#);
        let r4_nonce = [0x88u8; CACHE_NONCE_LEN];
        let r4_ct = cipher
            .encrypt(
                Nonce::from_slice(&r4_nonce),
                Payload {
                    msg: &r4_plain,
                    aad: &aad,
                },
            )
            .unwrap();
        let mut r4_raw = Vec::new();
        r4_raw.extend_from_slice(CACHE_MAGIC_V1_LEGACY);
        r4_raw.extend_from_slice(&r4_nonce);
        r4_raw.extend_from_slice(&r4_ct);
        let (opened_r4, ts_r4) = open_cache_envelope_with_timestamp(&cfg_a, &r4_raw).unwrap();
        assert_eq!(opened_r4, br#"{"round4_binary":true}"#);
        assert_eq!(ts_r4, now);
    }

    #[test]
    fn short_cache_lifetime_and_auth_staleness_clamp_refresh_and_poll_intervals() {
        // R4-13 & R5-6: Short cache lifetimes AND short worker_auth_max_staleness_secs
        // must clamp the periodic fallback poll interval below expiry.
        struct NoopApplier;
        impl SnapshotApplier for NoopApplier {
            fn apply_snapshot_json(&self, _: &[u8]) -> Result<AppliedSnapshot, String> {
                Ok(AppliedSnapshot::default())
            }
        }
        let svc = SnapshotSyncService::new(
            "https://primary:9080".into(),
            None,
            None,
            ClusterHandle::standalone("w"),
            Arc::new(NoopApplier),
        )
        .with_cache_auth(CacheAuthConfig {
            cluster_id: "c".into(),
            primary_url: "https://primary:9080".into(),
            cache_key: [1u8; 32],
            max_age: Duration::from_secs(45),
        });
        assert_eq!(svc.effective_cache_refresh_secs(), 11);
        assert_eq!(
            svc.effective_fallback_poll_interval(),
            Duration::from_secs(15)
        );

        let strict_auth_svc = svc.with_auth_max_staleness(Duration::from_secs(10));
        assert_eq!(
            strict_auth_svc.effective_fallback_poll_interval(),
            Duration::from_secs(3)
        );
    }

    #[test]
    fn compact_binary_cache_envelope_roundtrips_at_12mb_and_max_32mb() {
        // R3-4: Every supported snapshot up to MAX_SNAPSHOT_BYTES must produce a cache
        // file <= MAX_CACHE_FILE_BYTES that round-trips cleanly.
        let cfg = CacheAuthConfig {
            cluster_id: "prod".into(),
            primary_url: "https://primary:9080".into(),
            cache_key: [0x44; 32],
            max_age: Duration::from_secs(3600),
        };
        for size in [12 * 1024 * 1024usize, MAX_SNAPSHOT_BYTES] {
            let payload = vec![b'x'; size];
            let sealed = seal_cache_envelope(&cfg, &payload).unwrap();
            assert_eq!(sealed.len(), size + CACHE_ENVELOPE_OVERHEAD);
            assert!(sealed.len() <= MAX_CACHE_FILE_BYTES);
            let (opened, ts) = open_cache_envelope_with_timestamp(&cfg, &sealed).unwrap();
            assert_eq!(opened.len(), size);
            assert!(ts > 0);
        }
    }

    #[test]
    fn atomic_write_creates_replaces_and_restricts_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("nested").join("snapshot.json");
        write_atomic(&target, br#"{"v":1}"#).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), br#"{"v":1}"#);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "snapshot cache file must be 0600");
        }
        write_atomic(&target, br#"{"v":2}"#).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), br#"{"v":2}"#);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "replaced snapshot cache file must stay 0600");
        }
    }
}
