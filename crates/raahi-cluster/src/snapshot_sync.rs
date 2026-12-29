//! Primary → Worker snapshot pull, secure local disk cache, and SSE + gossip change listener.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use rand::RngCore;
use serde_json::Value;
use thiserror::Error;
use tokio::sync::{mpsc, watch};
use tracing::{debug, info, warn};

use crate::config::CLUSTER_SECRET_HEADER;
use crate::gossip::{ClusterHandle, PrimaryVersionSignal};

const DEFAULT_FALLBACK_POLL_INTERVAL: Duration = Duration::from_secs(30);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const SSE_INITIAL_BACKOFF: Duration = Duration::from_millis(250);
const SSE_MAX_BACKOFF: Duration = Duration::from_secs(30);
const SSE_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Maximum snapshot HTTP response body size (32 MiB).
pub const MAX_SNAPSHOT_BYTES: usize = 32 * 1024 * 1024;
/// Maximum buffered SSE line length (64 KiB).
const MAX_SSE_LINE_BYTES: usize = 64 * 1024;
/// Maximum accumulated SSE event payload size (256 KiB).
const MAX_SSE_EVENT_BYTES: usize = 256 * 1024;

/// Result returned by [`SnapshotApplier::apply_snapshot_json`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AppliedSnapshot {
    pub incarnation: String,
    pub config_version: u64,
    pub cert_version: u64,
    /// `true` if runtime config, certificates, or auth actually changed.
    pub changed: bool,
}

/// Applies a JSON-encoded cluster snapshot received from the Primary (or local cache).
pub trait SnapshotApplier: Send + Sync + 'static {
    fn apply_snapshot_json(&self, bytes: &[u8]) -> Result<AppliedSnapshot, String>;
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
    #[error("snapshot cache io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Outcome of a single snapshot pull attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PullOutcome {
    NotModified,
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

/// Background service that keeps a Worker node's config/certs synced with the Primary.
pub struct SnapshotSyncService {
    primary_url: String,
    rpc_token: Option<String>,
    cache_path: Option<PathBuf>,
    cluster: ClusterHandle,
    applier: Arc<dyn SnapshotApplier>,
    fallback_poll_interval: Duration,
    http: reqwest::Client,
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
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            primary_url: primary_url.trim_end_matches('/').to_string(),
            rpc_token: rpc_token.filter(|s| !s.is_empty()),
            cache_path,
            cluster,
            applier,
            fallback_poll_interval: DEFAULT_FALLBACK_POLL_INTERVAL,
            http,
        }
    }

    pub fn with_fallback_poll_interval(mut self, interval: Duration) -> Self {
        self.fallback_poll_interval = interval;
        self
    }

    /// Loads and applies the cached snapshot from disk, if configured and present.
    pub fn load_cached_snapshot(&self) -> Result<Option<AppliedSnapshot>, SnapshotSyncError> {
        let Some(path) = self.cache_path.as_deref() else {
            return Ok(None);
        };
        if !path.exists() {
            return Ok(None);
        }
        let meta = std::fs::metadata(path)?;
        if meta.len() as usize > MAX_SNAPSHOT_BYTES {
            return Err(SnapshotSyncError::Oversized(MAX_SNAPSHOT_BYTES));
        }
        let bytes = std::fs::read(path)?;
        let applied = self
            .applier
            .apply_snapshot_json(&bytes)
            .map_err(SnapshotSyncError::Apply)?;
        info!(
            path = %path.display(),
            config_version = applied.config_version,
            cert_version = applied.cert_version,
            "loaded cached cluster snapshot"
        );
        Ok(Some(applied))
    }

    /// Pulls a snapshot from Primary (sending `If-None-Match` when `etag` is known),
    /// applies it if modified, and atomically updates the disk cache only on change.
    pub async fn pull_if_modified(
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
            debug!("cluster snapshot unchanged (304 Not Modified)");
            return Ok(PullOutcome::NotModified);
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

        if applied.changed
            && let Some(path) = self.cache_path.as_deref()
            && let Err(err) = write_atomic(path, &bytes)
        {
            warn!(path = %path.display(), error = %err, "failed to write snapshot cache file");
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

    /// Unconditional snapshot pull (used for startup bootstrap and tests).
    pub async fn pull_and_apply(&self) -> Result<AppliedSnapshot, SnapshotSyncError> {
        match self.pull_if_modified(None).await? {
            PullOutcome::Applied { snapshot, .. } => Ok(snapshot),
            PullOutcome::NotModified => Ok(AppliedSnapshot::default()),
        }
    }

    /// Runs the snapshot sync loop until `shutdown` signals true.
    pub async fn run(&self, mut shutdown: watch::Receiver<bool>) {
        let mut applied = match self.load_cached_snapshot() {
            Ok(Some(v)) => v,
            Ok(None) => AppliedSnapshot::default(),
            Err(err) => {
                warn!(error = %err, "failed to load cached cluster snapshot");
                AppliedSnapshot::default()
            }
        };
        let mut last_etag: Option<String> = None;

        // Initial pull from Primary (non-fatal if temporarily unreachable).
        match self.pull_if_modified(None).await {
            Ok(PullOutcome::Applied { snapshot, etag }) => {
                applied = snapshot;
                last_etag = etag;
            }
            Ok(PullOutcome::NotModified) => {}
            Err(err) => {
                warn!(primary_url = %self.primary_url, error = %err, "initial snapshot pull failed");
            }
        }

        let (sse_tx, mut sse_rx) = mpsc::channel::<SseSignal>(32);
        let sse_url = format!("{}/internal/cluster/events", self.primary_url);
        let sse_token = self.rpc_token.clone();
        let sse_shutdown = shutdown.clone();
        let sse_task = tokio::spawn(run_sse_listener(sse_url, sse_token, sse_tx, sse_shutdown));

        let mut gossip_versions = self.cluster.subscribe_primary_versions();
        let mut poll_tick = tokio::time::interval(self.fallback_poll_interval);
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
                            Ok(PullOutcome::NotModified) => {}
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
                                Ok(PullOutcome::NotModified) => {}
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
                        Ok(PullOutcome::NotModified) => {}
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

fn needs_pull(applied: &AppliedSnapshot, sig: &PrimaryVersionSignal) -> bool {
    if !sig.incarnation.is_empty() && sig.incarnation != applied.incarnation {
        return true;
    }
    sig.config_version > applied.config_version || sig.cert_version > applied.cert_version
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
    // Dedicated client with connect timeout, no redirects, and per-chunk idle timeout below.
    let client = reqwest::Client::builder()
        .connect_timeout(DEFAULT_REQUEST_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());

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

        let resp_res = tokio::select! {
            r = req.send() => r,
            _ = shutdown.changed() => return,
        };

        match resp_res {
            Ok(mut resp) if resp.status().is_success() => {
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
                        Ok(Ok(None)) => break, // Server closed stream; reconnect.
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
            Ok(resp) => {
                debug!(status = %resp.status(), "SSE endpoint returned non-2xx, backing off");
            }
            Err(err) => {
                debug!(error = %err, "SSE connect failed, backing off");
            }
        }

        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            _ = shutdown.changed() => return,
        }
        backoff = (backoff * 2).min(SSE_MAX_BACKOFF);
    }
}

/// Parses an SSE `data:` payload into a versioned or generic refresh signal.
fn parse_sse_signal(data: &str) -> SseSignal {
    if let Some(sig) = parse_sse_versions_with_incarnation(data) {
        SseSignal::Versions(sig)
    } else {
        SseSignal::Refresh
    }
}

/// Extracts `(incarnation, config_version, cert_version)` from a JSON SSE payload.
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

/// Backwards-compatible helper extracting `(config_version, cert_version)`.
pub fn parse_sse_versions(data: &str) -> Option<(u64, u64)> {
    let sig = parse_sse_versions_with_incarnation(data)?;
    Some((sig.config_version, sig.cert_version))
}

/// Atomically writes sensitive snapshot cache bytes with owner-only permissions
/// (`0o600` on Unix), `create_new(true)`, and parent directory fsync.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(dir) = parent
        && !dir.exists()
    {
        std::fs::create_dir_all(dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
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
    let tmp_path = match parent {
        Some(dir) => dir.join(tmp_name),
        None => PathBuf::from(tmp_name),
    };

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
        if let Some(dir) = parent
            && let Ok(dir_file) = std::fs::File::open(dir)
        {
            let _ = dir_file.sync_all();
        }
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
