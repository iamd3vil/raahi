//! Primary → Worker snapshot pull, local disk cache, and SSE + gossip change listener.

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
use crate::gossip::ClusterHandle;

const DEFAULT_FALLBACK_POLL_INTERVAL: Duration = Duration::from_secs(30);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const SSE_INITIAL_BACKOFF: Duration = Duration::from_millis(250);
const SSE_MAX_BACKOFF: Duration = Duration::from_secs(30);

/// Applies a JSON-encoded cluster snapshot received from the Primary (or local cache).
pub trait SnapshotApplier: Send + Sync + 'static {
    /// Applies the snapshot bytes and returns `(config_version, cert_version)`.
    fn apply_snapshot_json(&self, bytes: &[u8]) -> Result<(u64, u64), String>;
}

#[derive(Debug, Error)]
pub enum SnapshotSyncError {
    #[error("http error fetching snapshot: {0}")]
    Http(#[from] reqwest::Error),
    #[error("unexpected snapshot response status {0}")]
    Status(reqwest::StatusCode),
    #[error("failed to apply snapshot: {0}")]
    Apply(String),
    #[error("snapshot cache io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Signal emitted by the SSE listener when the Primary announces a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SseSignal {
    Versions(u64, u64),
    Refresh,
}

/// Background service that keeps a Worker node's config/certs synced with the Primary.
pub struct SnapshotSyncService {
    primary_url: String,
    secret: Option<String>,
    cache_path: Option<PathBuf>,
    cluster: ClusterHandle,
    applier: Arc<dyn SnapshotApplier>,
    fallback_poll_interval: Duration,
    http: reqwest::Client,
}

impl SnapshotSyncService {
    pub fn new(
        primary_url: String,
        secret: Option<String>,
        cache_path: Option<PathBuf>,
        cluster: ClusterHandle,
        applier: Arc<dyn SnapshotApplier>,
    ) -> Self {
        let http = reqwest::Client::builder()
            .timeout(DEFAULT_REQUEST_TIMEOUT)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            primary_url: primary_url.trim_end_matches('/').to_string(),
            secret: secret.filter(|s| !s.is_empty()),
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
    pub fn load_cached_snapshot(&self) -> Result<Option<(u64, u64)>, SnapshotSyncError> {
        let Some(path) = self.cache_path.as_deref() else {
            return Ok(None);
        };
        if !path.exists() {
            return Ok(None);
        }
        let bytes = std::fs::read(path)?;
        let versions = self
            .applier
            .apply_snapshot_json(&bytes)
            .map_err(SnapshotSyncError::Apply)?;
        info!(
            path = %path.display(),
            config_version = versions.0,
            cert_version = versions.1,
            "loaded cached cluster snapshot"
        );
        Ok(Some(versions))
    }

    /// Pulls a fresh snapshot from Primary, applies it, and atomically updates the disk cache.
    pub async fn pull_and_apply(&self) -> Result<(u64, u64), SnapshotSyncError> {
        let url = format!("{}/internal/cluster/snapshot", self.primary_url);
        let mut req = self.http.get(&url);
        if let Some(secret) = self.secret.as_deref() {
            req = req.header(CLUSTER_SECRET_HEADER, secret);
        }
        let resp = req.send().await?;
        if !resp.status().is_success() {
            return Err(SnapshotSyncError::Status(resp.status()));
        }
        let bytes = resp.bytes().await?;
        let versions = self
            .applier
            .apply_snapshot_json(&bytes)
            .map_err(SnapshotSyncError::Apply)?;

        if let Some(path) = self.cache_path.as_deref()
            && let Err(err) = write_atomic(path, &bytes)
        {
            warn!(path = %path.display(), error = %err, "failed to write snapshot cache file");
        }

        debug!(
            config_version = versions.0,
            cert_version = versions.1,
            "applied cluster snapshot from primary"
        );
        Ok(versions)
    }

    /// Runs the snapshot sync loop until `shutdown` signals true.
    pub async fn run(&self, mut shutdown: watch::Receiver<bool>) {
        let mut applied = match self.load_cached_snapshot() {
            Ok(Some(v)) => v,
            Ok(None) => (0, 0),
            Err(err) => {
                warn!(error = %err, "failed to load cached cluster snapshot");
                (0, 0)
            }
        };

        // Initial pull from Primary (non-fatal if temporarily unreachable).
        match self.pull_and_apply().await {
            Ok(v) => applied = v,
            Err(err) => {
                warn!(primary_url = %self.primary_url, error = %err, "initial snapshot pull failed");
            }
        }

        let (sse_tx, mut sse_rx) = mpsc::channel::<SseSignal>(32);
        let sse_url = format!("{}/internal/cluster/events", self.primary_url);
        let sse_secret = self.secret.clone();
        let sse_shutdown = shutdown.clone();
        let sse_task = tokio::spawn(run_sse_listener(sse_url, sse_secret, sse_tx, sse_shutdown));

        let mut gossip_versions = self.cluster.subscribe_primary_versions();
        let mut poll_tick = tokio::time::interval(self.fallback_poll_interval);
        poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume immediate first tick since we just pulled above.
        poll_tick.tick().await;

        loop {
            tokio::select! {
                Some(sig) = sse_rx.recv() => {
                    let should_pull = match sig {
                        SseSignal::Versions(cfg, cert) => cfg > applied.0 || cert > applied.1,
                        SseSignal::Refresh => true,
                    };
                    if should_pull {
                        match self.pull_and_apply().await {
                            Ok(v) => applied = (applied.0.max(v.0), applied.1.max(v.1)),
                            Err(err) => warn!(error = %err, "snapshot pull after SSE event failed"),
                        }
                    }
                }
                res = gossip_versions.changed() => {
                    if res.is_ok() {
                        let (cfg, cert) = *gossip_versions.borrow_and_update();
                        if cfg > applied.0 || cert > applied.1 {
                            match self.pull_and_apply().await {
                                Ok(v) => applied = (applied.0.max(v.0), applied.1.max(v.1)),
                                Err(err) => warn!(error = %err, "snapshot pull after gossip version update failed"),
                            }
                        }
                    }
                }
                _ = poll_tick.tick() => {
                    match self.pull_and_apply().await {
                        Ok(v) => applied = (applied.0.max(v.0), applied.1.max(v.1)),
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

#[async_trait]
impl BackgroundService for SnapshotSyncService {
    async fn start(&self, shutdown: ShutdownWatch) {
        self.run(shutdown).await;
    }
}

async fn run_sse_listener(
    url: String,
    secret: Option<String>,
    tx: mpsc::Sender<SseSignal>,
    mut shutdown: watch::Receiver<bool>,
) {
    // Dedicated client with no total request timeout so the SSE stream stays open.
    let client = reqwest::Client::builder()
        .connect_timeout(DEFAULT_REQUEST_TIMEOUT)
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
        if let Some(secret) = secret.as_deref() {
            req = req.header(CLUSTER_SECRET_HEADER, secret);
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

                loop {
                    let chunk = tokio::select! {
                        c = resp.chunk() => c,
                        _ = shutdown.changed() => return,
                    };
                    match chunk {
                        Ok(Some(bytes)) => {
                            let s = String::from_utf8_lossy(&bytes);
                            buf.push_str(&s);
                            while let Some(pos) = buf.find('\n') {
                                let line = buf[..pos].trim_end_matches('\r').to_string();
                                buf.drain(..=pos);
                                if line.is_empty() {
                                    if !data_lines.is_empty() {
                                        let payload = data_lines.join("\n");
                                        data_lines.clear();
                                        let signal = parse_sse_signal(&payload);
                                        if tx.send(signal).await.is_err() {
                                            return;
                                        }
                                    }
                                } else if let Some(rest) = line.strip_prefix("data:") {
                                    data_lines.push(rest.trim_start().to_string());
                                }
                                // Comment lines (`:...`) and other SSE fields are ignored.
                            }
                        }
                        Ok(None) => break, // Server closed stream; reconnect.
                        Err(err) => {
                            debug!(error = %err, "SSE stream error, reconnecting");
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
    if let Some((cfg, cert)) = parse_sse_versions(data) {
        SseSignal::Versions(cfg, cert)
    } else {
        SseSignal::Refresh
    }
}

/// Extracts `(config_version, cert_version)` from a JSON SSE payload when present.
pub fn parse_sse_versions(data: &str) -> Option<(u64, u64)> {
    let val: Value = serde_json::from_str(data).ok()?;
    let obj = val.as_object()?;
    let cfg = obj
        .get("config_version")
        .or_else(|| obj.get("version"))
        .and_then(Value::as_u64);
    let cert = obj.get("cert_version").and_then(Value::as_u64);
    match (cfg, cert) {
        (Some(c), Some(k)) => Some((c, k)),
        (Some(c), None) => Some((c, 0)),
        (None, Some(k)) => Some((0, k)),
        (None, None) => None,
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(dir) = parent {
        std::fs::create_dir_all(dir)?;
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("snapshot.json");
    let mut rnd = [0u8; 4];
    rand::rng().fill_bytes(&mut rnd);
    let tmp_name = format!(".{file_name}.tmp.{}.{}", std::process::id(), hex::encode(rnd));
    let tmp_path = match parent {
        Some(dir) => dir.join(tmp_name),
        None => PathBuf::from(tmp_name),
    };

    if let Err(err) = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp_path)?;
        use std::io::Write;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp_path, path)?;
        Ok(())
    })() {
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
    }

    #[test]
    fn atomic_write_creates_and_replaces_file() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("nested").join("snapshot.json");
        write_atomic(&target, br#"{"v":1}"#).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), br#"{"v":1}"#);
        write_atomic(&target, br#"{"v":2}"#).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), br#"{"v":2}"#);
    }
}
