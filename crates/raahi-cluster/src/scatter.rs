//! Concurrent HTTP scatter-gather client for querying peer admin/internal telemetry endpoints.

use std::sync::Arc;
use std::time::Duration;

use serde::de::DeserializeOwned;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::debug;

use crate::config::{CLUSTER_SECRET_HEADER, validate_peer_url_with_policy};

/// Default per-peer HTTP timeout for scatter-gather queries.
pub const DEFAULT_PEER_TIMEOUT: Duration = Duration::from_millis(500);

/// Maximum response body size accepted from a single peer (4 MiB).
pub const MAX_PEER_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Upper bound on concurrent peer fan-out requests.
const MAX_SCATTER_CONCURRENCY: usize = 16;

/// Result of a scatter-gather query including partial-failure coverage metadata.
#[derive(Debug, Clone)]
pub struct ScatterResult<T> {
    pub items: Vec<T>,
    pub attempted: usize,
    pub succeeded: usize,
    pub failed: usize,
}

/// HTTP client that fans out telemetry requests to peer admin URLs concurrently.
#[derive(Clone)]
pub struct PeerClient {
    http: reqwest::Client,
    telemetry_token: Option<String>,
    timeout: Duration,
    allow_insecure_http: bool,
}

impl PeerClient {
    pub fn new(telemetry_token: Option<String>, timeout: Duration) -> Self {
        Self::with_policy(telemetry_token, timeout, false)
    }

    pub fn with_policy(
        telemetry_token: Option<String>,
        timeout: Duration,
        allow_insecure_http: bool,
    ) -> Self {
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("peer scatter reqwest client with no-redirect policy");
        Self {
            http,
            telemetry_token: telemetry_token.filter(|s| !s.is_empty()),
            timeout,
            allow_insecure_http,
        }
    }

    pub fn default_with_secret(telemetry_token: Option<String>) -> Self {
        Self::new(telemetry_token, DEFAULT_PEER_TIMEOUT)
    }

    /// Concurrently GETs `{url}{path}` from every policy-valid peer URL, authenticating
    /// with the least-privileged telemetry token, enforcing no-redirect and bounded body size,
    /// and returning decoded results plus attempted/succeeded/failed counts.
    pub async fn fetch_peer_json_detailed<T: DeserializeOwned + Send + 'static>(
        &self,
        peer_admin_urls: &[String],
        path: &str,
    ) -> ScatterResult<T> {
        let attempted = peer_admin_urls.len();
        if attempted == 0 {
            return ScatterResult {
                items: Vec::new(),
                attempted: 0,
                succeeded: 0,
                failed: 0,
            };
        }

        let norm_path = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };

        let sem = Arc::new(Semaphore::new(MAX_SCATTER_CONCURRENCY));
        let mut set = JoinSet::new();
        let mut skipped_invalid = 0usize;
        for base in peer_admin_urls {
            let Ok(valid_base) = validate_peer_url_with_policy(base, self.allow_insecure_http)
            else {
                debug!(url = %base, "skipping peer URL failing transport policy in scatter-gather");
                skipped_invalid += 1;
                continue;
            };
            let url = format!("{valid_base}{norm_path}");
            let http = self.http.clone();
            let token = self.telemetry_token.clone();
            let timeout = self.timeout;
            let sem = sem.clone();
            set.spawn(async move {
                let _permit = sem.acquire_owned().await.ok()?;
                let mut req = http.get(&url).timeout(timeout);
                if let Some(token) = token.as_deref() {
                    req = req.header(CLUSTER_SECRET_HEADER, token);
                }
                let mut resp = match req.send().await {
                    Ok(r) => r,
                    Err(err) => {
                        debug!(url = %url, error = %err, "peer scatter request failed");
                        return None;
                    }
                };
                if !resp.status().is_success() {
                    debug!(url = %url, status = %resp.status(), "peer scatter returned non-2xx");
                    return None;
                }
                if let Some(len) = resp.content_length()
                    && len as usize > MAX_PEER_RESPONSE_BYTES
                {
                    debug!(url = %url, len, "peer scatter response exceeded size cap");
                    return None;
                }
                let mut buf = Vec::new();
                while let Ok(Some(chunk)) = resp.chunk().await {
                    if buf.len().saturating_add(chunk.len()) > MAX_PEER_RESPONSE_BYTES {
                        debug!(url = %url, "peer scatter body exceeded size cap");
                        return None;
                    }
                    buf.extend_from_slice(&chunk);
                }
                match serde_json::from_slice::<T>(&buf) {
                    Ok(val) => Some(val),
                    Err(err) => {
                        debug!(url = %url, error = %err, "peer scatter JSON decode failed");
                        None
                    }
                }
            });
        }

        let mut items = Vec::new();
        let mut failed = skipped_invalid;
        while let Some(joined) = set.join_next().await {
            match joined {
                Ok(Some(val)) => items.push(val),
                _ => failed += 1,
            }
        }
        let succeeded = items.len();
        ScatterResult {
            items,
            attempted,
            succeeded,
            failed,
        }
    }

    pub async fn fetch_peer_json<T: DeserializeOwned + Send + 'static>(
        &self,
        peer_admin_urls: &[String],
        path: &str,
    ) -> Vec<T> {
        self.fetch_peer_json_detailed(peer_admin_urls, path)
            .await
            .items
    }
}
