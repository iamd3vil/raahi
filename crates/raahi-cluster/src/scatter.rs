//! Concurrent HTTP scatter-gather client for querying peer admin/internal endpoints.

use std::sync::Arc;
use std::time::Duration;

use serde::de::DeserializeOwned;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::debug;

use crate::config::{CLUSTER_SECRET_HEADER, validate_peer_url};

/// Default per-peer HTTP timeout for scatter-gather queries.
pub const DEFAULT_PEER_TIMEOUT: Duration = Duration::from_millis(500);

/// Maximum response body size accepted from a single peer (4 MiB).
pub const MAX_PEER_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Upper bound on concurrent peer fan-out requests.
const MAX_SCATTER_CONCURRENCY: usize = 16;

/// HTTP client that fans out requests to peer admin URLs concurrently and skips failures.
#[derive(Clone)]
pub struct PeerClient {
    http: reqwest::Client,
    rpc_token: Option<String>,
    timeout: Duration,
}

impl PeerClient {
    pub fn new(rpc_token: Option<String>, timeout: Duration) -> Self {
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            http,
            rpc_token: rpc_token.filter(|s| !s.is_empty()),
            timeout,
        }
    }

    pub fn default_with_secret(rpc_token: Option<String>) -> Self {
        Self::new(rpc_token, DEFAULT_PEER_TIMEOUT)
    }

    /// Concurrently GETs `{url}{path}` from every valid peer URL, authenticating with
    /// the derived RPC token in `X-Raahi-Cluster-Secret`, enforcing no-redirect and
    /// bounded body size, and returning all successfully decoded responses.
    pub async fn fetch_peer_json<T: DeserializeOwned + Send + 'static>(
        &self,
        peer_admin_urls: &[String],
        path: &str,
    ) -> Vec<T> {
        if peer_admin_urls.is_empty() {
            return Vec::new();
        }

        let norm_path = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };

        let sem = Arc::new(Semaphore::new(MAX_SCATTER_CONCURRENCY));
        let mut set = JoinSet::new();
        for base in peer_admin_urls {
            let Ok(valid_base) = validate_peer_url(base) else {
                debug!(url = %base, "skipping invalid peer URL in scatter-gather");
                continue;
            };
            let url = format!("{valid_base}{norm_path}");
            let http = self.http.clone();
            let rpc_token = self.rpc_token.clone();
            let timeout = self.timeout;
            let sem = sem.clone();
            set.spawn(async move {
                let _permit = sem.acquire_owned().await.ok()?;
                let mut req = http.get(&url).timeout(timeout);
                if let Some(token) = rpc_token.as_deref() {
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

        let mut results = Vec::new();
        while let Some(joined) = set.join_next().await {
            if let Ok(Some(val)) = joined {
                results.push(val);
            }
        }
        results
    }
}
