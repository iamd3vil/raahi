//! Concurrent HTTP scatter-gather client for querying peer admin/internal endpoints.

use std::time::Duration;

use serde::de::DeserializeOwned;
use tokio::task::JoinSet;
use tracing::debug;

use crate::config::CLUSTER_SECRET_HEADER;

/// Default per-peer HTTP timeout for scatter-gather queries.
pub const DEFAULT_PEER_TIMEOUT: Duration = Duration::from_millis(500);

/// HTTP client that fans out requests to peer admin URLs concurrently and skips failures.
#[derive(Clone)]
pub struct PeerClient {
    http: reqwest::Client,
    secret: Option<String>,
    timeout: Duration,
}

impl PeerClient {
    pub fn new(secret: Option<String>, timeout: Duration) -> Self {
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            http,
            secret: secret.filter(|s| !s.is_empty()),
            timeout,
        }
    }

    pub fn default_with_secret(secret: Option<String>) -> Self {
        Self::new(secret, DEFAULT_PEER_TIMEOUT)
    }

    /// Concurrently GETs `{url}{path}` from every peer URL, authenticating with
    /// `X-Raahi-Cluster-Secret` when configured, and returns all successfully decoded responses.
    ///
    /// Peers that fail, time out, return non-2xx, or return invalid JSON are logged and skipped.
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

        let mut set = JoinSet::new();
        for base in peer_admin_urls {
            let url = format!("{}{norm_path}", base.trim_end_matches('/'));
            let http = self.http.clone();
            let secret = self.secret.clone();
            let timeout = self.timeout;
            set.spawn(async move {
                let mut req = http.get(&url).timeout(timeout);
                if let Some(secret) = secret.as_deref() {
                    req = req.header(CLUSTER_SECRET_HEADER, secret);
                }
                let resp = match req.send().await {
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
                match resp.json::<T>().await {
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
