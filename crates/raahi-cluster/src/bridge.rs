//! Decoupled bridge traits connecting gossip replication to proxy/core/api state.

use std::collections::HashMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

/// Exported local rate-limit counts for a single plugin and epoch window.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RateLimitExport {
    pub plugin_id: i64,
    pub window_secs: u64,
    pub epoch: u64,
    pub counts: Vec<(String, u32)>,
}

/// Bridge for replicating epoch-aligned rate-limit counters across cluster peers.
pub trait RateLimitBridge: Send + Sync + 'static {
    fn export_local(&self, max_keys_per_plugin: usize) -> Vec<RateLimitExport>;
    fn apply_peer(&self, peer_id: &str, plugin_id: i64, epoch: u64, counts: &[(String, u32)]);
    fn prune_peer(&self, peer_id: &str);
}

/// Bridge for replicating login-failure counters across cluster peers.
pub trait LoginFailureBridge: Send + Sync + 'static {
    fn export_local(&self) -> (u64, Vec<(String, u32)>);
    fn apply_peer(&self, peer_id: &str, epoch: u64, counts: &[(String, u32)]);
    fn prune_peer(&self, peer_id: &str);
}

/// Bridge for triggering local cache purges in response to peer broadcasts.
pub trait CachePurgeBridge: Send + Sync + 'static {
    fn purge_local(&self) -> usize;
}

/// Bridge for replicating active ACME TLS-ALPN-01 challenge certificates across peers.
pub trait AlpnBridge: Send + Sync + 'static {
    fn local_version(&self) -> u64;
    fn local_entries(&self) -> HashMap<String, (String, String)>;
    fn replace_peer(&self, peer_id: &str, entries: HashMap<String, (String, String)>);
    fn remove_peer(&self, peer_id: &str);
}

/// No-op [`RateLimitBridge`].
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopRateLimitBridge;

impl RateLimitBridge for NoopRateLimitBridge {
    fn export_local(&self, _max_keys_per_plugin: usize) -> Vec<RateLimitExport> {
        Vec::new()
    }

    fn apply_peer(&self, _peer_id: &str, _plugin_id: i64, _epoch: u64, _counts: &[(String, u32)]) {}

    fn prune_peer(&self, _peer_id: &str) {}
}

/// No-op [`LoginFailureBridge`].
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopLoginFailureBridge;

impl LoginFailureBridge for NoopLoginFailureBridge {
    fn export_local(&self) -> (u64, Vec<(String, u32)>) {
        (0, Vec::new())
    }

    fn apply_peer(&self, _peer_id: &str, _epoch: u64, _counts: &[(String, u32)]) {}

    fn prune_peer(&self, _peer_id: &str) {}
}

/// No-op [`CachePurgeBridge`].
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopCachePurgeBridge;

impl CachePurgeBridge for NoopCachePurgeBridge {
    fn purge_local(&self) -> usize {
        0
    }
}

/// No-op [`AlpnBridge`].
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopAlpnBridge;

impl AlpnBridge for NoopAlpnBridge {
    fn local_version(&self) -> u64 {
        0
    }

    fn local_entries(&self) -> HashMap<String, (String, String)> {
        HashMap::new()
    }

    fn replace_peer(&self, _peer_id: &str, _entries: HashMap<String, (String, String)>) {}

    fn remove_peer(&self, _peer_id: &str) {}
}

/// Bundle of state bridges supplied to [`crate::ClusterService`].
#[derive(Clone)]
pub struct ClusterBridges {
    pub rate_limit: Arc<dyn RateLimitBridge>,
    pub login_failures: Arc<dyn LoginFailureBridge>,
    pub cache_purge: Arc<dyn CachePurgeBridge>,
    pub alpn: Arc<dyn AlpnBridge>,
}

impl Default for ClusterBridges {
    fn default() -> Self {
        Self {
            rate_limit: Arc::new(NoopRateLimitBridge),
            login_failures: Arc::new(NoopLoginFailureBridge),
            cache_purge: Arc::new(NoopCachePurgeBridge),
            alpn: Arc::new(NoopAlpnBridge),
        }
    }
}

impl ClusterBridges {
    pub fn with_rate_limit(mut self, bridge: Arc<dyn RateLimitBridge>) -> Self {
        self.rate_limit = bridge;
        self
    }

    pub fn with_login_failures(mut self, bridge: Arc<dyn LoginFailureBridge>) -> Self {
        self.login_failures = bridge;
        self
    }

    pub fn with_cache_purge(mut self, bridge: Arc<dyn CachePurgeBridge>) -> Self {
        self.cache_purge = bridge;
        self
    }

    pub fn with_alpn(mut self, bridge: Arc<dyn AlpnBridge>) -> Self {
        self.alpn = bridge;
        self
    }
}
