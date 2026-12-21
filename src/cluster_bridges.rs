//! Concrete bridges connecting `raahi-cluster` traits to `raahi-proxy`, `raahi-core`, and `raahi-api`.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use raahi_api::AuthState;
use raahi_cluster::{
    AlpnBridge, CachePurgeBridge, LoginFailureBridge, RateLimitBridge, RateLimitExport,
    SnapshotApplier,
};
use raahi_core::{AlpnChallengeCertificate, AlpnChallengeRegistry, ClusterSnapshot};
use raahi_proxy::{CertHandle, CertStore, ConfigHandle};

/// Bridges distributed rate-limit counters to the live proxy [`ConfigHandle`].
pub struct ProxyRateLimitBridge(pub ConfigHandle);

impl RateLimitBridge for ProxyRateLimitBridge {
    fn export_local(&self, max_keys_per_plugin: usize) -> Vec<RateLimitExport> {
        self.0
            .export_rate_limits(max_keys_per_plugin)
            .into_iter()
            .map(|item| RateLimitExport {
                plugin_id: item.plugin_id,
                window_secs: item.window_secs,
                epoch: item.epoch,
                counts: item.counts,
            })
            .collect()
    }

    fn apply_peer(&self, peer_id: &str, plugin_id: i64, epoch: u64, counts: &[(String, u32)]) {
        self.0
            .apply_peer_rate_limits(peer_id, plugin_id, epoch, counts);
    }

    fn prune_peer(&self, peer_id: &str) {
        self.0.prune_peer_rate_limits(peer_id);
    }
}

/// Bridges cluster cache-purge broadcasts to the process-global proxy cache.
#[derive(Default)]
pub struct ProxyCachePurgeBridge;

impl CachePurgeBridge for ProxyCachePurgeBridge {
    fn purge_local(&self) -> usize {
        raahi_proxy::purge_cache()
    }
}

/// Bridges ACME TLS-ALPN-01 challenge certificates to [`AlpnChallengeRegistry`].
pub struct CoreAlpnBridge(pub AlpnChallengeRegistry);

impl AlpnBridge for CoreAlpnBridge {
    fn local_version(&self) -> u64 {
        self.0.local_version()
    }

    fn local_entries(&self) -> HashMap<String, (String, String)> {
        self.0
            .local_snapshot()
            .into_iter()
            .map(|(domain, cert)| (domain, (cert.cert_pem, cert.key_pem)))
            .collect()
    }

    fn replace_peer(&self, peer_id: &str, entries: HashMap<String, (String, String)>) {
        let mapped = entries
            .into_iter()
            .map(|(domain, (cert_pem, key_pem))| {
                (domain, AlpnChallengeCertificate { cert_pem, key_pem })
            })
            .collect();
        self.0.replace_peer_challenges(peer_id, mapped);
    }

    fn remove_peer(&self, peer_id: &str) {
        self.0.remove_peer(peer_id);
    }
}

/// Bridges login-failure throttling counters to [`AuthState`] once `ApiService::start` populates the slot.
pub struct ApiLoginFailureBridge(pub Arc<RwLock<Option<Arc<AuthState>>>>);

impl LoginFailureBridge for ApiLoginFailureBridge {
    fn export_local(&self) -> (u64, Vec<(String, u32)>) {
        let auth = self.0.read().ok().and_then(|g| g.clone());
        match auth {
            Some(auth) => auth.export_login_failures(),
            None => (0, Vec::new()),
        }
    }

    fn apply_peer(&self, peer_id: &str, epoch: u64, counts: &[(String, u32)]) {
        if let Some(auth) = self.0.read().ok().and_then(|g| g.clone()) {
            auth.apply_peer_login_failures(peer_id, epoch, counts);
        }
    }

    fn prune_peer(&self, peer_id: &str) {
        if let Some(auth) = self.0.read().ok().and_then(|g| g.clone()) {
            auth.prune_peer_login_failures(peer_id);
        }
    }
}

/// Applies Primary→Worker [`ClusterSnapshot`] JSON payloads into the live config and TLS stores.
pub struct WorkerSnapshotApplier {
    pub config: ConfigHandle,
    pub cert_handle: CertHandle,
}

impl WorkerSnapshotApplier {
    /// Applies a JSON-encoded [`ClusterSnapshot`] and returns `(config_version, cert_version, cert_count)`.
    pub fn apply_snapshot_with_count(&self, bytes: &[u8]) -> Result<(u64, u64, usize), String> {
        let mut snapshot: ClusterSnapshot =
            serde_json::from_slice(bytes).map_err(|e| format!("decode cluster snapshot: {e}"))?;
        snapshot.config.compile_path_regexes();
        let cert_store =
            CertStore::from_certs(snapshot.certificates, snapshot.active_certificate_id);
        let cert_count = cert_store.len();
        self.config.store(snapshot.config);
        self.cert_handle.store(cert_store);
        Ok((snapshot.version, snapshot.cert_version, cert_count))
    }
}

impl SnapshotApplier for WorkerSnapshotApplier {
    fn apply_snapshot_json(&self, bytes: &[u8]) -> Result<(u64, u64), String> {
        let (cfg_v, cert_v, _) = self.apply_snapshot_with_count(bytes)?;
        Ok((cfg_v, cert_v))
    }
}
