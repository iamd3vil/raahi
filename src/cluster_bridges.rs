//! Concrete bridges connecting `raahi-cluster` traits to `raahi-proxy`, `raahi-core`, and `raahi-api`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use arc_swap::ArcSwap;
use raahi_api::AuthState;
use raahi_cluster::{
    AlpnBridge, AppliedSnapshot, CachePurgeBridge, ClusterHandle, LoginFailureBridge,
    RateLimitBridge, RateLimitExport, SessionRevocationBridge, SnapshotApplier,
};
use raahi_core::{
    AlpnChallengeCertificate, AlpnChallengeRegistry, ClusterSnapshot, compute_cert_hash,
    compute_config_hash,
};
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

    fn apply_peer(
        &self,
        peer_id: &str,
        plugin_id: i64,
        epoch: u64,
        counts: &[(String, u32)],
    ) -> bool {
        self.0
            .apply_peer_rate_limits(peer_id, plugin_id, epoch, counts)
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

    fn apply_peer(&self, peer_id: &str, epoch: u64, counts: &[(String, u32)]) -> bool {
        if let Some(auth) = self.0.read().ok().and_then(|g| g.clone()) {
            auth.apply_peer_login_failures(peer_id, epoch, counts)
        } else {
            false
        }
    }

    fn prune_peer(&self, peer_id: &str) {
        if let Some(auth) = self.0.read().ok().and_then(|g| g.clone()) {
            auth.prune_peer_login_failures(peer_id);
        }
    }
}

/// Bridges stateless cluster session revocations (`logout`) to [`AuthState`].
pub struct ApiSessionRevocationBridge(pub Arc<RwLock<Option<Arc<AuthState>>>>);

impl SessionRevocationBridge for ApiSessionRevocationBridge {
    fn export_local(&self) -> Vec<(String, u64)> {
        let auth = self.0.read().ok().and_then(|g| g.clone());
        match auth {
            Some(auth) => auth.export_session_revocations(),
            None => Vec::new(),
        }
    }

    fn apply_peer(&self, peer_id: &str, revocations: &[(String, u64)]) -> bool {
        if let Some(auth) = self.0.read().ok().and_then(|g| g.clone()) {
            auth.apply_peer_session_revocations(peer_id, revocations)
        } else {
            false
        }
    }
}

#[derive(Default)]
struct LastAppliedHashes {
    config_hash: Option<String>,
    cert_hash: Option<String>,
    auth_etag: Option<String>,
    stream_listeners: Option<Vec<(String, i64)>>,
}

/// Applies Primary→Worker [`ClusterSnapshot`] JSON payloads into the live config,
/// TLS, auth, readiness, and cluster metadata handles without causing unnecessary
/// runtime rebuilds or cache purges when content is unchanged.
pub struct WorkerSnapshotApplier {
    pub config: ConfigHandle,
    pub cert_handle: CertHandle,
    pub cluster: ClusterHandle,
    pub cert_version: Arc<AtomicU64>,
    pub auth_slot: Arc<RwLock<Option<Arc<AuthState>>>>,
    pub cluster_snapshot: Arc<ArcSwap<Option<Arc<ClusterSnapshot>>>>,
    pub ready: Arc<AtomicBool>,
    hashes: Mutex<LastAppliedHashes>,
}

impl WorkerSnapshotApplier {
    pub fn new(
        config: ConfigHandle,
        cert_handle: CertHandle,
        cluster: ClusterHandle,
        cert_version: Arc<AtomicU64>,
        auth_slot: Arc<RwLock<Option<Arc<AuthState>>>>,
        cluster_snapshot: Arc<ArcSwap<Option<Arc<ClusterSnapshot>>>>,
        ready: Arc<AtomicBool>,
    ) -> Self {
        Self {
            config,
            cert_handle,
            cluster,
            cert_version,
            auth_slot,
            cluster_snapshot,
            ready,
            hashes: Mutex::new(LastAppliedHashes::default()),
        }
    }

    /// Applies a JSON-encoded [`ClusterSnapshot`] and returns `(AppliedSnapshot, cert_count)`.
    pub fn apply_snapshot_with_count(
        &self,
        bytes: &[u8],
    ) -> Result<(AppliedSnapshot, usize), String> {
        let mut snapshot: ClusterSnapshot =
            serde_json::from_slice(bytes).map_err(|e| format!("decode cluster snapshot: {e}"))?;
        let config_hash = if snapshot.config_hash.is_empty() {
            compute_config_hash(&snapshot.config)
        } else {
            snapshot.config_hash.clone()
        };
        let cert_hash = if snapshot.cert_hash.is_empty() {
            compute_cert_hash(&snapshot.certificates, snapshot.active_certificate_id)
        } else {
            snapshot.cert_hash.clone()
        };
        let auth_etag = snapshot
            .auth
            .as_ref()
            .and_then(|a| serde_json::to_string(a).ok());

        let (config_changed, cert_changed, auth_changed) = {
            let last = self.hashes.lock().unwrap();
            (
                last.config_hash.as_deref() != Some(config_hash.as_str()),
                last.cert_hash.as_deref() != Some(cert_hash.as_str()),
                last.auth_etag != auth_etag,
            )
        };

        let mut cert_count = self.cert_handle.load().len();

        if config_changed {
            snapshot.config.compile_path_regexes();
            let new_streams: Vec<(String, i64)> = snapshot
                .config
                .stream_routes
                .iter()
                .map(|sr| (sr.listen_addr.clone(), sr.service_id))
                .collect();
            {
                let mut last = self.hashes.lock().unwrap();
                if let Some(prev_streams) = &last.stream_listeners
                    && prev_streams != &new_streams
                {
                    tracing::warn!(
                        "stream (L4) listeners changed in replicated snapshot; restart worker to bind/unbind L4 listeners"
                    );
                }
                last.stream_listeners = Some(new_streams);
            }
            self.config.store(snapshot.config.clone());
        }

        if cert_changed {
            let cert_store = CertStore::from_certs(
                snapshot.certificates.clone(),
                snapshot.active_certificate_id,
            );
            cert_count = cert_store.len();
            self.cert_handle.store(cert_store);
        }

        if auth_changed
            && let Some(auth_snap) = &snapshot.auth
            && let Some(auth) = self.auth_slot.read().ok().and_then(|g| g.clone())
        {
            auth.apply_cluster_auth(auth_snap);
        }

        let changed = config_changed || cert_changed || auth_changed;
        if changed {
            let mut last = self.hashes.lock().unwrap();
            last.config_hash = Some(config_hash);
            last.cert_hash = Some(cert_hash);
            last.auth_etag = auth_etag;
        }

        self.cluster_snapshot
            .store(Arc::new(Some(Arc::new(snapshot.clone()))));
        self.cert_version
            .store(snapshot.cert_version, Ordering::Release);
        self.cluster.set_config_version(snapshot.version);
        self.cluster.set_cert_version(snapshot.cert_version);
        self.ready.store(true, Ordering::Release);

        Ok((
            AppliedSnapshot {
                incarnation: snapshot.primary_incarnation,
                config_version: snapshot.version,
                cert_version: snapshot.cert_version,
                changed,
            },
            cert_count,
        ))
    }
}

impl SnapshotApplier for WorkerSnapshotApplier {
    fn apply_snapshot_json(&self, bytes: &[u8]) -> Result<AppliedSnapshot, String> {
        let (applied, _) = self.apply_snapshot_with_count(bytes)?;
        Ok(applied)
    }
}
