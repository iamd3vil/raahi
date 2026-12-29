//! Concrete bridges connecting `raahi-cluster` traits to `raahi-proxy`, `raahi-core`, and `raahi-api`.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use raahi_api::{AppliedClusterState, AuthState};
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
                instance_id: item.instance_id,
                window_secs: item.window_secs,
                epoch: item.epoch,
                counts: item.counts,
            })
            .collect()
    }

    fn instance_id(&self, plugin_id: i64) -> Option<u64> {
        self.0.rate_limit_instance_id(plugin_id)
    }

    fn apply_peer(
        &self,
        peer_id: &str,
        plugin_id: i64,
        epoch: u64,
        counts: &[(String, u32)],
    ) -> Option<u64> {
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
/// Refuses to acknowledge peer challenges unless this node has an active HTTPS
/// listener AND the certificate + private key parse cleanly (R3-8, R4-10).
pub struct CoreAlpnBridge {
    pub registry: AlpnChallengeRegistry,
    pub https_listener_bound: Arc<AtomicBool>,
}

impl CoreAlpnBridge {
    pub fn new(registry: AlpnChallengeRegistry, https_listener_bound: Arc<AtomicBool>) -> Self {
        Self {
            registry,
            https_listener_bound,
        }
    }
}

impl AlpnBridge for CoreAlpnBridge {
    fn local_version(&self) -> u64 {
        self.registry.local_version()
    }

    fn local_entries(&self) -> HashMap<String, (String, String)> {
        self.registry
            .local_snapshot()
            .into_iter()
            .map(|(domain, cert)| (domain, (cert.cert_pem, cert.key_pem)))
            .collect()
    }

    fn validate_challenge(&self, cert_pem: &str, key_pem: &str) -> bool {
        self.https_listener_bound.load(Ordering::Acquire)
            && raahi_proxy::validate_cert(cert_pem, key_pem).is_ok()
    }

    fn replace_peer(&self, peer_id: &str, entries: HashMap<String, (String, String)>) {
        let mapped = entries
            .into_iter()
            .map(|(domain, (cert_pem, key_pem))| {
                (domain, AlpnChallengeCertificate { cert_pem, key_pem })
            })
            .collect();
        self.registry.replace_peer_challenges(peer_id, mapped);
    }

    fn remove_peer(&self, peer_id: &str) {
        self.registry.remove_peer(peer_id);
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
}

/// Complete startup listener configuration bound by this Worker, including
/// explicit CLI override markers so intentional node-local overrides do not
/// trigger false listener-drift alarms (R3-7).
#[derive(Debug, Clone, Default)]
#[allow(dead_code)]
pub struct BoundListeners {
    pub http_addr: String,
    pub http_overridden: bool,
    pub https_addr: Option<String>,
    pub https_overridden: bool,
    pub http3_enabled: bool,
    pub http3_overridden: bool,
    pub admin_addr: String,
    pub admin_overridden: bool,
    pub stream_addrs: HashSet<String>,
}

fn norm_opt_addr(addr: &Option<String>) -> Option<String> {
    addr.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Applies Primary→Worker [`ClusterSnapshot`] JSON payloads into the live config,
/// TLS, auth, readiness, listener-drift, applied-revision, and cluster metadata
/// handles without causing unnecessary runtime rebuilds or cache purges when
/// content is unchanged.
pub struct WorkerSnapshotApplier {
    pub config: ConfigHandle,
    pub cert_handle: CertHandle,
    pub cluster: ClusterHandle,
    pub cert_version: Arc<AtomicU64>,
    pub auth_slot: Arc<RwLock<Option<Arc<AuthState>>>>,
    pub cluster_snapshot: Arc<ArcSwap<Option<Arc<ClusterSnapshot>>>>,
    pub applied_state: Arc<ArcSwap<AppliedClusterState>>,
    pub ready: Arc<AtomicBool>,
    pub listener_restart_required: Arc<AtomicBool>,
    pub listener_drift_reasons: Arc<RwLock<Vec<String>>>,
    hashes: Mutex<LastAppliedHashes>,
    bound_listeners: Mutex<Option<BoundListeners>>,
}

impl WorkerSnapshotApplier {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: ConfigHandle,
        cert_handle: CertHandle,
        cluster: ClusterHandle,
        cert_version: Arc<AtomicU64>,
        auth_slot: Arc<RwLock<Option<Arc<AuthState>>>>,
        cluster_snapshot: Arc<ArcSwap<Option<Arc<ClusterSnapshot>>>>,
        applied_state: Arc<ArcSwap<AppliedClusterState>>,
        ready: Arc<AtomicBool>,
        listener_restart_required: Arc<AtomicBool>,
        listener_drift_reasons: Arc<RwLock<Vec<String>>>,
    ) -> Self {
        Self {
            config,
            cert_handle,
            cluster,
            cert_version,
            auth_slot,
            cluster_snapshot,
            applied_state,
            ready,
            listener_restart_required,
            listener_drift_reasons,
            hashes: Mutex::new(LastAppliedHashes::default()),
            bound_listeners: Mutex::new(None),
        }
    }

    /// Record the complete effective startup listener configuration so every
    /// applied snapshot (including late post-startup snapshots) is checked for
    /// startup-only listener drift (R2-8, R3-7).
    #[allow(dead_code)]
    pub fn set_bound_listeners(&self, bound: BoundListeners) {
        *self.bound_listeners.lock().unwrap() = Some(bound);
        if let Some(snap) = self.cluster_snapshot.load().as_ref() {
            self.check_listener_drift(snap);
        }
    }

    fn check_listener_drift(&self, snapshot: &ClusterSnapshot) {
        let Some(bound) = self.bound_listeners.lock().unwrap().clone() else {
            return;
        };
        let mut reasons = Vec::new();
        let desired_streams: HashSet<String> = snapshot
            .config
            .stream_routes
            .iter()
            .map(|sr| sr.listen_addr.clone())
            .collect();
        if desired_streams != bound.stream_addrs {
            reasons.push(format!(
                "stream listeners changed (bound={:?}, desired={:?})",
                bound.stream_addrs, desired_streams
            ));
        }
        let s = &snapshot.config.settings;
        if !bound.http_overridden
            && !bound.http_addr.is_empty()
            && bound.http_addr != s.proxy_http_addr
        {
            reasons.push(format!(
                "proxy_http_addr changed (bound={}, desired={})",
                bound.http_addr, s.proxy_http_addr
            ));
        }
        let desired_https = norm_opt_addr(&s.proxy_https_addr);
        if !bound.https_overridden && norm_opt_addr(&bound.https_addr) != desired_https {
            reasons.push(format!(
                "proxy_https_addr changed (bound={:?}, desired={:?})",
                bound.https_addr, desired_https
            ));
        }
        if !bound.http3_overridden && bound.http3_enabled != s.http3_enabled {
            reasons.push(format!(
                "http3_enabled changed (bound={}, desired={})",
                bound.http3_enabled, s.http3_enabled
            ));
        }
        if !bound.admin_overridden
            && !bound.admin_addr.is_empty()
            && bound.admin_addr != s.admin_addr
        {
            reasons.push(format!(
                "admin_addr changed (bound={}, desired={})",
                bound.admin_addr, s.admin_addr
            ));
        }

        let mismatch = !reasons.is_empty();
        if mismatch {
            tracing::warn!(
                reasons = ?reasons,
                "replicated snapshot has startup-only listener drift; /readyz marked 503 until worker restart"
            );
        }
        if let Ok(mut guard) = self.listener_drift_reasons.write() {
            *guard = reasons;
        }
        self.listener_restart_required
            .store(mismatch, Ordering::Release);
    }

    /// Applies a JSON-encoded [`ClusterSnapshot`] with an explicit authoritative
    /// confirmation timestamp (`now` for live Primary pulls, `saved_at_unix` for
    /// offline cache bootstrap, R3-10, R4-14) and returns `(AppliedSnapshot, cert_count)`.
    pub fn apply_snapshot_with_count_at(
        &self,
        bytes: &[u8],
        confirmed_at_unix: u64,
        from_cache: bool,
    ) -> Result<(AppliedSnapshot, usize), String> {
        let mut snapshot: ClusterSnapshot =
            serde_json::from_slice(bytes).map_err(|e| format!("decode cluster snapshot: {e}"))?;
        // Workers MUST require authoritative auth state in every snapshot (R2-5).
        let Some(auth_snap) = snapshot.auth.clone() else {
            return Err("cluster snapshot is missing authoritative auth state".into());
        };
        // Always recompute content hashes locally from parsed payloads; never trust
        // untrusted hash fields in JSON (R2-5).
        let config_hash = compute_config_hash(&snapshot.config);
        let cert_hash = compute_cert_hash(&snapshot.certificates, snapshot.active_certificate_id);
        let auth_etag = serde_json::to_string(&auth_snap).ok();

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

        if let Some(auth) = self.auth_slot.read().ok().and_then(|g| g.clone()) {
            if auth_changed {
                auth.apply_cluster_auth_with_source(
                    &auth_snap,
                    &snapshot.primary_incarnation,
                    snapshot.cert_version,
                    confirmed_at_unix,
                    from_cache,
                );
            } else {
                if from_cache {
                    auth.confirm_cached_auth_freshness(confirmed_at_unix);
                } else {
                    auth.confirm_auth_freshness(confirmed_at_unix);
                }
                auth.advance_auth_watermark(&snapshot.primary_incarnation, snapshot.cert_version);
            }
        }

        self.check_listener_drift(&snapshot);

        let changed = config_changed || cert_changed || auth_changed;
        if changed {
            let mut last = self.hashes.lock().unwrap();
            last.config_hash = Some(config_hash);
            last.cert_hash = Some(cert_hash);
            last.auth_etag = auth_etag;
        }

        self.cluster_snapshot
            .store(Arc::new(Some(Arc::new(snapshot.clone()))));
        self.applied_state.store(Arc::new(AppliedClusterState {
            incarnation: snapshot.primary_incarnation.clone(),
            config_version: snapshot.version,
            cert_version: snapshot.cert_version,
        }));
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

    #[allow(dead_code)]
    pub fn apply_snapshot_with_count(
        &self,
        bytes: &[u8],
    ) -> Result<(AppliedSnapshot, usize), String> {
        self.apply_snapshot_with_count_at(bytes, now_unix_secs(), false)
    }
}

impl SnapshotApplier for WorkerSnapshotApplier {
    fn apply_snapshot_json(&self, bytes: &[u8]) -> Result<AppliedSnapshot, String> {
        let (applied, _) = self.apply_snapshot_with_count_at(bytes, now_unix_secs(), false)?;
        Ok(applied)
    }

    fn apply_cached_snapshot_json(
        &self,
        bytes: &[u8],
        saved_at_unix: u64,
    ) -> Result<AppliedSnapshot, String> {
        let (applied, _) = self.apply_snapshot_with_count_at(bytes, saved_at_unix, true)?;
        Ok(applied)
    }

    fn apply_not_modified_versions(
        &self,
        incarnation: &str,
        config_version: u64,
        cert_version: u64,
    ) {
        self.cert_version.store(cert_version, Ordering::Release);
        self.cluster.set_config_version(config_version);
        self.cluster.set_cert_version(cert_version);
        let prev = self.applied_state.load();
        let effective_inc = if !incarnation.is_empty() {
            incarnation.to_string()
        } else {
            prev.incarnation.clone()
        };
        self.applied_state.store(Arc::new(AppliedClusterState {
            incarnation: effective_inc.clone(),
            config_version,
            cert_version,
        }));
        if !effective_inc.is_empty()
            && let Some(auth) = self.auth_slot.read().ok().and_then(|g| g.clone())
        {
            auth.advance_auth_watermark(&effective_inc, cert_version);
        }
    }

    fn confirm_authoritative_sync(&self, confirmed_at_unix: u64) {
        if let Some(auth) = self.auth_slot.read().ok().and_then(|g| g.clone()) {
            auth.confirm_auth_freshness(confirmed_at_unix);
        }
    }
}
