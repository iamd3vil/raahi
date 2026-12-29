//! Chitchat gossip service, handle, and state synchronization loop.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use chitchat::{
    Chitchat, ChitchatConfig, ChitchatHandle, ChitchatId, FailureDetectorConfig, ProtocolVersion,
    Version, spawn_chitchat,
};
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, Notify, RwLock, watch};
use tracing::{debug, error, info, warn};

use crate::bridge::ClusterBridges;
use crate::codec::{
    MAX_KV_PAYLOAD_BYTES, decode_alpn, decode_counts, encode_alpn, encode_counts,
    encode_login_counts,
};
use crate::config::{ClusterConfig, ClusterRole, validate_peer_url_with_policy};
use crate::transport::EncryptedUdpTransport;

const KEY_META_ROLE: &str = "meta:role";
const KEY_META_ADMIN_URL: &str = "meta:admin_url";
const KEY_META_INCARNATION: &str = "meta:incarnation";
const KEY_META_CONFIG_VER: &str = "meta:config_ver";
const KEY_META_CERT_VER: &str = "meta:cert_ver";
const KEY_CACHE_PURGE_GEN: &str = "cache:purge_gen";
const KEY_SESSION_REVOCATIONS: &str = "sess:rev";
const PREFIX_RATE_LIMIT: &str = "rl:";
const PREFIX_LOGIN_FAILURE: &str = "lf:";
const PREFIX_ALPN: &str = "alpn:";
const PREFIX_ALPN_ACK: &str = "alpn_ack:";

/// Maximum number of hot rate-limit keys exported per plugin epoch.
const MAX_EXPORT_KEYS_PER_PLUGIN: usize = 128;

/// Cap retained purge-generation history across departed peer incarnations.
const MAX_RETAINED_PURGE_HISTORY: usize = 256;

/// Maximum serialized revocation list bytes in a single gossip KV entry.
const MAX_REVOCATION_PAYLOAD_BYTES: usize = 2048;

/// Primary revision signal observed via gossip.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PrimaryVersionSignal {
    pub incarnation: String,
    pub config_version: u64,
    pub cert_version: u64,
}

/// Snapshot of a cluster peer's membership and advertised metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerInfo {
    pub node_id: String,
    pub role: ClusterRole,
    pub gossip_addr: String,
    pub admin_url: Option<String>,
    pub is_self: bool,
    pub live: bool,
    pub config_version: u64,
    pub cert_version: u64,
}

struct ClusterHandleInner {
    node_id: String,
    role: ClusterRole,
    enabled: bool,
    allow_insecure_http: bool,
    min_alpn_peers: usize,
    admin_url: Option<String>,
    gossip_addr: Option<SocketAddr>,
    incarnation: RwLock<String>,
    config_version: AtomicU64,
    cert_version: AtomicU64,
    purge_gen: AtomicU64,
    local_meta_notify: Notify,
    alpn_ack_notify: Notify,
    primary_versions_tx: watch::Sender<PrimaryVersionSignal>,
    chitchat: RwLock<Option<Arc<Mutex<Chitchat>>>>,
    started: AtomicBool,
    dropped_oversized: Arc<AtomicU64>,
}

/// Cheaply cloneable handle for interacting with the cluster gossip layer.
#[derive(Clone)]
pub struct ClusterHandle {
    inner: Arc<ClusterHandleInner>,
}

impl ClusterHandle {
    fn new(config: &ClusterConfig) -> Self {
        let enabled = config.gossip_addr.is_some();
        let (primary_versions_tx, _) = watch::channel(PrimaryVersionSignal::default());
        Self {
            inner: Arc::new(ClusterHandleInner {
                node_id: config.node_id.clone(),
                role: config.role,
                enabled,
                allow_insecure_http: config.allow_insecure_http,
                min_alpn_peers: config.min_alpn_peers,
                admin_url: config.peer_admin_url.clone().filter(|s| !s.is_empty()),
                gossip_addr: config.effective_advertise_addr(),
                incarnation: RwLock::new(String::new()),
                config_version: AtomicU64::new(0),
                cert_version: AtomicU64::new(0),
                purge_gen: AtomicU64::new(0),
                local_meta_notify: Notify::new(),
                alpn_ack_notify: Notify::new(),
                primary_versions_tx,
                chitchat: RwLock::new(None),
                started: AtomicBool::new(false),
                dropped_oversized: Arc::new(AtomicU64::new(0)),
            }),
        }
    }

    /// Creates a no-op handle for standalone mode so callers do not need `Option<ClusterHandle>`.
    pub fn standalone(node_id: impl Into<String>) -> Self {
        let (primary_versions_tx, _) = watch::channel(PrimaryVersionSignal::default());
        Self {
            inner: Arc::new(ClusterHandleInner {
                node_id: node_id.into(),
                role: ClusterRole::Standalone,
                enabled: false,
                allow_insecure_http: false,
                min_alpn_peers: 0,
                admin_url: None,
                gossip_addr: None,
                incarnation: RwLock::new(String::new()),
                config_version: AtomicU64::new(0),
                cert_version: AtomicU64::new(0),
                purge_gen: AtomicU64::new(0),
                local_meta_notify: Notify::new(),
                alpn_ack_notify: Notify::new(),
                primary_versions_tx,
                chitchat: RwLock::new(None),
                started: AtomicBool::new(false),
                dropped_oversized: Arc::new(AtomicU64::new(0)),
            }),
        }
    }

    pub fn node_id(&self) -> &str {
        &self.inner.node_id
    }

    pub fn role(&self) -> ClusterRole {
        self.inner.role
    }

    /// Whether gossip was configured on this node.
    pub fn is_enabled(&self) -> bool {
        self.inner.enabled
    }

    /// Whether gossip is actively running (or not configured, so healthy by default).
    pub fn is_healthy(&self) -> bool {
        !self.inner.enabled || self.inner.started.load(Ordering::Acquire)
    }

    pub fn is_started(&self) -> bool {
        self.inner.started.load(Ordering::Acquire)
    }

    pub fn dropped_oversized_packets(&self) -> u64 {
        self.inner.dropped_oversized.load(Ordering::Relaxed)
    }

    pub fn set_incarnation(&self, incarnation: impl Into<String>) {
        if let Ok(mut guard) = self.inner.incarnation.try_write() {
            *guard = incarnation.into();
            self.inner.local_meta_notify.notify_one();
        } else {
            let inner = self.inner.clone();
            let val = incarnation.into();
            tokio::spawn(async move {
                *inner.incarnation.write().await = val;
                inner.local_meta_notify.notify_one();
            });
        }
    }

    pub fn set_config_version(&self, ver: u64) {
        self.inner.config_version.store(ver, Ordering::Release);
        self.inner.local_meta_notify.notify_one();
    }

    pub fn set_cert_version(&self, ver: u64) {
        self.inner.cert_version.store(ver, Ordering::Release);
        self.inner.local_meta_notify.notify_one();
    }

    pub fn broadcast_cache_purge(&self) {
        self.inner.purge_gen.fetch_add(1, Ordering::Release);
        self.inner.local_meta_notify.notify_one();
    }

    /// Subscribes to primary `(incarnation, config_ver, cert_ver)` updates via gossip.
    pub fn subscribe_primary_versions(&self) -> watch::Receiver<PrimaryVersionSignal> {
        self.inner.primary_versions_tx.subscribe()
    }

    /// Wait up to `timeout` until all currently live peers acknowledge installing
    /// the exact TLS-ALPN-01 challenge for `domain` matching `expected_digest`
    /// (by publishing `alpn_ack:<domain> == expected_digest`, R3-8).
    ///
    /// Returns `true` immediately when gossip is disabled on standalone nodes or
    /// there are no live peers. Returns `false` if gossip is configured but not
    /// healthy or if any live peer fails to acknowledge `expected_digest` before `timeout`.
    pub async fn wait_alpn_propagated(
        &self,
        domain: &str,
        expected_digest: &str,
        timeout: Duration,
    ) -> bool {
        if !self.inner.enabled {
            return self.inner.min_alpn_peers == 0;
        }
        if !self.is_healthy() || expected_digest.is_empty() {
            return false;
        }
        let domain_lc = domain.to_ascii_lowercase();
        let ack_key = format!("{PREFIX_ALPN_ACK}{domain_lc}");
        let deadline = tokio::time::Instant::now() + timeout;

        // Wake the sync loop immediately so our newly inserted challenge is published ASAP.
        self.inner.local_meta_notify.notify_one();

        loop {
            if !self.is_healthy() {
                return false;
            }
            let maybe_cc = self.inner.chitchat.read().await.clone();
            if let Some(cc_arc) = maybe_cc {
                let cc = cc_arc.lock().await;
                let self_id = cc.self_chitchat_id().clone();
                let newest_live = select_newest_live_peers(&cc, &self_id);
                if newest_live.len() >= self.inner.min_alpn_peers {
                    if newest_live.is_empty() {
                        return true;
                    }
                    let all_acked = newest_live.values().all(|cid| {
                        cc.node_state(cid)
                            .and_then(|ns| ns.get(&ack_key))
                            .is_some_and(|ack| ack == expected_digest)
                    });
                    if all_acked {
                        return true;
                    }
                }
            }

            let now = tokio::time::Instant::now();
            if now >= deadline {
                return false;
            }
            let remaining = (deadline - now).min(Duration::from_millis(50));
            tokio::select! {
                _ = tokio::time::sleep(remaining) => {}
                _ = self.inner.alpn_ack_notify.notified() => {}
            }
        }
    }

    /// Returns all known cluster members including this node (deduplicated to the
    /// newest incarnation per logical `node_id`).
    pub async fn peers(&self) -> Vec<PeerInfo> {
        let maybe_cc = self.inner.chitchat.read().await.clone();
        let Some(cc_arc) = maybe_cc else {
            return vec![PeerInfo {
                node_id: self.inner.node_id.clone(),
                role: self.inner.role,
                gossip_addr: self
                    .inner
                    .gossip_addr
                    .map(|a| a.to_string())
                    .unwrap_or_default(),
                admin_url: self.inner.admin_url.clone(),
                is_self: true,
                live: self.is_healthy(),
                config_version: self.inner.config_version.load(Ordering::Acquire),
                cert_version: self.inner.cert_version.load(Ordering::Acquire),
            }];
        };

        let cc = cc_arc.lock().await;
        let self_id = cc.self_chitchat_id().clone();
        let live_set: HashSet<&ChitchatId> = cc.live_nodes().collect();

        let mut by_node: HashMap<String, (&ChitchatId, &chitchat::NodeState, bool)> =
            HashMap::new();
        for (cid, ns) in cc.node_states() {
            let is_self = cid == &self_id;
            let live = is_self || live_set.contains(cid);
            let node_id = cid.node_id.to_string();
            match by_node.get(&node_id) {
                Some((existing_cid, _, existing_live))
                    if (*existing_live && !live)
                        || (*existing_live == live
                            && existing_cid.generation_id > cid.generation_id) => {}
                _ => {
                    by_node.insert(node_id, (cid, ns, live));
                }
            }
        }

        let allow_insecure = self.inner.allow_insecure_http;
        let mut peers = Vec::with_capacity(by_node.len().max(1));
        for (node_id, (cid, ns, live)) in by_node {
            let is_self = cid == &self_id;
            let role = ns
                .get(KEY_META_ROLE)
                .and_then(|s| s.parse().ok())
                .unwrap_or(ClusterRole::Standalone);
            let admin_url = ns
                .get(KEY_META_ADMIN_URL)
                .and_then(|s| validate_peer_url_with_policy(s, allow_insecure).ok());
            let config_version = ns
                .get(KEY_META_CONFIG_VER)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let cert_version = ns
                .get(KEY_META_CERT_VER)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            peers.push(PeerInfo {
                node_id,
                role,
                gossip_addr: cid.gossip_advertise_addr.to_string(),
                admin_url,
                is_self,
                live,
                config_version,
                cert_version,
            });
        }

        if !peers.iter().any(|p| p.is_self) {
            peers.push(PeerInfo {
                node_id: self.inner.node_id.clone(),
                role: self.inner.role,
                gossip_addr: self_id.gossip_advertise_addr.to_string(),
                admin_url: self.inner.admin_url.clone(),
                is_self: true,
                live: self.is_healthy(),
                config_version: self.inner.config_version.load(Ordering::Acquire),
                cert_version: self.inner.cert_version.load(Ordering::Acquire),
            });
        }

        peers.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        peers
    }

    /// Returns deduplicated, policy-validated admin URLs of all live *other* peers.
    pub async fn peer_admin_urls(&self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for p in self.peers().await {
            if !p.is_self
                && p.live
                && let Some(url) = p.admin_url
                && seen.insert(url.clone())
            {
                out.push(url);
            }
        }
        out
    }
}

/// Background service running authenticated/encrypted Chitchat gossip and syncing bridges.
pub struct ClusterService {
    config: ClusterConfig,
    bridges: ClusterBridges,
    handle: ClusterHandle,
}

impl ClusterService {
    pub fn new(config: ClusterConfig, bridges: ClusterBridges) -> (Self, ClusterHandle) {
        let handle = ClusterHandle::new(&config);
        let svc = Self {
            config,
            bridges,
            handle: handle.clone(),
        };
        (svc, handle)
    }

    /// Starts encrypted Chitchat (when `gossip_addr` is configured) and runs the sync loop.
    pub async fn run(&self, mut shutdown: watch::Receiver<bool>) -> anyhow::Result<()> {
        let Some(listen_addr) = self.config.gossip_addr else {
            info!(node_id = %self.config.node_id, "cluster gossip disabled (no gossip_addr)");
            self.handle.inner.started.store(true, Ordering::Release);
            while !*shutdown.borrow() {
                if shutdown.changed().await.is_err() {
                    break;
                }
            }
            return Ok(());
        };

        let aead_key = self.config.gossip_aead_key().ok_or_else(|| {
            anyhow::anyhow!(
                "cluster gossip requires a non-empty cluster secret for authenticated transport"
            )
        })?;

        let advertise_addr = self
            .config
            .effective_advertise_addr()
            .unwrap_or(listen_addr);
        let generation_id = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        let chitchat_id =
            ChitchatId::new(self.config.node_id.clone(), generation_id, advertise_addr);
        let chitchat_cluster_id = self.config.chitchat_cluster_id();

        // Snapshot exact initial metadata passed to Chitchat so SyncState initializes
        // from the SAME values and never misses updates that happen during spawn (R2-18).
        let init_inc = self.handle.inner.incarnation.read().await.clone();
        let init_cfg_ver = self.handle.inner.config_version.load(Ordering::Acquire);
        let init_cert_ver = self.handle.inner.cert_version.load(Ordering::Acquire);
        let init_purge_gen = self.handle.inner.purge_gen.load(Ordering::Acquire);

        let mut initial_kv = vec![
            (KEY_META_ROLE.to_string(), self.config.role.to_string()),
            (KEY_META_INCARNATION.to_string(), init_inc.clone()),
            (KEY_META_CONFIG_VER.to_string(), init_cfg_ver.to_string()),
            (KEY_META_CERT_VER.to_string(), init_cert_ver.to_string()),
            (KEY_CACHE_PURGE_GEN.to_string(), init_purge_gen.to_string()),
        ];
        if let Some(admin_url) =
            self.config.peer_admin_url.as_deref().and_then(|s| {
                validate_peer_url_with_policy(s, self.config.allow_insecure_http).ok()
            })
        {
            initial_kv.push((KEY_META_ADMIN_URL.to_string(), admin_url));
        }

        let cc_config = ChitchatConfig {
            chitchat_id,
            cluster_id: chitchat_cluster_id.clone(),
            extra_cluster_ids: HashSet::new(),
            gossip_interval: self.config.gossip_interval,
            listen_addr,
            seed_nodes: self.config.seeds.clone(),
            failure_detector_config: FailureDetectorConfig::default(),
            marked_for_deletion_grace_period: Duration::from_secs(60),
            catchup_callback: None,
            extra_liveness_predicate: None,
            // V1 compresses digests, reducing UDP datagram size.
            protocol_version: ProtocolVersion::V1,
        };

        let transport = EncryptedUdpTransport::new(aead_key, chitchat_cluster_id)
            .with_dropped_counter(self.handle.inner.dropped_oversized.clone());
        let cc_handle: ChitchatHandle = spawn_chitchat(cc_config, initial_kv, &transport).await?;
        let cc_arc = cc_handle.chitchat();
        let mut term_fut = std::pin::pin!(cc_handle.termination_watcher());
        *self.handle.inner.chitchat.write().await = Some(cc_arc.clone());
        self.handle.inner.started.store(true, Ordering::Release);

        info!(
            node_id = %self.config.node_id,
            role = %self.config.role,
            listen_addr = %listen_addr,
            advertise_addr = %advertise_addr,
            seeds = ?self.config.seeds,
            "encrypted cluster gossip started"
        );

        let mut sync_state =
            SyncState::with_initial(init_inc, init_cfg_ver, init_cert_ver, init_purge_gen);
        // Perform an immediate sync to flush any metadata changes made during spawn.
        sync_once(&cc_arc, &self.handle, &self.bridges, &mut sync_state).await;

        let mut tick = tokio::time::interval(self.config.gossip_interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let mut exit_err: Option<anyhow::Error> = None;

        loop {
            tokio::select! {
                _ = tick.tick() => {
                    sync_once(&cc_arc, &self.handle, &self.bridges, &mut sync_state).await;
                }
                _ = self.handle.inner.local_meta_notify.notified() => {
                    sync_once(&cc_arc, &self.handle, &self.bridges, &mut sync_state).await;
                }
                res = &mut term_fut => {
                    // Monitor Chitchat's inner server task so fatal socket errors
                    // immediately mark gossip unhealthy (R2-18).
                    let reason = match res {
                        Ok(()) => "exited unexpectedly".to_string(),
                        Err(e) => format!("{e}"),
                    };
                    error!(reason = %reason, "chitchat background task terminated unexpectedly");
                    exit_err = Some(anyhow::anyhow!("chitchat terminated: {reason}"));
                    break;
                }
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        break;
                    }
                }
            }
        }

        *self.handle.inner.chitchat.write().await = None;
        self.handle.inner.started.store(false, Ordering::Release);
        if exit_err.is_none()
            && let Err(err) = cc_handle.shutdown().await
        {
            warn!(error = %err, "error shutting down chitchat");
        }
        match exit_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

#[async_trait]
impl BackgroundService for ClusterService {
    async fn start(&self, shutdown: ShutdownWatch) {
        if let Err(err) = self.run(shutdown).await {
            self.handle.inner.started.store(false, Ordering::Release);
            warn!(error = %err, "cluster service exited with error");
        }
    }
}

struct SyncState {
    last_incarnation: String,
    last_config_ver: u64,
    last_cert_ver: u64,
    last_purge_gen: u64,
    last_alpn_version: Option<u64>,
    last_revocations_payload: String,
    published_rl: HashMap<String, String>,
    published_lf: HashMap<String, String>,
    published_alpn: HashMap<String, String>,
    published_alpn_acks: HashMap<String, String>,
    /// Active highest generation_id seen per logical `node_id`.
    peer_generations: HashMap<String, u64>,
    /// Last successfully applied rate-limit KV version + local plugin state instance ID
    /// keyed by `(incarnation_key, kv_key)`. Changing plugin config yields a new
    /// `instance_id`, forcing active peer counts to replay immediately (R2-14).
    peer_rl_versions: HashMap<(String, String), (Version, u64)>,
    /// Last successfully applied non-RL Chitchat KV version per `(incarnation_key, kv_key)`.
    peer_kv_versions: HashMap<(String, String), Version>,
    /// Retained purge generation history keyed by incarnation `"{node_id}:{gen}"`.
    peer_purge_gens: HashMap<String, u64>,
    /// Rotating offset for fair login-failure clear tombstone encoding (R5-10).
    login_tombstone_rotation: usize,
    /// Per-peer installed ALPN domain -> `(kv_version, Some(cert_digest) if valid & installed)`.
    peer_alpn_installed: HashMap<String, BTreeMap<String, (Version, Option<String>)>>,
    live_peer_ids: HashSet<String>,
}

impl SyncState {
    fn with_initial(incarnation: String, config_ver: u64, cert_ver: u64, purge_gen: u64) -> Self {
        Self {
            last_incarnation: incarnation,
            last_config_ver: config_ver,
            last_cert_ver: cert_ver,
            last_purge_gen: purge_gen,
            last_alpn_version: None,
            last_revocations_payload: String::new(),
            published_rl: HashMap::new(),
            published_lf: HashMap::new(),
            published_alpn: HashMap::new(),
            published_alpn_acks: HashMap::new(),
            peer_generations: HashMap::new(),
            peer_rl_versions: HashMap::new(),
            peer_kv_versions: HashMap::new(),
            peer_purge_gens: HashMap::new(),
            login_tombstone_rotation: 0,
            peer_alpn_installed: HashMap::new(),
            live_peer_ids: HashSet::new(),
        }
    }

    fn forget_departed_peer(&mut self, node_id: &str) {
        if let Some(generation) = self.peer_generations.remove(node_id) {
            let inc_key = format!("{node_id}:{generation}");
            self.peer_rl_versions.retain(|(p, _), _| p != &inc_key);
            self.peer_kv_versions.retain(|(p, _), _| p != &inc_key);
        }
        if self.peer_purge_gens.len() > MAX_RETAINED_PURGE_HISTORY {
            self.peer_purge_gens.clear();
        }
        self.peer_alpn_installed.remove(node_id);
        self.live_peer_ids.remove(node_id);
    }
}

fn select_newest_live_peers(cc: &Chitchat, self_id: &ChitchatId) -> HashMap<String, ChitchatId> {
    let mut best: HashMap<String, ChitchatId> = HashMap::new();
    for cid in cc.live_nodes() {
        if cid == self_id || cid.node_id == self_id.node_id {
            continue;
        }
        let node_id = cid.node_id.to_string();
        match best.get(&node_id) {
            Some(existing) if existing.generation_id >= cid.generation_id => {}
            _ => {
                best.insert(node_id, cid.clone());
            }
        }
    }
    best
}

/// Deterministic challenge digest matching `raahi_core::alpn_cert_digest`.
pub fn alpn_cert_digest(cert_pem: &str, key_pem: &str) -> String {
    let mut h = Sha256::new();
    h.update(cert_pem.as_bytes());
    h.update(b"\0");
    h.update(key_pem.as_bytes());
    hex::encode(&h.finalize()[..16])
}

fn encode_revocations(revs: &[(String, u64)], max_bytes: usize) -> String {
    if revs.is_empty() {
        return "[]".to_string();
    }
    let mut sorted: Vec<(&str, u64)> = revs.iter().map(|(s, e)| (s.as_str(), *e)).collect();
    sorted.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));

    let mut out = String::with_capacity(max_bytes.min(256));
    out.push('[');
    let mut first = true;
    for (sid, exp) in sorted {
        let Ok(entry) = serde_json::to_string(&(sid, exp)) else {
            continue;
        };
        let extra = entry.len() + usize::from(!first);
        if out.len() + extra + 1 > max_bytes {
            continue;
        }
        if !first {
            out.push(',');
        }
        out.push_str(&entry);
        first = false;
    }
    out.push(']');
    out
}

enum PeerAction {
    PrunePeer {
        node_id: String,
        incarnation_key: String,
    },
    ApplyRateLimit {
        incarnation_key: String,
        kv_key: String,
        kv_version: Version,
        plugin_id: i64,
        sender_instance: u64,
        epoch: u64,
        payload: String,
    },
    ApplyLoginFailures {
        incarnation_key: String,
        kv_key: Option<(String, Version)>,
        epoch: u64,
        payload: String,
    },
    ApplyRevocations {
        incarnation_key: String,
        kv_version: Version,
        payload: String,
    },
    PurgeCache {
        incarnation_key: String,
        purge_gen: u64,
    },
    ReplaceAlpn {
        node_id: String,
        /// domain -> (kv_version, raw_payload)
        entries: BTreeMap<String, (Version, String)>,
    },
}

async fn sync_once(
    cc_arc: &Arc<Mutex<Chitchat>>,
    handle: &ClusterHandle,
    bridges: &ClusterBridges,
    state: &mut SyncState,
) {
    // 1. Export local state from bridges without holding the Chitchat lock.
    let inc = handle.inner.incarnation.read().await.clone();
    let cfg_ver = handle.inner.config_version.load(Ordering::Acquire);
    let cert_ver = handle.inner.cert_version.load(Ordering::Acquire);
    let purge_gen = handle.inner.purge_gen.load(Ordering::Acquire);

    // Distributed rate-limit gossip key format (v1 clustering wire contract, R5-8):
    //   `rl:<plugin_id>:<sender_instance>:<epoch>`
    // Homogeneous clusters emit this 4-part format; receivers also accept legacy 3-part
    // `rl:<plugin_id>:<epoch>` keys as a fallback. Upgrading across an incompatible pre-release
    // gossip schema requires a coordinated rollout.
    let rl_exports = bridges.rate_limit.export_local(MAX_EXPORT_KEYS_PER_PLUGIN);
    let mut new_rl: HashMap<String, String> = HashMap::new();
    for item in rl_exports {
        if item.counts.is_empty() {
            continue;
        }
        let key = format!(
            "{PREFIX_RATE_LIMIT}{}:{}:{}",
            item.plugin_id, item.instance_id, item.epoch
        );
        let payload = encode_counts(&item.counts, MAX_KV_PAYLOAD_BYTES);
        new_rl.insert(key, payload);
    }

    let (lf_epoch, lf_counts) = bridges.login_failures.export_local();
    let mut new_lf: HashMap<String, String> = HashMap::new();
    if !lf_counts.is_empty() {
        let key = format!("{PREFIX_LOGIN_FAILURE}{lf_epoch}");
        let rotation = state.login_tombstone_rotation;
        state.login_tombstone_rotation = state.login_tombstone_rotation.wrapping_add(7);
        new_lf.insert(
            key,
            encode_login_counts(&lf_counts, MAX_KV_PAYLOAD_BYTES, rotation),
        );
    }

    let local_revs = bridges.session_revocations.export_local();
    let rev_payload = encode_revocations(&local_revs, MAX_REVOCATION_PAYLOAD_BYTES);

    let alpn_ver = bridges.alpn.local_version();
    let new_alpn = if state.last_alpn_version != Some(alpn_ver) {
        let mut map = HashMap::new();
        for (domain, (cert_pem, key_pem)) in bridges.alpn.local_entries() {
            match encode_alpn(&cert_pem, &key_pem) {
                Ok(payload) => {
                    map.insert(format!("{PREFIX_ALPN}{domain}"), payload);
                }
                Err(err) => {
                    warn!(domain = %domain, error = %err, "failed to encode local ALPN entry");
                }
            }
        }
        Some(map)
    } else {
        None
    };

    // 2. Apply local updates and collect peer diffs while holding the Chitchat lock briefly.
    let mut actions = Vec::new();
    let mut primary_signal: Option<PrimaryVersionSignal> = None;
    let mut saw_alpn_ack_update = false;

    {
        let mut cc = cc_arc.lock().await;

        {
            let self_ns = cc.self_node_state();
            if inc != state.last_incarnation {
                self_ns.set(KEY_META_INCARNATION, &inc);
                state.last_incarnation = inc;
            }
            if cfg_ver != state.last_config_ver {
                self_ns.set(KEY_META_CONFIG_VER, cfg_ver.to_string());
                state.last_config_ver = cfg_ver;
            }
            if cert_ver != state.last_cert_ver {
                self_ns.set(KEY_META_CERT_VER, cert_ver.to_string());
                state.last_cert_ver = cert_ver;
            }
            if purge_gen != state.last_purge_gen {
                self_ns.set(KEY_CACHE_PURGE_GEN, purge_gen.to_string());
                state.last_purge_gen = purge_gen;
            }
            if rev_payload != state.last_revocations_payload {
                if rev_payload == "[]" {
                    if !state.last_revocations_payload.is_empty() {
                        self_ns.delete(KEY_SESSION_REVOCATIONS);
                    }
                } else {
                    self_ns.set(KEY_SESSION_REVOCATIONS, &rev_payload);
                }
                state.last_revocations_payload = rev_payload;
            }

            sync_kv_map(self_ns, &mut state.published_rl, new_rl);
            sync_kv_map(self_ns, &mut state.published_lf, new_lf);
            if let Some(alpn_map) = new_alpn {
                sync_kv_map(self_ns, &mut state.published_alpn, alpn_map);
                state.last_alpn_version = Some(alpn_ver);
            }
        }

        let self_id = cc.self_chitchat_id().clone();
        let newest_live = select_newest_live_peers(&cc, &self_id);
        let current_live_ids: HashSet<String> = newest_live.keys().cloned().collect();

        for (node_id, cid) in &newest_live {
            let incarnation_key = format!("{node_id}:{}", cid.generation_id);

            if let Some(&prev_gen) = state.peer_generations.get(node_id)
                && prev_gen != cid.generation_id
            {
                let old_inc_key = format!("{node_id}:{prev_gen}");
                state.peer_rl_versions.retain(|(p, _), _| p != &old_inc_key);
                state.peer_kv_versions.retain(|(p, _), _| p != &old_inc_key);
                state.peer_alpn_installed.remove(node_id);
                actions.push(PeerAction::PrunePeer {
                    node_id: node_id.clone(),
                    incarnation_key: old_inc_key,
                });
            }
            state
                .peer_generations
                .insert(node_id.clone(), cid.generation_id);

            let Some(ns) = cc.node_state(cid) else {
                continue;
            };

            if ns.get(KEY_META_ROLE) == Some(ClusterRole::Primary.as_str()) {
                let p_inc = ns
                    .get(KEY_META_INCARNATION)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| cid.generation_id.to_string());
                let p_cfg = ns
                    .get(KEY_META_CONFIG_VER)
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let p_cert = ns
                    .get(KEY_META_CERT_VER)
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                primary_signal = Some(PrimaryVersionSignal {
                    incarnation: p_inc,
                    config_version: p_cfg,
                    cert_version: p_cert,
                });
            }

            if let Some(peer_purge) = ns
                .get(KEY_CACHE_PURGE_GEN)
                .and_then(|s| s.parse::<u64>().ok())
            {
                match state.peer_purge_gens.get(&incarnation_key).copied() {
                    Some(prev_gen) if peer_purge > prev_gen => {
                        state
                            .peer_purge_gens
                            .insert(incarnation_key.clone(), peer_purge);
                        actions.push(PeerAction::PurgeCache {
                            incarnation_key: incarnation_key.clone(),
                            purge_gen: peer_purge,
                        });
                    }
                    None => {
                        state
                            .peer_purge_gens
                            .insert(incarnation_key.clone(), peer_purge);
                        if peer_purge > 0 {
                            actions.push(PeerAction::PurgeCache {
                                incarnation_key: incarnation_key.clone(),
                                purge_gen: peer_purge,
                            });
                        }
                    }
                    Some(_) => {}
                }
            }

            // Rate limit entries (`rl:<plugin_id>:<sender_inst>:<epoch>`), keyed with live
            // receiver plugin instance ID (R2-14) AND sender state generation (R3-14).
            let mut active_rl_keys: HashSet<String> = HashSet::new();
            for (k, vv) in ns.iter_prefix(PREFIX_RATE_LIMIT) {
                if vv.is_deleted() {
                    continue;
                }
                let Some((plugin_id, sender_instance, epoch)) = parse_rl_key(k) else {
                    continue;
                };
                active_rl_keys.insert(k.to_string());
                let cache_key = (incarnation_key.clone(), k.to_string());
                let cur_inst = bridges.rate_limit.instance_id(plugin_id);
                if let (Some(inst), Some(&(prev_ver, prev_inst))) =
                    (cur_inst, state.peer_rl_versions.get(&cache_key))
                    && prev_ver == vv.version
                    && prev_inst == inst
                {
                    continue;
                }
                actions.push(PeerAction::ApplyRateLimit {
                    incarnation_key: incarnation_key.clone(),
                    kv_key: k.to_string(),
                    kv_version: vv.version,
                    plugin_id,
                    sender_instance,
                    epoch,
                    payload: vv.value.clone(),
                });
            }
            state
                .peer_rl_versions
                .retain(|(p, k), _| p != &incarnation_key || active_rl_keys.contains(k));

            // Login failure entries (`lf:<epoch>`).
            let mut active_kv_keys: HashSet<String> = HashSet::new();
            for (k, vv) in ns.iter_prefix(PREFIX_LOGIN_FAILURE) {
                if vv.is_deleted() {
                    continue;
                }
                let Some(epoch) = parse_lf_key(k) else {
                    continue;
                };
                active_kv_keys.insert(k.to_string());
                let cache_key = (incarnation_key.clone(), k.to_string());
                if state.peer_kv_versions.get(&cache_key).copied() == Some(vv.version) {
                    continue;
                }
                actions.push(PeerAction::ApplyLoginFailures {
                    incarnation_key: incarnation_key.clone(),
                    kv_key: Some((k.to_string(), vv.version)),
                    epoch,
                    payload: vv.value.clone(),
                });
            }

            // Session revocations (`sess:rev`).
            if let Some(vv) = ns.get_versioned(KEY_SESSION_REVOCATIONS)
                && !vv.is_deleted()
            {
                active_kv_keys.insert(KEY_SESSION_REVOCATIONS.to_string());
                let cache_key = (incarnation_key.clone(), KEY_SESSION_REVOCATIONS.to_string());
                if state.peer_kv_versions.get(&cache_key).copied() != Some(vv.version) {
                    actions.push(PeerAction::ApplyRevocations {
                        incarnation_key: incarnation_key.clone(),
                        kv_version: vv.version,
                        payload: vv.value.clone(),
                    });
                }
            }

            let mut vanished_lf_epochs = Vec::new();
            state.peer_kv_versions.retain(|(p, k), _| {
                if p != &incarnation_key || active_kv_keys.contains(k) {
                    return true;
                }
                if let Some(epoch) = parse_lf_key(k) {
                    vanished_lf_epochs.push(epoch);
                }
                false
            });
            for epoch in vanished_lf_epochs {
                actions.push(PeerAction::ApplyLoginFailures {
                    incarnation_key: incarnation_key.clone(),
                    kv_key: None,
                    epoch,
                    payload: "[]".to_string(),
                });
            }

            // ALPN entries (`alpn:<domain>`): defer ACK publishing until validate + install succeed (R2-9, R3-8).
            let mut desired_alpn = BTreeMap::new();
            let mut desired_alpn_versions = BTreeMap::new();
            for (k, vv) in ns.iter_prefix(PREFIX_ALPN) {
                if vv.is_deleted() {
                    continue;
                }
                if let Some(domain) = k.strip_prefix(PREFIX_ALPN) {
                    desired_alpn_versions.insert(domain.to_string(), vv.version);
                    desired_alpn.insert(domain.to_string(), (vv.version, vv.value.clone()));
                }
            }
            let prev_versions: BTreeMap<String, Version> = state
                .peer_alpn_installed
                .get(node_id)
                .map(|m| m.iter().map(|(d, (v, _))| (d.clone(), *v)).collect())
                .unwrap_or_default();
            if desired_alpn_versions != prev_versions {
                actions.push(PeerAction::ReplaceAlpn {
                    node_id: node_id.clone(),
                    entries: desired_alpn,
                });
            }

            if ns
                .iter_prefix(PREFIX_ALPN_ACK)
                .any(|(_, vv)| !vv.is_deleted())
            {
                saw_alpn_ack_update = true;
            }
        }

        let departed: Vec<String> = state
            .live_peer_ids
            .difference(&current_live_ids)
            .cloned()
            .collect();
        for node_id in departed {
            let inc_key = state
                .peer_generations
                .get(&node_id)
                .map(|g| format!("{node_id}:{g}"))
                .unwrap_or_else(|| node_id.clone());
            state.forget_departed_peer(&node_id);
            actions.push(PeerAction::PrunePeer {
                node_id,
                incarnation_key: inc_key,
            });
        }
        state.live_peer_ids = current_live_ids;
    }

    // 3. Notify primary version watch channel if incarnation changed or version increased.
    if let Some(sig) = primary_signal {
        let cur = handle.inner.primary_versions_tx.borrow().clone();
        let changed = cur.incarnation != sig.incarnation
            || sig.config_version > cur.config_version
            || sig.cert_version > cur.cert_version;
        if changed {
            let _ = handle.inner.primary_versions_tx.send(sig);
        }
    }

    // 4. Execute bridge callbacks outside the Chitchat lock and only record
    //    acknowledgments/deduplication state AFTER successful decode + apply.
    for action in actions {
        match action {
            PeerAction::PrunePeer {
                node_id,
                incarnation_key,
            } => {
                debug!(node_id = %node_id, incarnation = %incarnation_key, "pruning departed peer state");
                bridges.rate_limit.prune_peer(&incarnation_key);
                bridges.login_failures.prune_peer(&incarnation_key);
                bridges.alpn.remove_peer(&node_id);
            }
            PeerAction::ApplyRateLimit {
                incarnation_key,
                kv_key,
                kv_version,
                plugin_id,
                sender_instance,
                epoch,
                payload,
            } => match decode_counts(&payload) {
                Ok(counts) => {
                    // Scope receiver watermark by sender state generation so sender-side
                    // plugin replacement mid-epoch is never suppressed (R3-14).
                    let peer_scope = format!("{incarnation_key}:{sender_instance}");
                    if let Some(inst_id) =
                        bridges
                            .rate_limit
                            .apply_peer(&peer_scope, plugin_id, epoch, &counts)
                    {
                        state
                            .peer_rl_versions
                            .insert((incarnation_key, kv_key), (kv_version, inst_id));
                    }
                }
                Err(err) => {
                    warn!(peer = %incarnation_key, plugin_id, epoch, error = %err, "invalid peer rl payload");
                    let inst_id = bridges.rate_limit.instance_id(plugin_id).unwrap_or(0);
                    state
                        .peer_rl_versions
                        .insert((incarnation_key, kv_key), (kv_version, inst_id));
                }
            },
            PeerAction::ApplyLoginFailures {
                incarnation_key,
                kv_key,
                epoch,
                payload,
            } => match decode_counts(&payload) {
                Ok(counts) => {
                    if bridges
                        .login_failures
                        .apply_peer(&incarnation_key, epoch, &counts)
                        && let Some((k, v)) = kv_key
                    {
                        state.peer_kv_versions.insert((incarnation_key, k), v);
                    }
                }
                Err(err) => {
                    warn!(peer = %incarnation_key, epoch, error = %err, "invalid peer lf payload");
                    if let Some((k, v)) = kv_key {
                        state.peer_kv_versions.insert((incarnation_key, k), v);
                    }
                }
            },
            PeerAction::ApplyRevocations {
                incarnation_key,
                kv_version,
                payload,
            } => match serde_json::from_str::<Vec<(String, u64)>>(&payload) {
                Ok(revs) => {
                    if bridges
                        .session_revocations
                        .apply_peer(&incarnation_key, &revs)
                    {
                        state.peer_kv_versions.insert(
                            (incarnation_key, KEY_SESSION_REVOCATIONS.to_string()),
                            kv_version,
                        );
                    }
                }
                Err(err) => {
                    warn!(peer = %incarnation_key, error = %err, "invalid peer revocation payload");
                    state.peer_kv_versions.insert(
                        (incarnation_key, KEY_SESSION_REVOCATIONS.to_string()),
                        kv_version,
                    );
                }
            },
            PeerAction::PurgeCache {
                incarnation_key,
                purge_gen,
            } => {
                let purged = bridges.cache_purge.purge_local();
                info!(peer = %incarnation_key, purge_gen, purged, "applied peer cache purge broadcast");
            }
            PeerAction::ReplaceAlpn { node_id, entries } => {
                let mut decoded = HashMap::with_capacity(entries.len());
                let mut installed_meta = BTreeMap::new();
                for (domain, (ver, payload)) in entries {
                    match decode_alpn(&payload) {
                        Ok(p) if bridges.alpn.validate_challenge(&p.cert_pem, &p.key_pem) => {
                            let cert_digest = alpn_cert_digest(&p.cert_pem, &p.key_pem);
                            decoded.insert(domain.clone(), (p.cert_pem, p.key_pem));
                            installed_meta.insert(domain, (ver, Some(cert_digest)));
                        }
                        Ok(_) => {
                            warn!(peer = %node_id, domain = %domain, "rejecting invalid or unparseable peer alpn certificate/key");
                            installed_meta.insert(domain, (ver, None));
                        }
                        Err(err) => {
                            warn!(peer = %node_id, domain = %domain, error = %err, "invalid peer alpn payload");
                            installed_meta.insert(domain, (ver, None));
                        }
                    }
                }
                bridges.alpn.replace_peer(&node_id, decoded);
                if installed_meta.is_empty() {
                    state.peer_alpn_installed.remove(&node_id);
                } else {
                    state.peer_alpn_installed.insert(node_id, installed_meta);
                }
            }
        }
    }

    // 5. Publish ALPN ACKs ONLY for domains validated and installed locally (R2-9, R3-8).
    let mut desired_alpn_acks = HashMap::new();
    for domains in state.peer_alpn_installed.values() {
        for (domain, (_, digest)) in domains {
            if let Some(digest) = digest {
                desired_alpn_acks.insert(format!("{PREFIX_ALPN_ACK}{domain}"), digest.clone());
            }
        }
    }
    if desired_alpn_acks != state.published_alpn_acks {
        let mut cc = cc_arc.lock().await;
        sync_kv_map(
            cc.self_node_state(),
            &mut state.published_alpn_acks,
            desired_alpn_acks,
        );
    }
    if saw_alpn_ack_update {
        handle.inner.alpn_ack_notify.notify_waiters();
    }
}

fn sync_kv_map(
    self_ns: &mut chitchat::NodeState,
    published: &mut HashMap<String, String>,
    desired: HashMap<String, String>,
) {
    let stale_keys: Vec<String> = published
        .keys()
        .filter(|k| !desired.contains_key(*k))
        .cloned()
        .collect();
    for key in stale_keys {
        self_ns.delete(&key);
        published.remove(&key);
    }

    for (key, value) in desired {
        if published.get(&key).map(String::as_str) != Some(value.as_str()) {
            self_ns.set(&key, &value);
            published.insert(key, value);
        }
    }
}

fn parse_rl_key(key: &str) -> Option<(i64, u64, u64)> {
    let rest = key.strip_prefix(PREFIX_RATE_LIMIT)?;
    let mut parts = rest.split(':');
    let plugin_s = parts.next()?;
    let second = parts.next()?;
    if let Some(third) = parts.next() {
        if parts.next().is_some() {
            return None;
        }
        Some((
            plugin_s.parse().ok()?,
            second.parse().ok()?,
            third.parse().ok()?,
        ))
    } else {
        // Legacy 3-part format `rl:<plugin_id>:<epoch>` defaults sender_instance to 0.
        Some((plugin_s.parse().ok()?, 0, second.parse().ok()?))
    }
}

fn parse_lf_key(key: &str) -> Option<u64> {
    let rest = key.strip_prefix(PREFIX_LOGIN_FAILURE)?;
    rest.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_rl_and_lf_keys() {
        assert_eq!(parse_rl_key("rl:42:7:100"), Some((42, 7, 100)));
        assert_eq!(parse_rl_key("rl:42:100"), Some((42, 0, 100)));
        assert_eq!(parse_rl_key("rl:-1:0"), Some((-1, 0, 0)));
        assert_eq!(parse_rl_key("rl:bad:100"), None);
        assert_eq!(parse_rl_key("rl:1:2:3:4"), None);
        assert_eq!(parse_rl_key("lf:123"), None);

        assert_eq!(parse_lf_key("lf:999"), Some(999));
        assert_eq!(parse_lf_key("lf:nope"), None);
        assert_eq!(parse_lf_key("rl:1:2"), None);
    }

    #[test]
    fn standalone_handle_defaults() {
        let h = ClusterHandle::standalone("solo-1");
        assert_eq!(h.node_id(), "solo-1");
        assert_eq!(h.role(), ClusterRole::Standalone);
        assert!(!h.is_enabled());
        assert!(h.is_healthy());
    }
}
