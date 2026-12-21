//! Chitchat gossip service, handle, and state synchronization loop.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use chitchat::transport::UdpTransport;
use chitchat::{
    Chitchat, ChitchatConfig, ChitchatHandle, ChitchatId, FailureDetectorConfig, ProtocolVersion,
    Version, spawn_chitchat,
};
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, Notify, RwLock, watch};
use tracing::{debug, info, warn};

use crate::bridge::ClusterBridges;
use crate::codec::{MAX_KV_PAYLOAD_BYTES, decode_alpn, decode_counts, encode_alpn, encode_counts};
use crate::config::{ClusterConfig, ClusterRole};

const KEY_META_ROLE: &str = "meta:role";
const KEY_META_ADMIN_URL: &str = "meta:admin_url";
const KEY_META_CONFIG_VER: &str = "meta:config_ver";
const KEY_META_CERT_VER: &str = "meta:cert_ver";
const KEY_CACHE_PURGE_GEN: &str = "cache:purge_gen";
const PREFIX_RATE_LIMIT: &str = "rl:";
const PREFIX_LOGIN_FAILURE: &str = "lf:";
const PREFIX_ALPN: &str = "alpn:";

/// Maximum number of hot rate-limit keys exported per plugin epoch.
const MAX_EXPORT_KEYS_PER_PLUGIN: usize = 256;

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
    admin_url: Option<String>,
    gossip_addr: Option<SocketAddr>,
    config_version: AtomicU64,
    cert_version: AtomicU64,
    purge_gen: AtomicU64,
    local_meta_notify: Notify,
    primary_versions_tx: watch::Sender<(u64, u64)>,
    chitchat: RwLock<Option<Arc<Mutex<Chitchat>>>>,
    started: AtomicBool,
}

/// Cheaply cloneable handle for interacting with the cluster gossip layer.
#[derive(Clone)]
pub struct ClusterHandle {
    inner: Arc<ClusterHandleInner>,
}

impl ClusterHandle {
    fn new(config: &ClusterConfig) -> Self {
        let enabled = config.gossip_addr.is_some();
        let (primary_versions_tx, _) = watch::channel((0u64, 0u64));
        Self {
            inner: Arc::new(ClusterHandleInner {
                node_id: config.node_id.clone(),
                role: config.role,
                enabled,
                admin_url: config.peer_admin_url.clone().filter(|s| !s.is_empty()),
                gossip_addr: config.effective_advertise_addr(),
                config_version: AtomicU64::new(0),
                cert_version: AtomicU64::new(0),
                purge_gen: AtomicU64::new(0),
                local_meta_notify: Notify::new(),
                primary_versions_tx,
                chitchat: RwLock::new(None),
                started: AtomicBool::new(false),
            }),
        }
    }

    /// Creates a no-op handle for standalone mode so callers do not need `Option<ClusterHandle>`.
    pub fn standalone(node_id: impl Into<String>) -> Self {
        let (primary_versions_tx, _) = watch::channel((0u64, 0u64));
        Self {
            inner: Arc::new(ClusterHandleInner {
                node_id: node_id.into(),
                role: ClusterRole::Standalone,
                enabled: false,
                admin_url: None,
                gossip_addr: None,
                config_version: AtomicU64::new(0),
                cert_version: AtomicU64::new(0),
                purge_gen: AtomicU64::new(0),
                local_meta_notify: Notify::new(),
                primary_versions_tx,
                chitchat: RwLock::new(None),
                started: AtomicBool::new(false),
            }),
        }
    }

    pub fn node_id(&self) -> &str {
        &self.inner.node_id
    }

    pub fn role(&self) -> ClusterRole {
        self.inner.role
    }

    pub fn is_enabled(&self) -> bool {
        self.inner.enabled
    }

    pub fn is_started(&self) -> bool {
        self.inner.started.load(Ordering::Acquire)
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

    /// Subscribes to `(config_ver, cert_ver)` updates advertised by primary peers via gossip.
    pub fn subscribe_primary_versions(&self) -> watch::Receiver<(u64, u64)> {
        self.inner.primary_versions_tx.subscribe()
    }

    /// Returns all known cluster members including this node.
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
                live: true,
                config_version: self.inner.config_version.load(Ordering::Acquire),
                cert_version: self.inner.cert_version.load(Ordering::Acquire),
            }];
        };

        let cc = cc_arc.lock().await;
        let self_id = cc.self_chitchat_id().clone();
        let live_set: HashSet<&ChitchatId> = cc.live_nodes().collect();

        let mut peers = Vec::new();
        for (cid, ns) in cc.node_states() {
            let is_self = cid == &self_id;
            let live = is_self || live_set.contains(cid);
            let role = ns
                .get(KEY_META_ROLE)
                .and_then(|s| s.parse().ok())
                .unwrap_or(ClusterRole::Standalone);
            let admin_url = ns
                .get(KEY_META_ADMIN_URL)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            let config_version = ns
                .get(KEY_META_CONFIG_VER)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let cert_version = ns
                .get(KEY_META_CERT_VER)
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            peers.push(PeerInfo {
                node_id: cid.node_id.to_string(),
                role,
                gossip_addr: cid.gossip_advertise_addr.to_string(),
                admin_url,
                is_self,
                live,
                config_version,
                cert_version,
            });
        }

        // Ensure self is always listed even before the first liveness pass.
        if !peers.iter().any(|p| p.is_self) {
            peers.push(PeerInfo {
                node_id: self.inner.node_id.clone(),
                role: self.inner.role,
                gossip_addr: self_id.gossip_advertise_addr.to_string(),
                admin_url: self.inner.admin_url.clone(),
                is_self: true,
                live: true,
                config_version: self.inner.config_version.load(Ordering::Acquire),
                cert_version: self.inner.cert_version.load(Ordering::Acquire),
            });
        }

        peers.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        peers
    }

    /// Returns admin URLs of all live *other* peers that advertise a non-empty URL.
    pub async fn peer_admin_urls(&self) -> Vec<String> {
        self.peers()
            .await
            .into_iter()
            .filter(|p| !p.is_self && p.live)
            .filter_map(|p| p.admin_url.filter(|u| !u.is_empty()))
            .collect()
    }
}

/// Background service running Chitchat gossip and syncing local/peer bridge state.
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

    /// Starts Chitchat (when `gossip_addr` is configured) and runs the sync loop until shutdown.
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

        let advertise_addr = self.config.effective_advertise_addr().unwrap_or(listen_addr);
        let generation_id = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let chitchat_id = ChitchatId::new(self.config.node_id.clone(), generation_id, advertise_addr);
        let chitchat_cluster_id = self.config.chitchat_cluster_id();

        let mut initial_kv = vec![
            (KEY_META_ROLE.to_string(), self.config.role.to_string()),
            (
                KEY_META_CONFIG_VER.to_string(),
                self.handle
                    .inner
                    .config_version
                    .load(Ordering::Acquire)
                    .to_string(),
            ),
            (
                KEY_META_CERT_VER.to_string(),
                self.handle
                    .inner
                    .cert_version
                    .load(Ordering::Acquire)
                    .to_string(),
            ),
            (
                KEY_CACHE_PURGE_GEN.to_string(),
                self.handle
                    .inner
                    .purge_gen
                    .load(Ordering::Acquire)
                    .to_string(),
            ),
        ];
        if let Some(admin_url) = self.config.peer_admin_url.as_deref().filter(|s| !s.is_empty()) {
            initial_kv.push((KEY_META_ADMIN_URL.to_string(), admin_url.to_string()));
        }

        let cc_config = ChitchatConfig {
            chitchat_id,
            cluster_id: chitchat_cluster_id,
            extra_cluster_ids: HashSet::new(),
            gossip_interval: self.config.gossip_interval,
            listen_addr,
            seed_nodes: self.config.seeds.clone(),
            failure_detector_config: FailureDetectorConfig::default(),
            marked_for_deletion_grace_period: Duration::from_secs(60 * 15),
            catchup_callback: None,
            extra_liveness_predicate: None,
            protocol_version: ProtocolVersion::V0,
        };

        let cc_handle: ChitchatHandle = spawn_chitchat(cc_config, initial_kv, &UdpTransport).await?;
        let cc_arc = cc_handle.chitchat();
        *self.handle.inner.chitchat.write().await = Some(cc_arc.clone());
        self.handle.inner.started.store(true, Ordering::Release);

        info!(
            node_id = %self.config.node_id,
            role = %self.config.role,
            listen_addr = %listen_addr,
            advertise_addr = %advertise_addr,
            seeds = ?self.config.seeds,
            "cluster gossip started"
        );

        let mut sync_state = SyncState::new(&self.handle);
        let mut tick = tokio::time::interval(self.config.gossip_interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = tick.tick() => {
                    sync_once(&cc_arc, &self.handle, &self.bridges, &mut sync_state).await;
                }
                _ = self.handle.inner.local_meta_notify.notified() => {
                    publish_local_meta(&cc_arc, &self.handle, &mut sync_state).await;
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
        if let Err(err) = cc_handle.shutdown().await {
            warn!(error = %err, "error shutting down chitchat");
        }
        Ok(())
    }
}

#[async_trait]
impl BackgroundService for ClusterService {
    async fn start(&self, shutdown: ShutdownWatch) {
        if let Err(err) = self.run(shutdown).await {
            warn!(error = %err, "cluster service exited with error");
        }
    }
}

struct SyncState {
    last_config_ver: u64,
    last_cert_ver: u64,
    last_purge_gen: u64,
    last_alpn_version: Option<u64>,
    published_rl: HashMap<String, String>,
    published_lf: HashMap<String, String>,
    published_alpn: HashMap<String, String>,
    peer_generations: HashMap<String, u64>,
    peer_kv_versions: HashMap<(String, String), Version>,
    peer_purge_gens: HashMap<String, u64>,
    peer_alpn_versions: HashMap<String, BTreeMap<String, Version>>,
    live_peer_ids: HashSet<String>,
}

impl SyncState {
    fn new(handle: &ClusterHandle) -> Self {
        Self {
            last_config_ver: handle.inner.config_version.load(Ordering::Acquire),
            last_cert_ver: handle.inner.cert_version.load(Ordering::Acquire),
            last_purge_gen: handle.inner.purge_gen.load(Ordering::Acquire),
            last_alpn_version: None,
            published_rl: HashMap::new(),
            published_lf: HashMap::new(),
            published_alpn: HashMap::new(),
            peer_generations: HashMap::new(),
            peer_kv_versions: HashMap::new(),
            peer_purge_gens: HashMap::new(),
            peer_alpn_versions: HashMap::new(),
            live_peer_ids: HashSet::new(),
        }
    }

    fn forget_peer(&mut self, peer_id: &str) {
        self.peer_generations.remove(peer_id);
        self.peer_kv_versions.retain(|(p, _), _| p != peer_id);
        self.peer_purge_gens.remove(peer_id);
        self.peer_alpn_versions.remove(peer_id);
        self.live_peer_ids.remove(peer_id);
    }
}

async fn publish_local_meta(
    cc_arc: &Arc<Mutex<Chitchat>>,
    handle: &ClusterHandle,
    state: &mut SyncState,
) {
    let cfg_ver = handle.inner.config_version.load(Ordering::Acquire);
    let cert_ver = handle.inner.cert_version.load(Ordering::Acquire);
    let purge_gen = handle.inner.purge_gen.load(Ordering::Acquire);

    if cfg_ver == state.last_config_ver
        && cert_ver == state.last_cert_ver
        && purge_gen == state.last_purge_gen
    {
        return;
    }

    let mut cc = cc_arc.lock().await;
    let self_ns = cc.self_node_state();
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
}

enum PeerAction {
    PrunePeer(String),
    ApplyRateLimit {
        peer_id: String,
        plugin_id: i64,
        epoch: u64,
        payload: String,
    },
    ApplyLoginFailures {
        peer_id: String,
        epoch: u64,
        payload: String,
    },
    PurgeCache {
        peer_id: String,
        purge_gen: u64,
    },
    ReplaceAlpn {
        peer_id: String,
        entries: HashMap<String, String>,
    },
}

async fn sync_once(
    cc_arc: &Arc<Mutex<Chitchat>>,
    handle: &ClusterHandle,
    bridges: &ClusterBridges,
    state: &mut SyncState,
) {
    // 1. Export local state from bridges without holding the Chitchat lock.
    let cfg_ver = handle.inner.config_version.load(Ordering::Acquire);
    let cert_ver = handle.inner.cert_version.load(Ordering::Acquire);
    let purge_gen = handle.inner.purge_gen.load(Ordering::Acquire);

    let rl_exports = bridges.rate_limit.export_local(MAX_EXPORT_KEYS_PER_PLUGIN);
    let mut new_rl: HashMap<String, String> = HashMap::new();
    for item in rl_exports {
        if item.counts.is_empty() {
            continue;
        }
        let key = format!("{PREFIX_RATE_LIMIT}{}:{}", item.plugin_id, item.epoch);
        let payload = encode_counts(&item.counts, MAX_KV_PAYLOAD_BYTES);
        new_rl.insert(key, payload);
    }

    let (lf_epoch, lf_counts) = bridges.login_failures.export_local();
    let mut new_lf: HashMap<String, String> = HashMap::new();
    if !lf_counts.is_empty() {
        let key = format!("{PREFIX_LOGIN_FAILURE}{lf_epoch}");
        new_lf.insert(key, encode_counts(&lf_counts, MAX_KV_PAYLOAD_BYTES));
    }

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
    let mut best_primary_ver: Option<(u64, u64)> = None;

    {
        let mut cc = cc_arc.lock().await;

        // Publish local metadata & bridge exports.
        {
            let self_ns = cc.self_node_state();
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

            sync_kv_map(self_ns, &mut state.published_rl, new_rl);
            sync_kv_map(self_ns, &mut state.published_lf, new_lf);
            if let Some(alpn_map) = new_alpn {
                sync_kv_map(self_ns, &mut state.published_alpn, alpn_map);
                state.last_alpn_version = Some(alpn_ver);
            }
        }

        // Inspect live peer states.
        let self_id = cc.self_chitchat_id().clone();
        let live_peer_cids: Vec<ChitchatId> = cc
            .live_nodes()
            .filter(|cid| *cid != &self_id)
            .cloned()
            .collect();

        let mut current_live_ids = HashSet::with_capacity(live_peer_cids.len());
        for cid in &live_peer_cids {
            let peer_id = cid.node_id.to_string();
            current_live_ids.insert(peer_id.clone());

            // Detect peer restart via generation_id change.
            if let Some(&prev_gen) = state.peer_generations.get(&peer_id)
                && prev_gen != cid.generation_id
            {
                state.forget_peer(&peer_id);
                actions.push(PeerAction::PrunePeer(peer_id.clone()));
            }
            state
                .peer_generations
                .insert(peer_id.clone(), cid.generation_id);

            let Some(ns) = cc.node_state(cid) else {
                continue;
            };

            // Track primary advertised (config_ver, cert_ver).
            if ns.get(KEY_META_ROLE) == Some(ClusterRole::Primary.as_str()) {
                let p_cfg = ns
                    .get(KEY_META_CONFIG_VER)
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let p_cert = ns
                    .get(KEY_META_CERT_VER)
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                best_primary_ver = Some(match best_primary_ver {
                    Some((cur_cfg, cur_cert)) => (cur_cfg.max(p_cfg), cur_cert.max(p_cert)),
                    None => (p_cfg, p_cert),
                });
            }

            // Cache purge generation.
            if let Some(peer_purge) = ns
                .get(KEY_CACHE_PURGE_GEN)
                .and_then(|s| s.parse::<u64>().ok())
            {
                match state.peer_purge_gens.get(&peer_id).copied() {
                    Some(prev_gen) if peer_purge > prev_gen => {
                        state.peer_purge_gens.insert(peer_id.clone(), peer_purge);
                        actions.push(PeerAction::PurgeCache {
                            peer_id: peer_id.clone(),
                            purge_gen: peer_purge,
                        });
                    }
                    None => {
                        // Record initial generation as baseline on first discovery.
                        state.peer_purge_gens.insert(peer_id.clone(), peer_purge);
                    }
                    Some(_) => {}
                }
            }

            // Rate limit entries (`rl:<plugin_id>:<epoch>`).
            let mut active_keys: HashSet<String> = HashSet::new();
            for (k, vv) in ns.iter_prefix(PREFIX_RATE_LIMIT) {
                if vv.is_deleted() {
                    continue;
                }
                let Some((plugin_id, epoch)) = parse_rl_key(k) else {
                    continue;
                };
                active_keys.insert(k.to_string());
                let cache_key = (peer_id.clone(), k.to_string());
                if state.peer_kv_versions.get(&cache_key).copied() == Some(vv.version) {
                    continue;
                }
                state.peer_kv_versions.insert(cache_key, vv.version);
                actions.push(PeerAction::ApplyRateLimit {
                    peer_id: peer_id.clone(),
                    plugin_id,
                    epoch,
                    payload: vv.value.clone(),
                });
            }

            // Login failure entries (`lf:<epoch>`).
            for (k, vv) in ns.iter_prefix(PREFIX_LOGIN_FAILURE) {
                if vv.is_deleted() {
                    continue;
                }
                let Some(epoch) = parse_lf_key(k) else {
                    continue;
                };
                active_keys.insert(k.to_string());
                let cache_key = (peer_id.clone(), k.to_string());
                if state.peer_kv_versions.get(&cache_key).copied() == Some(vv.version) {
                    continue;
                }
                state.peer_kv_versions.insert(cache_key, vv.version);
                actions.push(PeerAction::ApplyLoginFailures {
                    peer_id: peer_id.clone(),
                    epoch,
                    payload: vv.value.clone(),
                });
            }

            // Drop cached version entries for keys that have been deleted/removed on this peer.
            // When an `lf:<epoch>` key vanishes (e.g. a successful login cleared the peer's
            // last failure in that epoch), push an empty snapshot so stale counts are cleared.
            let mut vanished_lf_epochs = Vec::new();
            state.peer_kv_versions.retain(|(p, k), _| {
                if p != &peer_id || active_keys.contains(k) {
                    return true;
                }
                if let Some(epoch) = parse_lf_key(k) {
                    vanished_lf_epochs.push(epoch);
                }
                false
            });
            for epoch in vanished_lf_epochs {
                actions.push(PeerAction::ApplyLoginFailures {
                    peer_id: peer_id.clone(),
                    epoch,
                    payload: "[]".to_string(),
                });
            }

            // ALPN entries (`alpn:<domain>`).
            let mut current_alpn_versions = BTreeMap::new();
            let mut current_alpn_values = HashMap::new();
            for (k, vv) in ns.iter_prefix(PREFIX_ALPN) {
                if vv.is_deleted() {
                    continue;
                }
                if let Some(domain) = k.strip_prefix(PREFIX_ALPN) {
                    current_alpn_versions.insert(domain.to_string(), vv.version);
                    current_alpn_values.insert(domain.to_string(), vv.value.clone());
                }
            }
            let prev_alpn_versions = state.peer_alpn_versions.get(&peer_id);
            let changed = match prev_alpn_versions {
                Some(prev) => prev != &current_alpn_versions,
                None => !current_alpn_versions.is_empty(),
            };
            if changed {
                state
                    .peer_alpn_versions
                    .insert(peer_id.clone(), current_alpn_versions);
                actions.push(PeerAction::ReplaceAlpn {
                    peer_id: peer_id.clone(),
                    entries: current_alpn_values,
                });
            }
        }

        // Detect departed/dead peers and schedule pruning.
        let departed: Vec<String> = state
            .live_peer_ids
            .difference(&current_live_ids)
            .cloned()
            .collect();
        for peer_id in departed {
            state.forget_peer(&peer_id);
            actions.push(PeerAction::PrunePeer(peer_id));
        }
        state.live_peer_ids = current_live_ids;
    }

    // 3. Notify primary version watch channel if a primary peer advertised newer versions.
    if let Some((p_cfg, p_cert)) = best_primary_ver {
        let cur = *handle.inner.primary_versions_tx.borrow();
        if p_cfg > cur.0 || p_cert > cur.1 {
            let next = (cur.0.max(p_cfg), cur.1.max(p_cert));
            let _ = handle.inner.primary_versions_tx.send(next);
        }
    }

    // 4. Execute bridge callbacks outside the Chitchat lock.
    for action in actions {
        match action {
            PeerAction::PrunePeer(peer_id) => {
                debug!(peer_id = %peer_id, "pruning departed peer state");
                bridges.rate_limit.prune_peer(&peer_id);
                bridges.login_failures.prune_peer(&peer_id);
                bridges.alpn.remove_peer(&peer_id);
            }
            PeerAction::ApplyRateLimit {
                peer_id,
                plugin_id,
                epoch,
                payload,
            } => match decode_counts(&payload) {
                Ok(counts) => {
                    bridges
                        .rate_limit
                        .apply_peer(&peer_id, plugin_id, epoch, &counts);
                }
                Err(err) => {
                    warn!(peer_id = %peer_id, plugin_id, epoch, error = %err, "invalid peer rl payload");
                }
            },
            PeerAction::ApplyLoginFailures {
                peer_id,
                epoch,
                payload,
            } => match decode_counts(&payload) {
                Ok(counts) => {
                    bridges.login_failures.apply_peer(&peer_id, epoch, &counts);
                }
                Err(err) => {
                    warn!(peer_id = %peer_id, epoch, error = %err, "invalid peer lf payload");
                }
            },
            PeerAction::PurgeCache { peer_id, purge_gen } => {
                let purged = bridges.cache_purge.purge_local();
                info!(peer_id = %peer_id, purge_gen, purged, "applied peer cache purge broadcast");
            }
            PeerAction::ReplaceAlpn { peer_id, entries } => {
                let mut decoded = HashMap::with_capacity(entries.len());
                for (domain, payload) in entries {
                    match decode_alpn(&payload) {
                        Ok(p) => {
                            decoded.insert(domain, (p.cert_pem, p.key_pem));
                        }
                        Err(err) => {
                            warn!(peer_id = %peer_id, domain = %domain, error = %err, "invalid peer alpn payload");
                        }
                    }
                }
                bridges.alpn.replace_peer(&peer_id, decoded);
            }
        }
    }
}

/// Applies diff between previously published local keys and the new desired map,
/// updating only changed values and deleting vanished keys.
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

fn parse_rl_key(key: &str) -> Option<(i64, u64)> {
    let rest = key.strip_prefix(PREFIX_RATE_LIMIT)?;
    let (plugin_s, epoch_s) = rest.split_once(':')?;
    Some((plugin_s.parse().ok()?, epoch_s.parse().ok()?))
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
        assert_eq!(parse_rl_key("rl:42:100"), Some((42, 100)));
        assert_eq!(parse_rl_key("rl:-1:0"), Some((-1, 0)));
        assert_eq!(parse_rl_key("rl:bad:100"), None);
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
    }
}
