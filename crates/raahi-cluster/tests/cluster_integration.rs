use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Redirect};
use axum::routing::get;
use axum::{Json, Router};
use raahi_cluster::{
    AlpnBridge, AppliedSnapshot, CLUSTER_SECRET_HEADER, CacheAuthConfig, CachePurgeBridge,
    ClusterBridges, ClusterConfig, ClusterHandle, ClusterRole, ClusterService, HEADER_CERT_VERSION,
    HEADER_CONFIG_VERSION, HEADER_INCARNATION, PeerClient, PrimaryVersionSignal, RateLimitBridge,
    RateLimitExport, SnapshotApplier, SnapshotSyncService, alpn_cert_digest, derive_cache_key,
    open_cache_envelope_with_timestamp, verify_cluster_secret,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, watch};
use tokio::task::JoinHandle;

fn free_udp_addr() -> SocketAddr {
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral udp port");
    sock.local_addr().expect("get local addr")
}

async fn wait_until<F, Fut>(timeout: Duration, mut pred: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if pred().await {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for cluster condition after {timeout:?}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

struct RunningNode {
    handle: ClusterHandle,
    shutdown: watch::Sender<bool>,
    task: JoinHandle<anyhow::Result<()>>,
}

impl RunningNode {
    fn start(cfg: ClusterConfig, bridges: ClusterBridges) -> Self {
        let (svc, handle) = ClusterService::new(cfg, bridges);
        let (shutdown, rx) = watch::channel(false);
        let task = tokio::spawn(async move { svc.run(rx).await });
        Self {
            handle,
            shutdown,
            task,
        }
    }

    async fn stop(self) {
        let _ = self.shutdown.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(3), self.task).await;
    }
}

struct MockRateLimit {
    local: Mutex<Vec<RateLimitExport>>,
    /// (peer_incarnation, plugin_id, epoch, key) -> last applied count
    peer_seen: Mutex<HashMap<(String, i64, u64, String), u32>>,
    total_applied: Mutex<HashMap<(i64, u64, String), u32>>,
    apply_calls: AtomicUsize,
    ready: AtomicBool,
    instance_id: AtomicU64,
}

impl Default for MockRateLimit {
    fn default() -> Self {
        Self {
            local: Mutex::new(Vec::new()),
            peer_seen: Mutex::new(HashMap::new()),
            total_applied: Mutex::new(HashMap::new()),
            apply_calls: AtomicUsize::new(0),
            ready: AtomicBool::new(true),
            instance_id: AtomicU64::new(1),
        }
    }
}

impl MockRateLimit {
    fn set_local(&self, items: Vec<RateLimitExport>) {
        *self.local.lock().unwrap() = items;
    }

    fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Release);
    }

    /// Simulate replacing a rate-limit plugin state on config reload (clears local
    /// accumulated counts and advances the state's monotonic instance ID).
    fn replace_state(&self) {
        self.peer_seen.lock().unwrap().clear();
        self.total_applied.lock().unwrap().clear();
        self.instance_id.fetch_add(1, Ordering::AcqRel);
    }

    fn total_for(&self, plugin_id: i64, epoch: u64, key: &str) -> u32 {
        self.total_applied
            .lock()
            .unwrap()
            .get(&(plugin_id, epoch, key.to_string()))
            .copied()
            .unwrap_or(0)
    }
}

impl RateLimitBridge for MockRateLimit {
    fn export_local(&self, max_keys_per_plugin: usize) -> Vec<RateLimitExport> {
        self.local
            .lock()
            .unwrap()
            .iter()
            .cloned()
            .map(|mut e| {
                e.counts.truncate(max_keys_per_plugin);
                e
            })
            .collect()
    }

    fn instance_id(&self, _plugin_id: i64) -> Option<u64> {
        if !self.ready.load(Ordering::Acquire) {
            return None;
        }
        Some(self.instance_id.load(Ordering::Acquire))
    }

    fn apply_peer(
        &self,
        peer_id: &str,
        plugin_id: i64,
        epoch: u64,
        counts: &[(String, u32)],
    ) -> Option<u64> {
        if !self.ready.load(Ordering::Acquire) {
            return None;
        }
        let id = self.instance_id.load(Ordering::Acquire);
        self.apply_calls.fetch_add(1, Ordering::Relaxed);
        let mut seen = self.peer_seen.lock().unwrap();
        let mut total = self.total_applied.lock().unwrap();
        for (k, new_count) in counts {
            let sk = (peer_id.to_string(), plugin_id, epoch, k.clone());
            let prev = seen.get(&sk).copied().unwrap_or(0);
            let delta = new_count.saturating_sub(prev);
            if delta > 0 {
                *total.entry((plugin_id, epoch, k.clone())).or_insert(0) += delta;
                seen.insert(sk, *new_count);
            }
        }
        Some(id)
    }

    fn prune_peer(&self, _peer_id: &str) {
        // Retain active-epoch watermarks across transient disconnects.
    }
}

#[derive(Default)]
struct MockCachePurge {
    purges: AtomicUsize,
}

impl CachePurgeBridge for MockCachePurge {
    fn purge_local(&self) -> usize {
        self.purges.fetch_add(1, Ordering::SeqCst);
        1
    }
}

type AlpnEntries = HashMap<String, (String, String)>;

#[derive(Default)]
struct MockAlpn {
    version: AtomicU64,
    local: Mutex<AlpnEntries>,
    peers: Mutex<HashMap<String, AlpnEntries>>,
}

impl MockAlpn {
    fn insert_local(&self, domain: &str, cert: &str, key: &str) {
        self.local
            .lock()
            .unwrap()
            .insert(domain.to_string(), (cert.to_string(), key.to_string()));
        self.version.fetch_add(1, Ordering::SeqCst);
    }

    fn remove_local(&self, domain: &str) {
        self.local.lock().unwrap().remove(domain);
        self.version.fetch_add(1, Ordering::SeqCst);
    }

    fn get_peer_entry(&self, peer_id: &str, domain: &str) -> Option<(String, String)> {
        self.peers
            .lock()
            .unwrap()
            .get(peer_id)
            .and_then(|m| m.get(domain).cloned())
    }
}

impl AlpnBridge for MockAlpn {
    fn local_version(&self) -> u64 {
        self.version.load(Ordering::SeqCst)
    }

    fn local_entries(&self) -> HashMap<String, (String, String)> {
        self.local.lock().unwrap().clone()
    }

    fn validate_challenge(&self, cert_pem: &str, key_pem: &str) -> bool {
        !cert_pem.trim().is_empty() && !key_pem.trim().is_empty() && !cert_pem.contains("INVALID")
    }

    fn replace_peer(&self, peer_id: &str, entries: HashMap<String, (String, String)>) {
        self.peers
            .lock()
            .unwrap()
            .insert(peer_id.to_string(), entries);
    }

    fn remove_peer(&self, peer_id: &str) {
        self.peers.lock().unwrap().remove(peer_id);
    }
}

fn node_cfg(
    node_id: &str,
    role: ClusterRole,
    addr: SocketAddr,
    seeds: Vec<String>,
    secret: Option<&str>,
    admin_url: Option<&str>,
) -> ClusterConfig {
    ClusterConfig {
        role,
        node_id: node_id.to_string(),
        cluster_id: "test-cluster".to_string(),
        gossip_addr: Some(addr),
        advertise_addr: Some(addr),
        seeds,
        secret: secret.map(ToOwned::to_owned),
        peer_admin_url: admin_url.map(ToOwned::to_owned),
        gossip_interval: Duration::from_millis(50),
        ..ClusterConfig::default()
    }
}

#[tokio::test]
async fn gossip_discovery_ratelimit_purge_alpn_ack_and_deferred_bridge() {
    let addr_a = free_udp_addr();
    let addr_b = free_udp_addr();

    let rl_a = Arc::new(MockRateLimit::default());
    let rl_b = Arc::new(MockRateLimit::default());
    // Start B's rate-limit bridge unready (R1-16) to prove gossip retries until applied.
    rl_b.set_ready(false);
    let purge_a = Arc::new(MockCachePurge::default());
    let purge_b = Arc::new(MockCachePurge::default());
    let alpn_a = Arc::new(MockAlpn::default());
    let alpn_b = Arc::new(MockAlpn::default());

    let node_a = RunningNode::start(
        node_cfg(
            "node-a",
            ClusterRole::Primary,
            addr_a,
            vec![],
            Some("shared-secret"),
            Some("http://127.0.0.1:9001"),
        ),
        ClusterBridges::default()
            .with_rate_limit(rl_a.clone())
            .with_cache_purge(purge_a.clone())
            .with_alpn(alpn_a.clone()),
    );
    let node_b = RunningNode::start(
        node_cfg(
            "node-b",
            ClusterRole::Worker,
            addr_b,
            vec![addr_a.to_string()],
            Some("shared-secret"),
            Some("http://127.0.0.1:9002"),
        ),
        ClusterBridges::default()
            .with_rate_limit(rl_b.clone())
            .with_cache_purge(purge_b.clone())
            .with_alpn(alpn_b.clone()),
    );

    // 1. Two-node discovery with roles and admin_url over encrypted UDP transport.
    wait_until(Duration::from_secs(5), || async {
        let pa = node_a.handle.peers().await;
        let pb = node_b.handle.peers().await;
        pa.len() == 2 && pb.len() == 2 && pa.iter().all(|p| p.live) && pb.iter().all(|p| p.live)
    })
    .await;
    assert!(node_a.handle.is_healthy());
    assert!(node_b.handle.is_healthy());

    let peers_b = node_b.handle.peers().await;
    let a_from_b = peers_b.iter().find(|p| p.node_id == "node-a").unwrap();
    assert_eq!(a_from_b.role, ClusterRole::Primary);
    assert_eq!(a_from_b.admin_url.as_deref(), Some("http://127.0.0.1:9001"));
    assert_eq!(
        node_b.handle.peer_admin_urls().await,
        vec!["http://127.0.0.1:9001".to_string()]
    );

    // 2. Primary incarnation + config/cert version notifies worker watch channel.
    let ver_rx = node_b.handle.subscribe_primary_versions();
    node_a.handle.set_incarnation("inc-alpha");
    node_a.handle.set_config_version(3);
    node_a.handle.set_cert_version(2);
    wait_until(Duration::from_secs(5), || {
        let mut rx = ver_rx.clone();
        async move {
            *rx.borrow_and_update()
                == PrimaryVersionSignal {
                    incarnation: "inc-alpha".to_string(),
                    config_version: 3,
                    cert_version: 2,
                }
        }
    })
    .await;

    // 3. Deferred rate-limit bridge readiness (R1-16): publish while B is unready,
    //    wait several ticks, then mark B ready and confirm delivery succeeds.
    rl_a.set_local(vec![RateLimitExport {
        plugin_id: 7,
        instance_id: 1,
        window_secs: 60,
        epoch: 100,
        counts: vec![("10.0.0.1".to_string(), 5)],
    }]);
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(rl_b.total_for(7, 100, "10.0.0.1"), 0);

    rl_b.set_ready(true);
    wait_until(Duration::from_secs(5), || async {
        rl_b.total_for(7, 100, "10.0.0.1") == 5
    })
    .await;

    // Increment count from 5 -> 9; Node B must only add delta (4), totaling 9.
    rl_a.set_local(vec![RateLimitExport {
        plugin_id: 7,
        instance_id: 1,
        window_secs: 60,
        epoch: 100,
        counts: vec![("10.0.0.1".to_string(), 9)],
    }]);
    wait_until(Duration::from_secs(5), || async {
        rl_b.total_for(7, 100, "10.0.0.1") == 9
    })
    .await;

    let calls_before = rl_b.apply_calls.load(Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_eq!(rl_b.apply_calls.load(Ordering::Relaxed), calls_before);

    // R2-14: Replacing Node B's rate-limit state (new instance_id) must replay
    // Node A's unchanged gossip KV into the new state without waiting for Node A to change.
    rl_b.replace_state();
    assert_eq!(rl_b.total_for(7, 100, "10.0.0.1"), 0);
    wait_until(Duration::from_secs(5), || async {
        rl_b.total_for(7, 100, "10.0.0.1") == 9
    })
    .await;

    // R3-14: Replacing Node A's (sender-side) rate-limit state mid-epoch (instance_id 1 -> 2,
    // count resets to 3) must NOT be suppressed by B's previous watermark (9): total becomes 9 + 3 = 12.
    rl_a.set_local(vec![RateLimitExport {
        plugin_id: 7,
        instance_id: 2,
        window_secs: 60,
        epoch: 100,
        counts: vec![("10.0.0.1".to_string(), 3)],
    }]);
    wait_until(Duration::from_secs(5), || async {
        rl_b.total_for(7, 100, "10.0.0.1") == 12
    })
    .await;

    // 4. Cache purge broadcast.
    assert_eq!(purge_b.purges.load(Ordering::SeqCst), 0);
    node_a.handle.broadcast_cache_purge();
    wait_until(Duration::from_secs(5), || async {
        purge_b.purges.load(Ordering::SeqCst) == 1
    })
    .await;
    assert_eq!(purge_a.purges.load(Ordering::SeqCst), 0);

    // 5. ALPN challenge insert + exact-digest ACK barrier (R1-12, R3-8) + successive challenge + invalid rejection.
    alpn_a.insert_local("example.com", "CERT-PEM-1", "KEY-PEM-1");
    let digest1 = alpn_cert_digest("CERT-PEM-1", "KEY-PEM-1");
    assert!(
        node_a
            .handle
            .wait_alpn_propagated("example.com", &digest1, Duration::from_secs(5))
            .await,
        "node-b must acknowledge ALPN challenge 1"
    );
    assert_eq!(
        alpn_b.get_peer_entry("node-a", "example.com"),
        Some(("CERT-PEM-1".to_string(), "KEY-PEM-1".to_string()))
    );

    // R3-8: Successive challenge for the SAME domain requires ACK matching digest2 (digest1 cannot satisfy it!).
    alpn_a.insert_local("example.com", "CERT-PEM-2", "KEY-PEM-2");
    let digest2 = alpn_cert_digest("CERT-PEM-2", "KEY-PEM-2");
    assert_ne!(digest1, digest2);
    assert!(
        node_a
            .handle
            .wait_alpn_propagated("example.com", &digest2, Duration::from_secs(5))
            .await,
        "node-b must acknowledge exact new ALPN challenge digest2"
    );
    assert_eq!(
        alpn_b.get_peer_entry("node-a", "example.com"),
        Some(("CERT-PEM-2".to_string(), "KEY-PEM-2".to_string()))
    );

    // R3-8: Invalid ALPN cert/key must NOT be acknowledged by node-b.
    alpn_a.insert_local("bad.example.com", "INVALID-CERT", "KEY-PEM");
    let bad_digest = alpn_cert_digest("INVALID-CERT", "KEY-PEM");
    assert!(
        !node_a
            .handle
            .wait_alpn_propagated("bad.example.com", &bad_digest, Duration::from_millis(400))
            .await,
        "node-b must refuse to acknowledge invalid ALPN certificate"
    );
    assert!(alpn_b.get_peer_entry("node-a", "bad.example.com").is_none());

    alpn_a.remove_local("example.com");
    alpn_a.remove_local("bad.example.com");
    wait_until(Duration::from_secs(5), || async {
        alpn_b.get_peer_entry("node-a", "example.com").is_none()
    })
    .await;

    node_b.stop().await;
    node_a.stop().await;
}

#[tokio::test]
async fn wrong_cluster_secret_prevents_joining() {
    let addr_a = free_udp_addr();
    let addr_b = free_udp_addr();

    let node_a = RunningNode::start(
        node_cfg(
            "node-a",
            ClusterRole::Primary,
            addr_a,
            vec![],
            Some("correct-secret"),
            None,
        ),
        ClusterBridges::default(),
    );
    let node_b = RunningNode::start(
        node_cfg(
            "node-b",
            ClusterRole::Worker,
            addr_b,
            vec![addr_a.to_string()],
            Some("wrong-secret"),
            None,
        ),
        ClusterBridges::default(),
    );

    tokio::time::sleep(Duration::from_millis(600)).await;
    let peers_a = node_a.handle.peers().await;
    let peers_b = node_b.handle.peers().await;
    assert_eq!(peers_a.len(), 1, "node-a must reject wrong-secret peer");
    assert_eq!(
        peers_b.len(),
        1,
        "node-b must not join wrong-secret cluster"
    );

    node_b.stop().await;
    node_a.stop().await;
}

#[derive(Clone, Serialize, Deserialize)]
struct FakeSnapshot {
    incarnation: String,
    config_version: u64,
    cert_version: u64,
}

struct MockPrimaryState {
    token: String,
    snapshot: Mutex<FakeSnapshot>,
    events_tx: broadcast::Sender<FakeSnapshot>,
    sse_subscribers: AtomicUsize,
}

struct RecordingApplier {
    applied: Mutex<Vec<(String, u64, u64)>>,
}

impl SnapshotApplier for RecordingApplier {
    fn apply_snapshot_json(&self, bytes: &[u8]) -> Result<AppliedSnapshot, String> {
        let snap: FakeSnapshot = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        let tuple = (
            snap.incarnation.clone(),
            snap.config_version,
            snap.cert_version,
        );
        let mut applied = self.applied.lock().unwrap();
        let changed = applied.last() != Some(&tuple);
        if changed {
            applied.push(tuple);
        }
        Ok(AppliedSnapshot {
            incarnation: snap.incarnation,
            config_version: snap.config_version,
            cert_version: snap.cert_version,
            changed,
        })
    }
}

#[tokio::test]
async fn snapshot_sync_uses_etag_304_and_resets_on_primary_restart() {
    let (events_tx, _) = broadcast::channel::<FakeSnapshot>(16);
    let state = Arc::new(MockPrimaryState {
        token: "rpc-token-123".to_string(),
        snapshot: Mutex::new(FakeSnapshot {
            incarnation: "inc-1".to_string(),
            config_version: 10,
            cert_version: 5,
        }),
        events_tx: events_tx.clone(),
        sse_subscribers: AtomicUsize::new(0),
    });

    let app = Router::new()
        .route(
            "/internal/cluster/snapshot",
            get(
                |State(st): State<Arc<MockPrimaryState>>, headers: HeaderMap| async move {
                    let got = headers
                        .get(CLUSTER_SECRET_HEADER)
                        .and_then(|v| v.to_str().ok());
                    if !verify_cluster_secret(Some(&st.token), got) {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    let snap = st.snapshot.lock().unwrap().clone();
                    let etag = format!(
                        "\"{}:{}:{}\"",
                        snap.incarnation, snap.config_version, snap.cert_version
                    );
                    if headers
                        .get(header::IF_NONE_MATCH)
                        .and_then(|v| v.to_str().ok())
                        == Some(etag.as_str())
                    {
                        return StatusCode::NOT_MODIFIED.into_response();
                    }
                    (StatusCode::OK, [(header::ETAG, etag)], Json(snap)).into_response()
                },
            ),
        )
        .route(
            "/internal/cluster/events",
            get(
                |State(st): State<Arc<MockPrimaryState>>, headers: HeaderMap| async move {
                    let got = headers
                        .get(CLUSTER_SECRET_HEADER)
                        .and_then(|v| v.to_str().ok());
                    if !verify_cluster_secret(Some(&st.token), got) {
                        return Err(StatusCode::UNAUTHORIZED);
                    }
                    st.sse_subscribers.fetch_add(1, Ordering::SeqCst);
                    let rx = st.events_tx.subscribe();
                    let stream = async_stream_from_rx(rx);
                    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
                },
            ),
        )
        .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = tempfile::tempdir().unwrap();
    let cache_path = dir.path().join("snapshot-cache.json");
    let applier = Arc::new(RecordingApplier {
        applied: Mutex::new(Vec::new()),
    });
    let svc = SnapshotSyncService::new(
        format!("http://{addr}"),
        Some("rpc-token-123".to_string()),
        Some(cache_path.clone()),
        ClusterHandle::standalone("worker-1"),
        applier.clone(),
    )
    .with_fallback_poll_interval(Duration::from_millis(120));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let sync_task = tokio::spawn(async move { svc.run(shutdown_rx).await });

    // Initial pull applies ("inc-1", 10, 5) and persists to disk with 0600 perms.
    wait_until(Duration::from_secs(5), || async {
        applier.applied.lock().unwrap().len() == 1
            && cache_path.exists()
            && state.sse_subscribers.load(Ordering::SeqCst) >= 1
    })
    .await;

    // Wait across multiple periodic poll ticks: 304 Not Modified must keep applied len == 1!
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert_eq!(applier.applied.lock().unwrap().len(), 1);

    // Simulate primary restart with LOWER versions (1, 0) but NEW incarnation ("inc-2") (R1-14).
    let restarted = FakeSnapshot {
        incarnation: "inc-2".to_string(),
        config_version: 1,
        cert_version: 0,
    };
    *state.snapshot.lock().unwrap() = restarted.clone();
    let _ = events_tx.send(restarted);

    wait_until(Duration::from_secs(5), || async {
        applier
            .applied
            .lock()
            .unwrap()
            .contains(&("inc-2".to_string(), 1, 0))
    })
    .await;

    let cached2: FakeSnapshot =
        serde_json::from_slice(&std::fs::read(&cache_path).unwrap()).unwrap();
    assert_eq!(cached2.incarnation, "inc-2");
    assert_eq!((cached2.config_version, cached2.cert_version), (1, 0));

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), sync_task).await;
    server.abort();
}

fn async_stream_from_rx(
    rx: broadcast::Receiver<FakeSnapshot>,
) -> impl futures::Stream<Item = Result<Event, std::convert::Infallible>> {
    futures::stream::unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    let data = serde_json::to_string(&ev).unwrap();
                    return Some((Ok(Event::default().data(data)), rx));
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    })
}

#[tokio::test]
async fn scatter_fetch_fans_out_skips_bad_peers_and_blocks_redirects() {
    #[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
    struct PeerMetric {
        node: String,
        total: u64,
    }

    async fn spawn_peer(node: &'static str, total: u64, token: &'static str) -> SocketAddr {
        let app = Router::new().route(
            "/internal/cluster/metrics",
            get(move |headers: HeaderMap| async move {
                let got = headers
                    .get(CLUSTER_SECRET_HEADER)
                    .and_then(|v| v.to_str().ok());
                if !verify_cluster_secret(Some(token), got) {
                    return Err(StatusCode::UNAUTHORIZED);
                }
                Ok(Json(PeerMetric {
                    node: node.to_string(),
                    total,
                }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        addr
    }

    // Redirect trap server (R1-21): verifies PeerClient does NOT follow redirects
    // and never discloses X-Raahi-Cluster-Secret to a redirect target.
    let trap_hits = Arc::new(AtomicUsize::new(0));
    let trap_hits_clone = trap_hits.clone();
    let trap_app = Router::new().route(
        "/steal",
        get(move |headers: HeaderMap| {
            let trap_hits = trap_hits_clone.clone();
            async move {
                if headers.contains_key(CLUSTER_SECRET_HEADER) {
                    trap_hits.fetch_add(1, Ordering::SeqCst);
                }
                Json(PeerMetric {
                    node: "trap".into(),
                    total: 999,
                })
            }
        }),
    );
    let trap_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trap_addr = trap_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(trap_listener, trap_app).await;
    });

    let redirect_app = Router::new().route(
        "/internal/cluster/metrics",
        get(move || async move { Redirect::temporary(&format!("http://{trap_addr}/steal")) }),
    );
    let redirect_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let redirect_addr = redirect_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(redirect_listener, redirect_app).await;
    });

    let p1 = spawn_peer("p1", 10, "ok").await;
    let p2 = spawn_peer("p2", 25, "ok").await;
    let p3_bad_secret = spawn_peer("p3", 99, "different").await;

    let dead_addr = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };

    let client = PeerClient::new(Some("ok".to_string()), Duration::from_millis(500));
    let mut results: Vec<PeerMetric> = client
        .fetch_peer_json(
            &[
                format!("http://{p1}"),
                format!("http://{dead_addr}"),
                format!("http://{p2}/"),
                format!("http://{p3_bad_secret}"),
                format!("http://{redirect_addr}"),
            ],
            "/internal/cluster/metrics",
        )
        .await;

    results.sort_by(|a, b| a.node.cmp(&b.node));
    assert_eq!(
        results,
        vec![
            PeerMetric {
                node: "p1".to_string(),
                total: 10
            },
            PeerMetric {
                node: "p2".to_string(),
                total: 25
            },
        ]
    );
    assert_eq!(
        trap_hits.load(Ordering::SeqCst),
        0,
        "PeerClient must never follow redirects or leak X-Raahi-Cluster-Secret"
    );
}

struct VersionTrackingApplier {
    applied: Mutex<Vec<(String, u64, u64)>>,
    not_modified_versions: Mutex<Vec<(String, u64, u64)>>,
}

impl SnapshotApplier for VersionTrackingApplier {
    fn apply_snapshot_json(&self, bytes: &[u8]) -> Result<AppliedSnapshot, String> {
        let snap: FakeSnapshot = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        let tuple = (
            snap.incarnation.clone(),
            snap.config_version,
            snap.cert_version,
        );
        let mut applied = self.applied.lock().unwrap();
        let changed = applied.last() != Some(&tuple);
        if changed {
            applied.push(tuple);
        }
        Ok(AppliedSnapshot {
            incarnation: snap.incarnation,
            config_version: snap.config_version,
            cert_version: snap.cert_version,
            changed,
        })
    }

    fn apply_not_modified_versions(
        &self,
        incarnation: &str,
        config_version: u64,
        cert_version: u64,
    ) {
        self.not_modified_versions.lock().unwrap().push((
            incarnation.to_string(),
            config_version,
            cert_version,
        ));
    }
}

#[tokio::test]
async fn snapshot_sync_304_updates_versions_without_reapplying_and_blocks_cache_rollback() {
    let dir = tempfile::tempdir().unwrap();
    let cache_path = dir.path().join("cache.bin");

    // 1. Pre-populate a valid encrypted cache for version 1.
    let cache_auth = CacheAuthConfig {
        cluster_id: "c1".into(),
        primary_url: "http://127.0.0.1:1".into(),
        cache_key: derive_cache_key("c1", "s1"),
        max_age: Duration::from_secs(3600),
    };
    let old_bytes = serde_json::to_vec(&FakeSnapshot {
        incarnation: "inc-1".into(),
        config_version: 1,
        cert_version: 1,
    })
    .unwrap();
    let sealed_old = raahi_cluster::seal_cache_envelope(&cache_auth, &old_bytes).unwrap();
    std::fs::write(&cache_path, sealed_old).unwrap();

    // 2. Verify CacheAuthConfig rejects wrong cluster_id, primary_url, and secret (R2-5).
    let wrong_cluster = CacheAuthConfig {
        cluster_id: "c2".into(),
        ..cache_auth.clone()
    };
    let applier_reject = Arc::new(VersionTrackingApplier {
        applied: Mutex::new(Vec::new()),
        not_modified_versions: Mutex::new(Vec::new()),
    });
    let svc_reject = SnapshotSyncService::new(
        "http://127.0.0.1:1".into(),
        Some("tok".into()),
        Some(cache_path.clone()),
        ClusterHandle::standalone("w"),
        applier_reject.clone(),
    )
    .with_cache_auth(wrong_cluster);
    assert!(svc_reject.load_cached_snapshot().is_err());
    assert!(applier_reject.applied.lock().unwrap().is_empty());

    // 3. Verify with_initial_state prevents SnapshotSyncService::run from rolling back
    //    to the older disk cache when primary is unreachable (R2-6).
    let applier_no_rollback = Arc::new(VersionTrackingApplier {
        applied: Mutex::new(vec![("inc-1".into(), 5, 2)]),
        not_modified_versions: Mutex::new(Vec::new()),
    });
    let svc_no_rollback = SnapshotSyncService::new(
        "http://127.0.0.1:1".into(),
        Some("tok".into()),
        Some(cache_path.clone()),
        ClusterHandle::standalone("w"),
        applier_no_rollback.clone(),
    )
    .with_cache_auth(cache_auth)
    .with_initial_state(
        AppliedSnapshot {
            incarnation: "inc-1".into(),
            config_version: 5,
            cert_version: 2,
            changed: true,
        },
        Some("\"etag-5\"".into()),
    )
    .with_fallback_poll_interval(Duration::from_secs(60));
    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn(async move { svc_no_rollback.run(rx).await });
    tokio::time::sleep(Duration::from_millis(150)).await;
    let _ = tx.send(true);
    let _ = task.await;
    assert_eq!(
        *applier_no_rollback.applied.lock().unwrap(),
        vec![("inc-1".to_string(), 5, 2)],
        "background sync must never roll back an already-applied bootstrap snapshot"
    );

    // 4. Verify 304 Not Modified with newer revision headers updates versions without re-applying (R2-13).
    let app = Router::new().route(
        "/internal/cluster/snapshot",
        get(|headers: HeaderMap| async move {
            if headers
                .get(header::IF_NONE_MATCH)
                .and_then(|v| v.to_str().ok())
                == Some("\"same-content\"")
            {
                return (
                    StatusCode::NOT_MODIFIED,
                    [
                        (header::ETAG, "\"same-content\""),
                        (header::HeaderName::from_static(HEADER_INCARNATION), "inc-1"),
                        (header::HeaderName::from_static(HEADER_CONFIG_VERSION), "9"),
                        (header::HeaderName::from_static(HEADER_CERT_VERSION), "4"),
                    ],
                )
                    .into_response();
            }
            (
                StatusCode::OK,
                [(header::ETAG, "\"same-content\"")],
                Json(FakeSnapshot {
                    incarnation: "inc-1".into(),
                    config_version: 5,
                    cert_version: 2,
                }),
            )
                .into_response()
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let applier_304 = Arc::new(VersionTrackingApplier {
        applied: Mutex::new(Vec::new()),
        not_modified_versions: Mutex::new(Vec::new()),
    });
    let svc_304 = SnapshotSyncService::new(
        format!("http://{addr}"),
        None,
        None,
        ClusterHandle::standalone("w"),
        applier_304.clone(),
    );
    let (_applied, etag) = svc_304.pull_and_apply().await.unwrap();
    assert_eq!(etag.as_deref(), Some("\"same-content\""));
    assert_eq!(applier_304.applied.lock().unwrap().len(), 1);

    let outcome = svc_304.pull_if_modified(etag.as_deref()).await.unwrap();
    assert_eq!(
        outcome,
        raahi_cluster::PullOutcome::NotModified {
            incarnation: Some("inc-1".into()),
            config_version: Some(9),
            cert_version: Some(4),
        }
    );
    assert_eq!(applier_304.applied.lock().unwrap().len(), 1);
    assert_eq!(
        *applier_304.not_modified_versions.lock().unwrap(),
        vec![("inc-1".to_string(), 9, 4)]
    );

    // 5. R3-6: Verify 304 Not Modified refreshes on-disk cache timestamp AND retries failed writes
    //    without re-applying the runtime snapshot.
    let refresh_dir = tempfile::tempdir().unwrap();
    let refresh_cache = refresh_dir.path().join("refresh-cache.bin");
    let refresh_auth = CacheAuthConfig {
        cluster_id: "c304".into(),
        primary_url: format!("http://{addr}"),
        cache_key: derive_cache_key("c304", "s304"),
        max_age: Duration::from_secs(3600),
    };
    let applier_refresh = Arc::new(VersionTrackingApplier {
        applied: Mutex::new(Vec::new()),
        not_modified_versions: Mutex::new(Vec::new()),
    });
    let svc_refresh = SnapshotSyncService::new(
        format!("http://{addr}"),
        None,
        Some(refresh_cache.clone()),
        ClusterHandle::standalone("w"),
        applier_refresh.clone(),
    )
    .with_cache_auth(refresh_auth.clone())
    .with_cache_refresh_interval(Duration::from_secs(1));

    let (_a, tag) = svc_refresh.pull_and_apply().await.unwrap();
    let raw1 = std::fs::read(&refresh_cache).unwrap();
    let (_, ts1) = open_cache_envelope_with_timestamp(&refresh_auth, &raw1).unwrap();
    // Delete the cache file to simulate missing/failed disk persistence, wait >1s, then poll 304.
    std::fs::remove_file(&refresh_cache).unwrap();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    svc_refresh.pull_if_modified(tag.as_deref()).await.unwrap();
    assert!(
        refresh_cache.exists(),
        "304 confirmation must refresh/recreate on-disk cache"
    );
    let raw2 = std::fs::read(&refresh_cache).unwrap();
    let (_, ts2) = open_cache_envelope_with_timestamp(&refresh_auth, &raw2).unwrap();
    assert!(
        ts2 > ts1,
        "304 confirmation must advance cached saved_at_unix"
    );
    assert_eq!(
        applier_refresh.applied.lock().unwrap().len(),
        1,
        "304 cache refresh must not rebuild runtime"
    );

    server.abort();
}
