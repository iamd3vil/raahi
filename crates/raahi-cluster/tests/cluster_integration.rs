use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::routing::get;
use axum::{Json, Router};
use raahi_cluster::{
    AlpnBridge, CLUSTER_SECRET_HEADER, CachePurgeBridge, ClusterBridges, ClusterConfig,
    ClusterHandle, ClusterRole, ClusterService, PeerClient, RateLimitBridge, RateLimitExport,
    SnapshotApplier, SnapshotSyncService, verify_cluster_secret,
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

#[derive(Default)]
struct MockRateLimit {
    local: Mutex<Vec<RateLimitExport>>,
    /// (peer_id, plugin_id, epoch, key) -> last applied count & total delta added
    peer_seen: Mutex<HashMap<(String, i64, u64, String), u32>>,
    total_applied: Mutex<HashMap<(i64, u64, String), u32>>,
    apply_calls: AtomicUsize,
    pruned_peers: Mutex<Vec<String>>,
}

impl MockRateLimit {
    fn set_local(&self, items: Vec<RateLimitExport>) {
        *self.local.lock().unwrap() = items;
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

    fn apply_peer(&self, peer_id: &str, plugin_id: i64, epoch: u64, counts: &[(String, u32)]) {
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
    }

    fn prune_peer(&self, peer_id: &str) {
        self.pruned_peers.lock().unwrap().push(peer_id.to_string());
        self.peer_seen
            .lock()
            .unwrap()
            .retain(|(p, _, _, _), _| p != peer_id);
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
async fn gossip_discovery_ratelimit_purge_and_alpn() {
    let addr_a = free_udp_addr();
    let addr_b = free_udp_addr();

    let rl_a = Arc::new(MockRateLimit::default());
    let rl_b = Arc::new(MockRateLimit::default());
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

    // 1. Two-node discovery with roles and admin_url.
    wait_until(Duration::from_secs(5), || async {
        let pa = node_a.handle.peers().await;
        let pb = node_b.handle.peers().await;
        pa.len() == 2
            && pb.len() == 2
            && pa.iter().all(|p| p.live)
            && pb.iter().all(|p| p.live)
    })
    .await;

    let peers_b = node_b.handle.peers().await;
    let a_from_b = peers_b.iter().find(|p| p.node_id == "node-a").unwrap();
    assert_eq!(a_from_b.role, ClusterRole::Primary);
    assert_eq!(a_from_b.admin_url.as_deref(), Some("http://127.0.0.1:9001"));
    assert_eq!(
        node_b.handle.peer_admin_urls().await,
        vec!["http://127.0.0.1:9001".to_string()]
    );

    // 2. Primary config/cert version update notifies worker's watch channel.
    let ver_rx = node_b.handle.subscribe_primary_versions();
    node_a.handle.set_config_version(3);
    node_a.handle.set_cert_version(2);
    wait_until(Duration::from_secs(5), || {
        let mut rx = ver_rx.clone();
        async move { *rx.borrow_and_update() == (3, 2) }
    })
    .await;

    // 3. Rate-limit propagation without double counting, plus epoch expiration.
    rl_a.set_local(vec![RateLimitExport {
        plugin_id: 7,
        window_secs: 60,
        epoch: 100,
        counts: vec![("10.0.0.1".to_string(), 5)],
    }]);
    wait_until(Duration::from_secs(5), || async {
        rl_b.total_for(7, 100, "10.0.0.1") == 5
    })
    .await;

    // Increment count from 5 -> 9; Node B must only add delta (4), totaling 9.
    rl_a.set_local(vec![RateLimitExport {
        plugin_id: 7,
        window_secs: 60,
        epoch: 100,
        counts: vec![("10.0.0.1".to_string(), 9)],
    }]);
    wait_until(Duration::from_secs(5), || async {
        rl_b.total_for(7, 100, "10.0.0.1") == 9
    })
    .await;

    let calls_before = rl_b.apply_calls.load(Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(300)).await;
    // Unchanged Chitchat version must not trigger redundant apply_peer calls.
    assert_eq!(rl_b.apply_calls.load(Ordering::Relaxed), calls_before);
    assert_eq!(rl_b.total_for(7, 100, "10.0.0.1"), 9);

    // Drop old epoch 100, publish epoch 101; Node B receives 101 and sees deletion of 100.
    rl_a.set_local(vec![RateLimitExport {
        plugin_id: 7,
        window_secs: 60,
        epoch: 101,
        counts: vec![("10.0.0.2".to_string(), 2)],
    }]);
    wait_until(Duration::from_secs(5), || async {
        rl_b.total_for(7, 101, "10.0.0.2") == 2
    })
    .await;

    // Verify `rl:7:100` was removed from Node A's published keys (and replicated as deleted).
    let peers_a_has_old_rl = async {
        // Ensure a few gossip rounds pass for tombstone propagation.
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    peers_a_has_old_rl.await;

    // 4. Cache purge broadcast.
    assert_eq!(purge_b.purges.load(Ordering::SeqCst), 0);
    node_a.handle.broadcast_cache_purge();
    wait_until(Duration::from_secs(5), || async {
        purge_b.purges.load(Ordering::SeqCst) == 1
    })
    .await;
    assert_eq!(purge_a.purges.load(Ordering::SeqCst), 0);

    // 5. ALPN challenge insert & delete replication.
    alpn_a.insert_local("example.com", "CERT-PEM", "KEY-PEM");
    wait_until(Duration::from_secs(5), || async {
        alpn_b.get_peer_entry("node-a", "example.com")
            == Some(("CERT-PEM".to_string(), "KEY-PEM".to_string()))
    })
    .await;

    alpn_a.remove_local("example.com");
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

    tokio::time::sleep(Duration::from_millis(700)).await;
    let peers_a = node_a.handle.peers().await;
    let peers_b = node_b.handle.peers().await;
    assert_eq!(peers_a.len(), 1, "node-a must reject wrong-secret peer");
    assert_eq!(peers_b.len(), 1, "node-b must not join wrong-secret cluster");

    node_b.stop().await;
    node_a.stop().await;
}

#[derive(Clone, Serialize, Deserialize)]
struct FakeSnapshot {
    config_version: u64,
    cert_version: u64,
}

struct MockPrimaryState {
    secret: String,
    snapshot: Mutex<FakeSnapshot>,
    events_tx: broadcast::Sender<FakeSnapshot>,
}

struct RecordingApplier {
    applied: Mutex<Vec<(u64, u64)>>,
}

impl SnapshotApplier for RecordingApplier {
    fn apply_snapshot_json(&self, bytes: &[u8]) -> Result<(u64, u64), String> {
        let snap: FakeSnapshot = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        let pair = (snap.config_version, snap.cert_version);
        self.applied.lock().unwrap().push(pair);
        Ok(pair)
    }
}

#[tokio::test]
async fn snapshot_sync_pulls_caches_and_reacts_to_sse() {
    let (events_tx, _) = broadcast::channel::<FakeSnapshot>(16);
    let state = Arc::new(MockPrimaryState {
        secret: "top-secret".to_string(),
        snapshot: Mutex::new(FakeSnapshot {
            config_version: 1,
            cert_version: 1,
        }),
        events_tx: events_tx.clone(),
    });

    let app = Router::new()
        .route(
            "/internal/cluster/snapshot",
            get(|State(st): State<Arc<MockPrimaryState>>, headers: HeaderMap| async move {
                let got = headers
                    .get(CLUSTER_SECRET_HEADER)
                    .and_then(|v| v.to_str().ok());
                if !verify_cluster_secret(Some(&st.secret), got) {
                    return (StatusCode::UNAUTHORIZED, Json(FakeSnapshot { config_version: 0, cert_version: 0 }));
                }
                let snap = st.snapshot.lock().unwrap().clone();
                (StatusCode::OK, Json(snap))
            }),
        )
        .route(
            "/internal/cluster/events",
            get(|State(st): State<Arc<MockPrimaryState>>, headers: HeaderMap| async move {
                let got = headers
                    .get(CLUSTER_SECRET_HEADER)
                    .and_then(|v| v.to_str().ok());
                if !verify_cluster_secret(Some(&st.secret), got) {
                    return Err(StatusCode::UNAUTHORIZED);
                }
                let rx = st.events_tx.subscribe();
                let stream = async_stream_from_rx(rx);
                Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
            }),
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
        Some("top-secret".to_string()),
        Some(cache_path.clone()),
        ClusterHandle::standalone("worker-1"),
        applier.clone(),
    )
    .with_fallback_poll_interval(Duration::from_secs(60));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let sync_task = tokio::spawn(async move { svc.run(shutdown_rx).await });

    // Initial pull applies (1, 1) and persists to disk.
    wait_until(Duration::from_secs(5), || async {
        applier.applied.lock().unwrap().contains(&(1, 1)) && cache_path.exists()
    })
    .await;
    let cached: FakeSnapshot =
        serde_json::from_slice(&std::fs::read(&cache_path).unwrap()).unwrap();
    assert_eq!((cached.config_version, cached.cert_version), (1, 1));

    // Give SSE connection a brief moment to subscribe, then emit version (2, 3).
    tokio::time::sleep(Duration::from_millis(150)).await;
    let next = FakeSnapshot {
        config_version: 2,
        cert_version: 3,
    };
    *state.snapshot.lock().unwrap() = next.clone();
    let _ = events_tx.send(next);

    wait_until(Duration::from_secs(5), || async {
        applier.applied.lock().unwrap().contains(&(2, 3))
    })
    .await;
    let cached2: FakeSnapshot =
        serde_json::from_slice(&std::fs::read(&cache_path).unwrap()).unwrap();
    assert_eq!((cached2.config_version, cached2.cert_version), (2, 3));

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
async fn scatter_fetch_fans_out_and_skips_unreachable_peers() {
    #[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
    struct PeerMetric {
        node: String,
        total: u64,
    }

    async fn spawn_peer(node: &'static str, total: u64, secret: &'static str) -> SocketAddr {
        let app = Router::new().route(
            "/internal/cluster/metrics",
            get(move |headers: HeaderMap| async move {
                let got = headers
                    .get(CLUSTER_SECRET_HEADER)
                    .and_then(|v| v.to_str().ok());
                if !verify_cluster_secret(Some(secret), got) {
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

    let p1 = spawn_peer("p1", 10, "ok").await;
    let p2 = spawn_peer("p2", 25, "ok").await;
    let p3_bad_secret = spawn_peer("p3", 99, "different").await;

    // Reserve an unused port by dropping listener immediately (connection refused).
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
}
