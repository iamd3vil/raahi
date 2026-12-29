//! End-to-end multi-node clustering integration tests wiring all real crates together:
//! `raahi-core`, `raahi-store`, `raahi-proxy` (`pingora-limits`), `raahi-cluster` (Chitchat UDP +
//! SnapshotSyncService + PeerClient), `raahi-api` (`build_router`), `raahi-acme`, `raahi-discovery`,
//! and the concrete bridges from `src/cluster_bridges.rs`.

#[path = "../src/cluster_bridges.rs"]
mod cluster_bridges;

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use cluster_bridges::{
    ApiLoginFailureBridge, ApiSessionRevocationBridge, BoundListeners, CoreAlpnBridge,
    ProxyCachePurgeBridge, ProxyRateLimitBridge, WorkerSnapshotApplier,
};
use http::HeaderMap;
use pingora::tls::{CertificateDer, ClientConfig, RootCertStore, ServerName, TlsConnector};
use raahi_acme::AcmeHandle;
use raahi_api::{AppState, AppliedClusterState, AuthState, build_router};
use raahi_cluster::{
    CLUSTER_SECRET_HEADER, CacheAuthConfig, CachePurgeBridge, ClusterBridges, ClusterConfig,
    ClusterHandle, ClusterRole, ClusterService, PeerClient, SnapshotSyncService,
    SnapshotSyncStatus, alpn_cert_digest, derive_cache_key, derive_rpc_token,
    derive_telemetry_token, open_cache_envelope, random_incarnation,
};
use raahi_core::{
    AlpnChallengeCertificate, AlpnChallengeRegistry, ClusterSnapshot, Plugin, PluginScope,
    PluginType, ProxyConfig,
};
use raahi_discovery::DiscoveryService;
use raahi_proxy::{
    Action, CertHandle, CertStore, ConfigHandle, Effects, Metrics, MetricsSnapshot, ReqInput,
    RequestRecord, config_handle, install_crypto_provider, sni_tls_settings,
};
use raahi_store::Store;
use rcgen::{CertificateParams, KeyPair};
use rustls_pki_types::pem::PemObject;
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, watch};
use tokio::task::JoinHandle;

fn free_udp_addr() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral UDP port");
    let addr = sock.local_addr().expect("udp local_addr");
    drop(sock);
    addr
}

async fn wait_until<F, Fut>(timeout: Duration, desc: &str, mut cond: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if cond().await {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out after {timeout:?} waiting for: {desc}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

struct RunningCluster {
    shutdown: watch::Sender<bool>,
    task: JoinHandle<()>,
    handle: ClusterHandle,
}

impl RunningCluster {
    fn start(cfg: ClusterConfig, bridges: ClusterBridges) -> Self {
        let (svc, handle) = ClusterService::new(cfg, bridges);
        let (shutdown, rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let _ = svc.run(rx).await;
        });
        Self {
            shutdown,
            task,
            handle,
        }
    }

    async fn stop(self) {
        let _ = self.shutdown.send(true);
        let _ = self.task.await;
    }
}

struct RunningApi {
    url: String,
    shutdown: watch::Sender<bool>,
    task: JoinHandle<()>,
}

#[allow(clippy::too_many_arguments)]
async fn spawn_api(
    db_url: String,
    cluster: ClusterHandle,
    cluster_id: &str,
    cluster_secret: Option<String>,
    primary_url: Option<String>,
    config: ConfigHandle,
    cert_handle: CertHandle,
    metrics: Arc<Metrics>,
    auth_slot: Arc<RwLock<Option<Arc<AuthState>>>>,
    cert_version: Arc<AtomicU64>,
    ready: Arc<AtomicBool>,
    cluster_snapshot: Arc<ArcSwap<Option<Arc<ClusterSnapshot>>>>,
) -> RunningApi {
    spawn_api_ext(
        db_url,
        cluster,
        cluster_id,
        cluster_secret,
        primary_url,
        config,
        cert_handle,
        metrics,
        auth_slot,
        cert_version,
        ready,
        Arc::new(AtomicBool::new(false)),
        cluster_snapshot,
        Arc::new(ArcSwap::from_pointee(AppliedClusterState::default())),
        vec![],
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn spawn_api_ext(
    db_url: String,
    cluster: ClusterHandle,
    cluster_id: &str,
    cluster_secret: Option<String>,
    primary_url: Option<String>,
    config: ConfigHandle,
    cert_handle: CertHandle,
    metrics: Arc<Metrics>,
    auth_slot: Arc<RwLock<Option<Arc<AuthState>>>>,
    cert_version: Arc<AtomicU64>,
    ready: Arc<AtomicBool>,
    listener_restart_required: Arc<AtomicBool>,
    cluster_snapshot: Arc<ArcSwap<Option<Arc<ClusterSnapshot>>>>,
    applied_state: Arc<ArcSwap<AppliedClusterState>>,
    trusted_proxies: Vec<IpAddr>,
) -> RunningApi {
    let store = Store::connect(&db_url).await.expect("connect sqlite");
    if cluster.role() != ClusterRole::Worker {
        let snap = store.build_snapshot().await.expect("initial snapshot");
        config.store(snap);
    }
    let (_, discovery_handle, publisher, discovery_registry) =
        DiscoveryService::new(db_url, store.clone(), config.clone());
    if cluster.role() != ClusterRole::Worker {
        publisher.publish().await.expect("initial publish");
        cluster.set_config_version(config.load().data.version);
    }
    let existing_auth = auth_slot.read().ok().and_then(|g| g.clone());
    let auth = match existing_auth {
        Some(a) => a,
        None => {
            let a = if cluster.role() == ClusterRole::Worker {
                AuthState::new_worker(cluster_id, cluster_secret.as_deref())
            } else {
                AuthState::with_cluster_secret(
                    store.get_admin_token_hash().await.ok().flatten(),
                    store.count_users().await.unwrap_or(0) > 0,
                    store.get_sso_config().await.ok().flatten(),
                    cluster_id,
                    cluster_secret.as_deref(),
                )
            }
            .with_trusted_proxies(trusted_proxies);
            let arc = Arc::new(a);
            if let Ok(mut slot) = auth_slot.write() {
                *slot = Some(arc.clone());
            }
            arc
        }
    };
    let rpc_token = cluster_secret
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|s| derive_rpc_token(cluster_id, s));
    let telemetry_token = cluster_secret
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|s| derive_telemetry_token(cluster_id, s));
    let inc = if cluster.role() == ClusterRole::Primary {
        let i = random_incarnation();
        cluster.set_incarnation(&i);
        i
    } else {
        String::new()
    };
    let (cluster_events_tx, _) = broadcast::channel(64);
    let (shutdown, mut rx) = watch::channel(false);
    let state = AppState {
        store,
        config,
        metrics,
        cert_handle,
        acme_handle: AcmeHandle::default(),
        discovery_handle,
        discovery_registry,
        publisher,
        ui_dir: None,
        auth,
        cluster,
        peer_client: PeerClient::default_with_secret(telemetry_token.clone()),
        cluster_rpc_token: rpc_token,
        cluster_telemetry_token: telemetry_token,
        primary_incarnation: inc,
        primary_url,
        cert_version,
        cluster_events_tx,
        cluster_snapshot,
        applied_state,
        snapshot_build_lock: Arc::new(tokio::sync::Mutex::new(())),
        snapshot_dirty: Arc::new(AtomicBool::new(false)),
        published_cfg_version: Arc::new(AtomicU64::new(0)),
        published_cert_version: Arc::new(AtomicU64::new(0)),
        published_auth_version: Arc::new(AtomicU64::new(0)),
        committed_sync: Arc::new(raahi_api::CommittedSyncState::default()),
        snapshot_builds: Arc::new(AtomicU64::new(0)),
        snapshot_notify: Arc::new(tokio::sync::Notify::new()),
        sync_status: Arc::new(SnapshotSyncStatus::default()),
        listener_restart_required,
        listener_drift_reasons: Arc::new(RwLock::new(Vec::new())),
        http3_bind_failed: Arc::new(AtomicBool::new(false)),
        ready,
        shutdown_rx: rx.clone(),
    };
    if state.cluster.role() == ClusterRole::Primary {
        let _ = raahi_api::refresh_cluster_snapshot(&state).await;
    }
    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind api");
    let addr = listener.local_addr().expect("api addr");
    let task = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = rx.changed().await;
        })
        .await;
    });
    RunningApi {
        url: format!("http://{addr}"),
        shutdown,
        task,
    }
}

impl RunningApi {
    async fn stop(self) {
        let _ = self.shutdown.send(true);
        let _ = self.task.await;
    }
}

fn rate_limit_config(limit: u32, window_secs: u64) -> ProxyConfig {
    ProxyConfig {
        version: 1,
        plugins: vec![Plugin {
            id: 101,
            plugin_type: PluginType::RateLimit,
            scope: PluginScope::Global,
            service_id: None,
            route_id: None,
            config: json!({
                "limit": limit,
                "window_secs": window_secs,
                "key": "ip",
                "headers": true
            }),
            enabled: true,
            ordering: 0,
        }],
        ..Default::default()
    }
}

fn run_rate_limit(cfg: &ConfigHandle, ip: &str) -> (Action, Effects) {
    let rt = cfg.load();
    let plugin = rt
        .data
        .plugins
        .iter()
        .find(|p| p.id == 101)
        .expect("rl plugin");
    let headers = HeaderMap::new();
    let inp = ReqInput {
        method: "GET",
        path: "/",
        query: None,
        host: "example.test",
        is_tls: false,
        client_ip: Some(ip),
        headers: &headers,
        route_id: 1,
        service_id: 1,
        config_generation: rt.generation,
    };
    let mut fx = Effects::default();
    let action = rt.plugins.run_request(plugin, &inp, &rt.data, &mut fx);
    (action, fx)
}

async fn wait_for_live_peers(a: &ClusterHandle, b: &ClusterHandle, timeout: Duration) {
    wait_until(timeout, "both peers live in Chitchat", || async {
        let pa = a.peers().await;
        let pb = b.peers().await;
        pa.iter().any(|p| p.node_id == b.node_id() && p.live)
            && pb.iter().any(|p| p.node_id == a.node_id() && p.live)
    })
    .await;
}

// ============================================================================
// Test 1: Distributed pingora-limits + Chitchat rate limiting
// ============================================================================
#[tokio::test]
async fn test_distributed_rate_limiting_via_chitchat() {
    // Use a 1-hour window and avoid sitting right on the boundary so all requests
    // land cleanly inside the same epoch with deterministic effective counts.
    let window_secs = 3600u64;
    let rem = window_secs
        - (SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            % window_secs);
    if rem <= 5 {
        tokio::time::sleep(Duration::from_secs(rem + 1)).await;
    }

    let cfg_a = config_handle(rate_limit_config(6, window_secs));
    let cfg_b = config_handle(rate_limit_config(6, window_secs));

    let addr_a = free_udp_addr();
    let addr_b = free_udp_addr();
    let secret = "e2e-rl-secret".to_string();

    let node_a = RunningCluster::start(
        ClusterConfig {
            role: ClusterRole::Standalone,
            node_id: "rl-node-a".into(),
            cluster_id: "e2e-rl".into(),
            gossip_addr: Some(addr_a),
            seeds: vec![addr_b.to_string()],
            secret: Some(secret.clone()),
            gossip_interval: Duration::from_millis(50),
            ..Default::default()
        },
        ClusterBridges::default().with_rate_limit(Arc::new(ProxyRateLimitBridge(cfg_a.clone()))),
    );
    let node_b = RunningCluster::start(
        ClusterConfig {
            role: ClusterRole::Standalone,
            node_id: "rl-node-b".into(),
            cluster_id: "e2e-rl".into(),
            gossip_addr: Some(addr_b),
            seeds: vec![addr_a.to_string()],
            secret: Some(secret),
            gossip_interval: Duration::from_millis(50),
            ..Default::default()
        },
        ClusterBridges::default().with_rate_limit(Arc::new(ProxyRateLimitBridge(cfg_b.clone()))),
    );

    wait_for_live_peers(&node_a.handle, &node_b.handle, Duration::from_secs(8)).await;

    // Node A allows 4 requests from the client IP.
    let client_ip = "203.0.113.10";
    for expected_rem in [5, 4, 3, 2] {
        let (action, fx) = run_rate_limit(&cfg_a, client_ip);
        assert!(matches!(action, Action::Continue));
        let rem = fx
            .resp_add
            .iter()
            .find(|(k, _)| k == "ratelimit-remaining")
            .map(|(_, v)| v.as_str());
        assert_eq!(rem, Some(expected_rem.to_string().as_str()));
    }

    // Allow Chitchat gossip ticks to propagate Node A's count (4) to Node B.
    tokio::time::sleep(Duration::from_millis(600)).await;

    // Reload Node B with an unrelated config version bump and verify the live
    // RateLimitState (including Node A's replicated count) is preserved.
    let mut bumped = rate_limit_config(6, window_secs);
    bumped.version = 2;
    cfg_b.store(bumped);

    // Node B should allow exactly 2 more requests (4 + 1 = 5 rem 1, 4 + 2 = 6 rem 0)...
    for expected_rem in [1, 0] {
        let (action, fx) = run_rate_limit(&cfg_b, client_ip);
        assert!(matches!(action, Action::Continue));
        let rem = fx
            .resp_add
            .iter()
            .find(|(k, _)| k == "ratelimit-remaining")
            .map(|(_, v)| v.as_str());
        assert_eq!(rem, Some(expected_rem.to_string().as_str()));
    }

    // ...and reject the 3rd request on Node B with 429 + Retry-After + RateLimit-* headers.
    let (action, _) = run_rate_limit(&cfg_b, client_ip);
    match action {
        Action::Respond(resp) => {
            assert_eq!(resp.status, 429);
            assert!(resp.headers.iter().any(|(k, _)| k == "retry-after"));
            assert!(
                resp.headers
                    .iter()
                    .any(|(k, v)| k == "ratelimit-limit" && v == "6")
            );
            assert!(
                resp.headers
                    .iter()
                    .any(|(k, v)| k == "ratelimit-remaining" && v == "0")
            );
            assert!(resp.headers.iter().any(|(k, _)| k == "ratelimit-reset"));
        }
        Action::Continue => panic!("expected 429 on Node B's 3rd request"),
    }

    node_a.stop().await;
    node_b.stop().await;
}

// ============================================================================
// Test 2: Primary -> Worker snapshot sync, cert replication, disk cache & guard
// ============================================================================
#[tokio::test]
async fn test_primary_worker_snapshot_sync_cert_replication_and_readonly_guard() {
    install_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let primary_db = format!("sqlite://{}", dir.path().join("primary.db").display());
    let worker_db = format!("sqlite://{}", dir.path().join("worker.db").display());
    let cache_path = dir.path().join("worker-snapshot.json");
    let secret = "e2e-sync-secret".to_string();

    let primary_gossip = free_udp_addr();
    let worker_gossip = free_udp_addr();

    let primary_cfg = config_handle(ProxyConfig::default());
    let worker_cfg = config_handle(ProxyConfig::default());
    let primary_certs = CertHandle::new(CertStore::from_certs(vec![], None));
    let worker_certs = CertHandle::new(CertStore::from_certs(vec![], None));

    let primary_cluster = RunningCluster::start(
        ClusterConfig {
            role: ClusterRole::Primary,
            node_id: "primary-1".into(),
            cluster_id: "e2e-sync".into(),
            gossip_addr: Some(primary_gossip),
            seeds: vec![],
            secret: Some(secret.clone()),
            gossip_interval: Duration::from_millis(50),
            ..Default::default()
        },
        ClusterBridges::default()
            .with_rate_limit(Arc::new(ProxyRateLimitBridge(primary_cfg.clone()))),
    );
    let worker_cluster = RunningCluster::start(
        ClusterConfig {
            role: ClusterRole::Worker,
            node_id: "worker-1".into(),
            cluster_id: "e2e-sync".into(),
            gossip_addr: Some(worker_gossip),
            seeds: vec![primary_gossip.to_string()],
            secret: Some(secret.clone()),
            gossip_interval: Duration::from_millis(50),
            snapshot_cache_path: Some(cache_path.clone()),
            ..Default::default()
        },
        ClusterBridges::default()
            .with_rate_limit(Arc::new(ProxyRateLimitBridge(worker_cfg.clone()))),
    );

    let primary_api = spawn_api(
        primary_db,
        primary_cluster.handle.clone(),
        "e2e-sync",
        Some(secret.clone()),
        None,
        primary_cfg,
        primary_certs,
        Arc::new(Metrics::new()),
        Arc::new(RwLock::new(None)),
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicBool::new(true)),
        Arc::new(ArcSwap::from_pointee(None)),
    )
    .await;

    let worker_auth_slot = Arc::new(RwLock::new(Some(Arc::new(AuthState::new_worker(
        "e2e-sync",
        Some(secret.as_str()),
    )))));
    let worker_cert_ver = Arc::new(AtomicU64::new(0));
    let worker_ready = Arc::new(AtomicBool::new(false));
    let worker_listener_mismatch = Arc::new(AtomicBool::new(false));
    let worker_applied_state = Arc::new(ArcSwap::from_pointee(AppliedClusterState::default()));
    let worker_snap_store: Arc<ArcSwap<Option<Arc<ClusterSnapshot>>>> =
        Arc::new(ArcSwap::from_pointee(None));

    let worker_api = spawn_api_ext(
        worker_db,
        worker_cluster.handle.clone(),
        "e2e-sync",
        Some(secret.clone()),
        Some(primary_api.url.clone()),
        worker_cfg.clone(),
        worker_certs.clone(),
        Arc::new(Metrics::new()),
        worker_auth_slot.clone(),
        worker_cert_ver.clone(),
        worker_ready.clone(),
        worker_listener_mismatch.clone(),
        worker_snap_store.clone(),
        worker_applied_state.clone(),
        vec![],
    )
    .await;

    let client = reqwest::Client::new();

    // Before first snapshot, Worker /readyz is 503 and /api/v1/services fails closed (401).
    assert_eq!(
        client
            .get(format!("{}/readyz", worker_api.url))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(
        client
            .get(format!("{}/api/v1/services", worker_api.url))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::UNAUTHORIZED
    );

    let applier = Arc::new(WorkerSnapshotApplier::new(
        worker_cfg.clone(),
        worker_certs.clone(),
        worker_cluster.handle.clone(),
        worker_cert_ver.clone(),
        worker_auth_slot.clone(),
        worker_snap_store.clone(),
        worker_applied_state,
        worker_ready.clone(),
        worker_listener_mismatch.clone(),
        Arc::new(RwLock::new(Vec::new())),
    ));
    let cache_auth = CacheAuthConfig {
        cluster_id: "e2e-sync".into(),
        primary_url: primary_api.url.clone(),
        cache_key: derive_cache_key("e2e-sync", &secret),
        max_age: Duration::from_secs(3600),
    };
    let rpc_token = derive_rpc_token("e2e-sync", &secret);
    let sync_svc = SnapshotSyncService::new(
        primary_api.url.clone(),
        Some(rpc_token),
        Some(cache_path.clone()),
        worker_cluster.handle.clone(),
        applier,
    )
    .with_cache_auth(cache_auth.clone())
    .with_fallback_poll_interval(Duration::from_millis(200));
    let (sync_shutdown, sync_rx) = watch::channel(false);
    let sync_task = tokio::spawn(async move {
        sync_svc.run(sync_rx).await;
    });

    wait_for_live_peers(
        &primary_cluster.handle,
        &worker_cluster.handle,
        Duration::from_secs(8),
    )
    .await;

    // Wait for initial sync so Worker becomes ready (/readyz = 200).
    wait_until(Duration::from_secs(8), "worker becomes ready", || async {
        worker_ready.load(Ordering::Acquire)
    })
    .await;
    assert_eq!(
        client
            .get(format!("{}/readyz", worker_api.url))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );

    // Unauthenticated /internal/cluster/snapshot must fail with 401.
    let unauth = client
        .get(format!("{}/internal/cluster/snapshot", primary_api.url))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Create service, target, regex route, and TLS certificate on Primary via HTTP.
    let svc: Value = client
        .post(format!("{}/api/v1/services", primary_api.url))
        .json(&json!({ "name": "backend-svc" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let svc_id = svc["id"].as_i64().unwrap();

    client
        .post(format!(
            "{}/api/v1/services/{svc_id}/targets",
            primary_api.url
        ))
        .json(&json!({ "host": "127.0.0.1", "port": 18080, "weight": 100 }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    client
        .post(format!("{}/api/v1/routes", primary_api.url))
        .json(&json!({
            "name": "worker-route",
            "service_id": svc_id,
            "hosts": ["worker-sync.example.test"],
            "paths": ["~/api/v\\d+"],
            "enabled": true
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec!["worker-sync.example.test".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let cert_pem = cert.pem();
    let key_pem = key.serialize_pem();

    client
        .post(format!("{}/api/v1/certificates", primary_api.url))
        .json(&json!({
            "name": "sync-cert",
            "sni": ["worker-sync.example.test"],
            "cert_pem": cert_pem,
            "key_pem": key_pem
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // Wait for Worker's ConfigHandle and AEAD-encrypted disk cache to reflect both the regex route and the cert.
    wait_until(
        Duration::from_secs(10),
        "worker config + cert sync",
        || async {
            let rt = worker_cfg.load();
            let route_ok = rt
                .data
                .match_route("worker-sync.example.test", "/api/v2/items", "GET", &|_| {
                    None
                })
                .is_some();
            let cache_ok = std::fs::read(&cache_path)
                .ok()
                .and_then(|raw| open_cache_envelope(&cache_auth, &raw).ok())
                .and_then(|b| serde_json::from_slice::<ClusterSnapshot>(&b).ok())
                .is_some_and(|s| {
                    s.certificates.len() == 1 && !s.certificates[0].key_pem.is_empty()
                });
            route_ok && cache_ok
        },
    )
    .await;

    // Regression check for R1-8: across multiple 200ms fallback polls with NO changes,
    // Worker's runtime generation MUST NOT advance (no unnecessary reload / cache purge!).
    let gen_before_polls = worker_cfg.load().generation;
    tokio::time::sleep(Duration::from_millis(550)).await;
    assert_eq!(
        worker_cfg.load().generation,
        gen_before_polls,
        "unchanged periodic polls must not rebuild runtime or purge worker cache"
    );

    // Regression check for Section 5 (Worker administrative reads): Worker's /api/v1/routes
    // and /api/v1/services return replicated data consistent with /api/v1/config.
    let worker_routes: Value = client
        .get(format!("{}/api/v1/routes", worker_api.url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(worker_routes.as_array().unwrap().len(), 1);
    assert_eq!(worker_routes[0]["name"], "worker-route");

    // Regression check for R1-15: Worker reports converged config_version and cert_version.
    let w_status: Value = client
        .get(format!("{}/api/v1/cluster/status", worker_api.url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(w_status["config_version"].as_u64().unwrap() >= 1);
    assert!(w_status["cert_version"].as_u64().unwrap() >= 1);

    // Regression check for R1-3: disk snapshot cache file must have owner-only 0600 permissions.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&cache_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "worker snapshot cache must be 0600");
    }

    // Prove the Worker's CertHandle actually serves a real TLS handshake using the
    // replicated certificate (confirming `key_pem` survived serialization -> CertStore).
    let acceptor = sni_tls_settings(worker_certs).build();
    let tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let server_task = tokio::spawn(async move {
        let (tcp, _) = tls_listener.accept().await.unwrap();
        let stream = pingora::protocols::l4::stream::Stream::from(tcp);
        acceptor
            .tls_handshake(stream)
            .await
            .expect("worker TLS handshake");
    });

    let mut roots = RootCertStore::empty();
    for der in CertificateDer::pem_slice_iter(cert_pem.as_bytes()) {
        roots.add(der.unwrap()).unwrap();
    }
    let client_tls = ClientConfig::builder_with_provider(
        pingora::tls::CryptoProvider::get_default().unwrap().clone(),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let tcp = TcpStream::connect(tls_addr).await.unwrap();
    let _tls = TlsConnector::from(Arc::new(client_tls))
        .connect(
            ServerName::try_from("worker-sync.example.test").unwrap(),
            tcp,
        )
        .await
        .expect("client verified replicated cert on worker");
    server_task.await.unwrap();

    // Verify Worker disk cache is AEAD-encrypted (RHC2 compact binary envelope, NOT plaintext) and
    // decrypts to the service, route, and certificate private key (R2-5, R4-9).
    let raw_cached = std::fs::read(&cache_path).expect("read disk cache");
    assert!(
        raw_cached.starts_with(b"RHC2"),
        "disk cache must be sealed in an authenticated RHC2 envelope"
    );
    let cached_bytes = open_cache_envelope(&cache_auth, &raw_cached).expect("decrypt cache");
    let cached: ClusterSnapshot = serde_json::from_slice(&cached_bytes).expect("decode cache");
    assert_eq!(cached.config.services.len(), 1);
    assert_eq!(cached.config.routes.len(), 1);
    assert_eq!(cached.certificates.len(), 1);
    assert_eq!(cached.certificates[0].key_pem, key_pem);

    // Verify Worker's read-only guard returns 409 Conflict with `primary_url`.
    let write_resp = client
        .post(format!("{}/api/v1/services", worker_api.url))
        .json(&json!({ "name": "should-fail" }))
        .send()
        .await
        .unwrap();
    assert_eq!(write_resp.status(), reqwest::StatusCode::CONFLICT);
    let body: Value = write_resp.json().await.unwrap();
    assert_eq!(body["primary_url"], primary_api.url);

    // Also verify a Worker without --gossip-addr still enforces fail-closed auth and read-only guard.
    let (_, no_gossip_worker_handle) = ClusterService::new(
        ClusterConfig {
            role: ClusterRole::Worker,
            node_id: "worker-no-gossip".into(),
            gossip_addr: None,
            secret: Some(secret.clone()),
            primary_url: Some(primary_api.url.clone()),
            ..Default::default()
        },
        ClusterBridges::default(),
    );
    assert!(!no_gossip_worker_handle.is_enabled());
    assert_eq!(no_gossip_worker_handle.role(), ClusterRole::Worker);
    let ng_auth = Arc::new(AuthState::new_worker("e2e-sync", Some(secret.as_str())));
    let now_u = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    ng_auth.apply_cluster_auth(
        &raahi_core::ClusterAuthSnapshot::default(),
        "inc-1",
        1,
        now_u,
    );
    let no_gossip_api = spawn_api(
        format!("sqlite://{}", dir.path().join("worker2.db").display()),
        no_gossip_worker_handle,
        "e2e-sync",
        Some(secret),
        Some(primary_api.url.clone()),
        config_handle(ProxyConfig::default()),
        CertHandle::new(CertStore::from_certs(vec![], None)),
        Arc::new(Metrics::new()),
        Arc::new(RwLock::new(Some(ng_auth))),
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicBool::new(true)),
        Arc::new(ArcSwap::from_pointee(None)),
    )
    .await;
    let resp2 = client
        .post(format!("{}/api/v1/services", no_gossip_api.url))
        .json(&json!({ "name": "blocked-too" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp2.status(), reqwest::StatusCode::CONFLICT);

    no_gossip_api.stop().await;
    let _ = sync_shutdown.send(true);
    let _ = sync_task.await;
    worker_api.stop().await;
    primary_api.stop().await;
    worker_cluster.stop().await;
    primary_cluster.stop().await;
}

// ============================================================================
// Test 3: ACME TLS-ALPN-01 challenge & cache purge gossip
// ============================================================================
struct CountingCachePurgeBridge {
    calls: Arc<AtomicUsize>,
    inner: ProxyCachePurgeBridge,
}

impl CachePurgeBridge for CountingCachePurgeBridge {
    fn purge_local(&self) -> usize {
        self.calls.fetch_add(1, Ordering::AcqRel);
        self.inner.purge_local()
    }
}

#[tokio::test]
async fn test_alpn_challenge_and_cache_purge_gossip() {
    let dir = tempfile::tempdir().unwrap();
    let db_a = format!("sqlite://{}", dir.path().join("a.db").display());

    let alpn_a = AlpnChallengeRegistry::default();
    let alpn_b = AlpnChallengeRegistry::default();
    let purge_calls_b = Arc::new(AtomicUsize::new(0));

    let addr_a = free_udp_addr();
    let addr_b = free_udp_addr();
    let secret = "e2e-alpn-secret".to_string();

    let node_a = RunningCluster::start(
        ClusterConfig {
            role: ClusterRole::Primary,
            node_id: "alpn-a".into(),
            cluster_id: "e2e-alpn".into(),
            gossip_addr: Some(addr_a),
            seeds: vec![addr_b.to_string()],
            secret: Some(secret.clone()),
            gossip_interval: Duration::from_millis(50),
            ..Default::default()
        },
        ClusterBridges::default()
            .with_alpn(Arc::new(CoreAlpnBridge::new(
                alpn_a.clone(),
                Arc::new(AtomicBool::new(true)),
            )))
            .with_cache_purge(Arc::new(ProxyCachePurgeBridge)),
    );
    let node_b = RunningCluster::start(
        ClusterConfig {
            role: ClusterRole::Worker,
            node_id: "alpn-b".into(),
            cluster_id: "e2e-alpn".into(),
            gossip_addr: Some(addr_b),
            seeds: vec![addr_a.to_string()],
            secret: Some(secret.clone()),
            gossip_interval: Duration::from_millis(50),
            ..Default::default()
        },
        ClusterBridges::default()
            .with_alpn(Arc::new(CoreAlpnBridge::new(
                alpn_b.clone(),
                Arc::new(AtomicBool::new(true)),
            )))
            .with_cache_purge(Arc::new(CountingCachePurgeBridge {
                calls: purge_calls_b.clone(),
                inner: ProxyCachePurgeBridge,
            })),
    );

    let api_a = spawn_api(
        db_a,
        node_a.handle.clone(),
        "e2e-alpn",
        Some(secret),
        None,
        config_handle(ProxyConfig::default()),
        CertHandle::new(CertStore::from_certs(vec![], None)),
        Arc::new(Metrics::new()),
        Arc::new(RwLock::new(None)),
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicBool::new(true)),
        Arc::new(ArcSwap::from_pointee(None)),
    )
    .await;

    wait_for_live_peers(&node_a.handle, &node_b.handle, Duration::from_secs(8)).await;

    // Insert real PEM ALPN challenge on Node A -> verify propagation barrier waits for exact digest ACK (R1-12, R3-8).
    install_crypto_provider();
    let alpn_key = KeyPair::generate().unwrap();
    let alpn_cert = CertificateParams::new(vec!["acme-test.example.com".into()])
        .unwrap()
        .self_signed(&alpn_key)
        .unwrap();
    let challenge = AlpnChallengeCertificate {
        cert_pem: alpn_cert.pem(),
        key_pem: alpn_key.serialize_pem(),
    };
    let expected_digest = alpn_cert_digest(&challenge.cert_pem, &challenge.key_pem);
    alpn_a.insert("Acme-Test.Example.COM", challenge.clone());
    assert!(
        node_a
            .handle
            .wait_alpn_propagated(
                "acme-test.example.com",
                &expected_digest,
                Duration::from_secs(8)
            )
            .await,
        "ALPN propagation barrier must succeed once Worker validates, installs, and ACKs exact digest"
    );
    assert_eq!(alpn_b.get("acme-test.example.com"), Some(challenge));

    // R3-8: Invalid nonempty PEM must NOT be acknowledged or installed by CoreAlpnBridge.
    let bad_challenge = AlpnChallengeCertificate {
        cert_pem: "NOT-A-VALID-CERT-PEM".into(),
        key_pem: "NOT-A-VALID-KEY-PEM".into(),
    };
    let bad_digest = alpn_cert_digest(&bad_challenge.cert_pem, &bad_challenge.key_pem);
    alpn_a.insert("invalid-pem.example.com", bad_challenge);
    assert!(
        !node_a
            .handle
            .wait_alpn_propagated(
                "invalid-pem.example.com",
                &bad_digest,
                Duration::from_millis(500)
            )
            .await,
        "CoreAlpnBridge must refuse to acknowledge unparseable PEM"
    );
    assert!(alpn_b.get("invalid-pem.example.com").is_none());
    alpn_a.remove("invalid-pem.example.com");

    // Remove ALPN challenge on Node A -> verify removed on Node B.
    alpn_a.remove("acme-test.example.com");
    wait_until(
        Duration::from_secs(8),
        "ALPN challenge removed on B",
        || async { alpn_b.get("acme-test.example.com").is_none() },
    )
    .await;

    // Trigger cache purge via Node A's real HTTP API -> verify Node B's purge fires.
    let resp = reqwest::Client::new()
        .post(format!("{}/api/v1/cache/purge", api_a.url))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["broadcast"], true);

    wait_until(
        Duration::from_secs(8),
        "cache purge broadcast reached B",
        || async { purge_calls_b.load(Ordering::Acquire) >= 1 },
    )
    .await;

    api_a.stop().await;
    node_a.stop().await;
    node_b.stop().await;
}

// ============================================================================
// Test 4: Cluster-wide metrics & requests scatter-gather
// ============================================================================
fn rec(
    ts_ms: u64,
    status: u16,
    latency_ms: f64,
    route_id: Option<i64>,
    consumer: Option<&str>,
) -> RequestRecord {
    RequestRecord {
        ts_ms,
        method: "GET".into(),
        host: "metrics.example.test".into(),
        path: "/item".into(),
        status,
        latency_ms,
        route_id,
        service_id: Some(1),
        upstream: Some("127.0.0.1:8080".into()),
        consumer: consumer.map(str::to_string),
    }
}

#[tokio::test]
async fn test_cluster_metrics_and_requests_scatter_gather() {
    let dir = tempfile::tempdir().unwrap();
    let primary_db = format!("sqlite://{}", dir.path().join("p.db").display());
    let worker_db = format!("sqlite://{}", dir.path().join("w.db").display());
    let secret = "e2e-metrics-secret".to_string();

    let primary_gossip = free_udp_addr();
    let worker_gossip = free_udp_addr();
    let primary_metrics = Arc::new(Metrics::new());
    let worker_metrics = Arc::new(Metrics::new());

    // Bind listeners first via spawn_api with standalone handles, no — create ClusterHandle
    // after knowing API port? Even simpler: bind TcpListeners first, pass actual URL into
    // ClusterConfig, then serve Axum on those listeners!
    let primary_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let primary_admin_url = format!("http://{}", primary_listener.local_addr().unwrap());
    let worker_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let worker_admin_url = format!("http://{}", worker_listener.local_addr().unwrap());

    let primary_cluster = RunningCluster::start(
        ClusterConfig {
            role: ClusterRole::Primary,
            node_id: "metrics-primary".into(),
            cluster_id: "e2e-metrics".into(),
            gossip_addr: Some(primary_gossip),
            seeds: vec![worker_gossip.to_string()],
            secret: Some(secret.clone()),
            peer_admin_url: Some(primary_admin_url.clone()),
            gossip_interval: Duration::from_millis(50),
            ..Default::default()
        },
        ClusterBridges::default(),
    );
    let worker_cluster = RunningCluster::start(
        ClusterConfig {
            role: ClusterRole::Worker,
            node_id: "metrics-worker".into(),
            cluster_id: "e2e-metrics".into(),
            gossip_addr: Some(worker_gossip),
            seeds: vec![primary_gossip.to_string()],
            secret: Some(secret.clone()),
            peer_admin_url: Some(worker_admin_url.clone()),
            gossip_interval: Duration::from_millis(50),
            ..Default::default()
        },
        ClusterBridges::default(),
    );

    let build_and_serve = |db: String,
                           cluster: ClusterHandle,
                           secret: String,
                           primary_url: Option<String>,
                           metrics: Arc<Metrics>,
                           listener: TcpListener| async move {
        let store = Store::connect(&db).await.unwrap();
        let config = config_handle(ProxyConfig::default());
        let (_, discovery_handle, publisher, discovery_registry) =
            DiscoveryService::new(db, store.clone(), config.clone());
        let (tx, _) = broadcast::channel(16);
        let (shutdown, mut rx) = watch::channel(false);
        let rpc_token = derive_rpc_token("e2e-metrics", &secret);
        let telemetry_token = derive_telemetry_token("e2e-metrics", &secret);
        let state = AppState {
            store,
            config,
            metrics,
            cert_handle: CertHandle::new(CertStore::from_certs(vec![], None)),
            acme_handle: AcmeHandle::default(),
            discovery_handle,
            discovery_registry,
            publisher,
            ui_dir: None,
            auth: Arc::new(AuthState::with_cluster_secret(
                None,
                false,
                None,
                "e2e-metrics",
                Some(secret.as_str()),
            )),
            cluster,
            peer_client: PeerClient::new(Some(telemetry_token.clone()), Duration::from_secs(2)),
            cluster_rpc_token: Some(rpc_token),
            cluster_telemetry_token: Some(telemetry_token),
            primary_incarnation: "metrics-inc-1".into(),
            primary_url,
            cert_version: Arc::new(AtomicU64::new(0)),
            cluster_events_tx: tx,
            cluster_snapshot: Arc::new(ArcSwap::from_pointee(None)),
            applied_state: Arc::new(ArcSwap::from_pointee(AppliedClusterState::default())),
            snapshot_build_lock: Arc::new(tokio::sync::Mutex::new(())),
            snapshot_dirty: Arc::new(AtomicBool::new(false)),
            published_cfg_version: Arc::new(AtomicU64::new(0)),
            published_cert_version: Arc::new(AtomicU64::new(0)),
            published_auth_version: Arc::new(AtomicU64::new(0)),
            committed_sync: Arc::new(raahi_api::CommittedSyncState::default()),
            snapshot_builds: Arc::new(AtomicU64::new(0)),
            snapshot_notify: Arc::new(tokio::sync::Notify::new()),
            sync_status: Arc::new(SnapshotSyncStatus::default()),
            listener_restart_required: Arc::new(AtomicBool::new(false)),
            listener_drift_reasons: Arc::new(RwLock::new(Vec::new())),
            http3_bind_failed: Arc::new(AtomicBool::new(false)),
            ready: Arc::new(AtomicBool::new(true)),
            shutdown_rx: rx.clone(),
        };
        let app = build_router(state);
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = rx.changed().await;
                })
                .await;
        });
        (shutdown, task)
    };

    let (p_shut, p_task) = build_and_serve(
        primary_db,
        primary_cluster.handle.clone(),
        secret.clone(),
        None,
        primary_metrics.clone(),
        primary_listener,
    )
    .await;
    let (w_shut, w_task) = build_and_serve(
        worker_db,
        worker_cluster.handle.clone(),
        secret.clone(),
        Some(primary_admin_url.clone()),
        worker_metrics.clone(),
        worker_listener,
    )
    .await;

    wait_until(
        Duration::from_secs(8),
        "peers advertise admin_url",
        || async {
            let p_urls = primary_cluster.handle.peer_admin_urls().await;
            let w_urls = worker_cluster.handle.peer_admin_urls().await;
            p_urls == vec![worker_admin_url.clone()] && w_urls == vec![primary_admin_url.clone()]
        },
    )
    .await;

    // Record known traffic on Primary (22 total) and Worker (13 total).
    for i in 0..20 {
        primary_metrics.record(rec(1000 + i, 200, 10.0, Some(1), Some("alice")));
    }
    for i in 0..2 {
        primary_metrics.record(rec(2000 + i, 500, 200.0, Some(2), Some("bob")));
    }
    for i in 0..10 {
        worker_metrics.record(rec(1500 + i, 200, 20.0, Some(1), Some("alice")));
    }
    for i in 0..3 {
        worker_metrics.record(rec(2500 + i, 404, 5.0, None, None));
    }

    let client = reqwest::Client::new();

    // Local-only query on Primary.
    let local: MetricsSnapshot = client
        .get(format!("{primary_admin_url}/api/v1/metrics?local=true"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(local.total, 22);
    assert_eq!(local.class_2xx, 20);
    assert_eq!(local.class_4xx, 0);
    assert_eq!(local.class_5xx, 2);

    // Merged cluster-wide metrics from Primary.
    let merged: MetricsSnapshot = client
        .get(format!("{primary_admin_url}/api/v1/metrics"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(merged.total, 35);
    assert_eq!(merged.class_2xx, 30);
    assert_eq!(merged.class_4xx, 3);
    assert_eq!(merged.class_5xx, 2);
    assert_eq!(merged.no_route, 3);
    let expected_sum_us = (20 * 10 + 2 * 200 + 10 * 20 + 3 * 5) * 1000;
    assert_eq!(merged.latency_sum_us, Some(expected_sum_us));
    let expected_avg = expected_sum_us as f64 / 1000.0 / 35.0;
    assert!((merged.avg_latency_ms - expected_avg).abs() < 1e-6);
    assert!(merged.p50_latency_ms > 0.0);
    assert!(merged.p50_latency_ms <= merged.p95_latency_ms);
    assert!(merged.p95_latency_ms <= merged.p99_latency_ms);
    assert_eq!(merged.top_routes[0].route_id, 1);
    assert_eq!(merged.top_routes[0].count, 30);
    assert_eq!(merged.top_routes[1].route_id, 2);
    assert_eq!(merged.top_routes[1].errors, 2);
    assert_eq!(merged.top_consumers[0].consumer, "alice");
    assert_eq!(merged.top_consumers[0].count, 30);
    assert_eq!(merged.top_consumers[1].consumer, "bob");
    assert_eq!(merged.top_consumers[1].count, 2);

    // Merged recent requests ordered newest-first across both nodes.
    let recent: Vec<RequestRecord> = client
        .get(format!("{primary_admin_url}/api/v1/requests?limit=5"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let ts: Vec<u64> = recent.iter().map(|r| r.ts_ms).collect();
    assert_eq!(ts, vec![2502, 2501, 2500, 2001, 2000]);

    // Internal metrics endpoint enforces derived telemetry token (raw secret & rpc token rejected;
    // telemetry token also rejected on Primary's privileged /internal/cluster/snapshot, R2-7).
    let unauth = client
        .get(format!("{worker_admin_url}/internal/cluster/metrics"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);
    let raw_secret_rejected = client
        .get(format!("{worker_admin_url}/internal/cluster/metrics"))
        .header(CLUSTER_SECRET_HEADER, &secret)
        .send()
        .await
        .unwrap();
    assert_eq!(
        raw_secret_rejected.status(),
        reqwest::StatusCode::UNAUTHORIZED
    );
    let telemetry_token = derive_telemetry_token("e2e-metrics", &secret);
    let auth_ok = client
        .get(format!("{worker_admin_url}/internal/cluster/metrics"))
        .header(CLUSTER_SECRET_HEADER, &telemetry_token)
        .send()
        .await
        .unwrap();
    assert_eq!(auth_ok.status(), reqwest::StatusCode::OK);
    let telemetry_on_snapshot = client
        .get(format!("{primary_admin_url}/internal/cluster/snapshot"))
        .header(CLUSTER_SECRET_HEADER, &telemetry_token)
        .send()
        .await
        .unwrap();
    assert_eq!(
        telemetry_on_snapshot.status(),
        reqwest::StatusCode::UNAUTHORIZED
    );

    // Cluster status shows both live peers.
    let status: Value = client
        .get(format!("{primary_admin_url}/api/v1/cluster/status"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(status["role"], "primary");
    assert_eq!(status["enabled"], true);
    let peers = status["peers"].as_array().unwrap();
    assert_eq!(peers.len(), 2);
    assert!(peers.iter().all(|p| p["live"] == true));

    let _ = p_shut.send(true);
    let _ = w_shut.send(true);
    let _ = p_task.await;
    let _ = w_task.await;
    primary_cluster.stop().await;
    worker_cluster.stop().await;
}

// ============================================================================
// Test 5: Cross-node login-failure throttling & clear propagation via Chitchat
// ============================================================================
#[tokio::test]
async fn test_cross_node_login_failure_throttling_and_clear_via_chitchat() {
    // Avoid sitting right on the 15-minute epoch boundary.
    let window_secs = 15 * 60u64;
    let rem = window_secs
        - (SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            % window_secs);
    if rem <= 5 {
        tokio::time::sleep(Duration::from_secs(rem + 1)).await;
    }

    let dir = tempfile::tempdir().unwrap();
    let db_a = format!("sqlite://{}", dir.path().join("a.db").display());
    let db_b = format!("sqlite://{}", dir.path().join("b.db").display());
    let secret = "e2e-lf-secret".to_string();

    let auth_slot_a: Arc<RwLock<Option<Arc<AuthState>>>> = Arc::new(RwLock::new(None));
    let auth_slot_b: Arc<RwLock<Option<Arc<AuthState>>>> = Arc::new(RwLock::new(None));

    let addr_a = free_udp_addr();
    let addr_b = free_udp_addr();

    let node_a = RunningCluster::start(
        ClusterConfig {
            role: ClusterRole::Standalone,
            node_id: "lf-node-a".into(),
            cluster_id: "e2e-lf".into(),
            gossip_addr: Some(addr_a),
            seeds: vec![addr_b.to_string()],
            secret: Some(secret.clone()),
            gossip_interval: Duration::from_millis(50),
            ..Default::default()
        },
        ClusterBridges::default()
            .with_login_failures(Arc::new(ApiLoginFailureBridge(auth_slot_a.clone()))),
    );
    let node_b = RunningCluster::start(
        ClusterConfig {
            role: ClusterRole::Standalone,
            node_id: "lf-node-b".into(),
            cluster_id: "e2e-lf".into(),
            gossip_addr: Some(addr_b),
            seeds: vec![addr_a.to_string()],
            secret: Some(secret.clone()),
            gossip_interval: Duration::from_millis(50),
            ..Default::default()
        },
        ClusterBridges::default()
            .with_login_failures(Arc::new(ApiLoginFailureBridge(auth_slot_b.clone()))),
    );

    // Configure loopback as a trusted proxy so X-Forwarded-For is honored in this test (R2-10).
    let trusted = vec!["127.0.0.1".parse::<IpAddr>().unwrap()];
    let api_a = spawn_api_ext(
        db_a,
        node_a.handle.clone(),
        "e2e-lf",
        Some(secret.clone()),
        None,
        config_handle(ProxyConfig::default()),
        CertHandle::new(CertStore::from_certs(vec![], None)),
        Arc::new(Metrics::new()),
        auth_slot_a,
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicBool::new(true)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(ArcSwap::from_pointee(None)),
        Arc::new(ArcSwap::from_pointee(AppliedClusterState::default())),
        trusted.clone(),
    )
    .await;
    let api_b = spawn_api_ext(
        db_b,
        node_b.handle.clone(),
        "e2e-lf",
        Some(secret),
        None,
        config_handle(ProxyConfig::default()),
        CertHandle::new(CertStore::from_certs(vec![], None)),
        Arc::new(Metrics::new()),
        auth_slot_b,
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicBool::new(true)),
        Arc::new(AtomicBool::new(false)),
        Arc::new(ArcSwap::from_pointee(None)),
        Arc::new(ArcSwap::from_pointee(AppliedClusterState::default())),
        trusted,
    )
    .await;

    wait_for_live_peers(&node_a.handle, &node_b.handle, Duration::from_secs(8)).await;

    let client = reqwest::Client::new();

    // Create the same admin user on both nodes (open mode allows creating the first user).
    for url in [&api_a.url, &api_b.url] {
        let resp = client
            .post(format!("{url}/api/v1/users"))
            .json(&json!({
                "email": "alice@example.com",
                "name": "Alice",
                "role": "admin",
                "password": "correct-password-123"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
    }

    // Phase 1: Clear-propagation test (regression test for vanished `lf:<epoch>` deletion).
    // Fail 5 times on Node A for IP_CLEAR, wait for sync to B, then succeed on A to clear A's
    // last failure in the epoch. Verify B drops A's count and allows 6 more failures (not 429).
    let ip_clear = "198.51.100.88";
    for _ in 0..5 {
        let r = client
            .post(format!("{}/api/v1/auth/login", api_a.url))
            .header("x-forwarded-for", ip_clear)
            .json(&json!({ "email": "alice@example.com", "password": "wrong-password" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::UNAUTHORIZED);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Valid login on Node A clears ip_clear and deletes `lf:<epoch>` from Chitchat.
    let ok = client
        .post(format!("{}/api/v1/auth/login", api_a.url))
        .header("x-forwarded-for", ip_clear)
        .json(&json!({ "email": "alice@example.com", "password": "correct-password-123" }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), reqwest::StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(500)).await;

    // Node B must allow 6 failures for ip_clear (if A's 5 hadn't been cleared, #6 would 429).
    for i in 0..6 {
        let r = client
            .post(format!("{}/api/v1/auth/login", api_b.url))
            .header("x-forwarded-for", ip_clear)
            .json(&json!({ "email": "alice@example.com", "password": "wrong-password" }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "failure #{i} on B should not be throttled after A cleared"
        );
    }

    // Phase 2: Combined cross-node threshold throttling (6 on A + 4 on B -> 5th on B is 429).
    let ip_block = "198.51.100.77";
    for _ in 0..6 {
        let r = client
            .post(format!("{}/api/v1/auth/login", api_a.url))
            .header("x-forwarded-for", ip_block)
            .json(&json!({ "email": "alice@example.com", "password": "wrong-password" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), reqwest::StatusCode::UNAUTHORIZED);
    }

    // Wait for Node A's failure snapshot (6) to replicate to Node B.
    tokio::time::sleep(Duration::from_millis(500)).await;

    // First 4 failures on Node B bring combined count to 10 (still 401)...
    for i in 0..4 {
        let r = client
            .post(format!("{}/api/v1/auth/login", api_b.url))
            .header("x-forwarded-for", ip_block)
            .json(&json!({ "email": "alice@example.com", "password": "wrong-password" }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            reqwest::StatusCode::UNAUTHORIZED,
            "failure #{i} on B before threshold"
        );
    }

    // ...5th attempt on Node B hits combined threshold >= 10 and returns 429.
    let blocked = client
        .post(format!("{}/api/v1/auth/login", api_b.url))
        .header("x-forwarded-for", ip_block)
        .json(&json!({ "email": "alice@example.com", "password": "wrong-password" }))
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);

    api_a.stop().await;
    api_b.stop().await;
    node_a.stop().await;
    node_b.stop().await;
}

// ============================================================================
// Test 6: Cross-node cluster sessions, Worker auth replication, & logout revocation
// ============================================================================
#[tokio::test]
async fn test_cross_node_cluster_session_and_logout_revocation() {
    let dir = tempfile::tempdir().unwrap();
    let primary_db = format!("sqlite://{}", dir.path().join("p.db").display());
    let worker_db = format!("sqlite://{}", dir.path().join("w.db").display());
    let secret = "e2e-session-secret".to_string();
    let cluster_id = "e2e-sessions";

    let primary_gossip = free_udp_addr();
    let worker_gossip = free_udp_addr();

    let primary_auth_slot: Arc<RwLock<Option<Arc<AuthState>>>> = Arc::new(RwLock::new(None));
    let worker_auth_slot: Arc<RwLock<Option<Arc<AuthState>>>> = Arc::new(RwLock::new(Some(
        Arc::new(AuthState::new_worker(cluster_id, Some(secret.as_str()))),
    )));

    let primary_cfg = config_handle(ProxyConfig::default());
    let worker_cfg = config_handle(ProxyConfig::default());
    let worker_certs = CertHandle::new(CertStore::from_certs(vec![], None));
    let worker_cert_ver = Arc::new(AtomicU64::new(0));
    let worker_ready = Arc::new(AtomicBool::new(false));
    let worker_snap_store: Arc<ArcSwap<Option<Arc<ClusterSnapshot>>>> =
        Arc::new(ArcSwap::from_pointee(None));

    let primary_cluster = RunningCluster::start(
        ClusterConfig {
            role: ClusterRole::Primary,
            node_id: "sess-primary".into(),
            cluster_id: cluster_id.into(),
            gossip_addr: Some(primary_gossip),
            seeds: vec![worker_gossip.to_string()],
            secret: Some(secret.clone()),
            gossip_interval: Duration::from_millis(50),
            ..Default::default()
        },
        ClusterBridges::default().with_session_revocations(Arc::new(ApiSessionRevocationBridge(
            primary_auth_slot.clone(),
        ))),
    );
    let worker_cluster = RunningCluster::start(
        ClusterConfig {
            role: ClusterRole::Worker,
            node_id: "sess-worker".into(),
            cluster_id: cluster_id.into(),
            gossip_addr: Some(worker_gossip),
            seeds: vec![primary_gossip.to_string()],
            secret: Some(secret.clone()),
            gossip_interval: Duration::from_millis(50),
            ..Default::default()
        },
        ClusterBridges::default().with_session_revocations(Arc::new(ApiSessionRevocationBridge(
            worker_auth_slot.clone(),
        ))),
    );

    let primary_api = spawn_api(
        primary_db,
        primary_cluster.handle.clone(),
        cluster_id,
        Some(secret.clone()),
        None,
        primary_cfg,
        CertHandle::new(CertStore::from_certs(vec![], None)),
        Arc::new(Metrics::new()),
        primary_auth_slot.clone(),
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicBool::new(true)),
        Arc::new(ArcSwap::from_pointee(None)),
    )
    .await;

    let worker_api = spawn_api(
        worker_db,
        worker_cluster.handle.clone(),
        cluster_id,
        Some(secret.clone()),
        Some(primary_api.url.clone()),
        worker_cfg.clone(),
        worker_certs.clone(),
        Arc::new(Metrics::new()),
        worker_auth_slot.clone(),
        worker_cert_ver.clone(),
        worker_ready.clone(),
        worker_snap_store.clone(),
    )
    .await;

    let applier = Arc::new(WorkerSnapshotApplier::new(
        worker_cfg,
        worker_certs,
        worker_cluster.handle.clone(),
        worker_cert_ver,
        worker_auth_slot.clone(),
        worker_snap_store,
        Arc::new(ArcSwap::from_pointee(AppliedClusterState::default())),
        worker_ready,
        Arc::new(AtomicBool::new(false)),
        Arc::new(RwLock::new(Vec::new())),
    ));
    let rpc_token = derive_rpc_token(cluster_id, &secret);
    let sync_svc = SnapshotSyncService::new(
        primary_api.url.clone(),
        Some(rpc_token.clone()),
        None,
        worker_cluster.handle.clone(),
        applier,
    );
    let (sync_shutdown, sync_rx) = watch::channel(false);
    let sync_task = tokio::spawn(async move {
        sync_svc.run(sync_rx).await;
    });

    wait_for_live_peers(
        &primary_cluster.handle,
        &worker_cluster.handle,
        Duration::from_secs(8),
    )
    .await;

    let client = reqwest::Client::new();

    // 1. Create admin user on Primary (triggers auth snapshot push to Worker).
    let created = client
        .post(format!("{}/api/v1/users", primary_api.url))
        .json(&json!({
            "email": "bob@example.com",
            "name": "Bob",
            "role": "admin",
            "password": "super-strong-password"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status(), reqwest::StatusCode::OK);

    // Wait for Worker to replicate the user directory from Primary.
    wait_until(
        Duration::from_secs(8),
        "worker replicates bob@example.com",
        || async {
            worker_auth_slot
                .read()
                .unwrap()
                .as_ref()
                .and_then(|a| a.find_replicated_user_by_email("bob@example.com"))
                .is_some()
        },
    )
    .await;

    // 2. Sign in on Primary -> receive AEAD stateless cluster session cookie (`cs1.*`).
    let login_resp = client
        .post(format!("{}/api/v1/auth/login", primary_api.url))
        .json(&json!({
            "email": "bob@example.com",
            "password": "super-strong-password"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(login_resp.status(), reqwest::StatusCode::OK);
    let set_cookie = login_resp
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .expect("Set-Cookie header")
        .to_str()
        .unwrap()
        .to_string();
    let session_pair = set_cookie.split(';').next().unwrap().to_string();
    assert!(
        session_pair.starts_with("raahi_session=cs1."),
        "expected stateless cluster session cookie, got {session_pair}"
    );

    // Wait for Worker to replicate Bob's active session from Primary before using cookie on Worker.
    wait_until(
        Duration::from_secs(8),
        "worker accepts Primary-issued durable session cookie",
        || async {
            client
                .get(format!("{}/api/v1/auth/me", worker_api.url))
                .header(reqwest::header::COOKIE, &session_pair)
                .send()
                .await
                .is_ok_and(|r| r.status() == reqwest::StatusCode::OK)
        },
    )
    .await;

    // 3. Use Primary-issued session cookie directly on WORKER -> 200 OK!
    let me_worker = client
        .get(format!("{}/api/v1/auth/me", worker_api.url))
        .header(reqwest::header::COOKIE, &session_pair)
        .send()
        .await
        .unwrap();
    assert_eq!(me_worker.status(), reqwest::StatusCode::OK);
    let me_json: Value = me_worker.json().await.unwrap();
    assert_eq!(me_json["user"]["email"], "bob@example.com");
    assert_eq!(me_json["role"], "admin");

    // 4. Logout on WORKER -> revokes session across cluster via Chitchat!
    let logout_worker = client
        .post(format!("{}/api/v1/auth/logout", worker_api.url))
        .header(reqwest::header::COOKIE, &session_pair)
        .send()
        .await
        .unwrap();
    assert_eq!(logout_worker.status(), reqwest::StatusCode::OK);

    // Worker immediately rejects the revoked cookie.
    let worker_after = client
        .get(format!("{}/api/v1/auth/me", worker_api.url))
        .header(reqwest::header::COOKIE, &session_pair)
        .send()
        .await
        .unwrap();
    assert_eq!(worker_after.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Primary rejects the revoked cookie once Chitchat propagates `sess:rev`!
    wait_until(
        Duration::from_secs(8),
        "primary receives session revocation via Chitchat",
        || async {
            client
                .get(format!("{}/api/v1/auth/me", primary_api.url))
                .header(reqwest::header::COOKIE, &session_pair)
                .send()
                .await
                .is_ok_and(|r| r.status() == reqwest::StatusCode::UNAUTHORIZED)
        },
    )
    .await;

    // 5. Verify Primary's `/internal/cluster/sso/resolve` auto-provisions a new user
    //    when SSO is configured (enabling cross-node OIDC auto-provisioning from Workers).
    let sso_resp = client
        .put(format!("{}/api/v1/sso/config", primary_api.url))
        .header(
            reqwest::header::COOKIE,
            // Sign in again on Primary to get a fresh admin cookie.
            {
                let r = client
                    .post(format!("{}/api/v1/auth/login", primary_api.url))
                    .json(&json!({
                        "email": "bob@example.com",
                        "password": "super-strong-password"
                    }))
                    .send()
                    .await
                    .unwrap();
                r.headers()
                    .get(reqwest::header::SET_COOKIE)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .split(';')
                    .next()
                    .unwrap()
                    .to_string()
            },
        )
        .json(&json!({
            "issuer": "https://idp.example.com",
            "client_id": "cid",
            "client_secret": "csec",
            "auto_provision_role": "viewer",
            "allowed_domains": ["example.com"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sso_resp.status(), reqwest::StatusCode::OK);

    // Compute matching SSO policy digest for the configured SSO policy (R3-5).
    let sso_cfg = raahi_core::SsoConfig {
        issuer: "https://idp.example.com".into(),
        client_id: "cid".into(),
        client_secret: "csec".into(),
        label: String::new(),
        auto_provision_role: Some(raahi_core::Role::Viewer),
        allowed_domains: vec!["example.com".into()],
    };
    let policy_digest = raahi_api::sso_policy_digest(&sso_cfg);

    // R3-5: Mismatched issuer/policy_digest MUST be rejected (403) even for existing user bob!
    let stale_sso = client
        .post(format!("{}/internal/cluster/sso/resolve", primary_api.url))
        .header(CLUSTER_SECRET_HEADER, &rpc_token)
        .json(&json!({
            "email": "bob@example.com",
            "name": "Bob",
            "role": "viewer",
            "issuer": "https://old-compromised-idp.example.com",
            "client_id": "cid",
            "policy_digest": "0000"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        stale_sso.status(),
        reqwest::StatusCode::FORBIDDEN,
        "R3-5: primary must reject delegated SSO login with stale issuer/policy even for existing users"
    );

    let provisioned = client
        .post(format!("{}/internal/cluster/sso/resolve", primary_api.url))
        .header(CLUSTER_SECRET_HEADER, &rpc_token)
        .json(&json!({
            "email": "carol@example.com",
            "name": "Carol",
            "role": "admin",
            "issuer": sso_cfg.issuer,
            "client_id": sso_cfg.client_id,
            "policy_digest": policy_digest
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(provisioned.status(), reqwest::StatusCode::OK);
    let minted: Value = provisioned.json().await.unwrap();
    assert_eq!(minted["user"]["email"], "carol@example.com");
    // Must clamp role to Primary's configured `auto_provision_role` ("viewer"), never escalate!
    assert_eq!(minted["user"]["role"], "viewer");
    assert!(
        minted["session_token"]
            .as_str()
            .unwrap()
            .starts_with("cs1."),
        "sso/resolve must mint an authoritative cluster session"
    );

    // R3-5: Disable SSO on Primary -> delegated login for existing user carol MUST be rejected!
    let fresh_admin_cookie = {
        let r = client
            .post(format!("{}/api/v1/auth/login", primary_api.url))
            .json(&json!({
                "email": "bob@example.com",
                "password": "super-strong-password"
            }))
            .send()
            .await
            .unwrap();
        r.headers()
            .get(reqwest::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string()
    };
    let del_sso = client
        .delete(format!("{}/api/v1/sso/config", primary_api.url))
        .header(reqwest::header::COOKIE, &fresh_admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(del_sso.status(), reqwest::StatusCode::OK);

    let after_disable = client
        .post(format!("{}/internal/cluster/sso/resolve", primary_api.url))
        .header(CLUSTER_SECRET_HEADER, &rpc_token)
        .json(&json!({
            "email": "carol@example.com",
            "name": "Carol",
            "role": "viewer",
            "issuer": "https://idp.example.com",
            "client_id": "cid",
            "policy_digest": policy_digest
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        after_disable.status(),
        reqwest::StatusCode::FORBIDDEN,
        "R3-5: disabled SSO must reject delegated login even for existing accounts"
    );

    let _ = sync_shutdown.send(true);
    let _ = sync_task.await;
    worker_api.stop().await;
    primary_api.stop().await;
    worker_cluster.stop().await;
    primary_cluster.stop().await;
}

// ============================================================================
// Test 7: Round 2 Security & Reliability Regressions (R2-1, R2-2, R2-3, R2-8, R2-10)
// ============================================================================
#[tokio::test]
async fn test_r2_auth_escalation_password_reset_durable_logout_and_listener_drift() {
    let dir = tempfile::tempdir().unwrap();
    let primary_db = format!("sqlite://{}", dir.path().join("r2-primary.db").display());
    let worker_db = format!("sqlite://{}", dir.path().join("r2-worker.db").display());
    let secret = "r2-regression-secret".to_string();
    let cluster_id = "r2-sec";
    let rpc_token = derive_rpc_token(cluster_id, &secret);

    // R2-1 Setup: Pre-populate Worker's local SQLite with user id=1 (viewer) having a known
    // local password by spinning up a temporary standalone API against `worker_db` (simulating
    // a former standalone node promoted to Worker with stale local SQLite).
    {
        let tmp_api = spawn_api(
            worker_db.clone(),
            ClusterHandle::standalone("former-standalone"),
            "former",
            None,
            None,
            config_handle(ProxyConfig::default()),
            CertHandle::new(CertStore::from_certs(vec![], None)),
            Arc::new(Metrics::new()),
            Arc::new(RwLock::new(None)),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicBool::new(true)),
            Arc::new(ArcSwap::from_pointee(None)),
        )
        .await;
        let created: Value = reqwest::Client::new()
            .post(format!("{}/api/v1/users", tmp_api.url))
            .json(&json!({
                "email": "former@example.com",
                "name": "Former",
                "role": "viewer",
                "password": "worker-local-password"
            }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(created["id"], json!(1));
        tmp_api.stop().await;
    }

    // Deliberately run WITHOUT gossip (`gossip_addr: None`) to ALSO prove R2-3 durable logout
    // works with zero gossip dependency!
    let (_, primary_handle) = ClusterService::new(
        ClusterConfig {
            role: ClusterRole::Primary,
            node_id: "r2-primary".into(),
            cluster_id: cluster_id.into(),
            secret: Some(secret.clone()),
            ..Default::default()
        },
        ClusterBridges::default(),
    );
    let (_, worker_handle) = ClusterService::new(
        ClusterConfig {
            role: ClusterRole::Worker,
            node_id: "r2-worker".into(),
            cluster_id: cluster_id.into(),
            secret: Some(secret.clone()),
            ..Default::default()
        },
        ClusterBridges::default(),
    );

    let primary_api = spawn_api(
        primary_db.clone(),
        primary_handle.clone(),
        cluster_id,
        Some(secret.clone()),
        None,
        config_handle(ProxyConfig::default()),
        CertHandle::new(CertStore::from_certs(vec![], None)),
        Arc::new(Metrics::new()),
        Arc::new(RwLock::new(None)),
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicBool::new(true)),
        Arc::new(ArcSwap::from_pointee(None)),
    )
    .await;

    // Create Primary's user id=1 (Admin) with a DIFFERENT password.
    let created_admin: Value = reqwest::Client::new()
        .post(format!("{}/api/v1/users", primary_api.url))
        .json(&json!({
            "email": "admin@example.com",
            "name": "Admin",
            "role": "admin",
            "password": "primary-admin-password"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(created_admin["id"], json!(1));

    let worker_cfg = config_handle(ProxyConfig::default());
    let worker_certs = CertHandle::new(CertStore::from_certs(vec![], None));
    let worker_cert_ver = Arc::new(AtomicU64::new(0));
    let worker_ready = Arc::new(AtomicBool::new(false));
    let worker_listener_mismatch = Arc::new(AtomicBool::new(false));
    let worker_applied_state = Arc::new(ArcSwap::from_pointee(AppliedClusterState::default()));
    let worker_snap_store: Arc<ArcSwap<Option<Arc<ClusterSnapshot>>>> =
        Arc::new(ArcSwap::from_pointee(None));
    let worker_auth_slot = Arc::new(RwLock::new(Some(Arc::new(AuthState::new_worker(
        cluster_id,
        Some(secret.as_str()),
    )))));

    let worker_api = spawn_api_ext(
        worker_db,
        worker_handle.clone(),
        cluster_id,
        Some(secret.clone()),
        Some(primary_api.url.clone()),
        worker_cfg.clone(),
        worker_certs.clone(),
        Arc::new(Metrics::new()),
        worker_auth_slot.clone(),
        worker_cert_ver.clone(),
        worker_ready.clone(),
        worker_listener_mismatch.clone(),
        worker_snap_store.clone(),
        worker_applied_state.clone(),
        vec![],
    )
    .await;

    let worker_drift_reasons = Arc::new(RwLock::new(Vec::new()));
    let applier = Arc::new(WorkerSnapshotApplier::new(
        worker_cfg.clone(),
        worker_certs.clone(),
        worker_handle.clone(),
        worker_cert_ver.clone(),
        worker_auth_slot.clone(),
        worker_snap_store.clone(),
        worker_applied_state.clone(),
        worker_ready.clone(),
        worker_listener_mismatch.clone(),
        worker_drift_reasons.clone(),
    ));
    // Record complete startup listeners: default HTTP/admin, no HTTPS, no HTTP/3, no L4 streams (R3-7).
    let def_settings = raahi_core::Settings::default();
    applier.set_bound_listeners(BoundListeners {
        http_addr: def_settings.proxy_http_addr,
        http_overridden: false,
        https_addr: None,
        https_overridden: false,
        http3_enabled: false,
        http3_overridden: false,
        admin_addr: def_settings.admin_addr,
        admin_overridden: false,
        stream_addrs: HashSet::new(),
    });

    let sync_svc = SnapshotSyncService::new(
        primary_api.url.clone(),
        Some(rpc_token.clone()),
        None,
        worker_handle.clone(),
        applier.clone(),
    )
    .with_fallback_poll_interval(Duration::from_millis(150));
    let (sync_shutdown, sync_rx) = watch::channel(false);
    let sync_task = tokio::spawn(async move {
        sync_svc.run(sync_rx).await;
    });

    wait_until(Duration::from_secs(5), "worker initial sync", || async {
        worker_ready.load(Ordering::Acquire)
    })
    .await;

    let client = reqwest::Client::new();

    // --- R2-1: Worker MUST NOT authenticate against its local SQLite DB! ---
    let evil_login = client
        .post(format!("{}/api/v1/auth/login", worker_api.url))
        .json(&json!({
            "email": "former@example.com",
            "password": "worker-local-password"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        evil_login.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "R2-1: worker must never authenticate against its local SQLite DB"
    );

    // --- R2-1: Worker forwards valid Primary login -> works IMMEDIATELY on Worker & Primary ---
    let good_login = client
        .post(format!("{}/api/v1/auth/login", worker_api.url))
        .json(&json!({
            "email": "admin@example.com",
            "password": "primary-admin-password"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(good_login.status(), reqwest::StatusCode::OK);
    let cookie1 = good_login
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    assert!(cookie1.starts_with("raahi_session=cs1."));

    for url in [&worker_api.url, &primary_api.url] {
        let me = client
            .get(format!("{url}/api/v1/auth/me"))
            .header(reqwest::header::COOKIE, &cookie1)
            .send()
            .await
            .unwrap();
        assert_eq!(me.status(), reqwest::StatusCode::OK);
        let body: Value = me.json().await.unwrap();
        assert_eq!(body["user"]["email"], "admin@example.com");
        assert_eq!(body["role"], "admin");
    }

    // --- R2-3: Worker logout WITHOUT gossip durably revokes on Primary AND across restart ---
    let logout = client
        .post(format!("{}/api/v1/auth/logout", worker_api.url))
        .header(reqwest::header::COOKIE, &cookie1)
        .send()
        .await
        .unwrap();
    assert_eq!(logout.status(), reqwest::StatusCode::OK);

    // Immediately rejected on Primary (without gossip!) and Worker.
    assert_eq!(
        client
            .get(format!("{}/api/v1/auth/me", primary_api.url))
            .header(reqwest::header::COOKIE, &cookie1)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        client
            .get(format!("{}/api/v1/auth/me", worker_api.url))
            .header(reqwest::header::COOKIE, &cookie1)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::UNAUTHORIZED
    );

    // Simulate Primary restart (brand-new AuthState with empty in-memory revoked_sessions)
    // on the same SQLite DB: logged-out cookie1 MUST STILL be rejected!
    let restarted_primary = spawn_api(
        primary_db.clone(),
        primary_handle.clone(),
        cluster_id,
        Some(secret.clone()),
        None,
        config_handle(ProxyConfig::default()),
        CertHandle::new(CertStore::from_certs(vec![], None)),
        Arc::new(Metrics::new()),
        Arc::new(RwLock::new(None)),
        Arc::new(AtomicU64::new(0)),
        Arc::new(AtomicBool::new(true)),
        Arc::new(ArcSwap::from_pointee(None)),
    )
    .await;
    assert_eq!(
        client
            .get(format!("{}/api/v1/auth/me", restarted_primary.url))
            .header(reqwest::header::COOKIE, &cookie1)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "R2-3: logged-out session must remain revoked after Primary restart"
    );
    restarted_primary.stop().await;

    // --- R2-2: Admin password reset invalidates existing cs1.* cookies on Primary & Worker ---
    let login2 = client
        .post(format!("{}/api/v1/auth/login", primary_api.url))
        .json(&json!({
            "email": "admin@example.com",
            "password": "primary-admin-password"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(login2.status(), reqwest::StatusCode::OK);
    let cookie2 = login2
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    // Wait for Worker to see cookie2 in replicated active_sessions.
    wait_until(Duration::from_secs(5), "worker accepts cookie2", || async {
        client
            .get(format!("{}/api/v1/auth/me", worker_api.url))
            .header(reqwest::header::COOKIE, &cookie2)
            .send()
            .await
            .is_ok_and(|r| r.status() == reqwest::StatusCode::OK)
    })
    .await;

    // Reset admin's password on Primary.
    let reset = client
        .put(format!("{}/api/v1/users/1", primary_api.url))
        .header(reqwest::header::COOKIE, &cookie2)
        .json(&json!({
            "email": "admin@example.com",
            "name": "Admin",
            "role": "admin",
            "password": "brand-new-password-456"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reset.status(), reqwest::StatusCode::OK);

    // Primary immediately rejects cookie2; Worker rejects cookie2 once snapshot syncs.
    assert_eq!(
        client
            .get(format!("{}/api/v1/auth/me", primary_api.url))
            .header(reqwest::header::COOKIE, &cookie2)
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::UNAUTHORIZED
    );
    wait_until(
        Duration::from_secs(5),
        "R2-2: worker rejects cookie2 after password reset",
        || async {
            client
                .get(format!("{}/api/v1/auth/me", worker_api.url))
                .header(reqwest::header::COOKIE, &cookie2)
                .send()
                .await
                .is_ok_and(|r| r.status() == reqwest::StatusCode::UNAUTHORIZED)
        },
    )
    .await;

    // --- R2-8: Late stream route on Primary makes Worker /readyz return 503 with listener_restart_required ---
    let login3 = client
        .post(format!("{}/api/v1/auth/login", primary_api.url))
        .json(&json!({
            "email": "admin@example.com",
            "password": "brand-new-password-456"
        }))
        .send()
        .await
        .unwrap();
    let cookie3 = login3
        .headers()
        .get(reqwest::header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();

    let svc: Value = client
        .post(format!("{}/api/v1/services", primary_api.url))
        .header(reqwest::header::COOKIE, &cookie3)
        .json(&json!({ "name": "tcp-backend" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let svc_id = svc["id"].as_i64().unwrap();
    client
        .post(format!("{}/api/v1/stream-routes", primary_api.url))
        .header(reqwest::header::COOKIE, &cookie3)
        .json(&json!({
            "name": "pg-stream",
            "listen_addr": "127.0.0.1:19432",
            "service_id": svc_id,
            "enabled": true
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    wait_until(
        Duration::from_secs(5),
        "R2-8: worker marks /readyz=503 when unbound L4 stream route arrives",
        || async { worker_listener_mismatch.load(Ordering::Acquire) },
    )
    .await;
    let ready_resp = client
        .get(format!("{}/readyz", worker_api.url))
        .send()
        .await
        .unwrap();
    assert_eq!(
        ready_resp.status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );
    let ready_json: Value = ready_resp.json().await.unwrap();
    assert_eq!(ready_json["listener_restart_required"], json!(true));

    let _ = sync_shutdown.send(true);
    let _ = sync_task.await;
    worker_api.stop().await;
    primary_api.stop().await;
}

// ============================================================================
// Test 8: Round 3 Regressions (R3-3 dirty 503, R3-7 HTTPS/HTTP/HTTP3 listener drift,
//         R3-10 worker auth staleness, R3-13 unified cluster status & readiness)
// ============================================================================
#[tokio::test]
async fn test_r3_dirty_snapshot_503_listener_drift_and_auth_staleness() {
    let secret = "r3-secret".to_string();
    let cluster_id = "r3-checks";
    let rpc_token = derive_rpc_token(cluster_id, &secret);

    // 1. R3-3: Primary with dirty snapshot that cannot be republished MUST return 503 (never stale 304!).
    {
        let store = Store::connect("sqlite::memory:").await.unwrap();
        let config = config_handle(store.build_snapshot().await.unwrap());
        let (_, discovery_handle, publisher, discovery_registry) =
            DiscoveryService::new("sqlite::memory:".into(), store.clone(), config.clone());
        let (_, primary_handle) = ClusterService::new(
            ClusterConfig {
                role: ClusterRole::Primary,
                node_id: "r3-dirty-primary".into(),
                cluster_id: cluster_id.into(),
                secret: Some(secret.clone()),
                ..Default::default()
            },
            ClusterBridges::default(),
        );
        let (tx, _) = broadcast::channel(16);
        let (_sd_tx, sd_rx) = watch::channel(false);
        let state = AppState {
            store: store.clone(),
            config,
            metrics: Arc::new(Metrics::new()),
            cert_handle: CertHandle::new(CertStore::from_certs(vec![], None)),
            acme_handle: AcmeHandle::default(),
            discovery_handle,
            discovery_registry,
            publisher,
            ui_dir: None,
            auth: Arc::new(AuthState::with_cluster_secret(
                None,
                false,
                None,
                cluster_id,
                Some(secret.as_str()),
            )),
            cluster: primary_handle,
            peer_client: PeerClient::default_with_secret(Some(derive_telemetry_token(
                cluster_id, &secret,
            ))),
            cluster_rpc_token: Some(rpc_token.clone()),
            cluster_telemetry_token: Some(derive_telemetry_token(cluster_id, &secret)),
            primary_incarnation: "inc-dirty".into(),
            primary_url: None,
            cert_version: Arc::new(AtomicU64::new(0)),
            cluster_events_tx: tx,
            cluster_snapshot: Arc::new(ArcSwap::from_pointee(None)),
            applied_state: Arc::new(ArcSwap::from_pointee(AppliedClusterState::default())),
            snapshot_build_lock: Arc::new(tokio::sync::Mutex::new(())),
            snapshot_dirty: Arc::new(AtomicBool::new(false)),
            published_cfg_version: Arc::new(AtomicU64::new(0)),
            published_cert_version: Arc::new(AtomicU64::new(0)),
            published_auth_version: Arc::new(AtomicU64::new(0)),
            committed_sync: Arc::new(raahi_api::CommittedSyncState::default()),
            snapshot_builds: Arc::new(AtomicU64::new(0)),
            snapshot_notify: Arc::new(tokio::sync::Notify::new()),
            sync_status: Arc::new(SnapshotSyncStatus::default()),
            listener_restart_required: Arc::new(AtomicBool::new(false)),
            listener_drift_reasons: Arc::new(RwLock::new(Vec::new())),
            http3_bind_failed: Arc::new(AtomicBool::new(false)),
            ready: Arc::new(AtomicBool::new(true)),
            shutdown_rx: sd_rx,
        };
        let initial_snap = raahi_api::refresh_cluster_snapshot(&state).await.unwrap();
        let etag = initial_snap.etag();
        // Close DB pool so subsequent refresh fails, then mark snapshot_dirty = true!
        store.pool().close().await;
        state.snapshot_dirty.store(true, Ordering::Release);

        let app = build_router(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let resp = reqwest::Client::new()
            .get(format!("http://{addr}/internal/cluster/snapshot"))
            .header(CLUSTER_SECRET_HEADER, &rpc_token)
            .header(reqwest::header::IF_NONE_MATCH, &etag)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
            "R3-3: dirty unpublishable snapshot must return 503 instead of stale 304"
        );
        srv.abort();
    }

    // 3. R3-7, R3-10, R3-13: Worker HTTPS/HTTP/HTTP3 listener drift, auth staleness, and unified status/readyz!
    {
        let worker_cfg = config_handle(ProxyConfig::default());
        let worker_certs = CertHandle::new(CertStore::from_certs(vec![], None));
        let worker_cert_ver = Arc::new(AtomicU64::new(0));
        let worker_ready = Arc::new(AtomicBool::new(false));
        let worker_mismatch = Arc::new(AtomicBool::new(false));
        let worker_reasons = Arc::new(RwLock::new(Vec::new()));
        let worker_applied = Arc::new(ArcSwap::from_pointee(AppliedClusterState::default()));
        let worker_snap_store = Arc::new(ArcSwap::from_pointee(None));
        let worker_auth = Arc::new(
            AuthState::new_worker(cluster_id, Some(secret.as_str()))
                .with_worker_auth_max_staleness(2),
        );
        let worker_auth_slot = Arc::new(RwLock::new(Some(worker_auth.clone())));

        let (_, worker_handle) = ClusterService::new(
            ClusterConfig {
                role: ClusterRole::Worker,
                node_id: "r3-worker".into(),
                cluster_id: cluster_id.into(),
                secret: Some(secret.clone()),
                ..Default::default()
            },
            ClusterBridges::default(),
        );

        let applier = WorkerSnapshotApplier::new(
            worker_cfg.clone(),
            worker_certs.clone(),
            worker_handle.clone(),
            worker_cert_ver.clone(),
            worker_auth_slot.clone(),
            worker_snap_store.clone(),
            worker_applied.clone(),
            worker_ready.clone(),
            worker_mismatch.clone(),
            worker_reasons.clone(),
        );
        applier.set_bound_listeners(BoundListeners {
            http_addr: "0.0.0.0:8080".into(),
            http_overridden: false,
            https_addr: Some("0.0.0.0:8443".into()),
            https_overridden: false,
            http3_enabled: false,
            http3_overridden: false,
            admin_addr: "127.0.0.1:9080".into(),
            admin_overridden: false,
            stream_addrs: HashSet::new(),
        });

        // Build snapshot changing HTTPS port (8443 -> 443) and enabling HTTP/3 (R3-7).
        let mut snap = ClusterSnapshot {
            primary_incarnation: "inc-live-9".into(),
            version: 11,
            cert_version: 3,
            config_hash: String::new(),
            cert_hash: String::new(),
            config: ProxyConfig {
                version: 11,
                settings: raahi_core::Settings {
                    proxy_http_addr: "0.0.0.0:8080".into(),
                    proxy_https_addr: Some("0.0.0.0:443".into()),
                    http3_enabled: true,
                    admin_addr: "127.0.0.1:9080".into(),
                    ..Default::default()
                },
                ..Default::default()
            },
            certificates: vec![],
            active_certificate_id: None,
            auth: Some(raahi_core::ClusterAuthSnapshot {
                admin_token_hash: None,
                has_users: false,
                sso: None,
                users: vec![],
                active_sessions: vec![],
            }),
        };
        snap.compute_hashes();
        let snap_bytes = serde_json::to_vec(&snap).unwrap();

        // Apply with a 10-second-old cache timestamp -> auth is immediately stale (> 2s, R3-10)!
        let old_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .saturating_sub(10);
        use raahi_cluster::SnapshotApplier as _;
        applier
            .apply_cached_snapshot_json(&snap_bytes, old_ts)
            .unwrap();

        assert!(worker_mismatch.load(Ordering::Acquire));
        let reasons = worker_reasons.read().unwrap().clone();
        assert!(
            reasons.iter().any(|r| r.contains("proxy_https_addr")),
            "R3-7: expected proxy_https_addr drift reason, got {reasons:?}"
        );
        assert!(
            reasons.iter().any(|r| r.contains("http3_enabled")),
            "R3-7: expected http3_enabled drift reason, got {reasons:?}"
        );
        assert!(
            worker_auth.is_auth_stale(),
            "R3-10: 10s-old cached auth must be stale under 2s max staleness"
        );

        // Verify /readyz and /api/v1/cluster/status agree and report incarnation + stale auth (R3-13).
        let store = Store::connect("sqlite::memory:").await.unwrap();
        let (_, discovery_handle, publisher, discovery_registry) =
            DiscoveryService::new("sqlite::memory:".into(), store.clone(), worker_cfg.clone());
        let (tx, _) = broadcast::channel(16);
        let (_sd_tx, sd_rx) = watch::channel(false);
        let state = AppState {
            store,
            config: worker_cfg,
            metrics: Arc::new(Metrics::new()),
            cert_handle: worker_certs,
            acme_handle: AcmeHandle::default(),
            discovery_handle,
            discovery_registry,
            publisher,
            ui_dir: None,
            auth: worker_auth.clone(),
            cluster: worker_handle,
            peer_client: PeerClient::default_with_secret(None),
            cluster_rpc_token: Some(rpc_token),
            cluster_telemetry_token: Some(derive_telemetry_token(cluster_id, &secret)),
            primary_incarnation: String::new(),
            primary_url: Some("https://primary:9080".into()),
            cert_version: worker_cert_ver,
            cluster_events_tx: tx,
            cluster_snapshot: worker_snap_store,
            applied_state: worker_applied,
            snapshot_build_lock: Arc::new(tokio::sync::Mutex::new(())),
            snapshot_dirty: Arc::new(AtomicBool::new(false)),
            published_cfg_version: Arc::new(AtomicU64::new(0)),
            published_cert_version: Arc::new(AtomicU64::new(0)),
            published_auth_version: Arc::new(AtomicU64::new(0)),
            committed_sync: Arc::new(raahi_api::CommittedSyncState::default()),
            snapshot_builds: Arc::new(AtomicU64::new(0)),
            snapshot_notify: Arc::new(tokio::sync::Notify::new()),
            sync_status: Arc::new(SnapshotSyncStatus::default()),
            listener_restart_required: worker_mismatch,
            listener_drift_reasons: worker_reasons,
            http3_bind_failed: Arc::new(AtomicBool::new(false)),
            ready: worker_ready,
            shutdown_rx: sd_rx,
        };
        let app = build_router(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = reqwest::Client::new();
        // Admin API fails closed with 503 while Worker auth is stale (R3-10)!
        let stale_api = client
            .get(format!("http://{addr}/api/v1/cluster/status"))
            .send()
            .await
            .unwrap();
        assert_eq!(stale_api.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);

        // Confirm authoritative sync -> auth becomes fresh, status works, and reports
        // applied incarnation ("inc-live-9"), converged versions, AND ready == false (listener drift)!
        let now_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        applier.confirm_authoritative_sync(now_ts);
        assert!(!worker_auth.is_auth_stale());

        // Simulate a 304 revision bump (11 -> 15, cert 3 -> 4) without rebuilding runtime (R3-13).
        applier.apply_not_modified_versions("inc-live-9", 15, 4);

        let status: Value = client
            .get(format!("http://{addr}/api/v1/cluster/status"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let readyz_resp = client
            .get(format!("http://{addr}/readyz"))
            .send()
            .await
            .unwrap();
        assert_eq!(
            readyz_resp.status(),
            reqwest::StatusCode::SERVICE_UNAVAILABLE
        );
        let readyz: Value = readyz_resp.json().await.unwrap();

        assert_eq!(status["incarnation"], json!("inc-live-9"));
        assert_eq!(status["config_version"], json!(15));
        assert_eq!(status["cert_version"], json!(4));
        assert_eq!(status["ready"], readyz["ready"]);
        assert_eq!(status["ready"], json!(false));
        assert_eq!(status["listener_restart_required"], json!(true));
        srv.abort();
    }
}

// ============================================================================
// Test 9: Round 4 Regressions (R4-1/R4-8 unified publication recovery & 503,
//         R4-5 SSE auth re-validation on revocation, R4-7 HTTP/3 bind failure,
//         R4-10 ALPN min-peers & unbound-HTTPS worker refusal)
// ============================================================================
#[tokio::test]
async fn test_r4_publication_recovery_sse_revocation_http3_bind_and_alpn_gating() {
    let secret = "r4-secret".to_string();
    let cluster_id = "r4-checks";
    let rpc_token = derive_rpc_token(cluster_id, &secret);

    // 1. R4-1, R4-5, R4-7, R4-8: Primary snapshot recovery, SSE stream termination on
    //    revocation, and HTTP/3 bind failure readiness reporting.
    {
        let store = Store::connect("sqlite::memory:").await.unwrap();
        let config = config_handle(store.build_snapshot().await.unwrap());
        let (_, discovery_handle, publisher, discovery_registry) =
            DiscoveryService::new("sqlite::memory:".into(), store.clone(), config.clone());
        let (_, primary_handle) = ClusterService::new(
            ClusterConfig {
                role: ClusterRole::Primary,
                node_id: "r4-primary".into(),
                cluster_id: cluster_id.into(),
                secret: Some(secret.clone()),
                ..Default::default()
            },
            ClusterBridges::default(),
        );
        let (tx, mut events_rx) = broadcast::channel(16);
        let (_sd_tx, sd_rx) = watch::channel(false);
        let http3_bind_failed = Arc::new(AtomicBool::new(false));
        let auth = Arc::new(AuthState::with_cluster_secret(
            None,
            false,
            None,
            cluster_id,
            Some(secret.as_str()),
        ));
        let state = AppState {
            store: store.clone(),
            config,
            metrics: Arc::new(Metrics::new()),
            cert_handle: CertHandle::new(CertStore::from_certs(vec![], None)),
            acme_handle: AcmeHandle::default(),
            discovery_handle,
            discovery_registry,
            publisher,
            ui_dir: None,
            auth: auth.clone(),
            cluster: primary_handle.clone(),
            peer_client: PeerClient::default_with_secret(Some(derive_telemetry_token(
                cluster_id, &secret,
            ))),
            cluster_rpc_token: Some(rpc_token.clone()),
            cluster_telemetry_token: Some(derive_telemetry_token(cluster_id, &secret)),
            primary_incarnation: "inc-r4".into(),
            primary_url: None,
            cert_version: Arc::new(AtomicU64::new(0)),
            cluster_events_tx: tx,
            cluster_snapshot: Arc::new(ArcSwap::from_pointee(None)),
            applied_state: Arc::new(ArcSwap::from_pointee(AppliedClusterState::default())),
            snapshot_build_lock: Arc::new(tokio::sync::Mutex::new(())),
            snapshot_dirty: Arc::new(AtomicBool::new(false)),
            published_cfg_version: Arc::new(AtomicU64::new(0)),
            published_cert_version: Arc::new(AtomicU64::new(0)),
            published_auth_version: Arc::new(AtomicU64::new(0)),
            committed_sync: Arc::new(raahi_api::CommittedSyncState::default()),
            snapshot_builds: Arc::new(AtomicU64::new(0)),
            snapshot_notify: Arc::new(tokio::sync::Notify::new()),
            sync_status: Arc::new(SnapshotSyncStatus::default()),
            listener_restart_required: Arc::new(AtomicBool::new(false)),
            listener_drift_reasons: Arc::new(RwLock::new(Vec::new())),
            http3_bind_failed: http3_bind_failed.clone(),
            ready: Arc::new(AtomicBool::new(true)),
            shutdown_rx: sd_rx,
        };
        let initial_snap = raahi_api::refresh_cluster_snapshot(&state).await.unwrap();
        let initial_etag = initial_snap.etag();
        // Drain any initial event.
        while events_rx.try_recv().is_ok() {}

        let app = build_router(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let client = reqwest::Client::new();

        // R4-7: Runtime HTTP/3 bind failure marks /readyz 503 and /api/v1/cluster/status not ready.
        http3_bind_failed.store(true, Ordering::Release);
        let readyz = client
            .get(format!("http://{addr}/readyz"))
            .send()
            .await
            .unwrap();
        assert_eq!(readyz.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
        let readyz_json: Value = readyz.json().await.unwrap();
        assert_eq!(readyz_json["ready"], json!(false));
        assert_eq!(readyz_json["http3_bind_failed"], json!(true));
        let status_json: Value = client
            .get(format!("http://{addr}/api/v1/cluster/status"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(status_json["ready"], json!(false));
        assert_eq!(status_json["http3_bind_failed"], json!(true));
        http3_bind_failed.store(false, Ordering::Release);

        // R4-5: Open /api/v1/events SSE stream with valid admin token, then revoke/rotate
        // the admin token -> SSE stream MUST terminate promptly instead of staying open forever!
        let created_tok: Value = client
            .post(format!("http://{addr}/api/v1/admin/token"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let bearer = created_tok["token"].as_str().unwrap().to_string();

        let mut sse_resp = client
            .get(format!("http://{addr}/api/v1/events"))
            .header(reqwest::header::AUTHORIZATION, format!("Bearer {bearer}"))
            .send()
            .await
            .unwrap();
        assert_eq!(sse_resp.status(), reqwest::StatusCode::OK);

        // Rotate the admin token while the SSE stream is open.
        let rotated = client
            .post(format!("http://{addr}/api/v1/admin/token"))
            .header(reqwest::header::AUTHORIZATION, format!("Bearer {bearer}"))
            .send()
            .await
            .unwrap();
        assert_eq!(rotated.status(), reqwest::StatusCode::OK);

        // Drain the SSE body — it must reach EOF cleanly within 2 seconds!
        let eof = tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(chunk) = sse_resp.chunk().await.unwrap() {
                let _ = chunk;
            }
        })
        .await;
        assert!(
            eof.is_ok(),
            "R4-5: open /api/v1/events SSE stream must terminate when admin token is rotated"
        );

        // R4-1, R4-8, R5-1: Simulate a handler that committed a SQLite auth write and
        // was cancelled before notify_auth_changed could run. Drain prior SSE events first,
        // then pull /internal/cluster/snapshot with the previous ETag -> must recover via
        // unified publish_cluster_snapshot (200 OK with new user) AND emit SSE notification!
        let prev_resp = client
            .get(format!("http://{addr}/internal/cluster/snapshot"))
            .header(CLUSTER_SECRET_HEADER, &rpc_token)
            .send()
            .await
            .unwrap();
        assert_eq!(prev_resp.status(), reqwest::StatusCode::OK);
        let prev_etag = prev_resp
            .headers()
            .get(reqwest::header::ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert_ne!(prev_etag, initial_etag);
        while events_rx.try_recv().is_ok() {}

        store
            .create_user(
                "r4-user@example.com",
                "R4 User",
                raahi_core::Role::Viewer,
                None,
            )
            .await
            .unwrap();
        let recovered = client
            .get(format!("http://{addr}/internal/cluster/snapshot"))
            .header(CLUSTER_SECRET_HEADER, &rpc_token)
            .header(reqwest::header::IF_NONE_MATCH, &prev_etag)
            .send()
            .await
            .unwrap();
        assert_eq!(recovered.status(), reqwest::StatusCode::OK);
        let recovered_etag = recovered
            .headers()
            .get(reqwest::header::ETAG)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert_ne!(recovered_etag, prev_etag);
        let recovered_body = recovered.text().await.unwrap();
        assert!(
            recovered_body.contains("r4-user@example.com"),
            "R4-1/R5-1: recovered snapshot must contain the committed auth change"
        );
        assert!(
            events_rx.try_recv().is_ok(),
            "R4-8: snapshot handler recovery must emit cluster SSE notification for other Workers"
        );

        // R4-1/R5-1: If SQLite becomes unavailable, snapshot check MUST fail closed with 503.
        store.pool().close().await;
        let unpublishable = client
            .get(format!("http://{addr}/internal/cluster/snapshot"))
            .header(CLUSTER_SECRET_HEADER, &rpc_token)
            .header(reqwest::header::IF_NONE_MATCH, &recovered_etag)
            .send()
            .await
            .unwrap();
        assert_eq!(
            unpublishable.status(),
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
            "R4-1/R5-1: unavailable DB must return 503, never stale 304"
        );
        srv.abort();
    }

    // 2. R4-10: ACME ALPN barrier requires `min_alpn_peers` and rejects Workers without HTTPS listener.
    {
        install_crypto_provider();
        let alpn_a = AlpnChallengeRegistry::default();
        let alpn_b = AlpnChallengeRegistry::default();
        let addr_a = free_udp_addr();
        let addr_b = free_udp_addr();
        let alpn_secret = "r4-alpn-secret".to_string();

        // Isolated primary with min_alpn_peers = 1 and 0 peers MUST fail the barrier.
        let solo_primary = RunningCluster::start(
            ClusterConfig {
                role: ClusterRole::Primary,
                node_id: "r4-alpn-solo".into(),
                cluster_id: "r4-alpn-solo".into(),
                gossip_addr: Some(free_udp_addr()),
                seeds: vec![],
                secret: Some(alpn_secret.clone()),
                gossip_interval: Duration::from_millis(50),
                min_alpn_peers: 1,
                ..Default::default()
            },
            ClusterBridges::default().with_alpn(Arc::new(CoreAlpnBridge::new(
                AlpnChallengeRegistry::default(),
                Arc::new(AtomicBool::new(true)),
            ))),
        );
        assert!(
            !solo_primary
                .handle
                .wait_alpn_propagated("solo.example.com", "deadbeef", Duration::from_millis(300))
                .await,
            "R4-10: min_alpn_peers=1 must fail barrier when 0 live peers exist"
        );
        solo_primary.stop().await;

        // Primary + Worker where Worker has https_listener_bound = false: Worker refuses to
        // install or ACK even a valid TLS-ALPN-01 challenge!
        let node_a = RunningCluster::start(
            ClusterConfig {
                role: ClusterRole::Primary,
                node_id: "r4-alpn-a".into(),
                cluster_id: "r4-alpn-pair".into(),
                gossip_addr: Some(addr_a),
                seeds: vec![addr_b.to_string()],
                secret: Some(alpn_secret.clone()),
                gossip_interval: Duration::from_millis(50),
                min_alpn_peers: 1,
                ..Default::default()
            },
            ClusterBridges::default().with_alpn(Arc::new(CoreAlpnBridge::new(
                alpn_a.clone(),
                Arc::new(AtomicBool::new(true)),
            ))),
        );
        let worker_https_bound = Arc::new(AtomicBool::new(false));
        let node_b = RunningCluster::start(
            ClusterConfig {
                role: ClusterRole::Worker,
                node_id: "r4-alpn-b".into(),
                cluster_id: "r4-alpn-pair".into(),
                gossip_addr: Some(addr_b),
                seeds: vec![addr_a.to_string()],
                secret: Some(alpn_secret),
                gossip_interval: Duration::from_millis(50),
                ..Default::default()
            },
            ClusterBridges::default().with_alpn(Arc::new(CoreAlpnBridge::new(
                alpn_b.clone(),
                worker_https_bound.clone(),
            ))),
        );
        wait_for_live_peers(&node_a.handle, &node_b.handle, Duration::from_secs(8)).await;

        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec!["r4-alpn.example.com".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let challenge = AlpnChallengeCertificate {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
        };
        let digest = alpn_cert_digest(&challenge.cert_pem, &challenge.key_pem);
        alpn_a.insert("r4-alpn.example.com", challenge);

        assert!(
            !node_a
                .handle
                .wait_alpn_propagated("r4-alpn.example.com", &digest, Duration::from_millis(500))
                .await,
            "R4-10: Worker without bound HTTPS listener must refuse to ACK ALPN challenge"
        );
        assert!(alpn_b.get("r4-alpn.example.com").is_none());

        node_a.stop().await;
        node_b.stop().await;
    }
}

// ============================================================================
// Test 10: Round 5 Regressions (R5-1 pre-commit publication ordering, R5-2 Primary
//          auth reconciliation after cancelled first-user & token rotation, R5-9
//          concurrent auth publication coalescing)
// ============================================================================
#[tokio::test]
async fn test_r5_committed_auth_version_primary_reconcile_and_coalescing() {
    let secret = "r5-secret".to_string();
    let cluster_id = "r5-checks";
    let rpc_token = derive_rpc_token(cluster_id, &secret);

    let store = Store::connect("sqlite::memory:").await.unwrap();
    let config = config_handle(store.build_snapshot().await.unwrap());
    let (_, discovery_handle, publisher, discovery_registry) =
        DiscoveryService::new("sqlite::memory:".into(), store.clone(), config.clone());
    let (_, primary_handle) = ClusterService::new(
        ClusterConfig {
            role: ClusterRole::Primary,
            node_id: "r5-primary".into(),
            cluster_id: cluster_id.into(),
            secret: Some(secret.clone()),
            ..Default::default()
        },
        ClusterBridges::default(),
    );
    let (tx, mut events_rx) = broadcast::channel(32);
    let (_sd_tx, sd_rx) = watch::channel(false);
    let auth = Arc::new(AuthState::with_cluster_secret(
        None,
        false,
        None,
        cluster_id,
        Some(secret.as_str()),
    ));
    let snapshot_builds = Arc::new(AtomicU64::new(0));
    let state = AppState {
        store: store.clone(),
        config,
        metrics: Arc::new(Metrics::new()),
        cert_handle: CertHandle::new(CertStore::from_certs(vec![], None)),
        acme_handle: AcmeHandle::default(),
        discovery_handle,
        discovery_registry,
        publisher,
        ui_dir: None,
        auth: auth.clone(),
        cluster: primary_handle,
        peer_client: PeerClient::default_with_secret(Some(derive_telemetry_token(
            cluster_id, &secret,
        ))),
        cluster_rpc_token: Some(rpc_token.clone()),
        cluster_telemetry_token: Some(derive_telemetry_token(cluster_id, &secret)),
        primary_incarnation: "inc-r5".into(),
        primary_url: None,
        cert_version: Arc::new(AtomicU64::new(0)),
        cluster_events_tx: tx,
        cluster_snapshot: Arc::new(ArcSwap::from_pointee(None)),
        applied_state: Arc::new(ArcSwap::from_pointee(AppliedClusterState::default())),
        snapshot_build_lock: Arc::new(tokio::sync::Mutex::new(())),
        snapshot_dirty: Arc::new(AtomicBool::new(false)),
        published_cfg_version: Arc::new(AtomicU64::new(0)),
        published_cert_version: Arc::new(AtomicU64::new(0)),
        published_auth_version: Arc::new(AtomicU64::new(0)),
        committed_sync: Arc::new(raahi_api::CommittedSyncState::default()),
        snapshot_builds: snapshot_builds.clone(),
        snapshot_notify: Arc::new(tokio::sync::Notify::new()),
        sync_status: Arc::new(SnapshotSyncStatus::default()),
        listener_restart_required: Arc::new(AtomicBool::new(false)),
        listener_drift_reasons: Arc::new(RwLock::new(Vec::new())),
        http3_bind_failed: Arc::new(AtomicBool::new(false)),
        ready: Arc::new(AtomicBool::new(true)),
        shutdown_rx: sd_rx,
    };

    let s0 = raahi_api::publish_cluster_snapshot(&state, true, true)
        .await
        .unwrap();
    let e0 = s0.etag();
    while events_rx.try_recv().is_ok() {}

    let state_for_test = state.clone();
    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let client = reqwest::Client::new();

    // Initially open mode works (no users, no token).
    assert_eq!(
        client
            .get(format!("http://{addr}/api/v1/services"))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );

    // R5-1 & R5-2: Simulate a publication running BEFORE the SQLite write commits,
    // followed by the first admin user committing in SQLite and the handler cancelling
    // BEFORE updating `auth.has_users` or calling `notify_auth_changed`!
    let _precommit = raahi_api::publish_cluster_snapshot(&state_for_test, true, true)
        .await
        .unwrap();
    let u1 = store
        .create_user(
            "first-admin@example.com",
            "Admin",
            raahi_core::Role::Admin,
            Some("pw-hash-1"),
        )
        .await
        .unwrap();
    // Notice `auth.has_users` is STILL `false` before reconciliation — Primary must NOT
    // stay open! The very next unauthenticated request must reconcile from SQLite and return 401!
    assert_eq!(
        client
            .get(format!("http://{addr}/api/v1/services"))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "R5-2: Primary must reconcile committed first user from SQLite immediately"
    );

    // R5-1: Pulling /internal/cluster/snapshot with pre-commit ETag E0 MUST return 200 (never 304)
    // and include the committed user AND emit an SSE notification!
    let post_u1 = client
        .get(format!("http://{addr}/internal/cluster/snapshot"))
        .header(CLUSTER_SECRET_HEADER, &rpc_token)
        .header(reqwest::header::IF_NONE_MATCH, &e0)
        .send()
        .await
        .unwrap();
    assert_eq!(post_u1.status(), reqwest::StatusCode::OK);
    assert!(
        post_u1
            .text()
            .await
            .unwrap()
            .contains("first-admin@example.com")
    );
    assert!(events_rx.try_recv().is_ok());

    // Delete u1 directly in SQLite so we can bootstrap an admin token + real password user via HTTP.
    store.delete_user(u1.id).await.unwrap();
    let tok_resp: Value = client
        .post(format!("http://{addr}/api/v1/admin/token"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let old_token = tok_resp["token"].as_str().unwrap().to_string();
    assert_eq!(
        client
            .get(format!("http://{addr}/api/v1/services"))
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Bearer {old_token}")
            )
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::OK
    );

    // R5-1 (password reset ordering): Create real user u2, log in to mint a durable session,
    // publish snapshot E2, run a pre-commit publish, then reset password directly in SQLite
    // WITHOUT calling notify_auth_changed -> snapshot poll with E2 MUST return 200 with
    // active_sessions emptied (never stale 304!).
    let u2_val: Value = client
        .post(format!("http://{addr}/api/v1/users"))
        .header(
            reqwest::header::AUTHORIZATION,
            format!("Bearer {old_token}"),
        )
        .json(&json!({
            "email": "reset-user@example.com",
            "name": "Reset User",
            "role": "admin",
            "password": "initial-password-123"
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let u2_id = u2_val["id"].as_i64().unwrap();
    let login_ok = client
        .post(format!("http://{addr}/api/v1/auth/login"))
        .json(&json!({
            "email": "reset-user@example.com",
            "password": "initial-password-123"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(login_ok.status(), reqwest::StatusCode::OK);

    let s2 = raahi_api::publish_cluster_snapshot(&state_for_test, true, true)
        .await
        .unwrap();
    let e2 = s2.etag();
    assert_eq!(s2.auth.as_ref().unwrap().active_sessions.len(), 1);
    let _precommit2 = raahi_api::publish_cluster_snapshot(&state_for_test, true, true)
        .await
        .unwrap();
    store
        .update_user_and_clear_sessions(
            u2_id,
            "reset-user@example.com",
            "Reset User",
            raahi_core::Role::Admin,
            Some("pw-hash-2"),
        )
        .await
        .unwrap();
    let post_reset = client
        .get(format!("http://{addr}/internal/cluster/snapshot"))
        .header(CLUSTER_SECRET_HEADER, &rpc_token)
        .header(reqwest::header::IF_NONE_MATCH, &e2)
        .send()
        .await
        .unwrap();
    assert_eq!(
        post_reset.status(),
        reqwest::StatusCode::OK,
        "R5-1: committed password reset after pre-commit publish must invalidate ETag"
    );
    let reset_snap: ClusterSnapshot = post_reset.json().await.unwrap();
    assert!(
        reset_snap.auth.as_ref().unwrap().active_sessions.is_empty(),
        "R5-1: cleared session must be absent from recovered snapshot"
    );

    // R5-2 (cancelled token rotation): Commit a new admin token directly in SQLite
    // WITHOUT updating `auth.admin_hash` -> old token must be rejected immediately!
    store
        .set_admin_token_hash(Some("rotated-hash-in-sqlite-only"))
        .await
        .unwrap();
    assert_eq!(
        client
            .get(format!("http://{addr}/api/v1/services"))
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Bearer {old_token}")
            )
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "R5-2: Primary must reject old admin token immediately after committed SQLite rotation"
    );

    // R5-9: Coalescing concurrent auth publications — commit 5 auth mutations, then fire
    // 8 concurrent `notify_auth_changed` calls -> snapshot_builds must increase by far fewer than 8!
    for i in 0..5 {
        store
            .create_user(
                &format!("coalesce-{i}@example.com"),
                "Coalesce",
                raahi_core::Role::Viewer,
                None,
            )
            .await
            .unwrap();
    }
    let builds_before = snapshot_builds.load(Ordering::Acquire);
    let mut handles = Vec::new();
    for _ in 0..8 {
        let st = state_for_test.clone();
        handles.push(tokio::spawn(async move {
            let _ = raahi_api::notify_auth_changed(&st).await;
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    let builds_delta = snapshot_builds.load(Ordering::Acquire) - builds_before;
    assert!(
        (1..=2).contains(&builds_delta),
        "R5-9: 8 concurrent notify_auth_changed calls should coalesce into 1-2 snapshot builds, got {builds_delta}"
    );
    let latest = state_for_test
        .cluster_snapshot
        .load_full()
        .as_ref()
        .clone()
        .unwrap();
    assert!(
        latest
            .auth
            .as_ref()
            .unwrap()
            .users
            .iter()
            .any(|u| u.email == "coalesce-4@example.com")
    );

    srv.abort();
}

// ============================================================================
// Test 11: Round 6 Regressions (R6-1 stale version rejection, R6-3 mixed-dimension
//          coalescing gossip revisions, R6-4 login/SSO 503 + session cleanup on
//          oversized snapshot failure, R6-5 /admin/status SQLite reconciliation)
// ============================================================================
#[tokio::test]
async fn test_r6_versioned_primary_auth_mixed_coalescing_pub_failure_and_status_reconcile() {
    let secret = "r6-secret".to_string();
    let cluster_id = "r6-checks";
    let rpc_token = derive_rpc_token(cluster_id, &secret);

    // 1. R6-1: Out-of-order / late stale reconciliation (including stale deletion)
    //    cannot overwrite a newer reconciled PrimaryAuthView.
    {
        let auth = AuthState::with_cluster_secret(None, false, None, cluster_id, Some(&secret));
        auth.reconcile_primary_auth_fields(42, Some("hash-token-b".into()), false, None);
        assert_eq!(auth.admin_token_hash().as_deref(), Some("hash-token-b"));
        assert!(auth.enabled());
        assert_eq!(auth.primary_auth_version(), 42);

        // Stale gen 41 with token A must be ignored.
        auth.reconcile_primary_auth_fields(41, Some("hash-token-a".into()), false, None);
        assert_eq!(auth.admin_token_hash().as_deref(), Some("hash-token-b"));
        assert_eq!(auth.primary_auth_version(), 42);

        // Stale gen 41 with None (late token deletion) must NOT revert Primary to open!
        auth.reconcile_primary_auth_fields(41, None, false, None);
        assert_eq!(auth.admin_token_hash().as_deref(), Some("hash-token-b"));
        assert!(auth.enabled());
    }

    // 2. R6-3, R6-4, R6-5: Mixed-dimension coalescing gossip updates, public /admin/status
    //    reconciliation, and 503 + session cleanup on oversized snapshot publication failure.
    {
        let store = Store::connect("sqlite::memory:").await.unwrap();
        let config = config_handle(store.build_snapshot().await.unwrap());
        let (_, discovery_handle, publisher, discovery_registry) =
            DiscoveryService::new("sqlite::memory:".into(), store.clone(), config.clone());

        let gossip_addr = free_udp_addr();
        let primary_cluster = RunningCluster::start(
            ClusterConfig {
                role: ClusterRole::Primary,
                node_id: "r6-primary".into(),
                cluster_id: cluster_id.into(),
                gossip_addr: Some(gossip_addr),
                seeds: vec![],
                secret: Some(secret.clone()),
                gossip_interval: Duration::from_millis(50),
                ..Default::default()
            },
            ClusterBridges::default(),
        );
        let (tx, _) = broadcast::channel(32);
        let (_sd_tx, sd_rx) = watch::channel(false);
        let auth = Arc::new(AuthState::with_cluster_secret(
            None,
            false,
            None,
            cluster_id,
            Some(secret.as_str()),
        ));
        let state = AppState {
            store: store.clone(),
            config: config.clone(),
            metrics: Arc::new(Metrics::new()),
            cert_handle: CertHandle::new(CertStore::from_certs(vec![], None)),
            acme_handle: AcmeHandle::default(),
            discovery_handle,
            discovery_registry,
            publisher,
            ui_dir: None,
            auth: auth.clone(),
            cluster: primary_cluster.handle.clone(),
            peer_client: PeerClient::default_with_secret(Some(derive_telemetry_token(
                cluster_id, &secret,
            ))),
            cluster_rpc_token: Some(rpc_token.clone()),
            cluster_telemetry_token: Some(derive_telemetry_token(cluster_id, &secret)),
            primary_incarnation: "inc-r6".into(),
            primary_url: None,
            cert_version: Arc::new(AtomicU64::new(0)),
            cluster_events_tx: tx,
            cluster_snapshot: Arc::new(ArcSwap::from_pointee(None)),
            applied_state: Arc::new(ArcSwap::from_pointee(AppliedClusterState::default())),
            snapshot_build_lock: Arc::new(tokio::sync::Mutex::new(())),
            snapshot_dirty: Arc::new(AtomicBool::new(false)),
            published_cfg_version: Arc::new(AtomicU64::new(0)),
            published_cert_version: Arc::new(AtomicU64::new(0)),
            published_auth_version: Arc::new(AtomicU64::new(0)),
            committed_sync: Arc::new(raahi_api::CommittedSyncState::default()),
            snapshot_builds: Arc::new(AtomicU64::new(0)),
            snapshot_notify: Arc::new(tokio::sync::Notify::new()),
            sync_status: Arc::new(SnapshotSyncStatus::default()),
            listener_restart_required: Arc::new(AtomicBool::new(false)),
            listener_drift_reasons: Arc::new(RwLock::new(Vec::new())),
            http3_bind_failed: Arc::new(AtomicBool::new(false)),
            ready: Arc::new(AtomicBool::new(true)),
            shutdown_rx: sd_rx,
        };
        let state_for_test = state.clone();
        let app = build_router(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let client = reqwest::Client::new();

        // R6-5: Unannounced admin token commit in SQLite must immediately appear on
        // unauthenticated GET /api/v1/admin/status!
        store
            .set_admin_token_hash(Some("unannounced-token-hash"))
            .await
            .unwrap();
        let status_json: Value = client
            .get(format!("http://{addr}/api/v1/admin/status"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(status_json["auth_enabled"], json!(true));
        assert_eq!(status_json["token_enabled"], json!(true));
        // Reset token back to None, create real admin user for R6-4 while open.
        store.set_admin_token_hash(None).await.unwrap();
        let created_admin = client
            .post(format!("http://{addr}/api/v1/users"))
            .json(&json!({
                "email": "r6-admin@example.com",
                "name": "R6 Admin",
                "role": "admin",
                "password": "r6-valid-password"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(created_admin.status(), reqwest::StatusCode::OK);

        // R6-3: Mixed-dimension coalescing — commit an auth mutation AND bump config version,
        // then run a config-only publish (`update_cfg=true, update_cert=false`) followed by an
        // auth-only publish (`update_cfg=false, update_cert=true`) which coalesces.
        // Gossip metadata MUST reflect BOTH new config_version AND new cert_version!
        let mut bumped_cfg = (*config.load().data).clone();
        bumped_cfg.version += 1;
        let expected_cfg_ver = bumped_cfg.version;
        config.store(bumped_cfg);
        store
            .create_user(
                "r6-gossip@example.com",
                "Gossip",
                raahi_core::Role::Viewer,
                None,
            )
            .await
            .unwrap();
        let pub_snap = raahi_api::publish_cluster_snapshot(&state_for_test, true, false)
            .await
            .unwrap();
        let expected_cert_ver = pub_snap.cert_version;
        assert!(expected_cert_ver > 0);
        // Second call coalesces cleanly without losing cert_version on gossip.
        let _coalesced = raahi_api::publish_cluster_snapshot(&state_for_test, false, true)
            .await
            .unwrap();
        wait_until(
            Duration::from_secs(5),
            "R6-3: gossip advertises both config_version and cert_version",
            || async {
                primary_cluster.handle.peers().await.iter().any(|p| {
                    p.node_id == "r6-primary"
                        && p.config_version == expected_cfg_ver
                        && p.cert_version == expected_cert_ver
                })
            },
        )
        .await;

        // R6-4: Configure SSO, then make snapshot exceed MAX_SNAPSHOT_BYTES
        // so SQLite session insertion succeeds while cluster publication fails!
        let sso_cfg = raahi_core::SsoConfig {
            issuer: "https://idp.r6.example".into(),
            client_id: "r6-cid".into(),
            client_secret: "r6-csec".into(),
            label: "R6".into(),
            auto_provision_role: Some(raahi_core::Role::Viewer),
            allowed_domains: vec!["example.com".into()],
        };
        store.set_sso_config(Some(&sso_cfg)).await.unwrap();
        let sso_digest = raahi_api::sso_policy_digest(&sso_cfg);

        // Insert a 25 MiB WASM module whose base64 JSON serialization (~33.3 MiB) exceeds MAX_SNAPSHOT_BYTES (32 MiB).
        store
            .create_wasm_module(
                "oversized-r6-blob",
                "oversized test",
                &vec![123u8; 25 * 1024 * 1024],
            )
            .await
            .unwrap();

        // Worker-delegated password login MUST return 503 (never 200 with unusable session!)
        // AND must not leave a leaked session row in SQLite.
        let login_fail = client
            .post(format!("http://{addr}/internal/cluster/auth/login"))
            .header(CLUSTER_SECRET_HEADER, &rpc_token)
            .json(&json!({
                "email": "r6-admin@example.com",
                "password": "r6-valid-password",
                "client_ip": "127.0.0.1"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            login_fail.status(),
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
            "R6-4: password login must return 503 when cluster publication fails"
        );

        // Worker-delegated SSO resolve MUST also return 503 and not leak a session row.
        let sso_fail = client
            .post(format!("http://{addr}/internal/cluster/sso/resolve"))
            .header(CLUSTER_SECRET_HEADER, &rpc_token)
            .json(&json!({
                "email": "r6-admin@example.com",
                "name": "R6 Admin",
                "role": "viewer",
                "issuer": sso_cfg.issuer,
                "client_id": sso_cfg.client_id,
                "policy_digest": sso_digest
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            sso_fail.status(),
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
            "R6-4: delegated SSO login must return 503 when cluster publication fails"
        );

        // R7-1: Direct Primary login MUST STILL SUCCEED while snapshot publication is failing
        // so password-only administrators (with no admin token) can sign into Primary and
        // delete the oversized WASM module through the protected HTTP API!
        let direct_login = client
            .post(format!("http://{addr}/api/v1/auth/login"))
            .json(&json!({
                "email": "r6-admin@example.com",
                "password": "r6-valid-password"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            direct_login.status(),
            reqwest::StatusCode::OK,
            "R7-1: direct Primary login must remain available to repair oversized snapshot"
        );
        let admin_cookie = direct_login
            .headers()
            .get(reqwest::header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();

        // Use the Primary-local session through the protected HTTP API to delete the oversized module!
        let mods_list: Value = client
            .get(format!("http://{addr}/api/v1/wasm-modules"))
            .header(reqwest::header::COOKIE, &admin_cookie)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let mod_id = mods_list.as_array().unwrap()[0]["id"].as_i64().unwrap();
        let del_resp = client
            .delete(format!("http://{addr}/api/v1/wasm-modules/{mod_id}"))
            .header(reqwest::header::COOKIE, &admin_cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(del_resp.status(), reqwest::StatusCode::OK);

        // Publication now recovers cleanly AND active_sessions contains ONLY the Primary-local
        // admin repair session (zero leaked sessions from the two 503 delegated attempts!).
        let recovered_snap_resp = client
            .get(format!("http://{addr}/internal/cluster/snapshot"))
            .header(CLUSTER_SECRET_HEADER, &rpc_token)
            .send()
            .await
            .unwrap();
        assert_eq!(recovered_snap_resp.status(), reqwest::StatusCode::OK);
        let clean_snap: ClusterSnapshot = recovered_snap_resp.json().await.unwrap();
        assert_eq!(
            clean_snap.auth.as_ref().unwrap().active_sessions.len(),
            1,
            "R6-4/R7-1: only the direct Primary repair session should exist (delegated 503 sessions cleaned up)"
        );

        srv.abort();
        primary_cluster.stop().await;
    }
}

// ============================================================================
// Test 12: Round 7 Regressions (R7-2 interrupted config/cert mutation recovery,
//          R7-3 version-ordered CertHandle against stale concurrent reload,
//          R7-4 stale Worker rejecting login & SSO start with 503)
// ============================================================================
#[tokio::test]
async fn test_r7_committed_config_cert_recovery_versioned_certs_and_stale_worker_login() {
    install_crypto_provider();
    let secret = "r7-secret".to_string();
    let cluster_id = "r7-checks";
    let rpc_token = derive_rpc_token(cluster_id, &secret);

    // 1. R7-2 & R7-3: Interrupted consumer credential deletion, interrupted cert replacement,
    //    and out-of-order concurrent certificate reload protection.
    {
        let store = Store::connect("sqlite::memory:").await.unwrap();
        let config = config_handle(store.build_snapshot().await.unwrap());
        let (_, discovery_handle, publisher, discovery_registry) =
            DiscoveryService::new("sqlite::memory:".into(), store.clone(), config.clone());
        let cert_handle = CertHandle::new(CertStore::from_certs(vec![], None));
        let (_, primary_handle) = ClusterService::new(
            ClusterConfig {
                role: ClusterRole::Primary,
                node_id: "r7-primary".into(),
                cluster_id: cluster_id.into(),
                secret: Some(secret.clone()),
                ..Default::default()
            },
            ClusterBridges::default(),
        );
        let (tx, _) = broadcast::channel(16);
        let (_sd_tx, sd_rx) = watch::channel(false);
        let state = AppState {
            store: store.clone(),
            config: config.clone(),
            metrics: Arc::new(Metrics::new()),
            cert_handle: cert_handle.clone(),
            acme_handle: AcmeHandle::default(),
            discovery_handle,
            discovery_registry,
            publisher,
            ui_dir: None,
            auth: Arc::new(AuthState::with_cluster_secret(
                None,
                false,
                None,
                cluster_id,
                Some(secret.as_str()),
            )),
            cluster: primary_handle,
            peer_client: PeerClient::default_with_secret(None),
            cluster_rpc_token: Some(rpc_token.clone()),
            cluster_telemetry_token: Some(derive_telemetry_token(cluster_id, &secret)),
            primary_incarnation: "inc-r7".into(),
            primary_url: None,
            cert_version: Arc::new(AtomicU64::new(0)),
            cluster_events_tx: tx,
            cluster_snapshot: Arc::new(ArcSwap::from_pointee(None)),
            applied_state: Arc::new(ArcSwap::from_pointee(AppliedClusterState::default())),
            snapshot_build_lock: Arc::new(tokio::sync::Mutex::new(())),
            snapshot_dirty: Arc::new(AtomicBool::new(false)),
            published_cfg_version: Arc::new(AtomicU64::new(0)),
            published_cert_version: Arc::new(AtomicU64::new(0)),
            published_auth_version: Arc::new(AtomicU64::new(0)),
            committed_sync: Arc::new(raahi_api::CommittedSyncState::default()),
            snapshot_builds: Arc::new(AtomicU64::new(0)),
            snapshot_notify: Arc::new(tokio::sync::Notify::new()),
            sync_status: Arc::new(SnapshotSyncStatus::default()),
            listener_restart_required: Arc::new(AtomicBool::new(false)),
            listener_drift_reasons: Arc::new(RwLock::new(Vec::new())),
            http3_bind_failed: Arc::new(AtomicBool::new(false)),
            ready: Arc::new(AtomicBool::new(true)),
            shutdown_rx: sd_rx,
        };

        // Create a consumer + API key and reload normally so Primary & snapshot both have it.
        let consumer = store
            .create_consumer(&raahi_core::ConsumerSpec {
                username: "revoked-client".into(),
                groups: vec![],
            })
            .await
            .unwrap();
        let cred = store
            .create_credential(
                consumer.id,
                raahi_core::CredentialType::KeyAuth,
                "secret-api-key-1",
                None,
            )
            .await
            .unwrap();
        raahi_api::reload(&state).await.unwrap();
        assert!(
            config
                .load()
                .data
                .key_index
                .contains_key("secret-api-key-1")
        );
        let etag_before = state
            .cluster_snapshot
            .load()
            .as_ref()
            .as_ref()
            .unwrap()
            .etag();

        // R7-2: Delete credential directly in SQLite (simulating handler cancellation before
        // `reload()`). Running `reconcile_committed_state` (invoked by watcher & snapshot
        // endpoint) MUST remove it from BOTH Primary's live ConfigHandle AND the snapshot!
        assert!(store.delete_credential(cred.id).await.unwrap());
        assert!(
            raahi_api::snapshot_needs_publish(&state).await.unwrap(),
            "R7-2: committed credential deletion must mark snapshot needing publish"
        );
        raahi_api::reconcile_committed_state(&state).await.unwrap();
        assert!(
            !config
                .load()
                .data
                .key_index
                .contains_key("secret-api-key-1"),
            "R7-2: Primary live proxy config must drop deleted credential after reconciliation"
        );
        let snap_after = state.cluster_snapshot.load_full().as_ref().clone().unwrap();
        assert_ne!(snap_after.etag(), etag_before);
        assert!(!snap_after.config.key_index.contains_key("secret-api-key-1"));

        // R7-2 & R7-3: Create cert A, capture suspended reload at version v1, replace with cert B
        // (version v2 > v1), reconcile -> live CertHandle serves cert B; resuming stale reload
        // at v1 MUST be rejected and NEVER downgrade Primary to cert A!
        let key_a = KeyPair::generate().unwrap();
        let cert_a = CertificateParams::new(vec!["cert-a.example.test".into()])
            .unwrap()
            .self_signed(&key_a)
            .unwrap();
        let stored_a = store
            .create_certificate(&raahi_core::CertificateSpec {
                name: "cert-a".into(),
                sni: vec!["cert-a.example.test".into()],
                cert_pem: cert_a.pem(),
                key_pem: key_a.serialize_pem(),
                acme_config: None,
            })
            .await
            .unwrap();
        // Capture suspended reload A before cert B is installed!
        let (v1, certs_v1, active_v1) = store.read_certificates_snapshot().await.unwrap();

        // Delete cert A and install cert B directly in SQLite WITHOUT calling reload_certs!
        store.delete_certificate(stored_a.id).await.unwrap();
        let key_b = KeyPair::generate().unwrap();
        let cert_b = CertificateParams::new(vec!["cert-b.example.test".into()])
            .unwrap()
            .self_signed(&key_b)
            .unwrap();
        store
            .create_certificate(&raahi_core::CertificateSpec {
                name: "cert-b".into(),
                sni: vec!["cert-b.example.test".into()],
                cert_pem: cert_b.pem(),
                key_pem: key_b.serialize_pem(),
                acme_config: None,
            })
            .await
            .unwrap();

        // Reconcile recovers cert B onto both Primary's live CertHandle and cluster snapshot (R7-2).
        raahi_api::reconcile_committed_state(&state).await.unwrap();
        assert!(cert_handle.applied_version() > v1);
        assert!(
            cert_handle
                .load()
                .pick(Some("cert-b.example.test"))
                .is_some()
        );
        assert!(cert_handle.load().len() == 1);

        // Now resume suspended older reload A -> store_versioned MUST reject it (R7-3)!
        let applied_stale =
            cert_handle.store_versioned(CertStore::from_certs(certs_v1, active_v1), v1);
        assert!(
            !applied_stale,
            "R7-3: suspended older certificate reload must not overwrite newer CertStore"
        );
        assert!(
            cert_handle
                .load()
                .pick(Some("cert-b.example.test"))
                .is_some_and(|e| e.sni.iter().any(|s| s == "cert-b.example.test")),
            "R7-3: Primary live CertHandle must still serve cert B"
        );
    }

    // 2. R7-4: Stale Worker rejects POST /api/v1/auth/login and GET /api/v1/auth/sso/start with 503.
    {
        let worker_cfg = config_handle(ProxyConfig::default());
        let worker_auth = Arc::new(
            AuthState::new_worker(cluster_id, Some(secret.as_str()))
                .with_worker_auth_max_staleness(2),
        );
        // Apply a 10-second-old cached auth snapshot so the Worker is stale (`is_auth_stale() == true`).
        let old_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .saturating_sub(10);
        worker_auth.apply_cluster_auth_with_source(
            &raahi_core::ClusterAuthSnapshot {
                admin_token_hash: None,
                has_users: true,
                sso: Some(raahi_core::SsoConfig {
                    issuer: "https://idp.r7.example".into(),
                    client_id: "cid".into(),
                    client_secret: "csec".into(),
                    label: "IdP".into(),
                    auto_provision_role: None,
                    allowed_domains: vec![],
                }),
                users: vec![],
                active_sessions: vec![],
            },
            "inc-r7",
            1,
            old_ts,
            true,
        );
        assert!(worker_auth.is_auth_stale());

        let (_, worker_handle) = ClusterService::new(
            ClusterConfig {
                role: ClusterRole::Worker,
                node_id: "r7-stale-worker".into(),
                cluster_id: cluster_id.into(),
                secret: Some(secret.clone()),
                ..Default::default()
            },
            ClusterBridges::default(),
        );
        let worker_api = spawn_api(
            "sqlite::memory:".into(),
            worker_handle,
            cluster_id,
            Some(secret),
            Some("http://127.0.0.1:9".into()),
            worker_cfg,
            CertHandle::new(CertStore::from_certs(vec![], None)),
            Arc::new(Metrics::new()),
            Arc::new(RwLock::new(Some(worker_auth))),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicBool::new(true)),
            Arc::new(ArcSwap::from_pointee(None)),
        )
        .await;

        let client = reqwest::Client::new();
        let stale_login = client
            .post(format!("{}/api/v1/auth/login", worker_api.url))
            .json(&json!({
                "email": "anyone@example.com",
                "password": "any-password"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            stale_login.status(),
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
            "R7-4: stale Worker must reject login with 503"
        );
        let stale_sso = client
            .get(format!("{}/api/v1/auth/sso/start", worker_api.url))
            .send()
            .await
            .unwrap();
        assert_eq!(
            stale_sso.status(),
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
            "R7-4: stale Worker must reject SSO start with 503"
        );
        worker_api.stop().await;
    }
}

// ============================================================================
// Test 13: Round 8 Regressions (R8-1 unchanged observation refresh preserves
//          runtime generation & config_hash without cache purge, R8-3 cold-start
//          & expired Workers reject login/SSO without forwarding to mock Primary)
// ============================================================================
#[tokio::test]
async fn test_r8_observation_selectivity_and_cold_expired_worker_login_guard() {
    let secret = "r8-secret".to_string();
    let cluster_id = "r8-checks";
    let rpc_token = derive_rpc_token(cluster_id, &secret);

    // 1. R8-1: Updating only `last_seen_at` on a target in SQLite must NOT advance
    //    `settings.config_version`, rebuild Primary's runtime (no cache purge!), or
    //    change `ClusterSnapshot.config_hash`, while changing target weight MUST!
    {
        let store = Store::connect("sqlite::memory:").await.unwrap();
        let config = config_handle(store.build_snapshot().await.unwrap());
        let (_, discovery_handle, publisher, discovery_registry) =
            DiscoveryService::new("sqlite::memory:".into(), store.clone(), config.clone());
        let (_, primary_handle) = ClusterService::new(
            ClusterConfig {
                role: ClusterRole::Primary,
                node_id: "r8-primary".into(),
                cluster_id: cluster_id.into(),
                secret: Some(secret.clone()),
                ..Default::default()
            },
            ClusterBridges::default(),
        );
        let (tx, _) = broadcast::channel(16);
        let (_sd_tx, sd_rx) = watch::channel(false);
        let state = AppState {
            store: store.clone(),
            config: config.clone(),
            metrics: Arc::new(Metrics::new()),
            cert_handle: CertHandle::new(CertStore::from_certs(vec![], None)),
            acme_handle: AcmeHandle::default(),
            discovery_handle,
            discovery_registry,
            publisher,
            ui_dir: None,
            auth: Arc::new(AuthState::with_cluster_secret(
                None,
                false,
                None,
                cluster_id,
                Some(secret.as_str()),
            )),
            cluster: primary_handle,
            peer_client: PeerClient::default_with_secret(None),
            cluster_rpc_token: Some(rpc_token),
            cluster_telemetry_token: Some(derive_telemetry_token(cluster_id, &secret)),
            primary_incarnation: "inc-r8".into(),
            primary_url: None,
            cert_version: Arc::new(AtomicU64::new(0)),
            cluster_events_tx: tx,
            cluster_snapshot: Arc::new(ArcSwap::from_pointee(None)),
            applied_state: Arc::new(ArcSwap::from_pointee(AppliedClusterState::default())),
            snapshot_build_lock: Arc::new(tokio::sync::Mutex::new(())),
            snapshot_dirty: Arc::new(AtomicBool::new(false)),
            published_cfg_version: Arc::new(AtomicU64::new(0)),
            published_cert_version: Arc::new(AtomicU64::new(0)),
            published_auth_version: Arc::new(AtomicU64::new(0)),
            committed_sync: Arc::new(raahi_api::CommittedSyncState::default()),
            snapshot_builds: Arc::new(AtomicU64::new(0)),
            snapshot_notify: Arc::new(tokio::sync::Notify::new()),
            sync_status: Arc::new(SnapshotSyncStatus::default()),
            listener_restart_required: Arc::new(AtomicBool::new(false)),
            listener_drift_reasons: Arc::new(RwLock::new(Vec::new())),
            http3_bind_failed: Arc::new(AtomicBool::new(false)),
            ready: Arc::new(AtomicBool::new(true)),
            shutdown_rx: sd_rx,
        };

        let doc = raahi_core::parse_config(
            "raahi_config: 1\nservices:\n  - name: disc-svc\n    targets:\n      - { host: 10.0.0.1, port: 8080, weight: 100 }\n",
            raahi_core::ConfigFormat::Yaml,
        )
        .unwrap();
        store.apply_config(&doc, false).await.unwrap();
        raahi_api::reconcile_committed_state(&state).await.unwrap();

        let (cfg_ver_before, _, _) = store.committed_versions().await.unwrap();
        let runtime_gen_before = config.load().generation;
        let snap_before = state.cluster_snapshot.load_full().as_ref().clone().unwrap();

        let target = store.list_all_targets().await.unwrap().remove(0);
        // Updating a target with identical routing fields must NOT fire the selective
        // `trg_cfg_ver_targets_upd` trigger, rebuild Primary runtime, or purge cache!
        store
            .update_target(
                target.id,
                &raahi_core::TargetSpec {
                    host: target.host.clone(),
                    port: target.port,
                    weight: target.weight,
                    priority: target.priority,
                    enabled: target.enabled,
                },
            )
            .await
            .unwrap();
        let (cfg_ver_after_obs, _, _) = store.committed_versions().await.unwrap();
        assert_eq!(
            cfg_ver_after_obs, cfg_ver_before,
            "R8-1: unchanged target update must NOT advance settings.config_version"
        );
        assert!(!raahi_api::snapshot_needs_publish(&state).await.unwrap());
        raahi_api::reconcile_committed_state(&state).await.unwrap();
        assert_eq!(
            config.load().generation,
            runtime_gen_before,
            "R8-1: unchanged target update must NOT rebuild runtime or purge response cache"
        );
        let snap_same = raahi_api::refresh_cluster_snapshot(&state).await.unwrap();
        assert_eq!(snap_same.config_hash, snap_before.config_hash);

        // Now change target weight -> MUST bump config_version, rebuild runtime, and update hash!
        store
            .update_target(
                target.id,
                &raahi_core::TargetSpec {
                    host: target.host.clone(),
                    port: target.port,
                    weight: 250,
                    priority: target.priority,
                    enabled: target.enabled,
                },
            )
            .await
            .unwrap();
        assert!(raahi_api::snapshot_needs_publish(&state).await.unwrap());
        raahi_api::reconcile_committed_state(&state).await.unwrap();
        assert!(config.load().generation > runtime_gen_before);
        let snap_changed = state.cluster_snapshot.load_full().as_ref().clone().unwrap();
        assert_ne!(snap_changed.config_hash, snap_before.config_hash);

        // R9-2: When discovery's shared ConfigPublisher directly publishes a real routing
        // change, `config.applied_db_cfg_version()` advances atomically so the next
        // `reconcile_committed_state` tick does NOT rebuild runtime or purge cache a second time!
        store
            .update_target(
                target.id,
                &raahi_core::TargetSpec {
                    host: target.host,
                    port: target.port,
                    weight: 300,
                    priority: target.priority,
                    enabled: target.enabled,
                },
            )
            .await
            .unwrap();
        state.publisher.publish().await.unwrap();
        let gen_after_discovery_publish = config.load().generation;
        raahi_api::reconcile_committed_state(&state).await.unwrap();
        assert_eq!(
            config.load().generation,
            gen_after_discovery_publish,
            "R9-2: committed-state reconciliation must not republish or re-purge cache after ConfigPublisher already installed the change"
        );
    }

    // 2. R8-3: Both uninitialized (fail_closed, even with staleness=0) AND expired Workers
    //    reject login/SSO BEFORE forwarding any request to a reachable mock Primary!
    {
        use axum::{Router, routing::post};

        let mock_hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = mock_hits.clone();
        let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_listener.local_addr().unwrap();
        let mock_srv = tokio::spawn(async move {
            let app = Router::new().route(
                "/internal/cluster/auth/login",
                post(move || {
                    let h = hits_srv.clone();
                    async move {
                        h.fetch_add(1, Ordering::AcqRel);
                        axum::http::StatusCode::OK
                    }
                }),
            );
            let _ = axum::serve(mock_listener, app).await;
        });
        let mock_primary_url = format!("http://{mock_addr}");

        // Cold-start Worker with staleness expiry disabled (0) -> STILL unavailable until first snapshot!
        let cold_auth = Arc::new(
            AuthState::new_worker(cluster_id, Some(secret.as_str()))
                .with_worker_auth_max_staleness(0),
        );
        assert!(!cold_auth.worker_auth_available());
        let (_, cold_handle) = ClusterService::new(
            ClusterConfig {
                role: ClusterRole::Worker,
                node_id: "r8-cold-worker".into(),
                cluster_id: cluster_id.into(),
                secret: Some(secret.clone()),
                ..Default::default()
            },
            ClusterBridges::default(),
        );
        let cold_api = spawn_api(
            "sqlite::memory:".into(),
            cold_handle,
            cluster_id,
            Some(secret.clone()),
            Some(mock_primary_url.clone()),
            config_handle(ProxyConfig::default()),
            CertHandle::new(CertStore::from_certs(vec![], None)),
            Arc::new(Metrics::new()),
            Arc::new(RwLock::new(Some(cold_auth))),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicBool::new(false)),
            Arc::new(ArcSwap::from_pointee(None)),
        )
        .await;

        let no_redir_client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let cold_login = no_redir_client
            .post(format!("{}/api/v1/auth/login", cold_api.url))
            .json(&json!({ "email": "admin@example.com", "password": "pw" }))
            .send()
            .await
            .unwrap();
        assert_eq!(
            cold_login.status(),
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
            "R8-3: uninitialized Worker must reject login with 503 even with staleness=0"
        );
        let cold_sso_start = no_redir_client
            .get(format!("{}/api/v1/auth/sso/start", cold_api.url))
            .send()
            .await
            .unwrap();
        assert_eq!(
            cold_sso_start.status(),
            reqwest::StatusCode::SERVICE_UNAVAILABLE
        );
        let cold_sso_cb = no_redir_client
            .get(format!(
                "{}/api/v1/auth/sso/callback?code=abc&state=xyz",
                cold_api.url
            ))
            .send()
            .await
            .unwrap();
        assert!(cold_sso_cb.status().is_redirection());
        assert!(
            cold_sso_cb
                .headers()
                .get(reqwest::header::LOCATION)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("sso_error=")
        );
        assert_eq!(
            mock_hits.load(Ordering::Acquire),
            0,
            "R8-3: cold-start Worker must NOT forward credentials to Primary"
        );
        cold_api.stop().await;

        // Initialized but expired Worker pointing at the SAME reachable mock Primary!
        let exp_auth = Arc::new(
            AuthState::new_worker(cluster_id, Some(secret.as_str()))
                .with_worker_auth_max_staleness(2),
        );
        let old_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .saturating_sub(10);
        exp_auth.apply_cluster_auth_with_source(
            &raahi_core::ClusterAuthSnapshot::default(),
            "inc-r8",
            1,
            old_ts,
            true,
        );
        assert!(!exp_auth.worker_auth_available());
        let (_, exp_handle) = ClusterService::new(
            ClusterConfig {
                role: ClusterRole::Worker,
                node_id: "r8-expired-worker".into(),
                cluster_id: cluster_id.into(),
                secret: Some(secret.clone()),
                ..Default::default()
            },
            ClusterBridges::default(),
        );
        let exp_api = spawn_api(
            "sqlite::memory:".into(),
            exp_handle,
            cluster_id,
            Some(secret),
            Some(mock_primary_url),
            config_handle(ProxyConfig::default()),
            CertHandle::new(CertStore::from_certs(vec![], None)),
            Arc::new(Metrics::new()),
            Arc::new(RwLock::new(Some(exp_auth))),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicBool::new(true)),
            Arc::new(ArcSwap::from_pointee(None)),
        )
        .await;
        let exp_login = no_redir_client
            .post(format!("{}/api/v1/auth/login", exp_api.url))
            .json(&json!({ "email": "admin@example.com", "password": "pw" }))
            .send()
            .await
            .unwrap();
        assert_eq!(exp_login.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            mock_hits.load(Ordering::Acquire),
            0,
            "R8-3: expired Worker must NOT forward credentials to reachable Primary"
        );

        exp_api.stop().await;
        mock_srv.abort();
    }
}
