//! Raahi entrypoint: boots the SQLite store (or Worker snapshot bootstrap), compiles
//! the initial config snapshot, and runs the Pingora data plane (HTTP + optional rustls
//! HTTPS with per-SNI certificate selection) plus the admin API, cluster gossip/sync,
//! ACME, discovery, and health checks as background services.

mod cli;
mod cluster_bridges;

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize};
use std::sync::{Arc, RwLock};
use std::time::Duration;

/// mimalloc: glibc malloc's arena futex serialized the worker threads under
/// load (~15% of CPU in __lll_lock_*_private in profiles).
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

use anyhow::Context;
use arc_swap::ArcSwap;
use clap::Parser;
use pingora::prelude::*;
use pingora::services::background::background_service;
use raahi_acme::{AcmeHandle, AcmeService};
use raahi_api::{
    ApiService, AppliedClusterState, AuthState, DEFAULT_WORKER_AUTH_MAX_STALENESS_SECS,
    apply_startup_config,
};
use raahi_cluster::{
    AppliedSnapshot, CacheAuthConfig, ClusterBridges, ClusterConfig, ClusterHandle, ClusterRole,
    ClusterService, SnapshotSyncService, SnapshotSyncStatus, default_node_id, derive_cache_key,
    derive_rpc_token, is_loopback_url, random_incarnation, validate_peer_url_with_policy,
};
use raahi_core::{
    AlpnChallengeRegistry, ClusterSnapshot, ProxyConfig, RouteSpec, ServiceSpec, Settings,
    TargetSpec,
};
use raahi_discovery::{DiscoveryRegistry, DiscoveryService};
use raahi_proxy::{
    AlpnChallengeResponder, CertHandle, CertStore, Http3Service, HttpLogService, Metrics,
    RaahiProxy, StreamProxyApp, alt_svc_header_for_addr, config_handle, install_crypto_provider,
    log_channel, sni_tls_settings,
};
use raahi_store::Store;
use tracing::info;

use cluster_bridges::{
    ApiLoginFailureBridge, ApiSessionRevocationBridge, BoundListeners, CoreAlpnBridge,
    ProxyCachePurgeBridge, ProxyRateLimitBridge, WorkerSnapshotApplier,
};

#[derive(Parser)]
#[command(
    name = "raahi",
    version,
    about = "Raahi — a configurable reverse proxy"
)]
struct Cli {
    /// SQLite database URL (created if missing).
    #[arg(long, env = "RAAHI_DB", default_value = "sqlite://raahi.db")]
    db: String,

    /// Apply a declarative config file (YAML, HUML, or JSON) on startup before serving traffic.
    #[arg(short, long, env = "RAAHI_CONFIG")]
    config: Option<PathBuf>,

    /// Format for --config: yaml, huml, or json (default: inferred from file extension).
    #[arg(long, env = "RAAHI_CONFIG_FORMAT")]
    config_format: Option<String>,

    /// Seed a demo service + route on startup (idempotent-ish; skips if a service exists).
    #[arg(long)]
    seed: bool,

    /// Override the proxy HTTP listen address (else taken from settings).
    #[arg(long)]
    http_addr: Option<String>,

    /// Override the proxy HTTPS listen address (else taken from settings).
    #[arg(long)]
    https_addr: Option<String>,

    /// Enable or disable the experimental HTTP/3 (QUIC) listener (else taken from settings).
    #[arg(long, env = "RAAHI_HTTP3", num_args = 0..=1, default_missing_value = "true")]
    http3: Option<bool>,

    /// Override the admin API listen address (else taken from settings).
    #[arg(long)]
    admin_addr: Option<String>,

    /// Directory of the built UI to serve from the admin API.
    #[arg(long, env = "RAAHI_UI_DIR", default_value = "ui/build")]
    ui_dir: PathBuf,

    /// Worker threads for the proxy data plane (default: all CPU cores).
    /// Pingora's own default is 1, which caps throughput at one core.
    #[arg(long, env = "RAAHI_THREADS")]
    threads: Option<usize>,

    /// Cluster node role (standalone, primary, or worker).
    /// Defaults to worker when --primary-url is set, otherwise standalone.
    #[arg(long, env = "RAAHI_CLUSTER_ROLE")]
    cluster_role: Option<ClusterRole>,

    /// Unique node identifier within the cluster.
    #[arg(long, env = "RAAHI_CLUSTER_NODE_ID")]
    cluster_node_id: Option<String>,

    /// Logical cluster name for Chitchat gossip membership.
    #[arg(long, env = "RAAHI_CLUSTER_ID", default_value = "raahi")]
    cluster_id: String,

    /// UDP bind address for encrypted Chitchat gossip (enables peer-to-peer cluster sync).
    #[arg(long, env = "RAAHI_GOSSIP_ADDR")]
    gossip_addr: Option<SocketAddr>,

    /// Advertised UDP address for Chitchat gossip (defaults to --gossip-addr).
    #[arg(long, env = "RAAHI_GOSSIP_ADVERTISE_ADDR")]
    gossip_advertise_addr: Option<SocketAddr>,

    /// Comma-separated or repeated gossip seed addresses.
    #[arg(long, env = "RAAHI_CLUSTER_SEEDS", value_delimiter = ',')]
    cluster_seed: Vec<String>,

    /// Shared secret authenticating gossip transport, internal APIs, sessions, and SSO cookies.
    /// Required whenever clustering is enabled.
    #[arg(long, env = "RAAHI_CLUSTER_SECRET", hide_env_values = true)]
    cluster_secret: Option<String>,

    /// File containing the shared cluster secret (trimmed of surrounding whitespace).
    #[arg(long, env = "RAAHI_CLUSTER_SECRET_FILE")]
    cluster_secret_file: Option<PathBuf>,

    /// Primary node base URL (required when --cluster-role=worker).
    #[arg(long, env = "RAAHI_PRIMARY_URL")]
    primary_url: Option<String>,

    /// This node's reachable admin API URL advertised to peers for scatter-gather.
    #[arg(long, env = "RAAHI_PEER_ADMIN_URL")]
    peer_admin_url: Option<String>,

    /// Disk cache path for Worker snapshots received from Primary (encrypted with AEAD + 0600 perms).
    #[arg(long, env = "RAAHI_SNAPSHOT_CACHE")]
    snapshot_cache: Option<PathBuf>,

    /// Maximum age in seconds accepted for a cached Worker snapshot on disk (default: 24h).
    #[arg(
        long,
        env = "RAAHI_SNAPSHOT_CACHE_MAX_AGE_SECS",
        default_value_t = 86_400
    )]
    snapshot_cache_max_age_secs: u64,

    /// Maximum age in seconds for Worker admin auth before failing closed (0 disables, default: 300s).
    #[arg(
        long,
        env = "RAAHI_WORKER_AUTH_MAX_STALENESS_SECS",
        default_value_t = DEFAULT_WORKER_AUTH_MAX_STALENESS_SECS
    )]
    worker_auth_max_staleness_secs: u64,

    /// Allow plaintext http:// for non-loopback cluster URLs (unsafe outside private encrypted networks).
    #[arg(
        long,
        env = "RAAHI_ALLOW_INSECURE_CLUSTER_HTTP",
        default_value_t = false
    )]
    allow_insecure_cluster_http: bool,

    /// Comma-separated or repeated trusted reverse-proxy IPs permitted to supply X-Forwarded-For on admin auth.
    #[arg(long, env = "RAAHI_TRUSTED_PROXIES", value_delimiter = ',')]
    trusted_proxies: Vec<IpAddr>,

    /// Minimum number of live gossip peers that must acknowledge an ACME TLS-ALPN-01
    /// challenge before Primary signals readiness to the CA (default: 0 = all currently live peers).
    #[arg(long, env = "RAAHI_ACME_ALPN_MIN_PEERS", default_value_t = 0)]
    acme_alpn_min_peers: usize,

    /// Chitchat gossip sync interval in milliseconds.
    #[arg(long, env = "RAAHI_GOSSIP_INTERVAL_MS", default_value_t = 200)]
    gossip_interval_ms: u64,

    /// Without a subcommand, Raahi runs the proxy server.
    #[command(subcommand)]
    command: Option<cli::Command>,
}

impl fmt::Debug for Cli {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cli")
            .field("db", &self.db)
            .field("cluster_role", &self.cluster_role)
            .field("cluster_id", &self.cluster_id)
            .field("gossip_addr", &self.gossip_addr)
            .field(
                "cluster_secret",
                &self.cluster_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("cluster_secret_file", &self.cluster_secret_file)
            .field("primary_url", &self.primary_url)
            .finish()
    }
}

fn load_cluster_secret(
    direct: Option<&str>,
    file: Option<&std::path::Path>,
) -> anyhow::Result<Option<String>> {
    if let Some(s) = direct.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(Some(s.to_string()));
    }
    if let Some(path) = file {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("read cluster secret file {}", path.display()))?;
        let trimmed = content.trim();
        if trimmed.is_empty() {
            anyhow::bail!("cluster secret file {} is empty", path.display());
        }
        return Ok(Some(trimmed.to_string()));
    }
    Ok(None)
}

fn resolve_cluster_role(
    explicit_role: Option<ClusterRole>,
    primary_url: Option<&str>,
) -> anyhow::Result<ClusterRole> {
    let has_primary_url = primary_url.is_some_and(|u| !u.trim().is_empty());
    let role = explicit_role.unwrap_or(if has_primary_url {
        ClusterRole::Worker
    } else {
        ClusterRole::Standalone
    });
    if role == ClusterRole::Worker && !has_primary_url {
        anyhow::bail!(
            "--primary-url (or RAAHI_PRIMARY_URL) is required when cluster role is worker"
        );
    }
    Ok(role)
}

fn validate_cluster_settings(
    role: ClusterRole,
    gossip_addr: Option<SocketAddr>,
    cluster_secret: Option<&str>,
    primary_url: Option<&str>,
    peer_admin_url: Option<&str>,
    allow_insecure_http: bool,
    acme_alpn_min_peers: usize,
) -> anyhow::Result<(Option<String>, Option<String>)> {
    let clustered = gossip_addr.is_some() || role != ClusterRole::Standalone;
    if clustered && cluster_secret.is_none_or(|s| s.trim().is_empty()) {
        anyhow::bail!(
            "--cluster-secret (or RAAHI_CLUSTER_SECRET / --cluster-secret-file) is required when clustering or gossip is enabled"
        );
    }
    if acme_alpn_min_peers > 0 && gossip_addr.is_none() {
        anyhow::bail!(
            "--acme-alpn-min-peers={acme_alpn_min_peers} requires --gossip-addr to be configured"
        );
    }

    let valid_primary = match primary_url.map(str::trim).filter(|u| !u.is_empty()) {
        Some(u) => {
            let v = validate_peer_url_with_policy(u, allow_insecure_http)
                .map_err(|e| anyhow::anyhow!("--primary-url: {e}"))?;
            if v.starts_with("http://") && !is_loopback_url(&v) {
                tracing::warn!(
                    primary_url = %v,
                    "using plaintext HTTP for non-loopback --primary-url (--allow-insecure-cluster-http enabled)"
                );
            }
            Some(v)
        }
        None => None,
    };

    let valid_peer_admin = match peer_admin_url.map(str::trim).filter(|u| !u.is_empty()) {
        Some(u) => {
            let v = validate_peer_url_with_policy(u, allow_insecure_http)
                .map_err(|e| anyhow::anyhow!("--peer-admin-url: {e}"))?;
            if v.starts_with("http://") && !is_loopback_url(&v) {
                tracing::warn!(
                    peer_admin_url = %v,
                    "using plaintext HTTP for non-loopback --peer-admin-url (--allow-insecure-cluster-http enabled)"
                );
            }
            Some(v)
        }
        None => None,
    };

    Ok((valid_primary, valid_peer_admin))
}

fn resolve_http3_bind_addr(
    http3_enabled: bool,
    https_addr: Option<&str>,
) -> anyhow::Result<Option<std::net::SocketAddr>> {
    match (http3_enabled, https_addr) {
        (true, Some(addr)) => {
            let parsed = addr
                .to_socket_addrs()
                .with_context(|| format!("resolve HTTP/3 listen address {addr}"))?
                .next()
                .ok_or_else(|| {
                    anyhow::anyhow!("HTTP/3 listen address {addr} resolved to no socket addresses")
                })?;
            Ok(Some(parsed))
        }
        (true, None) => {
            tracing::warn!(
                "HTTP/3 is enabled, but proxy_https_addr is not configured; skipping HTTP/3 listener"
            );
            Ok(None)
        }
        (false, _) => Ok(None),
    }
}

fn validate_startup_config_flags(
    role: ClusterRole,
    config: Option<&std::path::Path>,
    config_format: Option<&str>,
    seed: bool,
) -> anyhow::Result<()> {
    if config.is_some() && role == ClusterRole::Worker {
        anyhow::bail!(
            "--config cannot be used with --cluster-role=worker; apply configuration on the primary"
        );
    }
    if config.is_some() && seed {
        anyhow::bail!("--config and --seed cannot be used together");
    }
    if config.is_none() && config_format.is_some() {
        anyhow::bail!("--config-format requires --config");
    }
    Ok(())
}

async fn apply_config_file_on_startup(
    store: &Store,
    path: &std::path::Path,
    format: Option<&str>,
) -> anyhow::Result<()> {
    let mut doc = cli::load_config_doc(path, format)?;
    let registry = DiscoveryRegistry::default();
    let report = apply_startup_config(store, &registry, &mut doc)
        .await
        .map_err(|e| anyhow::anyhow!("apply startup config {}: {e:?}", path.display()))?;
    let n = report.changes.len();
    if n == 0 {
        info!("config {}: already up to date (0 changes)", path.display());
    } else {
        let plural = if n == 1 { "" } else { "s" };
        info!("config {}: applied {n} change{plural}", path.display());
    }
    Ok(())
}

fn map_pingora<E: std::fmt::Display>(e: E) -> anyhow::Error {
    anyhow::anyhow!("pingora: {e}")
}

/// Insert a demo service (two local targets) + catch-all route if the DB is empty.
async fn seed(store: &Store) -> anyhow::Result<()> {
    if !store.list_services().await?.is_empty() {
        info!("seed: services already present, skipping");
        return Ok(());
    }
    let svc = store
        .create_service(&ServiceSpec {
            kind: Default::default(),
            root: None,
            spa_fallback: false,
            upstream_authority: None,
            name: "demo-service".into(),
            protocol: raahi_core::Protocol::Http,
            connect_timeout_ms: 2000,
            read_timeout_ms: 10000,
            write_timeout_ms: 10000,
            retries: 1,
            lb_algorithm: raahi_core::LbAlgorithm::RoundRobin,
            tls_sni: None,
            health_path: None,
        })
        .await?;
    for port in [9001u16, 9002] {
        store
            .create_target(
                svc.id,
                &TargetSpec {
                    priority: 0,
                    host: "127.0.0.1".into(),
                    port,
                    weight: 100,
                    enabled: true,
                },
            )
            .await?;
    }
    store
        .create_route(&RouteSpec {
            name: "demo-route".into(),
            service_id: svc.id,
            priority: 0,
            hosts: vec![],
            paths: vec!["/".into()],
            methods: vec![],
            headers: Default::default(),
            splits: vec![],
            strip_path: false,
            preserve_host: false,
            enabled: true,
        })
        .await?;
    info!("seed: created demo-service + demo-route");
    Ok(())
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    // Before anything builds a rustls config: Pingora and reqwest use the process
    // default provider, and Pingora would otherwise install plain ring.
    let post_quantum = install_crypto_provider();

    let cli = Cli::parse();
    if let Some(command) = cli.command {
        return cli::run(command);
    }

    if post_quantum {
        info!("TLS key exchange: X25519MLKEM768 (hybrid post-quantum) preferred");
    } else {
        tracing::warn!(
            "TLS key exchange: classical only; this CPU lacks the features Graviola needs for X25519MLKEM768"
        );
    }

    let cluster_role = resolve_cluster_role(cli.cluster_role, cli.primary_url.as_deref())?;
    validate_startup_config_flags(
        cluster_role,
        cli.config.as_deref(),
        cli.config_format.as_deref(),
        cli.seed,
    )?;
    let cluster_secret = load_cluster_secret(
        cli.cluster_secret.as_deref(),
        cli.cluster_secret_file.as_deref(),
    )?;
    let (primary_url, peer_admin_url) = validate_cluster_settings(
        cluster_role,
        cli.gossip_addr,
        cluster_secret.as_deref(),
        cli.primary_url.as_deref(),
        cli.peer_admin_url.as_deref(),
        cli.allow_insecure_cluster_http,
        cli.acme_alpn_min_peers,
    )?;
    let cluster_node_id = cli
        .cluster_node_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(default_node_id);
    let primary_incarnation = if cluster_role == ClusterRole::Primary {
        random_incarnation()
    } else {
        String::new()
    };
    let rpc_token = cluster_secret
        .as_deref()
        .map(|s| derive_rpc_token(&cli.cluster_id, s));

    // One-shot async setup on a current-thread runtime, dropped before the server runs.
    let setup_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    let (initial_snapshot, initial_db_cfg_ver, initial_cert_store, store) =
        setup_rt.block_on(async {
            let store = Store::connect(&cli.db)
                .await
                .with_context(|| format!("open db {}", cli.db))?;
            if cluster_role == ClusterRole::Worker {
                // Workers NEVER serve stale local SQLite routes or certificates before
                // receiving an authoritative snapshot (from Primary or validated cache).
                return Ok::<_, anyhow::Error>((
                    ProxyConfig::default(),
                    0u64,
                    CertHandle::new(CertStore::from_certs(vec![], None)),
                    store,
                ));
            }
            if let Some(config_path) = cli.config.as_deref() {
                apply_config_file_on_startup(&store, config_path, cli.config_format.as_deref())
                    .await?;
            } else if cli.seed {
                seed(&store).await?;
            }
            let (snapshot, db_cfg_ver) = store.build_snapshot_with_db_version().await?;
            let (db_cert_ver, certs, active_cert_id) = store.read_certificates_snapshot().await?;
            let cert_handle = CertHandle::new(CertStore::from_certs(vec![], None));
            cert_handle.store_versioned(CertStore::from_certs(certs, active_cert_id), db_cert_ver);
            Ok::<_, anyhow::Error>((snapshot, db_cfg_ver, cert_handle, store))
        })?;

    let config = config_handle(initial_snapshot);
    config.set_initial_db_cfg_version(initial_db_cfg_ver);
    let metrics = Arc::new(Metrics::new());
    let mut cert_count = initial_cert_store.load().len();
    let cert_handle = initial_cert_store;
    let alpn_challenges = AlpnChallengeRegistry::default();
    let acme_handle = AcmeHandle::default();
    let (discovery, discovery_handle, publisher, discovery_registry) =
        DiscoveryService::new(cli.db.clone(), store, config.clone());
    let cert_version = Arc::new(AtomicU64::new(0));
    let ready = Arc::new(AtomicBool::new(cluster_role != ClusterRole::Worker));
    let listener_restart_required = Arc::new(AtomicBool::new(false));
    let listener_drift_reasons = Arc::new(RwLock::new(Vec::new()));
    let http3_bind_failed = Arc::new(AtomicBool::new(false));
    let https_listener_bound = Arc::new(AtomicBool::new(false));
    let sync_status = Arc::new(SnapshotSyncStatus::default());
    let cluster_snapshot: Arc<ArcSwap<Option<Arc<ClusterSnapshot>>>> =
        Arc::new(ArcSwap::from_pointee(None));
    let applied_state: Arc<ArcSwap<AppliedClusterState>> =
        Arc::new(ArcSwap::from_pointee(AppliedClusterState {
            incarnation: primary_incarnation.clone(),
            config_version: 0,
            cert_version: 0,
        }));

    // Pre-populate Worker AuthState in fail-closed mode so auth NEVER defaults to open
    // even before the first snapshot arrives or if local SQLite is empty.
    let auth_slot: Arc<RwLock<Option<Arc<AuthState>>>> = if cluster_role == ClusterRole::Worker {
        Arc::new(RwLock::new(Some(Arc::new(
            AuthState::new_worker(&cli.cluster_id, cluster_secret.as_deref())
                .with_trusted_proxies(cli.trusted_proxies.clone())
                .with_worker_auth_max_staleness(cli.worker_auth_max_staleness_secs),
        ))))
    } else {
        Arc::new(RwLock::new(None))
    };

    let cluster_cfg = ClusterConfig {
        role: cluster_role,
        node_id: cluster_node_id.clone(),
        cluster_id: cli.cluster_id.clone(),
        gossip_addr: cli.gossip_addr,
        advertise_addr: cli.gossip_advertise_addr,
        seeds: cli.cluster_seed.clone(),
        secret: cluster_secret.clone(),
        primary_url: primary_url.clone(),
        peer_admin_url,
        gossip_interval: Duration::from_millis(cli.gossip_interval_ms.max(50)),
        snapshot_cache_path: cli.snapshot_cache.clone(),
        allow_insecure_http: cli.allow_insecure_cluster_http,
        min_alpn_peers: cli.acme_alpn_min_peers,
    };
    let bridges = ClusterBridges::default()
        .with_rate_limit(Arc::new(ProxyRateLimitBridge(config.clone())))
        .with_cache_purge(Arc::new(ProxyCachePurgeBridge))
        .with_alpn(Arc::new(CoreAlpnBridge::new(
            alpn_challenges.clone(),
            https_listener_bound.clone(),
        )))
        .with_login_failures(Arc::new(ApiLoginFailureBridge(auth_slot.clone())))
        .with_session_revocations(Arc::new(ApiSessionRevocationBridge(auth_slot.clone())));

    let (cluster_service, cluster_handle) =
        if cluster_cfg.gossip_addr.is_some() || cluster_role != ClusterRole::Standalone {
            let (svc, handle) = ClusterService::new(cluster_cfg, bridges);
            (cli.gossip_addr.map(|_| svc), handle)
        } else {
            (None, ClusterHandle::standalone(cluster_node_id.clone()))
        };

    if !primary_incarnation.is_empty() {
        cluster_handle.set_incarnation(&primary_incarnation);
    }

    // Wire ACME TLS-ALPN-01 propagation barrier whenever gossip is enabled or a
    // positive minimum peer count is configured so Primary never bypasses it (R5-4).
    if cluster_handle.is_enabled() || cli.acme_alpn_min_peers > 0 {
        let barrier_cluster = cluster_handle.clone();
        alpn_challenges.set_propagation_barrier(Arc::new(
            move |domain: &str, expected_digest: &str| {
                let cluster = barrier_cluster.clone();
                let domain = domain.to_string();
                let expected_digest = expected_digest.to_string();
                Box::pin(async move {
                    cluster
                        .wait_alpn_propagated(&domain, &expected_digest, Duration::from_secs(5))
                        .await
                })
            },
        ));
    }

    let snapshot_applier = Arc::new(WorkerSnapshotApplier::new(
        config.clone(),
        cert_handle.clone(),
        cluster_handle.clone(),
        cert_version.clone(),
        auth_slot.clone(),
        cluster_snapshot.clone(),
        applied_state.clone(),
        ready.clone(),
        listener_restart_required.clone(),
        listener_drift_reasons.clone(),
    ));

    let cache_auth = match (&cluster_secret, &primary_url) {
        (Some(sec), Some(p_url)) => Some(CacheAuthConfig {
            cluster_id: cli.cluster_id.clone(),
            primary_url: p_url.clone(),
            cache_key: derive_cache_key(&cli.cluster_id, sec),
            max_age: Duration::from_secs(cli.snapshot_cache_max_age_secs),
        }),
        _ => None,
    };

    // Bootstrap Worker from Primary (with short timeout) or authenticated snapshot cache
    // BEFORE calculating startup-only L4 stream listeners and listener settings (R1-6, R1-7, R2-5, R2-6).
    let mut initial_sync_state: Option<(AppliedSnapshot, Option<String>)> = None;
    let mut initial_persist_state: Option<(Vec<u8>, u64, bool)> = None;
    if cluster_role == ClusterRole::Worker
        && let Some(p_url) = primary_url.clone()
    {
        let mut bootstrap_sync = SnapshotSyncService::new(
            p_url,
            rpc_token.clone(),
            cli.snapshot_cache.clone(),
            cluster_handle.clone(),
            snapshot_applier.clone(),
        )
        .with_status(sync_status.clone());
        if let Some(ca) = cache_auth.clone() {
            bootstrap_sync = bootstrap_sync.with_cache_auth(ca);
        }
        setup_rt.block_on(async {
            match tokio::time::timeout(Duration::from_secs(5), bootstrap_sync.pull_and_apply()).await
            {
                Ok(Ok((applied, etag))) => {
                    cert_count = cert_handle.load().len();
                    info!(
                        config_version = applied.config_version,
                        cert_version = applied.cert_version,
                        certs = cert_count,
                        "bootstrapped worker from primary snapshot"
                    );
                    initial_sync_state = Some((applied, etag));
                }
                Ok(Err(err)) => {
                    tracing::warn!("worker initial snapshot pull from primary failed ({err}); checking authenticated cache");
                    match bootstrap_sync.load_cached_snapshot() {
                        Ok(Some(applied)) => {
                            cert_count = cert_handle.load().len();
                            info!(
                                config_version = applied.config_version,
                                cert_version = applied.cert_version,
                                certs = cert_count,
                                "bootstrapped worker from authenticated cached snapshot"
                            );
                            initial_sync_state = Some((applied, None));
                        }
                        Ok(None) => {
                            tracing::warn!("worker starting unready (/readyz=503) until primary snapshot arrives");
                        }
                        Err(cache_err) => {
                            tracing::warn!("worker rejected cached snapshot ({cache_err}); starting unready (/readyz=503)");
                        }
                    }
                }
                Err(_) => {
                    tracing::warn!("worker initial snapshot pull timed out after 5s; checking authenticated cache");
                    match bootstrap_sync.load_cached_snapshot() {
                        Ok(Some(applied)) => {
                            cert_count = cert_handle.load().len();
                            info!(
                                config_version = applied.config_version,
                                cert_version = applied.cert_version,
                                certs = cert_count,
                                "bootstrapped worker from authenticated cached snapshot"
                            );
                            initial_sync_state = Some((applied, None));
                        }
                        Ok(None) => {
                            tracing::warn!("worker starting unready (/readyz=503) until primary snapshot arrives");
                        }
                        Err(cache_err) => {
                            tracing::warn!("worker rejected cached snapshot ({cache_err}); starting unready (/readyz=503)");
                        }
                    }
                }
            }
        });
        initial_persist_state = bootstrap_sync.snapshot_persist_state();
    }
    drop(setup_rt);

    if cluster_role == ClusterRole::Worker {
        acme_handle.set_leader(false);
        discovery_handle.set_enabled(false);
    }

    // Read stream routes and listener settings from the live (bootstrapped) snapshot.
    let (stream_routes, settings) = {
        let rc = config.load();
        let s = if cluster_role == ClusterRole::Worker
            && !ready.load(std::sync::atomic::Ordering::Acquire)
        {
            Settings::default()
        } else {
            rc.data.settings.clone()
        };
        (rc.data.stream_routes.clone(), s)
    };

    let http_overridden = cli.http_addr.is_some();
    let https_overridden = cli.https_addr.is_some();
    let http3_overridden = cli.http3.is_some();
    let admin_overridden = cli.admin_addr.is_some();

    let http_addr = cli
        .http_addr
        .unwrap_or_else(|| settings.proxy_http_addr.clone());

    let mut server = Server::new(None).map_err(map_pingora)?;
    server.bootstrap();

    // http-log delivery channel: the proxy's log phase produces, a background
    // service batches + POSTs to collectors.
    let (log_tx, log_rx) = log_channel();

    let https_addr = cli
        .https_addr
        .or_else(|| settings.proxy_https_addr.clone())
        .filter(|addr| !addr.trim().is_empty());
    let http3_enabled = cli.http3.unwrap_or(settings.http3_enabled);
    let http3_bind_addr = resolve_http3_bind_addr(http3_enabled, https_addr.as_deref())?;
    let http3_alt_svc = http3_bind_addr.and_then(|addr| alt_svc_header_for_addr(&addr.to_string()));
    let http3_active = Arc::new(AtomicBool::new(false));
    let split_counter = Arc::new(AtomicUsize::new(0));

    let proxy = RaahiProxy {
        config: config.clone(),
        metrics: metrics.clone(),
        log_tx: log_tx.clone(),
        split_counter: split_counter.clone(),
        http3_alt_svc: http3_alt_svc.clone(),
        http3_active: http3_bind_addr.map(|_| http3_active.clone()),
    };
    let threads = cli.threads.unwrap_or_else(|| {
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
    });

    let mut proxy_svc = http_proxy_service(&server.configuration, proxy);
    proxy_svc.threads = Some(threads);
    proxy_svc.add_tcp(&http_addr);
    info!("proxy HTTP listener on {http_addr} ({threads} worker threads)");

    if let Some(https_addr) = &https_addr {
        proxy_svc.add_tls_with_settings(https_addr, None, sni_tls_settings(cert_handle.clone()));
        proxy_svc
            .endpoints()
            .set_pre_tls_callback(Arc::new(AlpnChallengeResponder::new(
                alpn_challenges.clone(),
            )));
        https_listener_bound.store(true, std::sync::atomic::Ordering::Release);
        info!(
            "proxy HTTPS (rustls) listener on {https_addr}; {cert_count} issued cert(s), live per-SNI selection"
        );
    }

    server.add_service(proxy_svc);

    if let Some(h3_addr) = http3_bind_addr {
        let h3_proxy = RaahiProxy {
            config: config.clone(),
            metrics: metrics.clone(),
            log_tx,
            split_counter,
            http3_alt_svc,
            http3_active: Some(http3_active.clone()),
        };
        let mut h3_svc = background_service(
            "http3",
            Http3Service::new(
                h3_addr,
                cert_handle.clone(),
                server.configuration.clone(),
                h3_proxy,
            )
            .with_bind_failed_flag(http3_bind_failed.clone())
            .with_active_flag(http3_active),
        );
        h3_svc.threads = Some(threads);
        server.add_service(h3_svc);
        info!(
            "proxy HTTP/3 (QUIC/rustls) listener on udp://{h3_addr} (experimental, {threads} worker threads); {cert_count} issued cert(s), live per-SNI selection"
        );
    }

    // L4 stream listeners, one raw TCP service per enabled stream route. Adding or
    // removing a stream route requires a restart; retargeting applies live.
    let mut bound_stream_addrs = HashSet::new();
    for sr in &stream_routes {
        let app = StreamProxyApp::new(config.clone(), sr.listen_addr.clone());
        let mut stream_svc =
            pingora::services::listening::Service::new(format!("stream-{}", sr.name), app);
        stream_svc.threads = Some(threads);
        stream_svc.add_tcp(&sr.listen_addr);
        server.add_service(stream_svc);
        bound_stream_addrs.insert(sr.listen_addr.clone());
        info!(
            "stream (L4) listener on {} -> service #{} ({})",
            sr.listen_addr, sr.service_id, sr.name
        );
    }
    // Admin API (REST + UI) as a background service sharing the live config + metrics.
    let admin_addr = cli
        .admin_addr
        .unwrap_or_else(|| settings.admin_addr.clone());
    snapshot_applier.set_bound_listeners(BoundListeners {
        http_addr: http_addr.clone(),
        http_overridden,
        https_addr: https_addr.clone(),
        https_overridden,
        http3_enabled,
        http3_overridden,
        admin_addr: admin_addr.clone(),
        admin_overridden,
        stream_addrs: bound_stream_addrs,
    });
    let api = ApiService {
        addr: admin_addr.clone(),
        db_url: cli.db.clone(),
        config: config.clone(),
        metrics: metrics.clone(),
        cert_handle: cert_handle.clone(),
        acme_handle: acme_handle.clone(),
        discovery_handle: discovery_handle.clone(),
        discovery_registry: discovery_registry.clone(),
        publisher: publisher.clone(),
        ui_dir: Some(cli.ui_dir.clone()),
        cluster: cluster_handle.clone(),
        cluster_id: cli.cluster_id.clone(),
        cluster_secret: cluster_secret.clone(),
        allow_insecure_cluster_http: cli.allow_insecure_cluster_http,
        trusted_proxies: cli.trusted_proxies.clone(),
        worker_auth_max_staleness_secs: cli.worker_auth_max_staleness_secs,
        primary_incarnation,
        primary_url: primary_url.clone(),
        cert_version,
        ready,
        listener_restart_required,
        listener_drift_reasons,
        http3_bind_failed,
        sync_status: sync_status.clone(),
        auth_slot,
        cluster_snapshot,
        applied_state,
    };
    server.add_service(background_service("admin-api", api));
    info!("admin API on {admin_addr}");

    if let Some(svc) = cluster_service {
        server.add_service(background_service("cluster-gossip", svc));
    }

    if cluster_role == ClusterRole::Worker
        && let Some(primary_url) = primary_url.clone()
    {
        let mut bg_sync = SnapshotSyncService::new(
            primary_url,
            rpc_token,
            cli.snapshot_cache.clone(),
            cluster_handle,
            snapshot_applier,
        )
        .with_status(sync_status)
        .with_auth_max_staleness(Duration::from_secs(cli.worker_auth_max_staleness_secs));
        if let Some(ca) = cache_auth {
            bg_sync = bg_sync.with_cache_auth(ca);
        }
        if let Some((applied, etag)) = initial_sync_state {
            bg_sync = bg_sync.with_initial_state(applied, etag);
        }
        if let Some((bytes, written_unix, write_dirty)) = initial_persist_state {
            bg_sync = bg_sync.with_initial_snapshot_bytes(bytes, written_unix, write_dirty);
        }
        server.add_service(background_service("snapshot-sync", bg_sync));
    }

    server.add_service(background_service("http-log", HttpLogService::new(log_rx)));
    server.add_service(background_service("discovery", discovery));

    server.add_service(background_service(
        "acme",
        AcmeService {
            db_url: cli.db.clone(),
            cert_handle: cert_handle.clone(),
            challenges: alpn_challenges,
            handle: acme_handle,
            interval: Duration::from_secs(6 * 60 * 60),
        },
    ));

    // JWKS refresher for jwt plugins in identity-provider mode.
    server.add_service(background_service(
        "jwks",
        raahi_proxy::JwksService {
            config: config.clone(),
        },
    ));

    // Active health checks for upstream targets.
    let health = raahi_proxy::HealthService {
        config: config.clone(),
        interval: Duration::from_secs(5),
        connect_timeout: Duration::from_secs(2),
    };
    server.add_service(background_service("health", health));

    info!("Raahi started");
    server.run_forever();
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_http3_flag_parses_explicit_and_implicit_values() {
        let bare = Cli::try_parse_from(["raahi"]).unwrap();
        assert_eq!(bare.http3, None);

        let enabled = Cli::try_parse_from(["raahi", "--http3"]).unwrap();
        assert_eq!(enabled.http3, Some(true));

        let enabled_eq = Cli::try_parse_from(["raahi", "--http3=true"]).unwrap();
        assert_eq!(enabled_eq.http3, Some(true));

        let disabled_eq = Cli::try_parse_from(["raahi", "--http3=false"]).unwrap();
        assert_eq!(disabled_eq.http3, Some(false));

        let cmd = Cli::command();
        let arg = cmd
            .get_arguments()
            .find(|a| a.get_id() == "http3")
            .expect("--http3 arg");
        assert_eq!(arg.get_env().and_then(|s| s.to_str()), Some("RAAHI_HTTP3"));
    }

    #[test]
    fn resolve_http3_bind_addr_handles_missing_https_addr() {
        assert_eq!(resolve_http3_bind_addr(true, None).unwrap(), None);
        assert_eq!(
            resolve_http3_bind_addr(false, Some("0.0.0.0:8443")).unwrap(),
            None
        );
        let addr = resolve_http3_bind_addr(true, Some("127.0.0.1:8443"))
            .unwrap()
            .unwrap();
        assert_eq!(addr.port(), 8443);
    }

    #[test]
    fn cli_cluster_flags_role_inference_and_secret_requirements() {
        let bare = Cli::try_parse_from(["raahi"]).unwrap();
        assert_eq!(bare.cluster_role, None);
        assert_eq!(
            resolve_cluster_role(bare.cluster_role, bare.primary_url.as_deref()).unwrap(),
            ClusterRole::Standalone
        );
        // Standalone without gossip succeeds without a cluster secret.
        assert!(
            validate_cluster_settings(ClusterRole::Standalone, None, None, None, None, false, 0)
                .is_ok()
        );

        // Clustering/gossip MUST require a secret.
        let addr: SocketAddr = "127.0.0.1:7946".parse().unwrap();
        assert!(
            validate_cluster_settings(
                ClusterRole::Standalone,
                Some(addr),
                None,
                None,
                None,
                false,
                0,
            )
            .is_err()
        );
        assert!(
            validate_cluster_settings(ClusterRole::Primary, None, None, None, None, false, 0)
                .is_err()
        );
        assert!(
            validate_cluster_settings(
                ClusterRole::Worker,
                None,
                None,
                Some("http://127.0.0.1:9080"),
                None,
                false,
                0,
            )
            .is_err()
        );

        // R5-4: --acme-alpn-min-peers > 0 without --gossip-addr must fail startup validation!
        assert!(
            validate_cluster_settings(
                ClusterRole::Primary,
                None,
                Some("secret"),
                None,
                None,
                false,
                2,
            )
            .is_err()
        );
        assert!(
            validate_cluster_settings(
                ClusterRole::Primary,
                Some(addr),
                Some("secret"),
                None,
                None,
                false,
                2,
            )
            .is_ok()
        );

        // Non-loopback plaintext HTTP rejected unless --allow-insecure-cluster-http is set (R2-7).
        assert!(
            validate_cluster_settings(
                ClusterRole::Worker,
                None,
                Some("secret"),
                Some("http://10.0.0.5:9080"),
                None,
                false,
                0,
            )
            .is_err()
        );
        assert!(
            validate_cluster_settings(
                ClusterRole::Worker,
                None,
                Some("secret"),
                Some("http://10.0.0.5:9080"),
                None,
                true,
                0,
            )
            .is_ok()
        );
        assert!(
            validate_cluster_settings(
                ClusterRole::Worker,
                None,
                Some("secret"),
                Some("https://10.0.0.5:9080"),
                None,
                false,
                0,
            )
            .is_ok()
        );

        let peer = Cli::try_parse_from([
            "raahi",
            "--gossip-addr",
            "0.0.0.0:7946",
            "--cluster-seed",
            "10.0.0.1:7946,10.0.0.2:7946",
            "--cluster-secret",
            "shared",
            "--cluster-id",
            "prod",
            "--gossip-interval-ms",
            "150",
        ])
        .unwrap();
        assert!(!format!("{peer:?}").contains("shared"));
        assert_eq!(
            resolve_cluster_role(peer.cluster_role, peer.primary_url.as_deref()).unwrap(),
            ClusterRole::Standalone
        );
        assert_eq!(
            peer.cluster_seed,
            vec!["10.0.0.1:7946".to_string(), "10.0.0.2:7946".to_string()]
        );

        // Verify --cluster-secret hides env values in help output (R1-27).
        let cmd = Cli::command();
        let secret_arg = cmd
            .get_arguments()
            .find(|a| a.get_id() == "cluster_secret")
            .expect("--cluster-secret arg");
        assert!(secret_arg.is_hide_env_values_set());

        let worker_inferred = Cli::try_parse_from([
            "raahi",
            "--primary-url",
            "http://127.0.0.1:9080",
            "--cluster-secret",
            "s",
        ])
        .unwrap();
        assert_eq!(
            resolve_cluster_role(
                worker_inferred.cluster_role,
                worker_inferred.primary_url.as_deref()
            )
            .unwrap(),
            ClusterRole::Worker
        );

        let worker_missing_primary =
            Cli::try_parse_from(["raahi", "--cluster-role", "worker"]).unwrap();
        assert!(
            resolve_cluster_role(
                worker_missing_primary.cluster_role,
                worker_missing_primary.primary_url.as_deref()
            )
            .is_err()
        );
    }

    #[test]
    fn cli_startup_config_flag_validation() {
        let parsed = Cli::try_parse_from(["raahi", "-c", "raahi.yaml"]).unwrap();
        assert_eq!(
            parsed.config.as_deref(),
            Some(std::path::Path::new("raahi.yaml"))
        );
        assert!(
            validate_startup_config_flags(
                ClusterRole::Standalone,
                parsed.config.as_deref(),
                parsed.config_format.as_deref(),
                parsed.seed,
            )
            .is_ok()
        );
        assert!(
            validate_startup_config_flags(
                ClusterRole::Primary,
                parsed.config.as_deref(),
                parsed.config_format.as_deref(),
                parsed.seed,
            )
            .is_ok()
        );
        assert!(
            validate_startup_config_flags(
                ClusterRole::Worker,
                parsed.config.as_deref(),
                None,
                false,
            )
            .is_err()
        );
        assert!(
            validate_startup_config_flags(
                ClusterRole::Standalone,
                parsed.config.as_deref(),
                None,
                true,
            )
            .is_err()
        );
        assert!(
            validate_startup_config_flags(ClusterRole::Standalone, None, Some("yaml"), false,)
                .is_err()
        );
    }

    #[tokio::test]
    async fn startup_config_applies_static_site_idempotently_and_rejects_bad_root() {
        let dir = tempfile::tempdir().unwrap();
        let site_dir = dir.path().join("www");
        std::fs::create_dir_all(&site_dir).unwrap();
        std::fs::write(site_dir.join("index.html"), "<h1>hello</h1>").unwrap();

        let cfg_path = dir.path().join("raahi.yaml");
        std::fs::write(
            &cfg_path,
            format!(
                "raahi_config: 1\nservices:\n  - name: site\n    kind: static\n    root: {}\n    spa_fallback: true\nroutes:\n  - name: site\n    service: site\n    hosts: [example.com]\n    paths: [/]\n",
                site_dir.display()
            ),
        )
        .unwrap();

        let store = Store::connect("sqlite::memory:").await.unwrap();
        apply_config_file_on_startup(&store, &cfg_path, None)
            .await
            .unwrap();

        let services = store.list_services().await.unwrap();
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].name, "site");
        assert_eq!(services[0].kind, raahi_core::ServiceKind::Static);
        assert!(services[0].spa_fallback);

        let routes = store.list_routes().await.unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].hosts, vec!["example.com".to_string()]);

        // Re-applying on next startup is idempotent and keeps IDs stable.
        let svc_id = services[0].id;
        apply_config_file_on_startup(&store, &cfg_path, None)
            .await
            .unwrap();
        assert_eq!(store.list_services().await.unwrap()[0].id, svc_id);

        // Dangerous root `/` is rejected at startup.
        let bad_cfg = dir.path().join("bad.yaml");
        std::fs::write(
            &bad_cfg,
            "raahi_config: 1\nservices:\n  - name: bad\n    kind: static\n    root: /\n",
        )
        .unwrap();
        assert!(
            apply_config_file_on_startup(&store, &bad_cfg, None)
                .await
                .is_err()
        );

        // Full config file with settings, local .wat WASM module file, auth (token + admin user),
        // and a static site applies cleanly in a single startup pass.
        let wat_path = dir.path().join("noop.wat");
        std::fs::write(
            &wat_path,
            "(module (memory (export \"memory\") 1) (func (export \"raahi_alloc\") (param i32) (result i32) (i32.const 1024)) (func (export \"on_request\") (param i32 i32) (result i64) (i64.const 0)))",
        )
        .unwrap();
        let full_cfg = dir.path().join("full.yaml");
        std::fs::write(
            &full_cfg,
            format!(
                r#"raahi_config: 1
settings:
  proxy_http_addr: "0.0.0.0:8085"
  proxy_https_addr: ""
  http3_enabled: false
wasm_modules:
  - name: noop
    description: "local wat plugin"
    file: "./noop.wat"
auth:
  admin_token: "my-secret-admin-token"
  users:
    - email: "owner@example.com"
      name: "Owner"
      role: admin
      password: "super-long-password-123"
services:
  - name: site
    kind: static
    root: {}
    spa_fallback: true
routes:
  - name: site
    service: site
    hosts: ["site.example.com"]
    paths: ["/"]
    plugins:
      - type: wasm
        config: {{ module: noop }}
"#,
                site_dir.display()
            ),
        )
        .unwrap();

        let store2 = Store::connect("sqlite::memory:").await.unwrap();
        apply_config_file_on_startup(&store2, &full_cfg, None)
            .await
            .unwrap();
        let settings = store2.get_settings().await.unwrap();
        assert_eq!(settings.proxy_http_addr, "0.0.0.0:8085");
        assert!(settings.proxy_https_addr.is_none());
        assert_eq!(store2.list_wasm_modules().await.unwrap().len(), 1);
        let auth_snap = store2.read_primary_auth_snapshot().await.unwrap();
        assert!(auth_snap.admin_token_hash.is_some());
        assert!(auth_snap.has_users);
        // Re-applying with the same plaintext password is a no-op (bcrypt matches existing hash).
        apply_config_file_on_startup(&store2, &full_cfg, None)
            .await
            .unwrap();
    }
}
