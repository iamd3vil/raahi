//! Raahi control plane: the admin REST API + UI static serving, exposed as a Pingora
//! [`BackgroundService`] so it runs in-process alongside the data plane. Every mutation
//! writes to SQLite, then rebuilds and hot-swaps the proxy's config snapshot.

mod acme_accounts;
mod applications;
mod auth;
mod cluster;
mod declarative;
mod error;
mod handlers;
mod openapi;
mod sso;

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use axum::Router;
use axum::routing::{get, post};
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use raahi_acme::AcmeHandle;
use raahi_cluster::{
    ClusterHandle, ClusterRole, MAX_SNAPSHOT_BYTES, PeerClient, SnapshotSyncStatus,
    derive_rpc_token, derive_telemetry_token,
};
use raahi_core::ClusterSnapshot;
use raahi_discovery::{ConfigPublisher, DiscoveryHandle, DiscoveryRegistry};
use raahi_proxy::{CertHandle, CertStore, ConfigHandle, Metrics};
use raahi_store::Store;
use tokio::sync::{Mutex, Notify, broadcast, watch};
use tower_http::services::{ServeDir, ServeFile};
use tower_http::trace::TraceLayer;
use tracing::{error, info, warn};

pub use auth::{
    AuthMethod, AuthState, DEFAULT_WORKER_AUTH_MAX_STALENESS_SECS, Principal, required_role,
};
pub use error::{ApiError, ApiResult};
pub use sso::sso_policy_digest;

/// Single shared record of the currently applied/published cluster revision and
/// primary incarnation, keeping `/api/v1/cluster/status`, `/readyz`, and gossip
/// metadata consistent even across content-equivalent `304` revisions (R3-13).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppliedClusterState {
    pub incarnation: String,
    pub config_version: u64,
    pub cert_version: u64,
}

/// Shared readiness evaluation used identically by `/readyz` and `/api/v1/cluster/status` (R3-13, R4-7).
#[derive(Debug, Clone)]
pub(crate) struct ReadinessReport {
    pub ready: bool,
    pub snapshot_ready: bool,
    pub gossip_healthy: bool,
    pub listener_restart_required: bool,
    pub listener_drift_reasons: Vec<String>,
    pub http3_bind_failed: bool,
    pub consecutive_sync_failures: u64,
    pub auth_stale: bool,
}

pub(crate) fn compute_readiness(s: &AppState) -> ReadinessReport {
    let snapshot_ready = s.ready.load(Ordering::Acquire);
    let gossip_healthy = s.cluster.is_healthy();
    let listener_restart_required = s.listener_restart_required.load(Ordering::Acquire);
    let listener_drift_reasons = s
        .listener_drift_reasons
        .read()
        .map(|g| g.clone())
        .unwrap_or_default();
    let http3_bind_failed = s.http3_bind_failed.load(Ordering::Acquire);
    let consecutive_sync_failures = s.sync_status.consecutive_failures.load(Ordering::Acquire);
    let sync_healthy = consecutive_sync_failures < 5;
    let auth_stale = s.cluster.role() == ClusterRole::Worker && s.auth.is_auth_stale();
    let ready = snapshot_ready
        && gossip_healthy
        && !listener_restart_required
        && !http3_bind_failed
        && sync_healthy
        && !auth_stale;
    ReadinessReport {
        ready,
        snapshot_ready,
        gossip_healthy,
        listener_restart_required,
        listener_drift_reasons,
        http3_bind_failed,
        consecutive_sync_failures,
        auth_stale,
    }
}

/// Tracks committed SQLite `config_version` and `cert_version` watermarks applied to
/// Primary's live proxy/TLS state and published into `cluster_snapshot` so interrupted
/// configuration or certificate mutations always recover automatically (R7-2, R7-3).
#[derive(Default)]
pub struct CommittedSyncState {
    pub applied_db_cfg_version: AtomicU64,
    pub published_db_cfg_version: AtomicU64,
    pub published_db_cert_version: AtomicU64,
}

/// Shared state for all handlers. Cheap to clone.
#[derive(Clone)]
pub struct AppState {
    pub store: Store,
    pub config: ConfigHandle,
    pub metrics: Arc<Metrics>,
    pub cert_handle: CertHandle,
    pub acme_handle: AcmeHandle,
    pub discovery_handle: DiscoveryHandle,
    pub discovery_registry: DiscoveryRegistry,
    pub publisher: ConfigPublisher,
    pub ui_dir: Option<PathBuf>,
    /// Live auth configuration (admin token hash, user presence, SSO settings).
    pub auth: Arc<AuthState>,
    pub cluster: ClusterHandle,
    /// Derived internal HTTP RPC authentication token (privileged: snapshot, events, auth/SSO).
    pub cluster_rpc_token: Option<String>,
    /// Derived telemetry scatter-gather authentication token (metrics & recent requests only, R2-7).
    pub cluster_telemetry_token: Option<String>,
    pub primary_incarnation: String,
    pub primary_url: Option<String>,
    pub peer_client: PeerClient,
    pub cert_version: Arc<AtomicU64>,
    pub cluster_events_tx: broadcast::Sender<(u64, u64)>,
    /// Coherent immutable snapshot served on `/internal/cluster/snapshot` (Primary)
    /// or last applied snapshot metadata on Workers.
    pub cluster_snapshot: Arc<ArcSwap<Option<Arc<ClusterSnapshot>>>>,
    /// Shared applied/published revision record (R3-13).
    pub applied_state: Arc<ArcSwap<AppliedClusterState>>,
    /// Serializes Primary snapshot builds and publication events (R2-4, R3-12).
    pub snapshot_build_lock: Arc<Mutex<()>>,
    /// Highest config version successfully published into `cluster_snapshot` (R4-1).
    pub published_cfg_version: Arc<AtomicU64>,
    /// Highest certificate counter successfully published into `cluster_snapshot` (R4-1).
    pub published_cert_version: Arc<AtomicU64>,
    /// Highest committed SQLite `settings.auth_version` successfully published into
    /// `cluster_snapshot` (eliminates pre-commit publication races, R5-1).
    pub published_auth_version: Arc<AtomicU64>,
    /// Committed SQLite `config_version` / `cert_version` recovery watermarks (R7-2, R7-3).
    pub committed_sync: Arc<CommittedSyncState>,
    /// Count of completed Primary snapshot builds (for observability and coalescing tests, R5-9).
    pub snapshot_builds: Arc<AtomicU64>,
    /// Wakes Primary's background publication watcher immediately on mutations (R4-1).
    pub snapshot_notify: Arc<Notify>,
    /// Set `true` if a Primary snapshot build fails so the background watcher retries it
    /// and `/internal/cluster/snapshot` refuses stale `304` responses (R3-3, R4-1).
    pub snapshot_dirty: Arc<AtomicBool>,
    /// Observable snapshot sync / build metrics & last error (R2-19).
    pub sync_status: Arc<SnapshotSyncStatus>,
    /// Set `true` on a Worker when the replicated snapshot requires startup-only listeners
    /// that differ from the bound listeners (R2-8, R3-7).
    pub listener_restart_required: Arc<AtomicBool>,
    /// Specific startup-listener drift reasons exposed in `/readyz` and `/api/v1/cluster/status` (R3-7).
    pub listener_drift_reasons: Arc<std::sync::RwLock<Vec<String>>>,
    /// Set `true` if the configured HTTP/3 UDP listener failed to bind at startup (R4-7).
    pub http3_bind_failed: Arc<AtomicBool>,
    /// Readiness flag (always `true` on Standalone/Primary; set `true` on Workers
    /// once a valid cache or authoritative Primary snapshot has been applied).
    pub ready: Arc<AtomicBool>,
    /// Shutdown signal for terminating long-lived SSE streams cleanly.
    pub shutdown_rx: watch::Receiver<bool>,
}

/// Whether Primary's published `cluster_snapshot` is behind authoritative config,
/// certificate, or committed SQLite `(config_version, cert_version, auth_version)`
/// revisions, or previously failed to build (R3-3, R5-1, R7-2). Returns `Err` if
/// SQLite cannot be queried so callers fail closed (`503`) rather than serving stale `304`.
pub async fn snapshot_needs_publish(state: &AppState) -> ApiResult<bool> {
    if state.cluster.role() != ClusterRole::Primary {
        return Ok(false);
    }
    if state.snapshot_dirty.load(Ordering::Acquire)
        || state.cluster_snapshot.load().is_none()
        || state.cert_version.load(Ordering::Acquire)
            > state.published_cert_version.load(Ordering::Acquire)
        || state.config.load().data.version > state.published_cfg_version.load(Ordering::Acquire)
    {
        return Ok(true);
    }
    let (db_cfg, db_cert, db_auth) = state.store.committed_versions().await?;
    Ok(db_cfg > state.committed_sync.published_db_cfg_version.load(Ordering::Acquire)
        || db_cert > state.committed_sync.published_db_cert_version.load(Ordering::Acquire)
        || db_auth > state.published_auth_version.load(Ordering::Acquire))
}

/// Reconcile Primary/Standalone live proxy config, live TLS certificate store,
/// in-memory auth state, and (on Primary) published cluster snapshot against
/// committed SQLite generations so interrupted mutations always recover (R7-2, R7-3).
pub async fn reconcile_committed_state(state: &AppState) -> ApiResult<()> {
    if state.cluster.role() == ClusterRole::Worker {
        return Ok(());
    }
    let (db_cfg, db_cert, db_auth) = state.store.committed_versions().await?;
    if db_cfg > state.committed_sync.applied_db_cfg_version.load(Ordering::Acquire) {
        state
            .publisher
            .publish()
            .await
            .map_err(|e| ApiError::Internal(e.to_string()))?;
        state
            .committed_sync
            .applied_db_cfg_version
            .fetch_max(db_cfg, Ordering::AcqRel);
    }
    if db_cert > state.cert_handle.applied_version() {
        let (ver, certs, active_id) = state.store.read_certificates_snapshot().await?;
        state
            .cert_handle
            .store_versioned(CertStore::from_certs(certs, active_id), ver);
    }
    if db_auth > state.auth.primary_auth_version() {
        auth::reconcile_primary_auth_if_stale(state).await?;
    }
    if state.cluster.role() == ClusterRole::Primary && snapshot_needs_publish(state).await? {
        publish_cluster_snapshot(state, true, true).await?;
    }
    Ok(())
}

/// Internal snapshot build executed while holding `state.snapshot_build_lock`.
/// Coalesces redundant concurrent builds when the already-published snapshot covers
/// the latest config, certificate, and committed SQLite generations (R5-9, R7-2).
/// Re-checks live `(config_version, cert_version)` after the SQLite read transaction,
/// retries up to 3 times on concurrent bumps, REJECTS a final inconsistent attempt
/// (R4-6), and reconciles Primary's in-memory `AuthState` & `CertHandle` (R5-2, R7-3).
/// Returns `(snapshot, rebuilt)`.
async fn build_and_store_snapshot_locked(
    state: &AppState,
    force_rebuild: bool,
) -> ApiResult<(Arc<ClusterSnapshot>, bool)> {
    if !force_rebuild && !state.snapshot_dirty.load(Ordering::Acquire) {
        let cfg_now = state.config.load().data.version;
        let cert_now = state.cert_version.load(Ordering::Acquire);
        if cfg_now == state.published_cfg_version.load(Ordering::Acquire)
            && cert_now == state.published_cert_version.load(Ordering::Acquire)
            && let Some(existing) = state.cluster_snapshot.load_full().as_ref().clone()
            && let Ok((db_cfg, db_cert, db_auth)) = state.store.committed_versions().await
            && db_cfg == state.committed_sync.published_db_cfg_version.load(Ordering::Acquire)
            && db_cert == state.committed_sync.published_db_cert_version.load(Ordering::Acquire)
            && db_auth == state.published_auth_version.load(Ordering::Acquire)
        {
            return Ok((existing, false));
        }
    }

    for attempt in 0..3 {
        let cfg_before = state.config.load().data.version;
        let cert_before = state.cert_version.load(Ordering::Acquire);
        let built = match state
            .store
            .build_cluster_snapshot(&state.primary_incarnation, cfg_before, cert_before)
            .await
        {
            Ok(b) => b,
            Err(e) => {
                state.snapshot_dirty.store(true, Ordering::Release);
                state
                    .sync_status
                    .record_failure(&format!("build snapshot: {e}"));
                return Err(ApiError::Store(e));
            }
        };
        let cfg_after = state.config.load().data.version;
        let cert_after = state.cert_version.load(Ordering::Acquire);
        if cfg_after != cfg_before || cert_after != cert_before {
            if attempt < 2 {
                continue;
            }
            let msg = format!(
                "cluster snapshot revisions shifted concurrently during build (cfg {cfg_before}->{cfg_after}, cert {cert_before}->{cert_after})"
            );
            warn!("{msg}");
            state.snapshot_dirty.store(true, Ordering::Release);
            state.sync_status.record_failure(&msg);
            state.snapshot_notify.notify_one();
            return Err(ApiError::Internal(msg));
        }
        let serialized = match serde_json::to_vec(&built.snapshot) {
            Ok(b) => b,
            Err(e) => {
                state.snapshot_dirty.store(true, Ordering::Release);
                state
                    .sync_status
                    .record_failure(&format!("serialize snapshot: {e}"));
                return Err(ApiError::Internal(format!("serialize snapshot: {e}")));
            }
        };
        if serialized.len() > MAX_SNAPSHOT_BYTES {
            let msg = format!(
                "cluster snapshot size ({} bytes) exceeds MAX_SNAPSHOT_BYTES ({MAX_SNAPSHOT_BYTES}); workers cannot sync",
                serialized.len()
            );
            warn!("{msg}");
            state.snapshot_dirty.store(true, Ordering::Release);
            state.sync_status.record_failure(&msg);
            return Err(ApiError::Internal(msg));
        }
        if let Some(auth_snap) = built.snapshot.auth.as_ref() {
            state
                .auth
                .reconcile_primary_auth_snapshot(auth_snap, built.db_auth_version);
        }
        // Keep Primary's live TLS certificate store strictly in sync with the snapshot
        // using version-ordered replacement (never downgrades a newer cert store, R7-3).
        if built.db_cert_version > state.cert_handle.applied_version() {
            state.cert_handle.store_versioned(
                CertStore::from_certs(
                    built.snapshot.certificates.clone(),
                    built.snapshot.active_certificate_id,
                ),
                built.db_cert_version,
            );
        }
        let arc = Arc::new(built.snapshot);
        state.cluster_snapshot.store(Arc::new(Some(arc.clone())));
        state.applied_state.store(Arc::new(AppliedClusterState {
            incarnation: arc.primary_incarnation.clone(),
            config_version: arc.version,
            cert_version: arc.cert_version,
        }));
        state
            .published_cfg_version
            .store(cfg_before, Ordering::Release);
        state
            .published_cert_version
            .store(cert_before, Ordering::Release);
        state
            .published_auth_version
            .store(built.db_auth_version, Ordering::Release);
        state
            .committed_sync
            .published_db_cfg_version
            .store(built.db_config_version, Ordering::Release);
        state
            .committed_sync
            .published_db_cert_version
            .store(built.db_cert_version, Ordering::Release);
        state.snapshot_dirty.store(false, Ordering::Release);
        state.snapshot_builds.fetch_add(1, Ordering::AcqRel);
        state.sync_status.record_success(serialized.len());
        return Ok((arc, true));
    }
    unreachable!("snapshot build loop always returns within 3 attempts")
}

/// Build a coherent [`ClusterSnapshot`] inside a single SQLite read transaction,
/// serialized behind `state.snapshot_build_lock`, enforce [`MAX_SNAPSHOT_BYTES`],
/// swap it into `state.cluster_snapshot`, and return it (R2-4, R2-19, R3-12, R4-6).
pub async fn refresh_cluster_snapshot(state: &AppState) -> ApiResult<Arc<ClusterSnapshot>> {
    let _guard = state.snapshot_build_lock.lock().await;
    let (snap, _) = build_and_store_snapshot_locked(state, true).await?;
    Ok(snap)
}

/// Build, store, and publish a Primary snapshot + gossip/SSE notifications under
/// `snapshot_build_lock` so revision announcements stay strictly ordered with swaps
/// across mutations, background retries, and HTTP recovery, while coalescing
/// redundant concurrent builds (R3-12, R4-8, R5-1, R5-9).
///
/// Whenever a full snapshot is rebuilt, BOTH gossip revision dimensions (`config_version`
/// and `cert_version`) are updated unconditionally so a config-only publisher covering a
/// concurrent auth/cert change never leaves gossip lagging after coalescing (R6-3).
pub async fn publish_cluster_snapshot(
    state: &AppState,
    _update_cfg: bool,
    _update_cert: bool,
) -> ApiResult<Arc<ClusterSnapshot>> {
    let _guard = state.snapshot_build_lock.lock().await;
    let (snap, rebuilt) = build_and_store_snapshot_locked(state, false).await?;
    if rebuilt {
        state.cluster.set_config_version(snap.version);
        state.cluster.set_cert_version(snap.cert_version);
        let _ = state
            .cluster_events_tx
            .send((snap.version, snap.cert_version));
    }
    Ok(snap)
}

/// Notify Workers after an authoritative SQLite auth/user/session/SSO commit on Primary
/// (which already atomically incremented `settings.auth_version` inside the DB transaction)
/// by spawning an independent coalescing publication task so HTTP request cancellation can
/// never abort publication (R5-1, R5-9).
///
/// Returns `Ok(published_cert_version)` ONLY when publication succeeds (or `Ok(0)` outside
/// Primary mode), or `Err(ApiError::ServiceUnavailable)` when cluster publication fails
/// so callers never return an old published watermark for a newly committed session (R6-4).
pub async fn notify_auth_changed(state: &AppState) -> ApiResult<u64> {
    if state.cluster.role() != ClusterRole::Primary {
        return Ok(state.cert_version.load(Ordering::Acquire));
    }
    state.snapshot_notify.notify_one();
    let cloned = state.clone();
    let handle = tokio::spawn(async move { publish_cluster_snapshot(&cloned, true, true).await });
    match handle.await {
        Ok(Ok(snap)) => Ok(snap.cert_version),
        Ok(Err(err)) => {
            error!("cluster snapshot refresh after auth change failed: {err:?}");
            Err(ApiError::ServiceUnavailable(
                "cluster snapshot publication failed; try again".into(),
            ))
        }
        Err(join_err) => {
            error!("cluster snapshot publication task panicked: {join_err}");
            Err(ApiError::ServiceUnavailable(
                "cluster snapshot publication failed; try again".into(),
            ))
        }
    }
}

/// Rebuild the config snapshot from the store and atomically swap it into the proxy.
pub async fn reload(state: &AppState) -> ApiResult<()> {
    let (db_cfg_before, _, _) = state.store.committed_versions().await?;
    state
        .publisher
        .publish()
        .await
        .map_err(|error| ApiError::Internal(error.to_string()))?;
    state
        .committed_sync
        .applied_db_cfg_version
        .fetch_max(db_cfg_before, Ordering::AcqRel);
    if state.cluster.role() == ClusterRole::Primary {
        publish_cluster_snapshot(state, true, false).await?;
    } else {
        let cfg_ver = state.config.load().data.version;
        let cert_ver = state.cert_version.load(Ordering::Acquire);
        state.applied_state.store(Arc::new(AppliedClusterState {
            incarnation: state.primary_incarnation.clone(),
            config_version: cfg_ver,
            cert_version: cert_ver,
        }));
        state.cluster.set_config_version(cfg_ver);
        let _ = state.cluster_events_tx.send((cfg_ver, cert_ver));
    }
    Ok(())
}

/// Rebuild the in-memory certificate store from the DB inside a single read transaction
/// and swap it into the live TLS handle with strict version ordering (preventing
/// overlapping API/ACME reloads from downgrading certificates, R7-3).
pub async fn reload_certs(state: &AppState) -> ApiResult<()> {
    let (db_cert_ver, certs, active_id) = state.store.read_certificates_snapshot().await?;
    state
        .cert_handle
        .store_versioned(CertStore::from_certs(certs, active_id), db_cert_ver);
    let cert_ver = state.cert_version.fetch_add(1, Ordering::AcqRel) + 1;
    if state.cluster.role() == ClusterRole::Primary {
        publish_cluster_snapshot(state, false, true).await?;
    } else {
        let cfg_ver = state.config.load().data.version;
        state.applied_state.store(Arc::new(AppliedClusterState {
            incarnation: state.primary_incarnation.clone(),
            config_version: cfg_ver,
            cert_version: cert_ver,
        }));
        state.cluster.set_cert_version(cert_ver);
        let _ = state.cluster_events_tx.send((cfg_ver, cert_ver));
    }
    Ok(())
}

/// Constant-time-ish equality for two hex digests of equal length.
pub(crate) fn digest_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.bytes()
        .zip(b.bytes())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

/// SHA-256 hex digest (admin and session tokens are high-entropy, so a fast hash
/// is fine).
pub(crate) fn sha256_hex(data: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(data.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Assemble the full admin router (API under `/api/v1`, optional SPA static serving).
pub fn build_router(state: AppState) -> Router {
    use handlers::*;

    let api = Router::new()
        .route(
            "/acme/eab",
            get(acme_accounts::status)
                .put(acme_accounts::save)
                .delete(acme_accounts::remove),
        )
        .route("/applications", post(applications::create))
        .route(
            "/applications/test-upstream",
            post(applications::test_upstream),
        )
        .route("/services", get(list_services).post(create_service))
        .route(
            "/services/{id}",
            get(get_service).put(update_service).delete(delete_service),
        )
        .route(
            "/services/{id}/targets",
            get(list_targets).post(create_target),
        )
        .route(
            "/targets/{id}",
            axum::routing::put(update_target).delete(delete_target),
        )
        .route("/discovery/providers", get(discovery_providers))
        .route(
            "/services/{id}/discovery-sources",
            get(list_discovery_sources).post(create_discovery_source),
        )
        .route(
            "/discovery-sources/{id}",
            get(get_discovery_source)
                .put(update_discovery_source)
                .delete(delete_discovery_source),
        )
        .route(
            "/discovery-sources/{id}/refresh",
            post(refresh_discovery_source),
        )
        .route(
            "/discovery-sources/{id}/status",
            get(discovery_source_status),
        )
        .route("/routes", get(list_routes).post(create_route))
        .route(
            "/routes/{id}",
            get(get_route).put(update_route).delete(delete_route),
        )
        .route(
            "/stream-routes",
            get(list_stream_routes).post(create_stream_route),
        )
        .route(
            "/stream-routes/{id}",
            axum::routing::put(update_stream_route).delete(delete_stream_route),
        )
        .route("/plugins", get(list_plugins).post(create_plugin))
        .route(
            "/plugins/{id}",
            get(get_plugin).put(update_plugin).delete(delete_plugin),
        )
        .route("/cache/purge", post(purge_cache))
        .route("/consumers", get(list_consumers).post(create_consumer))
        .route(
            "/consumers/{id}",
            get(get_consumer)
                .put(update_consumer)
                .delete(delete_consumer),
        )
        .route(
            "/consumers/{id}/credentials",
            get(list_credentials).post(create_credential),
        )
        .route(
            "/credentials/{id}",
            axum::routing::delete(delete_credential),
        )
        .route(
            "/certificates",
            get(list_certificates).post(create_certificate),
        )
        .route(
            "/certificates/{id}",
            axum::routing::delete(delete_certificate),
        )
        .route("/certificates/{id}/renew", post(renew_certificate))
        .route(
            "/acme/cloudflare-token",
            get(get_cloudflare_token_status)
                .put(set_cloudflare_token)
                .delete(delete_cloudflare_token),
        )
        .route("/settings", get(get_settings).put(update_settings))
        .route(
            "/wasm-modules",
            get(list_wasm_modules).post(create_wasm_module),
        )
        .route(
            "/wasm-modules/{id}",
            axum::routing::delete(delete_wasm_module),
        )
        .route("/metrics", get(metrics))
        .route("/requests", get(requests))
        .route("/events", get(events))
        .route("/config", get(config_summary))
        .route("/config/apply", post(declarative::apply))
        .route("/config/current", get(declarative::current))
        .route("/health", get(target_health))
        .route("/cluster/status", get(cluster::status))
        .route("/router/test", get(router_test))
        .route("/export", get(export_config))
        .route("/import", post(import_config))
        .route(
            "/admin/token",
            post(auth::create_admin_token).delete(auth::delete_admin_token),
        )
        // Users, SSO settings (admin role), and the signed-in user's own endpoints.
        .route("/users", get(auth::list_users).post(auth::create_user))
        .route(
            "/users/{id}",
            axum::routing::put(auth::update_user).delete(auth::delete_user),
        )
        .route(
            "/sso/config",
            get(auth::get_sso_config)
                .put(auth::set_sso_config)
                .delete(auth::delete_sso_config),
        )
        .route("/auth/me", get(auth::me))
        .route(
            "/auth/me/password",
            axum::routing::put(auth::change_password),
        )
        .route("/auth/logout", post(auth::logout))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            cluster::worker_read_only_guard,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            auth::guard,
        ))
        // Open endpoints: status (so the UI can show the right login screen),
        // password login, and the OIDC redirect pair.
        .route("/admin/status", get(auth::status))
        .route("/auth/login", post(auth::login))
        .route("/auth/sso/start", get(sso::start))
        .route("/auth/sso/callback", get(sso::callback));

    let mut app = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(prometheus_metrics))
        .route("/openapi.yaml", get(openapi::spec))
        .route("/docs", get(openapi::docs))
        .nest("/api/v1", api);

    // Mount `/internal/cluster/*` ONLY when clustered (never on ordinary standalone
    // nodes). Telemetry endpoints (`/metrics`, `/requests`) use `telemetry_secret_guard`
    // while Primary-only replication/auth RPCs use `rpc_secret_guard` (R2-7).
    let is_clustered =
        state.cluster.is_enabled() || state.cluster.role() != ClusterRole::Standalone;
    if is_clustered {
        let telemetry_cluster = Router::new()
            .route("/metrics", get(cluster::metrics))
            .route("/requests", get(cluster::requests))
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                cluster::telemetry_secret_guard,
            ));
        let mut internal_cluster = telemetry_cluster;
        if state.cluster.role() == ClusterRole::Primary {
            let privileged_cluster = Router::new()
                .route("/snapshot", get(cluster::snapshot))
                .route("/events", get(cluster::events))
                .route("/sso/resolve", post(cluster::sso_resolve))
                .route("/auth/login", post(cluster::auth_login))
                .route("/auth/logout", post(cluster::auth_logout))
                .layer(axum::middleware::from_fn_with_state(
                    state.clone(),
                    cluster::rpc_secret_guard,
                ));
            internal_cluster = internal_cluster.merge(privileged_cluster);
        }
        app = app.nest("/internal/cluster", internal_cluster);
    }

    // Serve the built SPA (if present) with a fallback to index.html for client routing.
    if let Some(dir) = &state.ui_dir {
        if dir.is_dir() {
            let index = dir.join("index.html");
            app = app.fallback_service(ServeDir::new(dir).fallback(ServeFile::new(index)));
            info!("serving UI from {}", dir.display());
        } else {
            info!("UI dir {} not found; UI not served", dir.display());
        }
    }

    app.layer(TraceLayer::new_for_http()).with_state(state)
}

/// The admin API as a Pingora background service. Owns its own SQLite connection
/// (created inside the service's runtime).
pub struct ApiService {
    pub addr: String,
    pub db_url: String,
    pub config: ConfigHandle,
    pub metrics: Arc<Metrics>,
    pub cert_handle: CertHandle,
    pub acme_handle: AcmeHandle,
    pub discovery_handle: DiscoveryHandle,
    pub discovery_registry: DiscoveryRegistry,
    pub publisher: ConfigPublisher,
    pub ui_dir: Option<PathBuf>,
    pub cluster: ClusterHandle,
    pub cluster_id: String,
    pub cluster_secret: Option<String>,
    pub allow_insecure_cluster_http: bool,
    pub trusted_proxies: Vec<IpAddr>,
    pub worker_auth_max_staleness_secs: u64,
    pub primary_incarnation: String,
    pub primary_url: Option<String>,
    pub cert_version: Arc<AtomicU64>,
    pub ready: Arc<AtomicBool>,
    pub listener_restart_required: Arc<AtomicBool>,
    pub listener_drift_reasons: Arc<std::sync::RwLock<Vec<String>>>,
    pub http3_bind_failed: Arc<AtomicBool>,
    pub sync_status: Arc<SnapshotSyncStatus>,
    pub auth_slot: Arc<std::sync::RwLock<Option<Arc<AuthState>>>>,
    pub cluster_snapshot: Arc<ArcSwap<Option<Arc<ClusterSnapshot>>>>,
    pub applied_state: Arc<ArcSwap<AppliedClusterState>>,
}

#[async_trait]
impl BackgroundService for ApiService {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let store = match Store::connect(&self.db_url).await {
            Ok(s) => s,
            Err(e) => {
                error!("admin API: failed to open db: {e}");
                return;
            }
        };
        // Subscribe to discovery/ACME updates BEFORE initial publish/snapshot build
        // so early updates during startup cannot be missed (R2-4).
        let mut pub_rx = self.publisher.subscribe();
        let mut acme_rx = self.acme_handle.subscribe_cert_updates();

        // Refresh the snapshot once on startup so the proxy reflects current state.
        // Worker nodes pull config from the primary via SnapshotSyncService instead.
        if self.cluster.role() != ClusterRole::Worker
            && let Err(error) = self.publisher.publish().await
        {
            error!("admin API: initial config publish failed: {error}");
        }
        let initial_cfg_ver = self.config.load().data.version;
        self.cluster.set_config_version(initial_cfg_ver);

        let (cluster_events_tx, _) = broadcast::channel(64);
        let cluster_secret = self.cluster_secret.clone().filter(|s| !s.is_empty());
        let cluster_rpc_token = cluster_secret
            .as_deref()
            .map(|s| derive_rpc_token(&self.cluster_id, s));
        let cluster_telemetry_token = cluster_secret
            .as_deref()
            .map(|s| derive_telemetry_token(&self.cluster_id, s));

        // Reuse pre-populated AuthState (e.g. Worker fail-closed auth bootstrapped before
        // listeners bound), or initialize from SQLite for Standalone/Primary (failing
        // closed / refusing startup on DB read errors rather than opening admin access).
        let existing_auth = self.auth_slot.read().ok().and_then(|g| g.clone());
        let auth = match existing_auth {
            Some(a) => a,
            None => {
                let a = if self.cluster.role() == ClusterRole::Worker {
                    AuthState::new_worker(&self.cluster_id, cluster_secret.as_deref())
                        .with_worker_auth_max_staleness(self.worker_auth_max_staleness_secs)
                } else {
                    let auth_snap = match store.read_primary_auth_snapshot().await {
                        Ok(v) => v,
                        Err(e) => {
                            error!("admin API: failed to load primary auth state from DB (refusing to fail open): {e}");
                            return;
                        }
                    };
                    let a = AuthState::with_cluster_secret(
                        auth_snap.admin_token_hash.clone(),
                        auth_snap.has_users,
                        auth_snap.sso.clone(),
                        &self.cluster_id,
                        cluster_secret.as_deref(),
                    );
                    a.reconcile_primary_auth_fields(
                        auth_snap.auth_version,
                        auth_snap.admin_token_hash,
                        auth_snap.has_users,
                        auth_snap.sso,
                    );
                    a
                }
                .with_trusted_proxies(self.trusted_proxies.clone());
                let arc = Arc::new(a);
                if let Ok(mut slot) = self.auth_slot.write() {
                    *slot = Some(arc.clone());
                }
                arc
            }
        };

        if auth.enabled() {
            info!(
                "admin API auth: enabled (token: {}, users: {}, sso: {})",
                auth.admin_token_hash().is_some(),
                auth.has_users(),
                auth.current_sso().is_some()
            );
        } else {
            info!("admin API auth: open (no admin token and no users)");
        }

        if self.cluster.role() != ClusterRole::Worker {
            self.applied_state.store(Arc::new(AppliedClusterState {
                incarnation: self.primary_incarnation.clone(),
                config_version: initial_cfg_ver,
                cert_version: self.cert_version.load(Ordering::Acquire),
            }));
        }

        let state = AppState {
            store,
            config: self.config.clone(),
            metrics: self.metrics.clone(),
            cert_handle: self.cert_handle.clone(),
            acme_handle: self.acme_handle.clone(),
            discovery_handle: self.discovery_handle.clone(),
            discovery_registry: self.discovery_registry.clone(),
            publisher: self.publisher.clone(),
            ui_dir: self.ui_dir.clone(),
            auth,
            cluster: self.cluster.clone(),
            cluster_rpc_token,
            cluster_telemetry_token: cluster_telemetry_token.clone(),
            primary_incarnation: self.primary_incarnation.clone(),
            primary_url: self.primary_url.clone(),
            peer_client: PeerClient::with_policy(
                cluster_telemetry_token,
                Duration::from_secs(2),
                self.allow_insecure_cluster_http,
            ),
            cert_version: self.cert_version.clone(),
            cluster_events_tx: cluster_events_tx.clone(),
            cluster_snapshot: self.cluster_snapshot.clone(),
            applied_state: self.applied_state.clone(),
            snapshot_build_lock: Arc::new(Mutex::new(())),
            published_cfg_version: Arc::new(AtomicU64::new(0)),
            published_cert_version: Arc::new(AtomicU64::new(0)),
            published_auth_version: Arc::new(AtomicU64::new(0)),
            committed_sync: Arc::new(CommittedSyncState::default()),
            snapshot_builds: Arc::new(AtomicU64::new(0)),
            snapshot_notify: Arc::new(Notify::new()),
            snapshot_dirty: Arc::new(AtomicBool::new(false)),
            sync_status: self.sync_status.clone(),
            listener_restart_required: self.listener_restart_required.clone(),
            listener_drift_reasons: self.listener_drift_reasons.clone(),
            http3_bind_failed: self.http3_bind_failed.clone(),
            ready: self.ready.clone(),
            shutdown_rx: shutdown.clone(),
        };

        if self.cluster.role() != ClusterRole::Worker
            && let Ok((db_cfg, _, _)) = state.store.committed_versions().await
        {
            state
                .committed_sync
                .applied_db_cfg_version
                .store(db_cfg, Ordering::Release);
        }

        if self.cluster.role() == ClusterRole::Primary
            && let Err(err) = publish_cluster_snapshot(&state, true, true).await
        {
            error!("admin API: initial cluster snapshot build failed: {err:?}");
        }

        // Propagate Discovery config publishes, ACME cert renewals, committed SQLite
        // config/cert/auth updates (R5-1, R5-2, R7-2, R7-3), and dirty snapshot retries.
        let watch_state = state.clone();
        let mut watch_shutdown = shutdown.clone();
        let watcher = tokio::spawn(async move {
            let mut retry_tick = tokio::time::interval(Duration::from_secs(1));
            retry_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            retry_tick.tick().await;
            loop {
                tokio::select! {
                    res = pub_rx.changed() => {
                        if res.is_err() {
                            break;
                        }
                        let cfg_ver = *pub_rx.borrow_and_update();
                        if watch_state.cluster.role() == ClusterRole::Primary {
                            if snapshot_needs_publish(&watch_state).await.unwrap_or(true) {
                                let _ = publish_cluster_snapshot(&watch_state, true, true).await;
                            }
                        } else {
                            let cert_ver = watch_state.cert_version.load(Ordering::Acquire);
                            watch_state.cluster.set_config_version(cfg_ver);
                            let _ = watch_state.cluster_events_tx.send((cfg_ver, cert_ver));
                        }
                    }
                    res = acme_rx.changed() => {
                        if res.is_err() {
                            break;
                        }
                        let _ = acme_rx.borrow_and_update();
                        let cert_ver = watch_state.cert_version.fetch_add(1, Ordering::AcqRel) + 1;
                        if watch_state.cluster.role() == ClusterRole::Primary {
                            let _ = publish_cluster_snapshot(&watch_state, true, true).await;
                        } else {
                            let cfg_ver = watch_state.config.load().data.version;
                            watch_state.cluster.set_cert_version(cert_ver);
                            let _ = watch_state.cluster_events_tx.send((cfg_ver, cert_ver));
                        }
                    }
                    _ = watch_state.snapshot_notify.notified() => {
                        let _ = reconcile_committed_state(&watch_state).await;
                    }
                    _ = retry_tick.tick() => {
                        let _ = reconcile_committed_state(&watch_state).await;
                    }
                    _ = watch_shutdown.changed() => break,
                }
            }
        });

        let app = build_router(state);

        let listener = match tokio::net::TcpListener::bind(&self.addr).await {
            Ok(l) => l,
            Err(e) => {
                error!("admin API: cannot bind {}: {e}", self.addr);
                watcher.abort();
                return;
            }
        };
        info!("admin API listening on {}", self.addr);

        let shutdown_fut = async move {
            let _ = shutdown.changed().await;
        };
        if let Err(e) = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(shutdown_fut)
        .await
        {
            error!("admin API server error: {e}");
        }
        watcher.abort();
    }
}
