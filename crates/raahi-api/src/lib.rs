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

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use axum::Router;
use axum::routing::get;
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use raahi_acme::AcmeHandle;
use raahi_cluster::{ClusterHandle, ClusterRole, PeerClient};
use raahi_discovery::{ConfigPublisher, DiscoveryHandle, DiscoveryRegistry};
use raahi_proxy::{CertHandle, CertStore, ConfigHandle, Metrics};
use raahi_store::Store;
use tokio::sync::broadcast;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::trace::TraceLayer;
use tracing::{error, info};

pub use auth::{AuthMethod, AuthState, Principal, required_role};
pub use error::{ApiError, ApiResult};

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
    pub cluster_secret: Option<String>,
    pub primary_url: Option<String>,
    pub peer_client: PeerClient,
    pub cert_version: Arc<AtomicU64>,
    pub cluster_events_tx: broadcast::Sender<(u64, u64)>,
}

/// Rebuild the config snapshot from the store and atomically swap it into the proxy.
pub async fn reload(state: &AppState) -> ApiResult<()> {
    state
        .publisher
        .publish()
        .await
        .map_err(|error| ApiError::Internal(error.to_string()))?;
    let cfg_ver = state.config.load().data.version;
    let cert_ver = state.cert_version.load(Ordering::Acquire);
    state.cluster.set_config_version(cfg_ver);
    let _ = state.cluster_events_tx.send((cfg_ver, cert_ver));
    Ok(())
}

/// Rebuild the in-memory certificate store from the DB and swap it into the live TLS
/// handle — applies certificate add/remove/replace and default changes with no restart
/// (provided the HTTPS listener is already bound).
pub async fn reload_certs(state: &AppState) -> ApiResult<()> {
    let certs = state.store.list_certificates().await?;
    let settings = state.store.get_settings().await?;
    state
        .cert_handle
        .store(CertStore::from_certs(certs, settings.active_certificate_id));
    let cert_ver = state.cert_version.fetch_add(1, Ordering::AcqRel) + 1;
    let cfg_ver = state.config.load().data.version;
    state.cluster.set_cert_version(cert_ver);
    let _ = state.cluster_events_tx.send((cfg_ver, cert_ver));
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
        .route("/applications", axum::routing::post(applications::create))
        .route(
            "/applications/test-upstream",
            axum::routing::post(applications::test_upstream),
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
            axum::routing::post(refresh_discovery_source),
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
        .route("/cache/purge", axum::routing::post(purge_cache))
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
        .route(
            "/certificates/{id}/renew",
            axum::routing::post(renew_certificate),
        )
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
        .route("/config/apply", axum::routing::post(declarative::apply))
        .route("/config/current", get(declarative::current))
        .route("/health", get(target_health))
        .route("/cluster/status", get(cluster::status))
        .route("/router/test", get(router_test))
        .route("/export", get(export_config))
        .route("/import", axum::routing::post(import_config))
        .route(
            "/admin/token",
            axum::routing::post(auth::create_admin_token).delete(auth::delete_admin_token),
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
        .route("/auth/logout", axum::routing::post(auth::logout))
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
        .route("/auth/login", axum::routing::post(auth::login))
        .route("/auth/sso/start", get(sso::start))
        .route("/auth/sso/callback", get(sso::callback));

    let internal_cluster = Router::new()
        .route("/snapshot", get(cluster::snapshot))
        .route("/events", get(cluster::events))
        .route("/metrics", get(cluster::metrics))
        .route("/requests", get(cluster::requests))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            cluster::secret_guard,
        ));

    let mut app = Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(prometheus_metrics))
        .route("/openapi.yaml", get(openapi::spec))
        .route("/docs", get(openapi::docs))
        .nest("/internal/cluster", internal_cluster)
        .nest("/api/v1", api);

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
    pub cluster_secret: Option<String>,
    pub primary_url: Option<String>,
    pub auth_slot: Arc<std::sync::RwLock<Option<Arc<AuthState>>>>,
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
        // Refresh the snapshot once on startup so the proxy reflects current state.
        // Worker nodes pull config from the primary via SnapshotSyncService instead.
        if self.cluster.role() != ClusterRole::Worker
            && let Err(error) = self.publisher.publish().await
        {
            error!("admin API: initial config publish failed: {error}");
        }
        let initial_cfg_ver = self.config.load().data.version;
        self.cluster.set_config_version(initial_cfg_ver);

        let cert_version = Arc::new(AtomicU64::new(self.acme_handle.cert_version()));
        let (cluster_events_tx, _) = broadcast::channel(64);
        let cluster_secret = self.cluster_secret.clone().filter(|s| !s.is_empty());

        // Load auth state once; the guard middleware reads the live handles.
        let auth = Arc::new(AuthState::with_cluster_secret(
            store.get_admin_token_hash().await.ok().flatten(),
            store.count_users().await.unwrap_or(0) > 0,
            store.get_sso_config().await.ok().flatten(),
            cluster_secret.as_deref(),
        ));
        if let Ok(mut slot) = self.auth_slot.write() {
            *slot = Some(auth.clone());
        }
        if auth.enabled() {
            info!(
                "admin API auth: enabled (token: {}, users: {}, sso: {})",
                auth.admin_hash.load().is_some(),
                auth.has_users.load(Ordering::Relaxed),
                auth.sso.load().is_some()
            );
        } else {
            info!("admin API auth: open (no admin token and no users)");
        }

        // Propagate Discovery config publishes and ACME cert renewals to cluster metadata + SSE.
        let mut pub_rx = self.publisher.subscribe();
        let mut acme_rx = self.acme_handle.subscribe_cert_updates();
        let watch_cluster = self.cluster.clone();
        let watch_config = self.config.clone();
        let watch_cert_ver = cert_version.clone();
        let watch_events_tx = cluster_events_tx.clone();
        let mut watch_shutdown = shutdown.clone();
        let watcher = tokio::spawn(async move {
            let _ = pub_rx.borrow_and_update();
            let _ = acme_rx.borrow_and_update();
            loop {
                tokio::select! {
                    res = pub_rx.changed() => {
                        if res.is_err() {
                            break;
                        }
                        let cfg_ver = *pub_rx.borrow_and_update();
                        let cert_ver = watch_cert_ver.load(Ordering::Acquire);
                        watch_cluster.set_config_version(cfg_ver);
                        let _ = watch_events_tx.send((cfg_ver, cert_ver));
                    }
                    res = acme_rx.changed() => {
                        if res.is_err() {
                            break;
                        }
                        let _ = acme_rx.borrow_and_update();
                        let cert_ver = watch_cert_ver.fetch_add(1, Ordering::AcqRel) + 1;
                        let cfg_ver = watch_config.load().data.version;
                        watch_cluster.set_cert_version(cert_ver);
                        let _ = watch_events_tx.send((cfg_ver, cert_ver));
                    }
                    _ = watch_shutdown.changed() => break,
                }
            }
        });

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
            cluster_secret: cluster_secret.clone(),
            primary_url: self.primary_url.clone(),
            peer_client: PeerClient::default_with_secret(cluster_secret),
            cert_version,
            cluster_events_tx,
        };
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
        if let Err(e) = axum::serve(listener, app)
            .with_graceful_shutdown(shutdown_fut)
            .await
        {
            error!("admin API server error: {e}");
        }
        watcher.abort();
    }
}
