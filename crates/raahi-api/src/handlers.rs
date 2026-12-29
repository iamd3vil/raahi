//! Admin REST handlers. Every mutation persists to SQLite then rebuilds and
//! hot-swaps the proxy's config snapshot via [`crate::reload`].

use std::convert::Infallible;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::{Extension, Json};
use chrono::Utc;
use raahi_cluster::ClusterRole;
use raahi_core::*;
use raahi_discovery::DiscoveryRegistry;
use raahi_store::Store;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::{Stream, StreamExt};

use crate::auth::Principal;
use crate::error::{ApiError, ApiResult};
use crate::{AppState, reload, reload_certs};

type Id = i64;

pub async fn healthz() -> &'static str {
    "ok"
}

/// Readiness probe: returns `200 OK` using the exact same readiness evaluation
/// as `/api/v1/cluster/status` (R2-8, R2-19, R3-7, R3-10, R3-13).
pub async fn readyz(State(s): State<AppState>) -> impl IntoResponse {
    let r = crate::compute_readiness(&s);
    let status = if r.ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        Json(json!({
            "ready": r.ready,
            "snapshot_ready": r.snapshot_ready,
            "gossip_healthy": r.gossip_healthy,
            "listener_restart_required": r.listener_restart_required,
            "listener_drift_reasons": r.listener_drift_reasons,
            "http3_bind_failed": r.http3_bind_failed,
            "consecutive_sync_failures": r.consecutive_sync_failures,
            "auth_stale": r.auth_stale,
        })),
    )
}

// ---- services ----------------------------------------------------------------
pub async fn list_services(State(s): State<AppState>) -> ApiResult<Json<Vec<Service>>> {
    if s.cluster.role() == ClusterRole::Worker {
        let mut items: Vec<Service> = s.config.load().data.services.values().cloned().collect();
        items.sort_by_key(|svc| svc.id);
        return Ok(Json(items));
    }
    Ok(Json(s.store.list_services().await?))
}

pub async fn get_service(
    State(s): State<AppState>,
    Path(id): Path<Id>,
) -> ApiResult<Json<Service>> {
    if s.cluster.role() == ClusterRole::Worker {
        return s
            .config
            .load()
            .data
            .services
            .get(&id)
            .cloned()
            .map(Json)
            .ok_or(ApiError::NotFound);
    }
    s.store
        .get_service(id)
        .await?
        .map(Json)
        .ok_or(ApiError::NotFound)
}

pub async fn create_service(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Json(spec): Json<ServiceSpec>,
) -> ApiResult<Json<Service>> {
    authorize_service_write(&p, &spec, None)?;
    let svc = s.store.create_service(&spec).await?;
    reload(&s).await?;
    Ok(Json(svc))
}

pub async fn update_service(
    State(s): State<AppState>,
    Path(id): Path<Id>,
    Extension(p): Extension<Principal>,
    Json(spec): Json<ServiceSpec>,
) -> ApiResult<Json<Service>> {
    let current = s.store.get_service(id).await?.ok_or(ApiError::NotFound)?;
    authorize_service_write(&p, &spec, Some(&current))?;
    let svc = s
        .store
        .update_service(id, &spec)
        .await?
        .ok_or(ApiError::NotFound)?;
    reload(&s).await?;
    Ok(Json(svc))
}

pub async fn delete_service(
    State(s): State<AppState>,
    Path(id): Path<Id>,
    Extension(p): Extension<Principal>,
) -> ApiResult<Json<Value>> {
    let current = s.store.get_service(id).await?.ok_or(ApiError::NotFound)?;
    if current.kind == ServiceKind::Static && p.role < Role::Admin {
        return Err(ApiError::Forbidden(
            "static services require the admin role".into(),
        ));
    }
    if !s.store.delete_service(id).await? {
        return Err(ApiError::NotFound);
    }
    reload(&s).await?;
    Ok(Json(json!({ "deleted": true })))
}

/// A static root grants read access to host files, so it is an admin capability.
/// Check both the submitted and stored service to cover type conversions too.
fn authorize_service_write(
    p: &Principal,
    spec: &ServiceSpec,
    current: Option<&Service>,
) -> ApiResult<()> {
    if p.role < Role::Admin
        && (spec.kind == ServiceKind::Static
            || spec.root.is_some()
            || spec.spa_fallback
            || current.is_some_and(|s| s.kind == ServiceKind::Static || s.root.is_some()))
    {
        return Err(ApiError::Forbidden(
            "static services require the admin role".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod static_authorization_tests {
    use super::*;
    use crate::auth::AuthMethod;

    #[test]
    fn static_service_writes_require_admin_for_submitted_and_stored_state() {
        let proxy: ServiceSpec = serde_json::from_value(json!({"name": "site"})).unwrap();
        let static_site = ServiceSpec {
            kind: ServiceKind::Static,
            root: Some("/srv/www/site".into()),
            ..proxy.clone()
        };
        let current: Service = serde_json::from_value(json!({
            "id": 1, "name": "site", "kind": "static", "root": "/srv/www/site",
            "spa_fallback": false, "protocol": "http", "connect_timeout_ms": 5000,
            "read_timeout_ms": 30000, "write_timeout_ms": 30000, "retries": 1,
            "lb_algorithm": "round_robin", "created_at": Utc::now(), "updated_at": Utc::now()
        }))
        .unwrap();
        for role in [Role::Editor, Role::Admin] {
            let principal = Principal {
                role,
                method: AuthMethod::Session,
                user: None,
                session_hash: None,
            };
            assert!(authorize_service_write(&principal, &proxy, None).is_ok());
            for (spec, stored) in [
                (static_site.clone(), None),
                (static_site.clone(), Some(&current)),
                (proxy.clone(), Some(&current)),
                (
                    ServiceSpec {
                        root: static_site.root.clone(),
                        ..proxy.clone()
                    },
                    None,
                ),
                (
                    ServiceSpec {
                        spa_fallback: true,
                        ..proxy.clone()
                    },
                    None,
                ),
            ] {
                let result = authorize_service_write(&principal, &spec, stored);
                if role == Role::Admin {
                    assert!(result.is_ok());
                } else {
                    assert!(matches!(result, Err(ApiError::Forbidden(_))));
                }
            }
        }
    }
}

// ---- targets -----------------------------------------------------------------
pub async fn list_targets(
    State(s): State<AppState>,
    Path(service_id): Path<Id>,
) -> ApiResult<Json<Vec<Target>>> {
    if s.cluster.role() == ClusterRole::Worker {
        return Ok(Json(
            s.config
                .load()
                .data
                .targets
                .get(&service_id)
                .cloned()
                .unwrap_or_default(),
        ));
    }
    Ok(Json(s.store.list_targets_for(service_id).await?))
}

pub async fn create_target(
    State(s): State<AppState>,
    Path(service_id): Path<Id>,
    Json(spec): Json<TargetSpec>,
) -> ApiResult<Json<Target>> {
    let t = s.store.create_target(service_id, &spec).await?;
    reload(&s).await?;
    Ok(Json(t))
}

pub async fn update_target(
    State(s): State<AppState>,
    Path(id): Path<Id>,
    Json(spec): Json<TargetSpec>,
) -> ApiResult<Json<Target>> {
    let t = s
        .store
        .update_target(id, &spec)
        .await?
        .ok_or(ApiError::NotFound)?;
    reload(&s).await?;
    Ok(Json(t))
}

pub async fn delete_target(
    State(s): State<AppState>,
    Path(id): Path<Id>,
) -> ApiResult<Json<Value>> {
    if !s.store.delete_target(id).await? {
        return Err(ApiError::NotFound);
    }
    reload(&s).await?;
    Ok(Json(json!({ "deleted": true })))
}

// ---- discovery ---------------------------------------------------------------

pub(crate) fn validate_discovery_source_with_registry(
    registry: &DiscoveryRegistry,
    spec: &DiscoverySourceSpec,
) -> ApiResult<()> {
    if spec.name.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "discovery source name is required".into(),
        ));
    }
    registry
        .validate(&spec.provider, &spec.config)
        .map_err(|error| ApiError::BadRequest(error.to_string()))
}

pub(crate) fn validate_discovery_source(s: &AppState, spec: &DiscoverySourceSpec) -> ApiResult<()> {
    validate_discovery_source_with_registry(&s.discovery_registry, spec)
}

pub async fn discovery_providers(State(s): State<AppState>) -> Json<Value> {
    Json(json!(s.discovery_registry.descriptors()))
}

pub async fn list_discovery_sources(
    State(s): State<AppState>,
    Path(service_id): Path<Id>,
) -> ApiResult<Json<Vec<DiscoverySource>>> {
    if s.store.get_service(service_id).await?.is_none() {
        return Err(ApiError::NotFound);
    }
    Ok(Json(s.store.list_discovery_sources_for(service_id).await?))
}

pub async fn get_discovery_source(
    State(s): State<AppState>,
    Path(id): Path<Id>,
) -> ApiResult<Json<DiscoverySource>> {
    s.store
        .get_discovery_source(id)
        .await?
        .map(Json)
        .ok_or(ApiError::NotFound)
}

pub async fn create_discovery_source(
    State(s): State<AppState>,
    Path(service_id): Path<Id>,
    Json(spec): Json<DiscoverySourceSpec>,
) -> ApiResult<Json<DiscoverySource>> {
    validate_discovery_source(&s, &spec)?;
    let source = s.store.create_discovery_source(service_id, &spec).await?;
    s.discovery_handle.trigger(Some(source.id)).await;
    Ok(Json(source))
}

pub async fn update_discovery_source(
    State(s): State<AppState>,
    Path(id): Path<Id>,
    Json(spec): Json<DiscoverySourceSpec>,
) -> ApiResult<Json<DiscoverySource>> {
    validate_discovery_source(&s, &spec)?;
    let source = s
        .store
        .update_discovery_source(id, &spec)
        .await?
        .ok_or(ApiError::NotFound)?;
    reload(&s).await?;
    if source.enabled {
        s.discovery_handle.trigger(Some(source.id)).await;
    }
    Ok(Json(source))
}

pub async fn delete_discovery_source(
    State(s): State<AppState>,
    Path(id): Path<Id>,
) -> ApiResult<Json<Value>> {
    if !s.store.delete_discovery_source(id).await? {
        return Err(ApiError::NotFound);
    }
    reload(&s).await?;
    Ok(Json(json!({"deleted": true})))
}

pub async fn refresh_discovery_source(
    State(s): State<AppState>,
    Path(id): Path<Id>,
) -> ApiResult<Json<DiscoverySourceStatus>> {
    let source = s
        .store
        .get_discovery_source(id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if !source.enabled {
        return Err(ApiError::BadRequest("discovery source is disabled".into()));
    }
    s.discovery_handle.trigger(Some(id)).await;
    let status = s
        .store
        .get_discovery_status(id)
        .await?
        .ok_or(ApiError::NotFound)?;
    Ok(Json(status))
}

pub async fn discovery_source_status(
    State(s): State<AppState>,
    Path(id): Path<Id>,
) -> ApiResult<Json<DiscoverySourceStatus>> {
    s.store
        .get_discovery_status(id)
        .await?
        .map(Json)
        .ok_or(ApiError::NotFound)
}

// ---- routes ------------------------------------------------------------------
pub async fn list_routes(State(s): State<AppState>) -> ApiResult<Json<Vec<Route>>> {
    if s.cluster.role() == ClusterRole::Worker {
        return Ok(Json(s.config.load().data.routes.clone()));
    }
    Ok(Json(s.store.list_routes().await?))
}

pub async fn get_route(State(s): State<AppState>, Path(id): Path<Id>) -> ApiResult<Json<Route>> {
    if s.cluster.role() == ClusterRole::Worker {
        return s
            .config
            .load()
            .data
            .routes
            .iter()
            .find(|r| r.id == id)
            .cloned()
            .map(Json)
            .ok_or(ApiError::NotFound);
    }
    s.store
        .get_route(id)
        .await?
        .map(Json)
        .ok_or(ApiError::NotFound)
}

/// Route paths must be absolute prefixes (`/api`) or compilable `~` regexes
/// (`~/users/\d+`); anything else would silently never match.
pub(crate) fn validate_route_paths(paths: &[String]) -> ApiResult<()> {
    for p in paths {
        if raahi_core::is_regex_path(p) {
            raahi_core::compile_path_regex(p)
                .map_err(|e| ApiError::BadRequest(format!("invalid regex path {p:?}: {e}")))?;
        } else if !p.starts_with('/') {
            return Err(ApiError::BadRequest(format!(
                "path {p:?} must start with '/' (or '~' for a regex path)"
            )));
        }
    }
    Ok(())
}

pub async fn create_route(
    State(s): State<AppState>,
    Json(spec): Json<RouteSpec>,
) -> ApiResult<Json<Route>> {
    validate_route_paths(&spec.paths)?;
    ensure_split_services_exist(&s, &spec).await?;
    let r = s.store.create_route(&spec).await?;
    reload(&s).await?;
    Ok(Json(r))
}

pub async fn update_route(
    State(s): State<AppState>,
    Path(id): Path<Id>,
    Json(spec): Json<RouteSpec>,
) -> ApiResult<Json<Route>> {
    validate_route_paths(&spec.paths)?;
    ensure_split_services_exist(&s, &spec).await?;
    let r = s
        .store
        .update_route(id, &spec)
        .await?
        .ok_or(ApiError::NotFound)?;
    reload(&s).await?;
    Ok(Json(r))
}

/// Every traffic-split entry must reference an existing service with weight >= 1.
async fn ensure_split_services_exist(s: &AppState, spec: &RouteSpec) -> ApiResult<()> {
    if spec.splits.is_empty() {
        return Ok(());
    }
    let services = s.store.list_services().await?;
    for sp in &spec.splits {
        if sp.weight < 1 {
            return Err(ApiError::BadRequest("split weights must be >= 1".into()));
        }
        if !services.iter().any(|svc| svc.id == sp.service_id) {
            return Err(ApiError::BadRequest(format!(
                "split service {} not found",
                sp.service_id
            )));
        }
    }
    Ok(())
}

pub async fn delete_route(State(s): State<AppState>, Path(id): Path<Id>) -> ApiResult<Json<Value>> {
    if !s.store.delete_route(id).await? {
        return Err(ApiError::NotFound);
    }
    reload(&s).await?;
    Ok(Json(json!({ "deleted": true })))
}

// ---- stream routes -------------------------------------------------------------

/// Reminder attached to stream-route responses whenever the set of listen
/// addresses changed: listeners bind at startup only (retargeting is live).
pub(crate) const LISTENER_NOTE: &str = "listener changes take effect on restart";

/// listen_addr must be a valid socket address and the target service must exist.
async fn validate_stream_route(s: &AppState, spec: &StreamRouteSpec) -> ApiResult<()> {
    if spec.listen_addr.parse::<std::net::SocketAddr>().is_err() {
        return Err(ApiError::BadRequest(format!(
            "listen_addr '{}' is not a valid socket address (host:port)",
            spec.listen_addr
        )));
    }
    if s.store.get_service(spec.service_id).await?.is_none() {
        return Err(ApiError::BadRequest(format!(
            "service {} not found",
            spec.service_id
        )));
    }
    Ok(())
}

pub async fn list_stream_routes(State(s): State<AppState>) -> ApiResult<Json<Vec<StreamRoute>>> {
    if s.cluster.role() == ClusterRole::Worker {
        return Ok(Json(s.config.load().data.stream_routes.clone()));
    }
    Ok(Json(s.store.list_stream_routes().await?))
}

pub async fn create_stream_route(
    State(s): State<AppState>,
    Json(spec): Json<StreamRouteSpec>,
) -> ApiResult<Json<Value>> {
    validate_stream_route(&s, &spec).await?;
    let r = s.store.create_stream_route(&spec).await?;
    reload(&s).await?;
    let mut out = json!(r);
    out["note"] = json!(LISTENER_NOTE); // a new listener needs binding
    Ok(Json(out))
}

pub async fn update_stream_route(
    State(s): State<AppState>,
    Path(id): Path<Id>,
    Json(spec): Json<StreamRouteSpec>,
) -> ApiResult<Json<Value>> {
    validate_stream_route(&s, &spec).await?;
    let prev = s
        .store
        .get_stream_route(id)
        .await?
        .ok_or(ApiError::NotFound)?;
    let r = s
        .store
        .update_stream_route(id, &spec)
        .await?
        .ok_or(ApiError::NotFound)?;
    reload(&s).await?;
    let mut out = json!(r);
    if prev.listen_addr != r.listen_addr {
        out["note"] = json!(LISTENER_NOTE); // rebinding; retargeting alone is live
    }
    Ok(Json(out))
}

pub async fn delete_stream_route(
    State(s): State<AppState>,
    Path(id): Path<Id>,
) -> ApiResult<Json<Value>> {
    if !s.store.delete_stream_route(id).await? {
        return Err(ApiError::NotFound);
    }
    reload(&s).await?;
    Ok(Json(json!({ "deleted": true, "note": LISTENER_NOTE })))
}

// ---- plugins -----------------------------------------------------------------
pub async fn list_plugins(State(s): State<AppState>) -> ApiResult<Json<Vec<Plugin>>> {
    if s.cluster.role() == ClusterRole::Worker {
        return Ok(Json(s.config.load().data.plugins.clone()));
    }
    Ok(Json(s.store.list_plugins().await?))
}

pub async fn get_plugin(State(s): State<AppState>, Path(id): Path<Id>) -> ApiResult<Json<Plugin>> {
    if s.cluster.role() == ClusterRole::Worker {
        return s
            .config
            .load()
            .data
            .plugins
            .iter()
            .find(|p| p.id == id)
            .cloned()
            .map(Json)
            .ok_or(ApiError::NotFound);
    }
    s.store
        .get_plugin(id)
        .await?
        .map(Json)
        .ok_or(ApiError::NotFound)
}

pub async fn create_plugin(
    State(s): State<AppState>,
    Json(spec): Json<PluginSpec>,
) -> ApiResult<Json<Plugin>> {
    validate_plugin(&spec)?;
    ensure_wasm_module_exists(&s, spec.plugin_type, &spec.config).await?;
    let p = s.store.create_plugin(&spec).await?;
    reload(&s).await?;
    Ok(Json(p))
}

pub async fn update_plugin(
    State(s): State<AppState>,
    Path(id): Path<Id>,
    Json(spec): Json<PluginSpec>,
) -> ApiResult<Json<Plugin>> {
    validate_plugin(&spec)?;
    ensure_wasm_module_exists(&s, spec.plugin_type, &spec.config).await?;
    let p = s
        .store
        .update_plugin(id, &spec)
        .await?
        .ok_or(ApiError::NotFound)?;
    reload(&s).await?;
    Ok(Json(p))
}

/// A `wasm` plugin must reference an uploaded module by name.
pub(crate) async fn ensure_wasm_module_exists_in_store(
    store: &Store,
    plugin_type: PluginType,
    config: &Value,
) -> ApiResult<()> {
    if plugin_type != PluginType::Wasm {
        return Ok(());
    }
    let name = config["module"].as_str().unwrap_or("");
    let exists = store
        .list_wasm_modules()
        .await?
        .iter()
        .any(|m| m.name == name);
    if !exists {
        return Err(ApiError::BadRequest(format!(
            "wasm module '{name}' not found"
        )));
    }
    Ok(())
}

pub(crate) async fn ensure_wasm_module_exists(
    s: &AppState,
    plugin_type: PluginType,
    config: &Value,
) -> ApiResult<()> {
    ensure_wasm_module_exists_in_store(&s.store, plugin_type, config).await
}

pub async fn delete_plugin(
    State(s): State<AppState>,
    Path(id): Path<Id>,
) -> ApiResult<Json<Value>> {
    if !s.store.delete_plugin(id).await? {
        return Err(ApiError::NotFound);
    }
    reload(&s).await?;
    Ok(Json(json!({ "deleted": true })))
}

fn validate_plugin(spec: &PluginSpec) -> ApiResult<()> {
    match spec.scope {
        PluginScope::Service if spec.service_id.is_none() => {
            return Err(ApiError::BadRequest(
                "service-scoped plugin needs service_id".into(),
            ));
        }
        PluginScope::Route if spec.route_id.is_none() => {
            return Err(ApiError::BadRequest(
                "route-scoped plugin needs route_id".into(),
            ));
        }
        _ => {}
    }
    validate_plugin_config(spec.plugin_type, &spec.config)
}

/// Per-type config sanity (misconfigurations that would silently no-op or black-hole).
pub(crate) fn validate_plugin_config(plugin_type: PluginType, config: &Value) -> ApiResult<()> {
    match plugin_type {
        PluginType::Redirect => {
            let loc = config["location"].as_str().unwrap_or("");
            if !loc.starts_with("http://") && !loc.starts_with("https://") {
                return Err(ApiError::BadRequest(
                    "redirect needs a location starting with http:// or https://".into(),
                ));
            }
        }
        PluginType::HttpLog => {
            let ep = config["endpoint"].as_str().unwrap_or("");
            if !ep.starts_with("http://") && !ep.starts_with("https://") {
                return Err(ApiError::BadRequest(
                    "http-log needs an endpoint starting with http:// or https://".into(),
                ));
            }
        }
        PluginType::IpRestriction => {
            let both_empty = config["allow"].as_array().is_none_or(|a| a.is_empty())
                && config["deny"].as_array().is_none_or(|a| a.is_empty());
            if both_empty {
                return Err(ApiError::BadRequest(
                    "ip-restriction needs at least one allow or deny entry".into(),
                ));
            }
        }
        PluginType::Wasm => {
            if config["module"].as_str().unwrap_or("").is_empty() {
                return Err(ApiError::BadRequest(
                    "wasm plugin needs a module name (upload one under WASM modules)".into(),
                ));
            }
        }
        PluginType::ProxyCache => {
            if config["ttl_secs"].as_u64().unwrap_or(60) < 1 {
                return Err(ApiError::BadRequest(
                    "proxy-cache needs ttl_secs >= 1".into(),
                ));
            }
        }
        PluginType::Hsts => {
            if config["max_age_secs"].as_u64().unwrap_or(63_072_000) < 1 {
                return Err(ApiError::BadRequest("hsts needs max_age_secs >= 1".into()));
            }
        }
        PluginType::RequestId => {
            let name = config["header_name"].as_str().unwrap_or("X-Request-Id");
            if axum::http::header::HeaderName::from_bytes(name.as_bytes()).is_err() {
                return Err(ApiError::BadRequest(format!(
                    "request-id header_name {name:?} is not a valid header name"
                )));
            }
        }
        PluginType::ResponseCompression => {
            // The level is applied to every algorithm the module may pick, so it has
            // to stay within gzip's range; 0 would mean "disabled".
            let level = config["level"].as_u64().unwrap_or(5);
            if level < 1 || level > raahi_proxy::MAX_COMPRESSION_LEVEL as u64 {
                return Err(ApiError::BadRequest(format!(
                    "response-compression level must be 1..={}",
                    raahi_proxy::MAX_COMPRESSION_LEVEL
                )));
            }
        }
        PluginType::ResponseBodyTransform => {
            let empty = config["replace"].as_array().is_none_or(|a| a.is_empty());
            if empty {
                return Err(ApiError::BadRequest(
                    "response-body-transform needs at least one replace entry".into(),
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

/// Drop every proxy-cache entry (process-global cache) and queue a gossip broadcast.
pub async fn purge_cache(State(s): State<AppState>) -> Json<Value> {
    let purged = raahi_proxy::purge_cache();
    s.cluster.broadcast_cache_purge();
    let live_peers = s
        .cluster
        .peers()
        .await
        .into_iter()
        .filter(|p| !p.is_self && p.live)
        .count();
    Json(json!({
        "purged": purged,
        "broadcast": s.cluster.is_enabled(),
        "live_peers": live_peers,
    }))
}

// ---- consumers + credentials -------------------------------------------------
pub async fn list_consumers(State(s): State<AppState>) -> ApiResult<Json<Vec<Consumer>>> {
    if s.cluster.role() == ClusterRole::Worker {
        let mut items: Vec<Consumer> = s.config.load().data.consumers.values().cloned().collect();
        items.sort_by_key(|c| c.id);
        return Ok(Json(items));
    }
    Ok(Json(s.store.list_consumers().await?))
}

pub async fn get_consumer(
    State(s): State<AppState>,
    Path(id): Path<Id>,
) -> ApiResult<Json<Consumer>> {
    if s.cluster.role() == ClusterRole::Worker {
        return s
            .config
            .load()
            .data
            .consumers
            .get(&id)
            .cloned()
            .map(Json)
            .ok_or(ApiError::NotFound);
    }
    s.store
        .get_consumer(id)
        .await?
        .map(Json)
        .ok_or(ApiError::NotFound)
}

pub async fn create_consumer(
    State(s): State<AppState>,
    Json(spec): Json<ConsumerSpec>,
) -> ApiResult<Json<Consumer>> {
    let c = s.store.create_consumer(&spec).await?;
    reload(&s).await?;
    Ok(Json(c))
}

pub async fn update_consumer(
    State(s): State<AppState>,
    Path(id): Path<Id>,
    Json(spec): Json<ConsumerSpec>,
) -> ApiResult<Json<Consumer>> {
    let c = s
        .store
        .update_consumer(id, &spec)
        .await?
        .ok_or(ApiError::NotFound)?;
    reload(&s).await?;
    Ok(Json(c))
}

pub async fn delete_consumer(
    State(s): State<AppState>,
    Path(id): Path<Id>,
) -> ApiResult<Json<Value>> {
    if !s.store.delete_consumer(id).await? {
        return Err(ApiError::NotFound);
    }
    reload(&s).await?;
    Ok(Json(json!({ "deleted": true })))
}

pub async fn list_credentials(
    State(s): State<AppState>,
    Path(consumer_id): Path<Id>,
) -> ApiResult<Json<Vec<ConsumerCredential>>> {
    // ConsumerCredential serializes without the secret.
    Ok(Json(s.store.list_credentials_for(consumer_id).await?))
}

pub async fn create_credential(
    State(s): State<AppState>,
    Path(consumer_id): Path<Id>,
    Json(spec): Json<CredentialSpec>,
) -> ApiResult<Json<ConsumerCredential>> {
    let stored = stored_secret(
        spec.credential_type,
        spec.secret.as_deref(),
        spec.algorithm.as_deref(),
    )?;
    let cred = s
        .store
        .create_credential(
            consumer_id,
            spec.credential_type,
            &spec.identifier,
            stored.as_deref(),
        )
        .await?;
    reload(&s).await?;
    Ok(Json(cred))
}

/// The stored form of a credential secret: basic-auth secrets are hashed (bcrypt)
/// before storage; key-auth has no secret; jwt stores its verification material
/// as a JSON blob (needed raw to verify).
pub(crate) fn stored_secret(
    credential_type: CredentialType,
    secret: Option<&str>,
    algorithm: Option<&str>,
) -> ApiResult<Option<String>> {
    Ok(match credential_type {
        CredentialType::BasicAuth => {
            let pw = secret.ok_or_else(|| {
                ApiError::BadRequest("basic-auth credential needs a secret".into())
            })?;
            Some(
                bcrypt::hash(pw, bcrypt::DEFAULT_COST)
                    .map_err(|e| ApiError::Internal(format!("hash: {e}")))?,
            )
        }
        CredentialType::KeyAuth => None,
        CredentialType::Jwt => {
            let secret = secret.ok_or_else(|| {
                ApiError::BadRequest(
                    "jwt credential needs a secret (HMAC secret or RSA public key PEM)".into(),
                )
            })?;
            let algorithm = algorithm.unwrap_or("HS256");
            if !matches!(algorithm, "HS256" | "HS384" | "HS512" | "RS256") {
                return Err(ApiError::BadRequest(
                    "jwt algorithm must be one of HS256, HS384, HS512, RS256".into(),
                ));
            }
            if algorithm == "RS256" && !secret.contains("BEGIN") {
                return Err(ApiError::BadRequest(
                    "RS256 requires an RSA public key in PEM format".into(),
                ));
            }
            Some(json!({ "algorithm": algorithm, "secret": secret }).to_string())
        }
    })
}

pub async fn delete_credential(
    State(s): State<AppState>,
    Path(id): Path<Id>,
) -> ApiResult<Json<Value>> {
    if !s.store.delete_credential(id).await? {
        return Err(ApiError::NotFound);
    }
    reload(&s).await?;
    Ok(Json(json!({ "deleted": true })))
}

// ---- wasm modules --------------------------------------------------------------
pub async fn list_wasm_modules(State(s): State<AppState>) -> ApiResult<Json<Value>> {
    let mods = s.store.list_wasm_modules().await?;
    Ok(Json(json!(
        mods.iter()
            .map(|m| json!({
                "id": m.id,
                "name": m.name,
                "description": m.description,
                "size_bytes": m.wasm.len(),
                "created_at": m.created_at,
            }))
            .collect::<Vec<_>>()
    )))
}

pub async fn create_wasm_module(
    State(s): State<AppState>,
    Json(spec): Json<WasmModuleSpec>,
) -> ApiResult<Json<Value>> {
    if spec.name.trim().is_empty() {
        return Err(ApiError::BadRequest("module needs a name".into()));
    }
    // Accept raw wasm (base64) or WAT source text.
    let bytes = match (&spec.wasm_base64, &spec.wat) {
        (Some(b64), _) if !b64.trim().is_empty() => {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD
                .decode(b64.trim())
                .map_err(|e| ApiError::BadRequest(format!("invalid base64: {e}")))?
        }
        (_, Some(wat)) if !wat.trim().is_empty() => {
            raahi_proxy::wat_to_wasm(wat).map_err(ApiError::BadRequest)?
        }
        _ => {
            return Err(ApiError::BadRequest(
                "provide the module as wasm_base64 or wat".into(),
            ));
        }
    };
    // Compile-check + ABI check before storing.
    raahi_proxy::validate_wasm(&bytes).map_err(ApiError::BadRequest)?;
    let m = s
        .store
        .create_wasm_module(spec.name.trim(), &spec.description, &bytes)
        .await?;
    reload(&s).await?;
    Ok(Json(json!({
        "id": m.id, "name": m.name, "description": m.description,
        "size_bytes": m.wasm.len(), "created_at": m.created_at,
    })))
}

pub async fn delete_wasm_module(
    State(s): State<AppState>,
    Path(id): Path<Id>,
) -> ApiResult<Json<Value>> {
    // Refuse while any wasm plugin references this module by name.
    if let Some(m) = s.store.get_wasm_module(id).await? {
        let in_use = s.store.list_plugins().await?.into_iter().any(|p| {
            p.plugin_type == PluginType::Wasm && p.config["module"].as_str() == Some(&m.name)
        });
        if in_use {
            return Err(ApiError::BadRequest(format!(
                "module '{}' is referenced by a wasm plugin; delete that plugin first",
                m.name
            )));
        }
    }
    if !s.store.delete_wasm_module(id).await? {
        return Err(ApiError::NotFound);
    }
    reload(&s).await?;
    Ok(Json(json!({ "deleted": true })))
}

// ---- certificates ------------------------------------------------------------
pub async fn list_certificates(State(s): State<AppState>) -> ApiResult<Json<Vec<Certificate>>> {
    // key_pem is skipped in serialization.
    if s.cluster.role() == ClusterRole::Worker {
        let certs = s
            .cluster_snapshot
            .load()
            .as_ref()
            .as_ref()
            .map(|snap| snap.certificates.clone())
            .unwrap_or_default();
        return Ok(Json(certs));
    }
    Ok(Json(s.store.list_certificates().await?))
}

pub async fn create_certificate(
    State(s): State<AppState>,
    Json(spec): Json<CertificateSpec>,
) -> ApiResult<Json<Certificate>> {
    if let Some(config) = &spec.acme_config {
        if !spec.cert_pem.is_empty() || !spec.key_pem.is_empty() {
            return Err(ApiError::BadRequest(
                "ACME certificates must not include cert_pem or key_pem".into(),
            ));
        }
        validate_acme_certificate(&s, &spec.sni, config).await?;
    } else {
        // Validate the PEM actually parses (cert + private key) before storing.
        raahi_proxy::validate_cert(&spec.cert_pem, &spec.key_pem).map_err(ApiError::BadRequest)?;
    }
    let c = s.store.create_certificate(&spec).await?;
    // Live-swap the cert store (no restart) if the HTTPS listener is already bound.
    reload_certs(&s).await?;
    if c.acme_config.is_some() {
        s.acme_handle.trigger();
    }
    Ok(Json(c))
}

pub(crate) async fn validate_acme_certificate_in_store(
    store: &Store,
    sni: &[String],
    config: &AcmeConfig,
) -> ApiResult<()> {
    raahi_acme::validate_config(sni, config)
        .map_err(|error| ApiError::BadRequest(error.to_string()))?;
    let directory = raahi_acme::normalize_directory_url(&config.directory_url);
    if directory == ZEROSSL_DIRECTORY
        && store.get_acme_account(directory).await?.is_none()
        && store.get_acme_eab(directory).await?.is_none()
    {
        return Err(ApiError::BadRequest(
            "Configure ZeroSSL EAB credentials before requesting a certificate".into(),
        ));
    }
    Ok(())
}

pub(crate) async fn validate_acme_certificate(
    s: &AppState,
    sni: &[String],
    config: &AcmeConfig,
) -> ApiResult<()> {
    validate_acme_certificate_in_store(&s.store, sni, config).await
}

pub async fn delete_certificate(
    State(s): State<AppState>,
    Path(id): Path<Id>,
) -> ApiResult<Json<Value>> {
    if !s.store.delete_certificate(id).await? {
        return Err(ApiError::NotFound);
    }
    reload_certs(&s).await?;
    Ok(Json(json!({ "deleted": true })))
}

pub async fn renew_certificate(
    State(s): State<AppState>,
    Path(id): Path<Id>,
) -> ApiResult<Json<Value>> {
    let certificate = s
        .store
        .get_certificate(id)
        .await?
        .ok_or(ApiError::NotFound)?;
    if certificate.acme_config.is_none() {
        return Err(ApiError::BadRequest(
            "only ACME-managed certificates can be renewed".into(),
        ));
    }
    if certificate.acme_status.as_ref().is_some_and(|status| {
        status.state == AcmeState::Issuing
            && status
                .last_attempt
                .is_some_and(|attempt| attempt > Utc::now() - chrono::Duration::hours(1))
    }) {
        return Err(ApiError::BadRequest(
            "certificate issuance is already in progress".into(),
        ));
    }
    s.store
        .update_certificate_acme_status(id, &AcmeStatus::pending())
        .await?;
    s.acme_handle.trigger();
    Ok(Json(json!({ "queued": true })))
}

#[derive(serde::Deserialize)]
pub struct CloudflareTokenSpec {
    token: String,
}

pub async fn get_cloudflare_token_status(State(s): State<AppState>) -> ApiResult<Json<Value>> {
    let configured = s
        .store
        .get_cloudflare_api_token()
        .await?
        .is_some_and(|token| !token.trim().is_empty());
    Ok(Json(json!({ "configured": configured })))
}

pub async fn set_cloudflare_token(
    State(s): State<AppState>,
    Json(spec): Json<CloudflareTokenSpec>,
) -> ApiResult<Json<Value>> {
    let token = spec.token.trim();
    if token.is_empty() {
        return Err(ApiError::BadRequest("Cloudflare API token is empty".into()));
    }
    s.store.set_cloudflare_api_token(Some(token)).await?;
    s.acme_handle.trigger();
    Ok(Json(json!({ "configured": true })))
}

pub async fn delete_cloudflare_token(State(s): State<AppState>) -> ApiResult<Json<Value>> {
    s.store.set_cloudflare_api_token(None).await?;
    Ok(Json(json!({ "configured": false })))
}

// ---- settings ----------------------------------------------------------------
pub async fn get_settings(State(s): State<AppState>) -> ApiResult<Json<Settings>> {
    if s.cluster.role() == ClusterRole::Worker {
        return Ok(Json(s.config.load().data.settings.clone()));
    }
    Ok(Json(s.store.get_settings().await?))
}

pub async fn update_settings(
    State(s): State<AppState>,
    Json(spec): Json<SettingsSpec>,
) -> ApiResult<Json<Settings>> {
    let settings = s.store.update_settings(&spec).await?;
    reload(&s).await?;
    // The default certificate (active_certificate_id) may have changed — swap it live.
    reload_certs(&s).await?;
    Ok(Json(settings))
}

// ---- observability -----------------------------------------------------------
#[derive(Deserialize, Default)]
pub struct LocalQuery {
    #[serde(default)]
    pub local: bool,
}

pub async fn metrics(State(s): State<AppState>, Query(q): Query<LocalQuery>) -> impl IntoResponse {
    let local_internal = s.metrics.internal_snapshot();
    if !q.local && s.cluster.is_enabled() {
        let urls = s.cluster.peer_admin_urls().await;
        if !urls.is_empty() {
            let mut all = Vec::with_capacity(urls.len() + 1);
            all.push(local_internal);
            let res = s
                .peer_client
                .fetch_peer_json_detailed::<raahi_proxy::InternalMetricsSnapshot>(
                    &urls,
                    "/internal/cluster/metrics",
                )
                .await;
            let failed = res.failed;
            all.extend(res.items);
            let mut resp =
                Json(json!(raahi_proxy::MetricsSnapshot::merge_internal(&all))).into_response();
            if failed > 0
                && let Ok(hv) = axum::http::HeaderValue::from_str(&failed.to_string())
            {
                resp.headers_mut()
                    .insert("x-raahi-cluster-peers-failed", hv);
            }
            return resp;
        }
    }
    Json(json!(local_internal.snapshot)).into_response()
}

#[derive(Deserialize)]
pub struct RequestsQuery {
    #[serde(default = "default_limit")]
    limit: usize,
    #[serde(default)]
    local: bool,
}
fn default_limit() -> usize {
    100
}

pub async fn requests(
    State(s): State<AppState>,
    Query(q): Query<RequestsQuery>,
) -> impl IntoResponse {
    let limit = q.limit.min(500);
    let local = s.metrics.recent(limit);
    if !q.local && s.cluster.is_enabled() {
        let urls = s.cluster.peer_admin_urls().await;
        if !urls.is_empty() {
            let mut all = Vec::with_capacity(urls.len() + 1);
            all.push(local);
            let path = format!("/internal/cluster/requests?limit={limit}");
            let res = s
                .peer_client
                .fetch_peer_json_detailed::<Vec<raahi_proxy::RequestRecord>>(&urls, &path)
                .await;
            let failed = res.failed;
            all.extend(res.items);
            let mut resp = Json(json!(raahi_proxy::merge_recent(&all, limit))).into_response();
            if failed > 0
                && let Ok(hv) = axum::http::HeaderValue::from_str(&failed.to_string())
            {
                resp.headers_mut()
                    .insert("x-raahi-cluster-peers-failed", hv);
            }
            return resp;
        }
    }
    Json(json!(local)).into_response()
}

/// SSE stream of completed requests for the live tail / dashboard.
/// Periodically re-validates authorization (and immediately on auth changes) so
/// existing streams terminate on Worker staleness, revocation, or token rotation (R4-5).
pub async fn events(
    State(s): State<AppState>,
    headers: axum::http::HeaderMap,
    uri: axum::http::Uri,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = s.metrics.subscribe();
    let query = uri.query().map(ToOwned::to_owned);
    let mut auth_rx = s.auth.subscribe_auth_changes();
    let mut shutdown_rx = s.shutdown_rx.clone();
    let check_state = s.clone();

    let terminate_fut = async move {
        let mut recheck = tokio::time::interval(std::time::Duration::from_secs(10));
        recheck.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        recheck.tick().await;
        loop {
            tokio::select! {
                _ = recheck.tick() => {
                    if crate::auth::authenticate(&check_state, &headers, query.as_deref()).await.is_err() {
                        break;
                    }
                }
                res = auth_rx.changed() => {
                    if res.is_err() {
                        break;
                    }
                    let _ = auth_rx.borrow_and_update();
                    if crate::auth::authenticate(&check_state, &headers, query.as_deref()).await.is_err() {
                        break;
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    };

    let stream = futures::StreamExt::take_until(
        BroadcastStream::new(rx).filter_map(|res| match res {
            Ok(rec) => Some(Ok(Event::default()
                .json_data(rec)
                .unwrap_or_else(|_| Event::default().data("{}")))),
            Err(_) => None, // dropped on lag; client keeps the connection
        }),
        terminate_fut,
    );
    Sse::new(stream).keep_alive(KeepAlive::default())
}

/// Prometheus text-format exporter. Served at `/metrics` (outside `/api/v1` and
/// outside admin auth so scrapers work without config; bind the admin listener
/// accordingly).
pub async fn prometheus_metrics(State(s): State<AppState>) -> impl axum::response::IntoResponse {
    let snap = s.metrics.snapshot();
    let rc = s.config.load();
    let route_name = |id: Id| {
        rc.data
            .routes
            .iter()
            .find(|r| r.id == id)
            .map(|r| r.name.clone())
            .unwrap_or_else(|| format!("#{id}"))
    };
    let esc = |v: &str| v.replace('\\', "\\\\").replace('"', "\\\"");

    let mut out = String::with_capacity(2048);
    let mut m = |line: String| {
        out.push_str(&line);
        out.push('\n');
    };

    m("# HELP raahi_requests_total Total requests handled by the proxy.".into());
    m("# TYPE raahi_requests_total counter".into());
    m(format!("raahi_requests_total {}", snap.total));

    m("# HELP raahi_responses_total Responses by status class.".into());
    m("# TYPE raahi_responses_total counter".into());
    for (class, v) in [
        ("2xx", snap.class_2xx),
        ("3xx", snap.class_3xx),
        ("4xx", snap.class_4xx),
        ("5xx", snap.class_5xx),
    ] {
        m(format!("raahi_responses_total{{class=\"{class}\"}} {v}"));
    }

    m("# HELP raahi_no_route_total Requests that matched no route (404).".into());
    m("# TYPE raahi_no_route_total counter".into());
    m(format!("raahi_no_route_total {}", snap.no_route));

    m("# HELP raahi_request_latency_ms Request latency in milliseconds (cumulative histogram percentiles).".into());
    m("# TYPE raahi_request_latency_ms gauge".into());
    for (q, v) in [
        ("0.5", snap.p50_latency_ms),
        ("0.95", snap.p95_latency_ms),
        ("0.99", snap.p99_latency_ms),
    ] {
        m(format!("raahi_request_latency_ms{{quantile=\"{q}\"}} {v}"));
    }
    m("# HELP raahi_request_latency_avg_ms Mean request latency (all-time).".into());
    m("# TYPE raahi_request_latency_avg_ms gauge".into());
    m(format!(
        "raahi_request_latency_avg_ms {}",
        snap.avg_latency_ms
    ));

    // Samples of one metric family must stay contiguous in the exposition format.
    m("# HELP raahi_route_requests_total Requests per route.".into());
    m("# TYPE raahi_route_requests_total counter".into());
    for r in &snap.top_routes {
        m(format!(
            "raahi_route_requests_total{{route=\"{}\"}} {}",
            esc(&route_name(r.route_id)),
            r.count
        ));
    }
    m("# HELP raahi_route_errors_total 4xx+5xx responses per route.".into());
    m("# TYPE raahi_route_errors_total counter".into());
    for r in &snap.top_routes {
        m(format!(
            "raahi_route_errors_total{{route=\"{}\"}} {}",
            esc(&route_name(r.route_id)),
            r.errors
        ));
    }

    m("# HELP raahi_consumer_requests_total Requests per authenticated consumer.".into());
    m("# TYPE raahi_consumer_requests_total counter".into());
    for c in &snap.top_consumers {
        m(format!(
            "raahi_consumer_requests_total{{consumer=\"{}\"}} {}",
            esc(&c.consumer),
            c.count
        ));
    }

    m("# HELP raahi_target_healthy Upstream target health (1 = healthy).".into());
    m("# TYPE raahi_target_healthy gauge".into());
    let mut targets: Vec<(Id, String, bool)> = Vec::new();
    for (&sid, sr) in &rc.services {
        for b in &sr.backends {
            targets.push((
                sid,
                format!("{}:{}", b.host, b.port),
                b.healthy.load(std::sync::atomic::Ordering::Relaxed),
            ));
        }
    }
    targets.sort();
    for (sid, addr, healthy) in targets {
        let svc = rc
            .services
            .get(&sid)
            .map(|sr| sr.service.name.clone())
            .unwrap_or_else(|| format!("#{sid}"));
        m(format!(
            "raahi_target_healthy{{service=\"{}\",target=\"{}\"}} {}",
            esc(&svc),
            esc(&addr),
            healthy as u8
        ));
    }

    m("# HELP raahi_discovery_source_healthy Discovery source state (1 = healthy).".into());
    m("# TYPE raahi_discovery_source_healthy gauge".into());
    m("# HELP raahi_discovery_endpoints Discovery-managed targets by state.".into());
    m("# TYPE raahi_discovery_endpoints gauge".into());
    if let Ok(sources) = s.store.list_discovery_sources().await {
        for source in sources {
            if let Ok(Some(status)) = s.store.get_discovery_status(source.id).await {
                m(format!(
                    "raahi_discovery_source_healthy{{service_id=\"{}\",source=\"{}\",provider=\"{}\"}} {}",
                    source.service_id,
                    esc(&source.name),
                    esc(&source.provider),
                    (status.state == DiscoveryState::Healthy) as u8
                ));
                for (state, count) in [
                    ("active", status.active_count),
                    ("draining", status.draining_count),
                    ("stale", status.stale_count),
                ] {
                    m(format!(
                        "raahi_discovery_endpoints{{service_id=\"{}\",source=\"{}\",provider=\"{}\",state=\"{state}\"}} {count}",
                        source.service_id,
                        esc(&source.name),
                        esc(&source.provider),
                    ));
                }
            }
        }
    }

    // Stream (L4) listeners. Each family's samples stay contiguous.
    let stream = raahi_proxy::stream_stats();
    m(
        "# HELP raahi_stream_connections_total TCP connections accepted per stream listener."
            .into(),
    );
    m("# TYPE raahi_stream_connections_total counter".into());
    for (listener, conns, _, _) in &stream {
        m(format!(
            "raahi_stream_connections_total{{listener=\"{}\"}} {conns}",
            esc(listener)
        ));
    }
    m("# HELP raahi_stream_bytes_total Bytes proxied per stream listener by direction (up = client to upstream).".into());
    m("# TYPE raahi_stream_bytes_total counter".into());
    for (listener, _, up, down) in &stream {
        m(format!(
            "raahi_stream_bytes_total{{listener=\"{}\",direction=\"up\"}} {up}",
            esc(listener)
        ));
        m(format!(
            "raahi_stream_bytes_total{{listener=\"{}\",direction=\"down\"}} {down}",
            esc(listener)
        ));
    }

    m("# HELP raahi_config_version Monotonic config snapshot version.".into());
    m("# TYPE raahi_config_version gauge".into());
    m(format!("raahi_config_version {}", rc.data.version));

    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        out,
    )
}

/// Debug view of the live compiled snapshot (counts + version).
pub async fn config_summary(State(s): State<AppState>) -> Json<Value> {
    let rc = s.config.load();
    Json(json!({
        "version": rc.data.version,
        "routes": rc.data.routes.len(),
        "services": rc.data.services.len(),
        "plugins": rc.data.plugins.len(),
        "consumers": rc.data.consumers.len(),
        "key_credentials": rc.data.key_index.len(),
    }))
}

/// Live health of every upstream target (active TCP checks + passive marking).
pub async fn target_health(State(s): State<AppState>) -> Json<Value> {
    let rc = s.config.load();
    let mut out = Vec::new();
    for (&sid, sr) in &rc.services {
        for b in &sr.backends {
            out.push(json!({
                "service_id": sid,
                "target_id": b.target_id,
                "host": b.host,
                "port": b.port,
                // The concrete address probes and proxying currently use — shows
                // which of a multi-address host (e.g. localhost) was elected.
                "addr": b.addr_string(),
                "healthy": b.healthy.load(std::sync::atomic::Ordering::Relaxed),
            }));
        }
    }
    Json(json!(out))
}

#[derive(Deserialize)]
pub struct RouterTestQuery {
    #[serde(default)]
    host: String,
    path: String,
    #[serde(default = "default_method")]
    method: String,
    /// Request headers as `Name:value,Name2:value2`.
    #[serde(default)]
    headers: String,
}
fn default_method() -> String {
    "GET".into()
}

/// Dry-run the router: which route/service would this request hit?
pub async fn router_test(
    State(s): State<AppState>,
    Query(q): Query<RouterTestQuery>,
) -> Json<Value> {
    let hdrs: Vec<(String, String)> = q
        .headers
        .split(',')
        .filter_map(|kv| {
            let (k, v) = kv.split_once(':')?;
            Some((k.trim().to_string(), v.trim().to_string()))
        })
        .filter(|(k, _)| !k.is_empty())
        .collect();
    let header = |name: &str| {
        hdrs.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    };
    let rc = s.config.load();
    match rc
        .data
        .match_route(&q.host, &q.path, &q.method.to_uppercase(), &header)
    {
        Some(m) => {
            let plugins: Vec<&str> = {
                let mut ordered = rc.data.plugins_for(m.route.id, m.service.id);
                ordered.sort_by_key(|p| p.ordering);
                ordered.iter().map(|p| p.plugin_type.as_str()).collect()
            };
            let mut out = json!({
                "matched": true,
                "route_id": m.route.id,
                "route_name": m.route.name,
                "service_id": m.service.id,
                "service_name": m.service.name,
                "matched_prefix": m.matched_prefix,
                "strip_path": m.route.strip_path,
                "preserve_host": m.route.preserve_host,
                "plugins": plugins,
            });
            if !m.route.splits.is_empty() {
                let splits: Vec<Value> = m
                    .route
                    .splits
                    .iter()
                    .map(|sp| {
                        let name = rc
                            .data
                            .services
                            .get(&sp.service_id)
                            .map(|svc| svc.name.clone())
                            .unwrap_or_else(|| format!("#{}", sp.service_id));
                        json!({ "service_id": sp.service_id, "service_name": name, "weight": sp.weight })
                    })
                    .collect();
                out["splits"] = json!(splits);
            }
            Json(out)
        }
        None => Json(json!({ "matched": false })),
    }
}

#[derive(Deserialize)]
pub struct ExportQuery {
    /// Include cert private keys and credential secrets/hashes — needed for a
    /// restorable backup. Off by default.
    #[serde(default)]
    include_secrets: bool,
}

/// Export the full configuration as one JSON document. With
/// `?include_secrets=true` the export is a complete restorable backup.
pub async fn export_config(
    State(s): State<AppState>,
    Query(q): Query<ExportQuery>,
) -> ApiResult<Json<Value>> {
    use base64::Engine;

    let services = s.store.list_services().await?;
    let mut services_out = Vec::new();
    let all_targets = s.store.list_all_targets().await?;
    for svc in &services {
        let targets: Vec<_> = all_targets
            .iter()
            .filter(|target| target.service_id == svc.id && target.source_id.is_none())
            .collect();
        services_out.push(json!({ "service": svc, "targets": targets }));
    }

    let consumers = s.store.list_consumers().await?;
    let mut consumers_out = Vec::new();
    for c in &consumers {
        let creds = s.store.list_credentials_for(c.id).await?;
        let creds: Vec<Value> = creds
            .iter()
            .map(|cr| {
                let mut v = json!(cr);
                if q.include_secrets {
                    v["secret"] = json!(cr.secret);
                }
                v
            })
            .collect();
        consumers_out.push(json!({ "consumer": c, "credentials": creds }));
    }

    let certs: Vec<Value> = s
        .store
        .list_certificates()
        .await?
        .iter()
        .map(|c| {
            let mut v = json!(c);
            if q.include_secrets {
                v["key_pem"] = json!(c.key_pem);
            }
            v
        })
        .collect();

    let wasm: Vec<Value> = s
        .store
        .list_wasm_modules()
        .await?
        .iter()
        .map(|m| {
            json!({
                "name": m.name,
                "description": m.description,
                "wasm_base64": base64::engine::general_purpose::STANDARD.encode(&m.wasm),
            })
        })
        .collect();

    let acme = if q.include_secrets {
        Some(ImportAcmeState {
            cloudflare_api_token: s.store.get_cloudflare_api_token().await?,
            accounts: s.store.list_acme_accounts().await?,
            eab_credentials: s.store.list_acme_eab().await?,
        })
    } else {
        None
    };

    Ok(Json(json!({
        "raahi_export_version": 1,
        "settings": s.store.get_settings().await?,
        "services": services_out,
        "discovery_sources": s.store.list_discovery_sources().await?.iter().map(|source| json!({
            "service_id": source.service_id,
            "source": source,
        })).collect::<Vec<_>>(),
        "routes": s.store.list_routes().await?,
        "stream_routes": s.store.list_stream_routes().await?,
        "plugins": s.store.list_plugins().await?,
        "consumers": consumers_out,
        "certificates": certs,
        "wasm_modules": wasm,
        "acme": acme,
    })))
}

/// Declarative import: full replace of the routing config from an export document.
pub async fn import_config(
    State(s): State<AppState>,
    Json(mut doc): Json<ImportDoc>,
) -> ApiResult<Json<Value>> {
    // Validate wasm modules and certificates *before* the destructive import.
    use base64::Engine;
    for mv in &doc.wasm_modules {
        if let Some(b64) = mv["wasm_base64"].as_str() {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(b64)
                .map_err(|e| ApiError::BadRequest(format!("wasm module base64: {e}")))?;
            raahi_proxy::validate_wasm(&bytes).map_err(ApiError::BadRequest)?;
        }
    }
    for cv in &doc.certificates {
        if let Some(config) = cv.get("acme_config").filter(|v| !v.is_null()) {
            let config: AcmeConfig = serde_json::from_value(config.clone()).map_err(|_| {
                ApiError::BadRequest("Invalid ACME configuration in certificate import".into())
            })?;
            let domains: Vec<String> = serde_json::from_value(cv["sni"].clone()).map_err(|_| {
                ApiError::BadRequest("Invalid ACME domains in certificate import".into())
            })?;
            raahi_acme::validate_config(&domains, &config)
                .map_err(|e| ApiError::BadRequest(e.to_string()))?;
        }

        let (cert, key) = (
            cv["cert_pem"].as_str().unwrap_or(""),
            cv["key_pem"].as_str().unwrap_or(""),
        );
        if !key.is_empty() {
            raahi_proxy::validate_cert(cert, key).map_err(|e| {
                ApiError::BadRequest(format!(
                    "certificate '{}': {e}",
                    cv["name"].as_str().unwrap_or("?")
                ))
            })?;
        }
    }
    if let Some(acme) = &mut doc.acme {
        for credentials in &mut acme.eab_credentials {
            *credentials = raahi_acme::normalize_eab_credentials(credentials)
                .map_err(|e| ApiError::BadRequest(e.to_string()))?;
        }

        for account in &acme.accounts {
            raahi_acme::validate_account_credentials(&account.credentials).map_err(|error| {
                ApiError::BadRequest(format!(
                    "ACME account for '{}': {error}",
                    account.directory_url
                ))
            })?;
        }
    }

    let report = s.store.import(&doc).await?;
    reload(&s).await?;
    reload_certs(&s).await?;
    s.acme_handle.trigger();
    Ok(Json(json!(report)))
}

#[cfg(test)]
mod settings_tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use raahi_acme::AcmeHandle;
    use raahi_discovery::DiscoveryService;
    use raahi_proxy::{CertHandle, CertStore, Metrics, config_handle};
    use raahi_store::Store;
    use std::sync::Arc;
    use tower::ServiceExt;

    async fn test_app_with_cluster(
        cluster: raahi_cluster::ClusterHandle,
        cluster_secret: Option<String>,
        primary_url: Option<String>,
    ) -> (axum::Router, AppState) {
        let store = Store::connect("sqlite::memory:").await.unwrap();
        let config = config_handle(store.build_snapshot().await.unwrap());
        let (_, discovery_handle, publisher, discovery_registry) =
            DiscoveryService::new("sqlite::memory:".into(), store.clone(), config.clone());
        let (cluster_events_tx, _) = tokio::sync::broadcast::channel(16);
        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let rpc_token = cluster_secret
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|s| raahi_cluster::derive_rpc_token("test-cluster", s));
        let telemetry_token = cluster_secret
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|s| raahi_cluster::derive_telemetry_token("test-cluster", s));
        let auth = if cluster.role() == ClusterRole::Worker {
            Arc::new(crate::AuthState::new_worker(
                "test-cluster",
                cluster_secret.as_deref(),
            ))
        } else {
            Arc::new(crate::AuthState::with_cluster_secret(
                None,
                false,
                None,
                "test-cluster",
                cluster_secret.as_deref(),
            ))
        };
        let is_worker = cluster.role() == ClusterRole::Worker;
        let state = AppState {
            store,
            config,
            metrics: Arc::new(Metrics::default()),
            cert_handle: CertHandle::new(CertStore::from_certs(vec![], None)),
            acme_handle: AcmeHandle::default(),
            discovery_handle,
            discovery_registry,
            publisher,
            ui_dir: None,
            auth,
            cluster,
            peer_client: raahi_cluster::PeerClient::default_with_secret(telemetry_token.clone()),
            cluster_rpc_token: rpc_token,
            cluster_telemetry_token: telemetry_token,
            primary_incarnation: "test-inc-1".to_string(),
            primary_url,
            cert_version: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            cluster_events_tx,
            cluster_snapshot: Arc::new(arc_swap::ArcSwap::from_pointee(None)),
            applied_state: Arc::new(arc_swap::ArcSwap::from_pointee(
                crate::AppliedClusterState::default(),
            )),
            snapshot_build_lock: Arc::new(tokio::sync::Mutex::new(())),
            published_cfg_version: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            published_cert_version: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            published_auth_version: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            committed_sync: Arc::new(crate::CommittedSyncState::default()),
            snapshot_builds: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            snapshot_notify: Arc::new(tokio::sync::Notify::new()),
            snapshot_dirty: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            sync_status: Arc::new(raahi_cluster::SnapshotSyncStatus::default()),
            listener_restart_required: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            listener_drift_reasons: Arc::new(std::sync::RwLock::new(Vec::new())),
            http3_bind_failed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            ready: Arc::new(std::sync::atomic::AtomicBool::new(!is_worker)),
            shutdown_rx,
        };
        let router = crate::build_router(state.clone());
        (router, state)
    }

    async fn test_app() -> (axum::Router, AppState) {
        test_app_with_cluster(
            raahi_cluster::ClusterHandle::standalone("test-node"),
            None,
            None,
        )
        .await
    }

    async fn json_body(res: axum::response::Response) -> Value {
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn settings_get_put_and_export_import_handle_http3() {
        let (app, state) = test_app().await;

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/settings")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let initial = json_body(res).await;
        assert_eq!(initial["http3_enabled"], json!(false));

        // PUT with http3_enabled: true persists and updates the live snapshot.
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/api/v1/settings")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "proxy_http_addr": "0.0.0.0:8080",
                            "proxy_https_addr": "0.0.0.0:8443",
                            "admin_addr": "127.0.0.1:9080",
                            "default_lb": "round_robin",
                            "active_certificate_id": null,
                            "http3_enabled": true
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(json_body(res).await["http3_enabled"], json!(true));
        assert!(state.config.load().data.settings.http3_enabled);

        // Export captures http3_enabled: true.
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/export")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let exported = json_body(res).await;
        assert_eq!(exported["settings"]["http3_enabled"], json!(true));

        // PUT omitting http3_enabled remains backwards-compatible and defaults to false.
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::PUT)
                    .uri("/api/v1/settings")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({
                            "proxy_http_addr": "0.0.0.0:8080",
                            "admin_addr": "127.0.0.1:9080"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(json_body(res).await["http3_enabled"], json!(false));
        assert!(!state.config.load().data.settings.http3_enabled);

        // Importing the exported document restores http3_enabled: true.
        let res = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/import")
                    .header("content-type", "application/json")
                    .body(Body::from(exported.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert!(state.store.get_settings().await.unwrap().http3_enabled);
        assert!(state.config.load().data.settings.http3_enabled);
    }

    fn free_udp_addr() -> std::net::SocketAddr {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.local_addr().unwrap()
    }

    #[tokio::test]
    async fn standalone_without_cluster_does_not_expose_internal_endpoints() {
        // Regression test for R1-1: an authenticated standalone installation with
        // no cluster configuration MUST NOT mount or leak /internal/cluster/*.
        let (app, state) = test_app().await;
        let token_hash = crate::sha256_hex("admin-secret-token");
        state
            .store
            .set_admin_token_hash(Some(&token_hash))
            .await
            .unwrap();
        let snap = state.store.read_primary_auth_snapshot().await.unwrap();
        state.auth.reconcile_primary_auth_fields(
            snap.auth_version,
            snap.admin_token_hash,
            snap.has_users,
            snap.sso,
        );

        for path in [
            "/internal/cluster/snapshot",
            "/internal/cluster/events",
            "/internal/cluster/metrics",
            "/internal/cluster/requests",
            "/internal/cluster/sso/resolve",
        ] {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::GET)
                        .uri(path)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                res.status(),
                StatusCode::NOT_FOUND,
                "standalone must not expose {path}"
            );
        }
    }

    #[tokio::test]
    async fn internal_cluster_snapshot_enforces_secret_auth_and_etag_304() {
        use raahi_cluster::{ClusterBridges, ClusterConfig, ClusterService};

        let cfg = ClusterConfig {
            role: ClusterRole::Primary,
            node_id: "primary-1".into(),
            cluster_id: "test-cluster".into(),
            secret: Some("top-secret".into()),
            ..ClusterConfig::default()
        };
        let (_svc, handle) = ClusterService::new(cfg, ClusterBridges::default());
        let (app, state) = test_app_with_cluster(handle, Some("top-secret".into()), None).await;
        let rpc_token = state.cluster_rpc_token.clone().unwrap();

        let _svc = state
            .store
            .create_service(&ServiceSpec {
                name: "snap-svc".into(),
                kind: ServiceKind::Proxy,
                root: None,
                spa_fallback: false,
                upstream_authority: None,
                protocol: Protocol::Http,
                connect_timeout_ms: 1000,
                read_timeout_ms: 1000,
                write_timeout_ms: 1000,
                retries: 0,
                lb_algorithm: LbAlgorithm::RoundRobin,
                tls_sni: None,
                health_path: None,
            })
            .await
            .unwrap();
        reload(&state).await.unwrap();

        // Missing secret -> 401.
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/internal/cluster/snapshot")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // Raw cluster secret (instead of derived RPC token) -> 401.
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/internal/cluster/snapshot")
                    .header(raahi_cluster::CLUSTER_SECRET_HEADER, "top-secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // Telemetry token (lower privilege) MUST be rejected on /internal/cluster/snapshot (R2-7).
        let telemetry_token = state.cluster_telemetry_token.clone().unwrap();
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/internal/cluster/snapshot")
                    .header(raahi_cluster::CLUSTER_SECRET_HEADER, &telemetry_token)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        // Correct derived RPC token -> 200 with Cache-Control: no-store, ETag, and version headers.
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/internal/cluster/snapshot")
                    .header(raahi_cluster::CLUSTER_SECRET_HEADER, &rpc_token)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(
            res.headers()
                .get(axum::http::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert!(
            res.headers()
                .get(raahi_cluster::HEADER_CONFIG_VERSION)
                .is_some()
        );
        let etag = res
            .headers()
            .get(axum::http::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .expect("ETag header")
            .to_string();
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .unwrap();
        let snap: ClusterSnapshot = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(snap.version, state.config.load().data.version);
        assert_eq!(snap.config.services.len(), 1);
        assert!(!snap.config_hash.is_empty());

        // Matching If-None-Match -> 304 Not Modified with revision headers (R2-13).
        let res304 = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/internal/cluster/snapshot")
                    .header(raahi_cluster::CLUSTER_SECRET_HEADER, &rpc_token)
                    .header(axum::http::header::IF_NONE_MATCH, &etag)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res304.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(
            res304
                .headers()
                .get(raahi_cluster::HEADER_CONFIG_VERSION)
                .and_then(|v| v.to_str().ok()),
            Some(snap.version.to_string().as_str())
        );
    }

    #[tokio::test]
    async fn metrics_scatter_gather_and_local_internal_endpoint() {
        use raahi_cluster::{ClusterBridges, ClusterConfig, ClusterRole, ClusterService};
        use raahi_proxy::RequestRecord;

        let make_rec = |ts_ms: u64, status: u16| RequestRecord {
            ts_ms,
            method: "GET".into(),
            host: "example.com".into(),
            path: "/".into(),
            status,
            latency_ms: 10.0,
            route_id: None,
            service_id: None,
            upstream: None,
            consumer: None,
        };

        // Start a mock peer admin server exposing /internal/cluster/metrics + /requests.
        let peer_metrics = Arc::new(Metrics::default());
        peer_metrics.record(make_rec(200, 200));
        peer_metrics.record(make_rec(201, 500));
        let peer_metrics_for_req = peer_metrics.clone();
        let peer_router = axum::Router::new()
            .route(
                "/internal/cluster/metrics",
                axum::routing::get({
                    let m = peer_metrics.clone();
                    move || {
                        let m = m.clone();
                        async move { Json(json!(m.internal_snapshot())) }
                    }
                }),
            )
            .route(
                "/internal/cluster/requests",
                axum::routing::get(move || {
                    let m = peer_metrics_for_req.clone();
                    async move { Json(json!(m.recent(100))) }
                }),
            );
        let peer_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_admin_url = format!("http://{}", peer_listener.local_addr().unwrap());
        let peer_server = tokio::spawn(async move {
            let _ = axum::serve(peer_listener, peer_router).await;
        });

        let addr_a = free_udp_addr();
        let addr_b = free_udp_addr();
        let cfg_a = ClusterConfig {
            role: ClusterRole::Standalone,
            node_id: "node-a".into(),
            cluster_id: "test-scatter".into(),
            gossip_addr: Some(addr_a),
            advertise_addr: Some(addr_a),
            seeds: vec![addr_b.to_string()],
            secret: Some("s3cr3t".into()),
            gossip_interval: std::time::Duration::from_millis(50),
            ..ClusterConfig::default()
        };
        let cfg_b = ClusterConfig {
            role: ClusterRole::Standalone,
            node_id: "node-b".into(),
            cluster_id: "test-scatter".into(),
            gossip_addr: Some(addr_b),
            advertise_addr: Some(addr_b),
            seeds: vec![addr_a.to_string()],
            secret: Some("s3cr3t".into()),
            peer_admin_url: Some(peer_admin_url),
            gossip_interval: std::time::Duration::from_millis(50),
            ..ClusterConfig::default()
        };

        let (svc_a, handle_a) = ClusterService::new(cfg_a, ClusterBridges::default());
        let (svc_b, _handle_b) = ClusterService::new(cfg_b, ClusterBridges::default());
        let (sd_tx, sd_rx) = tokio::sync::watch::channel(false);
        let sd_rx_b = sd_rx.clone();
        let task_a = tokio::spawn(async move { svc_a.run(sd_rx).await });
        let task_b = tokio::spawn(async move { svc_b.run(sd_rx_b).await });

        // Wait until node-a discovers node-b's admin URL.
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if !handle_a.peer_admin_urls().await.is_empty() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("node-a should discover node-b");

        let (app, state) = test_app_with_cluster(handle_a, Some("s3cr3t".into()), None).await;
        let telemetry_token = state.cluster_telemetry_token.clone().unwrap();
        state.metrics.record(make_rec(100, 200));

        // Internal metrics returns local-only (1 request) with derived telemetry token.
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/internal/cluster/metrics")
                    .header(raahi_cluster::CLUSTER_SECRET_HEADER, &telemetry_token)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(json_body(res).await["total"], json!(1));

        // Public /api/v1/metrics?local=true returns local-only (1 request).
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/metrics?local=true")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(json_body(res).await["total"], json!(1));

        // Public /api/v1/metrics aggregates local (1) + peer (2) = 3.
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let merged = json_body(res).await;
        assert_eq!(merged["total"], json!(3));
        assert_eq!(merged["class_2xx"], json!(2));
        assert_eq!(merged["class_5xx"], json!(1));

        // Public /api/v1/requests merges recent requests newest-first (201, 200, 100).
        let res = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/requests?limit=10")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let recs = json_body(res).await;
        assert_eq!(recs.as_array().unwrap().len(), 3);
        assert_eq!(recs[0]["ts_ms"], json!(201));
        assert_eq!(recs[1]["ts_ms"], json!(200));
        assert_eq!(recs[2]["ts_ms"], json!(100));

        let _ = sd_tx.send(true);
        let _ = task_a.await;
        let _ = task_b.await;
        peer_server.abort();
    }

    #[tokio::test]
    async fn worker_fails_closed_until_auth_replicated_and_blocks_writes() {
        use raahi_cluster::{ClusterBridges, ClusterConfig, ClusterRole, ClusterService};

        let cfg = ClusterConfig {
            role: ClusterRole::Worker,
            node_id: "worker-1".into(),
            cluster_id: "test-cluster".into(),
            secret: Some("cluster-secret".into()),
            primary_url: Some("http://primary:9080".into()),
            ..ClusterConfig::default()
        };
        let (_svc, handle) = ClusterService::new(cfg, ClusterBridges::default());
        let (app, state) = test_app_with_cluster(
            handle,
            Some("cluster-secret".into()),
            Some("http://primary:9080".into()),
        )
        .await;

        // Fresh worker starts unready (/readyz = 503) and MUST fail closed (R1-4, R1-6).
        let ready_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ready_res.status(), StatusCode::SERVICE_UNAVAILABLE);

        // Unauthenticated read and cache purge MUST return 401 on a fresh worker!
        for (method, uri) in [
            (Method::GET, "/api/v1/services"),
            (Method::GET, "/api/v1/metrics"),
            (Method::GET, "/api/v1/cluster/status"),
            (Method::POST, "/api/v1/cache/purge"),
        ] {
            let res = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                res.status(),
                StatusCode::UNAUTHORIZED,
                "fresh worker must fail closed on {uri}"
            );
        }

        // Workers must NOT mount /internal/cluster/snapshot (Primary-only, R1-1).
        let snap_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/internal/cluster/snapshot")
                    .header(
                        raahi_cluster::CLUSTER_SECRET_HEADER,
                        state.cluster_rpc_token.as_deref().unwrap(),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(snap_res.status(), StatusCode::NOT_FOUND);

        // Apply Primary's authoritative auth snapshot (admin token enabled).
        let admin_token = "primary-admin-tok";
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        state.auth.apply_cluster_auth(
            &ClusterAuthSnapshot {
                admin_token_hash: Some(crate::sha256_hex(admin_token)),
                has_users: false,
                sso: None,
                users: vec![],
                active_sessions: vec![],
            },
            "inc-1",
            1,
            now,
        );
        state
            .ready
            .store(true, std::sync::atomic::Ordering::Release);

        let ready_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/readyz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ready_ok.status(), StatusCode::OK);

        // Authenticated config write -> 409 Conflict with primary_url.
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/services")
                    .header("authorization", format!("Bearer {admin_token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(json!({"name": "blocked"}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::CONFLICT);
        let body = json_body(res).await;
        assert_eq!(body["primary_url"], json!("http://primary:9080"));

        // Authenticated read -> 200 OK.
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/services")
                    .header("authorization", format!("Bearer {admin_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        // Authenticated cluster status -> 200 OK with worker role.
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/api/v1/cluster/status")
                    .header("authorization", format!("Bearer {admin_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(json_body(res).await["role"], json!("worker"));

        // Authenticated cache purge -> 200 OK allowed on worker.
        let res = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/cache/purge")
                    .header("authorization", format!("Bearer {admin_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let purge = json_body(res).await;
        assert!(purge.get("purged").is_some());
        assert_eq!(purge["broadcast"], json!(false));
    }
}
