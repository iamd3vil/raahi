//! Internal cluster replication endpoints, admin cluster status, and worker guard.

use std::convert::Infallible;
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::Json;
use axum::extract::{Query, Request, State};
use axum::http::header::{CACHE_CONTROL, ETAG, IF_NONE_MATCH};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use raahi_cluster::{CLUSTER_SECRET_HEADER, ClusterRole, verify_cluster_secret};
use raahi_core::{Role, User};
use serde::Deserialize;
use serde_json::{Value, json};
use futures::StreamExt as _;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::Stream;

use crate::AppState;
use crate::error::{ApiError, ApiResult};

/// Middleware protecting `/internal/cluster/*` with the derived RPC token in
/// `X-Raahi-Cluster-Secret` (fail-closed) and attaching `Cache-Control: no-store`.
pub async fn secret_guard(State(s): State<AppState>, req: Request, next: Next) -> Response {
    let got = req
        .headers()
        .get(CLUSTER_SECRET_HEADER)
        .and_then(|v| v.to_str().ok());
    if !verify_cluster_secret(s.cluster_rpc_token.as_deref(), got) {
        return (
            StatusCode::UNAUTHORIZED,
            [(CACHE_CONTROL, "no-store")],
            Json(json!({ "error": "invalid cluster secret" })),
        )
            .into_response();
    }
    let mut resp = next.run(req).await;
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// Reject mutating requests and DB-only control-plane reads on Worker nodes,
/// allowing read-only replicated runtime views, cache purge, and logout.
pub async fn worker_read_only_guard(
    State(s): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    if s.cluster.role() == ClusterRole::Worker {
        let path = req.uri().path();
        let p = path.strip_prefix("/api/v1").unwrap_or(path);
        let is_mutation = matches!(
            *req.method(),
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        );
        if is_mutation {
            if p != "/cache/purge" && p != "/auth/logout" {
                return (
                    StatusCode::CONFLICT,
                    Json(json!({
                        "error": "this node is a read-only cluster worker; send writes to the primary",
                        "primary_url": s.primary_url,
                    })),
                )
                    .into_response();
            }
        } else {
            // Reject DB-only control-plane read endpoints whose state is not replicated locally.
            let unsupported_worker_read = p.starts_with("/users")
                || p == "/export"
                || p == "/config/current"
                || p.starts_with("/acme/")
                || p.starts_with("/discovery-sources")
                || p.ends_with("/discovery-sources")
                || p.ends_with("/credentials")
                || p == "/wasm-modules";
            if unsupported_worker_read {
                return (
                    StatusCode::CONFLICT,
                    Json(json!({
                        "error": "this endpoint is only served by the cluster primary",
                        "primary_url": s.primary_url,
                    })),
                )
                    .into_response();
            }
        }
    }
    next.run(req).await
}

/// `GET /internal/cluster/snapshot`: coherent config + TLS cert + auth snapshot for Workers.
/// Supports `If-None-Match` / `ETag` returning `304 Not Modified` when unchanged.
pub async fn snapshot(State(s): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    let snap = match s.cluster_snapshot.load_full().as_ref().clone() {
        Some(cached) => cached,
        None => crate::refresh_cluster_snapshot(&s).await?,
    };
    let etag = snap.etag();
    if headers
        .get(IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() == etag)
    {
        return Ok((
            StatusCode::NOT_MODIFIED,
            [(ETAG, etag), (CACHE_CONTROL, "no-store".to_string())],
        )
            .into_response());
    }
    Ok((
        StatusCode::OK,
        [(ETAG, etag), (CACHE_CONTROL, "no-store".to_string())],
        Json((*snap).clone()),
    )
        .into_response())
}

/// `GET /internal/cluster/events`: SSE stream of `(incarnation, config_version, cert_version)`
/// changes. Terminates cleanly when the server shutdown watch fires.
pub async fn events(
    State(s): State<AppState>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = s.cluster_events_tx.subscribe();
    let incarnation = s.primary_incarnation.clone();
    let initial = json!({
        "incarnation": incarnation,
        "config_version": s.config.load().data.version,
        "cert_version": s.cert_version.load(Ordering::Acquire),
    });
    let first = tokio_stream::once(Ok(Event::default()
        .json_data(initial)
        .unwrap_or_else(|_| Event::default().data("{}"))));
    let inc_for_stream = s.primary_incarnation.clone();
    let mut shutdown_rx = s.shutdown_rx.clone();
    let rest = tokio_stream::StreamExt::filter_map(BroadcastStream::new(rx), move |res| match res {
        Ok((config_version, cert_version)) => Some(Ok(Event::default()
            .json_data(json!({
                "incarnation": inc_for_stream,
                "config_version": config_version,
                "cert_version": cert_version,
            }))
            .unwrap_or_else(|_| Event::default().data("{}")))),
        Err(_) => None,
    })
    .take_until(async move {
            while !*shutdown_rx.borrow() {
                if shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
        });
    Sse::new(tokio_stream::StreamExt::chain(first, rest))
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
}

/// `GET /internal/cluster/metrics`: local-only full metrics snapshot (never fans out to peers).
pub async fn metrics(State(s): State<AppState>) -> Json<Value> {
    Json(json!(s.metrics.internal_snapshot()))
}

#[derive(Deserialize)]
pub struct InternalRequestsQuery {
    #[serde(default = "default_limit")]
    limit: usize,
}
fn default_limit() -> usize {
    100
}

/// `GET /internal/cluster/requests`: local-only recent requests (never fans out to peers).
pub async fn requests(
    State(s): State<AppState>,
    Query(q): Query<InternalRequestsQuery>,
) -> Json<Value> {
    Json(json!(s.metrics.recent(q.limit.min(500))))
}

#[derive(Deserialize)]
pub struct SsoResolveBody {
    email: String,
    #[serde(default)]
    name: String,
    role: Role,
}

/// `POST /internal/cluster/sso/resolve`: Primary-only endpoint allowing a Worker
/// handling an OIDC callback to auto-provision or fetch a user in Primary's SQLite.
pub async fn sso_resolve(
    State(s): State<AppState>,
    Json(body): Json<SsoResolveBody>,
) -> ApiResult<Json<User>> {
    let email = body.email.trim();
    if email.is_empty() {
        return Err(ApiError::BadRequest("email is required".into()));
    }
    if let Some(existing) = s.store.get_user_by_email(email).await? {
        return Ok(Json(existing));
    }
    let Some(cfg) = s.auth.sso.load().as_ref().clone() else {
        return Err(ApiError::BadRequest("SSO is not configured".into()));
    };
    let Some(allowed_role) = cfg.auto_provision_role else {
        return Err(ApiError::BadRequest(
            "SSO auto-provisioning is disabled".into(),
        ));
    };
    if !cfg.domain_allowed(email) {
        return Err(ApiError::BadRequest(format!(
            "{email} is not in an allowed domain"
        )));
    }
    let effective_role = allowed_role.min(body.role);
    let user = s
        .store
        .create_user(email, body.name.trim(), effective_role, None)
        .await?;
    s.auth.has_users.store(true, Ordering::Relaxed);
    crate::notify_auth_changed(&s).await;
    Ok(Json(user))
}

/// `GET /api/v1/cluster/status`: public admin status endpoint for the cluster.
pub async fn status(State(s): State<AppState>) -> Json<Value> {
    let peers = s.cluster.peers().await;
    Json(json!({
        "node_id": s.cluster.node_id(),
        "role": s.cluster.role(),
        "enabled": s.cluster.is_enabled(),
        "gossip_healthy": s.cluster.is_healthy(),
        "ready": s.ready.load(Ordering::Acquire),
        "incarnation": s.primary_incarnation,
        "primary_url": s.primary_url,
        "config_version": s.config.load().data.version,
        "cert_version": s.cert_version.load(Ordering::Acquire),
        "peers": peers,
    }))
}
