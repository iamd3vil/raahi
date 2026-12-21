//! Internal cluster replication endpoints, admin cluster status, and worker write guard.

use std::convert::Infallible;
use std::sync::atomic::Ordering;

use axum::Json;
use axum::extract::{Query, Request, State};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use raahi_cluster::{CLUSTER_SECRET_HEADER, ClusterRole, verify_cluster_secret};
use raahi_core::ClusterSnapshot;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::{Stream, StreamExt};

use crate::AppState;
use crate::error::ApiResult;

/// Middleware protecting `/internal/cluster/*` with `X-Raahi-Cluster-Secret`.
pub async fn secret_guard(State(s): State<AppState>, req: Request, next: Next) -> Response {
    let got = req
        .headers()
        .get(CLUSTER_SECRET_HEADER)
        .and_then(|v| v.to_str().ok());
    if !verify_cluster_secret(s.cluster_secret.as_deref(), got) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid cluster secret" })),
        )
            .into_response();
    }
    next.run(req).await
}

/// Reject mutating requests on read-only Worker nodes, allowing only cache purge
/// and logout (open auth endpoints are mounted outside this guard).
pub async fn worker_read_only_guard(
    State(s): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    if s.cluster.role() == ClusterRole::Worker
        && matches!(
            *req.method(),
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        )
    {
        let path = req.uri().path();
        let p = path.strip_prefix("/api/v1").unwrap_or(path);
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
    }
    next.run(req).await
}

/// `GET /internal/cluster/snapshot`: full config + TLS certificate snapshot for Workers.
pub async fn snapshot(State(s): State<AppState>) -> ApiResult<Json<ClusterSnapshot>> {
    let mut config = s.store.build_snapshot().await?;
    // Align snapshot version with the live published snapshot version from ConfigPublisher
    // (Store::build_snapshot keeps a per-Store AtomicU64 that starts fresh on ApiService::start).
    config.version = s.config.load().data.version;
    let certificates = s.store.list_certificates().await?;
    let settings = s.store.get_settings().await?;
    let cert_version = s.cert_version.load(Ordering::Acquire);
    Ok(Json(ClusterSnapshot {
        version: config.version,
        cert_version,
        config,
        certificates,
        active_certificate_id: settings.active_certificate_id,
    }))
}

/// `GET /internal/cluster/events`: SSE stream of `(config_version, cert_version)` changes.
pub async fn events(
    State(s): State<AppState>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = s.cluster_events_tx.subscribe();
    let initial = json!({
        "config_version": s.config.load().data.version,
        "cert_version": s.cert_version.load(Ordering::Acquire),
    });
    let first = tokio_stream::once(Ok(Event::default()
        .json_data(initial)
        .unwrap_or_else(|_| Event::default().data("{}"))));
    let rest = BroadcastStream::new(rx).filter_map(|res| match res {
        Ok((config_version, cert_version)) => Some(Ok(Event::default()
            .json_data(json!({
                "config_version": config_version,
                "cert_version": cert_version,
            }))
            .unwrap_or_else(|_| Event::default().data("{}")))),
        Err(_) => None,
    });
    Sse::new(first.chain(rest)).keep_alive(KeepAlive::default())
}

/// `GET /internal/cluster/metrics`: local-only metrics snapshot (never fans out to peers).
pub async fn metrics(State(s): State<AppState>) -> Json<Value> {
    Json(json!(s.metrics.snapshot()))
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

/// `GET /api/v1/cluster/status`: public admin status endpoint for the cluster.
pub async fn status(State(s): State<AppState>) -> Json<Value> {
    let peers = s.cluster.peers().await;
    Json(json!({
        "node_id": s.cluster.node_id(),
        "role": s.cluster.role(),
        "enabled": s.cluster.is_enabled(),
        "primary_url": s.primary_url,
        "config_version": s.config.load().data.version,
        "cert_version": s.cert_version.load(Ordering::Acquire),
        "peers": peers,
    }))
}
