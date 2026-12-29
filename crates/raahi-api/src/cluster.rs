//! Internal cluster replication endpoints, admin cluster status, and worker guard.

use std::convert::Infallible;
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::Json;
use axum::extract::{Query, Request, State};
use axum::http::header::{CACHE_CONTROL, ETAG, IF_NONE_MATCH};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures::StreamExt as _;
use raahi_cluster::{
    CLUSTER_SECRET_HEADER, ClusterRole, HEADER_CERT_VERSION, HEADER_CONFIG_VERSION,
    HEADER_INCARNATION, verify_cluster_secret,
};
use raahi_core::Role;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio_stream::Stream;
use tokio_stream::wrappers::BroadcastStream;

use crate::AppState;
use crate::auth::{
    MintedClusterSession, SessionAudience, mint_sso_session_atomic,
    reconcile_primary_auth_if_stale, verify_credentials_and_mint,
};
use crate::error::{ApiError, ApiResult};

/// Middleware protecting privileged Primary replication & auth RPC endpoints
/// (`/snapshot`, `/events`, `/sso/resolve`, `/auth/login`, `/auth/logout`) with
/// the derived RPC token in `X-Raahi-Cluster-Secret` (fail-closed, `no-store`).
pub async fn rpc_secret_guard(State(s): State<AppState>, req: Request, next: Next) -> Response {
    let got = req
        .headers()
        .get(CLUSTER_SECRET_HEADER)
        .and_then(|v| v.to_str().ok());
    if !verify_cluster_secret(s.cluster_rpc_token.as_deref(), got) {
        return (
            StatusCode::UNAUTHORIZED,
            [(CACHE_CONTROL, "no-store")],
            Json(json!({ "error": "invalid cluster rpc token" })),
        )
            .into_response();
    }
    let mut resp = next.run(req).await;
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// Middleware protecting peer telemetry scatter-gather endpoints (`/metrics`, `/requests`)
/// with the lower-privilege derived telemetry token (separate from `cluster_rpc_token`, R2-7).
pub async fn telemetry_secret_guard(
    State(s): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    let got = req
        .headers()
        .get(CLUSTER_SECRET_HEADER)
        .and_then(|v| v.to_str().ok());
    if !verify_cluster_secret(s.cluster_telemetry_token.as_deref(), got) {
        return (
            StatusCode::UNAUTHORIZED,
            [(CACHE_CONTROL, "no-store")],
            Json(json!({ "error": "invalid cluster telemetry token" })),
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
/// Supports `If-None-Match` / `ETag` returning `304 Not Modified` with live version headers (R2-13).
/// Refuses to serve stale snapshots or `304` freshness confirmations whenever authoritative
/// config/auth revisions are ahead of the published snapshot or rebuilding fails (R3-3, R4-1).
/// Recovery uses the unified `publish_cluster_snapshot` path so gossip & SSE also update (R4-8).
pub async fn snapshot(State(s): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    let needs_publish = match crate::snapshot_needs_publish(&s).await {
        Ok(flag) => flag,
        Err(err) => {
            tracing::warn!(
                "refusing stale snapshot while checking authoritative auth revision: {err:?}"
            );
            return Ok((
                StatusCode::SERVICE_UNAVAILABLE,
                [(CACHE_CONTROL, "no-store")],
                Json(json!({
                    "error": "authoritative cluster snapshot status could not be verified"
                })),
            )
                .into_response());
        }
    };
    let snap = if needs_publish {
        // Reconcile Primary's live config & TLS store alongside publishing the snapshot
        // so interrupted mutations converge on both Primary and Workers (R7-2, R7-3).
        if let Err(err) = crate::reconcile_committed_state(&s).await {
            tracing::warn!(
                "refusing stale snapshot while primary reconciliation/publication failed: {err:?}"
            );
            return Ok((
                StatusCode::SERVICE_UNAVAILABLE,
                [(CACHE_CONTROL, "no-store")],
                Json(json!({
                    "error": "authoritative cluster snapshot is dirty and could not be published"
                })),
            )
                .into_response());
        }
        match s.cluster_snapshot.load_full().as_ref().clone() {
            Some(fresh) => fresh,
            None => {
                return Ok((
                    StatusCode::SERVICE_UNAVAILABLE,
                    [(CACHE_CONTROL, "no-store")],
                    Json(json!({
                        "error": "authoritative cluster snapshot is unavailable"
                    })),
                )
                    .into_response());
            }
        }
    } else {
        match s.cluster_snapshot.load_full().as_ref().clone() {
            Some(cached) => cached,
            None => match crate::publish_cluster_snapshot(&s, true, true).await {
                Ok(fresh) => fresh,
                Err(_) => {
                    return Ok((
                        StatusCode::SERVICE_UNAVAILABLE,
                        [(CACHE_CONTROL, "no-store")],
                        Json(json!({
                            "error": "authoritative cluster snapshot is unavailable"
                        })),
                    )
                        .into_response());
                }
            },
        }
    };
    let etag = snap.etag();
    let version_headers = [
        (ETAG, etag.clone()),
        (CACHE_CONTROL, "no-store".to_string()),
        (
            HeaderName::from_static(HEADER_INCARNATION),
            snap.primary_incarnation.clone(),
        ),
        (
            HeaderName::from_static(HEADER_CONFIG_VERSION),
            snap.version.to_string(),
        ),
        (
            HeaderName::from_static(HEADER_CERT_VERSION),
            snap.cert_version.to_string(),
        ),
    ];
    if headers
        .get(IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim() == etag)
    {
        return Ok((StatusCode::NOT_MODIFIED, version_headers).into_response());
    }
    Ok((StatusCode::OK, version_headers, Json((*snap).clone())).into_response())
}

/// `GET /internal/cluster/events`: SSE stream of `(incarnation, config_version, cert_version)`
/// changes. Initial metadata comes from the published snapshot (R4-8). Terminates cleanly
/// when the server shutdown watch fires.
pub async fn events(
    State(s): State<AppState>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = s.cluster_events_tx.subscribe();
    let (incarnation, init_cfg_ver, init_cert_ver) = match s.cluster_snapshot.load().as_ref() {
        Some(snap) => (
            snap.primary_incarnation.clone(),
            snap.version,
            snap.cert_version,
        ),
        None => (
            s.primary_incarnation.clone(),
            s.published_cfg_version.load(Ordering::Acquire),
            s.published_cert_version.load(Ordering::Acquire),
        ),
    };
    let initial = json!({
        "incarnation": incarnation,
        "config_version": init_cfg_ver,
        "cert_version": init_cert_ver,
    });
    let first = tokio_stream::once(Ok(Event::default()
        .json_data(initial)
        .unwrap_or_else(|_| Event::default().data("{}"))));
    let inc_for_stream = s.primary_incarnation.clone();
    let mut shutdown_rx = s.shutdown_rx.clone();
    let rest =
        tokio_stream::StreamExt::filter_map(BroadcastStream::new(rx), move |res| match res {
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
    #[serde(default)]
    issuer: String,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    policy_digest: String,
}

/// `POST /internal/cluster/sso/resolve`: Primary-only endpoint allowing a Worker
/// handling an OIDC callback to resolve/auto-provision a user in Primary's SQLite
/// AND mint an authoritative durable session.
///
/// Always validates that SSO is currently enabled on Primary AND that the Worker's
/// verified `(issuer, client_id, policy_digest)` matches Primary's active SSO config
/// before resolving even existing accounts (R3-5).
pub async fn sso_resolve(
    State(s): State<AppState>,
    Json(body): Json<SsoResolveBody>,
) -> ApiResult<Json<MintedClusterSession>> {
    let email = body.email.trim();
    if email.is_empty() {
        return Err(ApiError::BadRequest("email is required".into()));
    }
    reconcile_primary_auth_if_stale(&s).await?;
    let Some(active_cfg) = s.auth.current_sso() else {
        return Err(ApiError::Forbidden("SSO is disabled on primary".into()));
    };
    let expected_digest = crate::sso::sso_policy_digest(&active_cfg);
    if body.issuer != active_cfg.issuer
        || body.client_id != active_cfg.client_id
        || !crate::digest_eq(&body.policy_digest, &expected_digest)
    {
        return Err(ApiError::Forbidden(
            "SSO configuration has changed or been disabled; restart sign-in".into(),
        ));
    }
    match mint_sso_session_atomic(
        &s,
        email,
        &body.name,
        &expected_digest,
        Some(body.role),
        SessionAudience::WorkerDelegated,
    )
    .await?
    {
        Ok(minted) => Ok(Json(minted)),
        Err(reason) => {
            if reason.contains("changed or was disabled") {
                Err(ApiError::Forbidden(reason))
            } else {
                Err(ApiError::BadRequest(reason))
            }
        }
    }
}

#[derive(Deserialize)]
pub struct InternalLoginBody {
    email: String,
    password: String,
    #[serde(default)]
    client_ip: String,
}

/// `POST /internal/cluster/auth/login`: Primary-only password verification & durable
/// session minting for Worker login forwarding (R2-1).
pub async fn auth_login(
    State(s): State<AppState>,
    Json(body): Json<InternalLoginBody>,
) -> ApiResult<Response> {
    let ip = if body.client_ip.trim().is_empty() {
        "direct"
    } else {
        body.client_ip.trim()
    };
    match verify_credentials_and_mint(
        &s,
        &body.email,
        body.password,
        ip,
        SessionAudience::WorkerDelegated,
    )
    .await?
    {
        Ok(minted) => Ok((StatusCode::OK, Json(minted)).into_response()),
        Err(StatusCode::TOO_MANY_REQUESTS) => Ok((
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": "too many failed sign-in attempts; try again later" })),
        )
            .into_response()),
        Err(_) => Ok((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid email or password" })),
        )
            .into_response()),
    }
}

#[derive(Deserialize)]
pub struct InternalLogoutBody {
    #[serde(default)]
    sid: String,
    sid_hash: String,
    #[serde(default)]
    exp_unix: u64,
}

/// `POST /internal/cluster/auth/logout`: Primary-only durable session deletion +
/// revocation broadcast for Worker logout forwarding (R2-3).
pub async fn auth_logout(
    State(s): State<AppState>,
    Json(body): Json<InternalLogoutBody>,
) -> ApiResult<Json<Value>> {
    if !body.sid.is_empty() && body.exp_unix > 0 {
        s.auth.revoke_session(&body.sid, body.exp_unix);
    }
    if !body.sid_hash.is_empty() {
        s.store.delete_session(&body.sid_hash).await?;
    }
    s.auth.bump_auth_generation();
    let _ = crate::notify_auth_changed(&s).await;
    Ok(Json(json!({ "signed_out": true })))
}

/// `GET /api/v1/cluster/status`: public admin status endpoint for the cluster.
/// Uses the exact same readiness and applied-revision source of truth as `/readyz` (R3-13).
pub async fn status(State(s): State<AppState>) -> Json<Value> {
    let peers = s.cluster.peers().await;
    let last_error = s.sync_status.last_error.read().ok().and_then(|g| g.clone());
    let readiness = crate::compute_readiness(&s);
    let applied = s.applied_state.load();
    let incarnation = if !applied.incarnation.is_empty() {
        applied.incarnation.clone()
    } else {
        s.primary_incarnation.clone()
    };
    let runtime = s.config.load();
    let config_version = if applied.config_version > 0 || s.cluster.role() == ClusterRole::Worker {
        applied.config_version
    } else {
        runtime.data.version
    };
    let cert_version = if applied.cert_version > 0 || s.cluster.role() == ClusterRole::Worker {
        applied.cert_version
    } else {
        s.cert_version.load(Ordering::Acquire)
    };
    let snapshot_dirty = crate::snapshot_needs_publish(&s).await.unwrap_or(true);
    Json(json!({
        "node_id": s.cluster.node_id(),
        "role": s.cluster.role(),
        "enabled": s.cluster.is_enabled(),
        "gossip_healthy": readiness.gossip_healthy,
        "gossip_dropped_oversized_packets": s.cluster.dropped_oversized_packets(),
        "ready": readiness.ready,
        "snapshot_ready": readiness.snapshot_ready,
        "auth_stale": readiness.auth_stale,
        "auth_confirmed_unix": s.auth.auth_confirmed_unix(),
        "listener_restart_required": readiness.listener_restart_required,
        "listener_drift_reasons": readiness.listener_drift_reasons,
        "http3_bind_failed": readiness.http3_bind_failed,
        "snapshot_dirty": snapshot_dirty,
        "incarnation": incarnation,
        "primary_url": s.primary_url,
        "config_version": config_version,
        "cert_version": cert_version,
        "runtime_generation": runtime.generation,
        "snapshot_sync": {
            "consecutive_failures": readiness.consecutive_sync_failures,
            "last_sync_unix": s.sync_status.last_sync_unix.load(Ordering::Acquire),
            "last_snapshot_bytes": s.sync_status.last_snapshot_bytes.load(Ordering::Acquire),
            "last_error": last_error,
        },
        "peers": peers,
    }))
}
