//! Admin API authentication and role-based authorization.
//!
//! Three ways in, one [`Principal`] out:
//! - **Open**: no admin token and no users exist → everyone is an implicit admin
//!   (the historical default; loopback binding is the only protection).
//! - **Token**: the legacy admin bearer token (automation) → admin.
//! - **Session**: a `raahi_session` cookie issued by password login or SSO → the
//!   user's role.
//!
//! Authorization is by HTTP method plus a short admin-only path list: GET needs
//! `viewer`, mutations need `editor`, and user/SSO/token/listener/import management
//! needs `admin`.
//! Service handlers additionally require `admin` for writes involving static
//! services, because choosing a root grants read access to host files.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use axum::extract::{Path, Request, State};
use axum::http::header::{COOKIE, SET_COOKIE};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use raahi_core::{Id, Role, SsoConfig, User, UserSpec};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::error::{ApiError, ApiResult};
use crate::{AppState, digest_eq, sha256_hex};

pub const SESSION_COOKIE: &str = "raahi_session";
const SESSION_TTL_SECS: i64 = 7 * 24 * 3600;
const MIN_PASSWORD_LEN: usize = 8;
/// Failed password logins allowed per client IP within [`LOGIN_WINDOW_SECS`].
const LOGIN_MAX_FAILURES: u32 = 10;
const LOGIN_WINDOW_SECS: u64 = 15 * 60;
/// bcrypt hash of an unguessable string; verified against when the email is
/// unknown so a login attempt costs the same either way.
const DUMMY_HASH: &str = "$2b$12$C6UzMDM.H6dfI/f/IKxGhuRl0Zdk1o0yZ9Yq0N3v5pC1eWq3PQjJa";

fn current_login_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / LOGIN_WINDOW_SECS
}

fn derive_sso_cookie_key(cluster_secret: Option<&str>) -> [u8; 32] {
    if let Some(secret) = cluster_secret.filter(|s| !s.is_empty()) {
        let mut hasher = Sha256::new();
        hasher.update(b"raahi-sso-cookie-v1:");
        hasher.update(secret.as_bytes());
        hasher.finalize().into()
    } else {
        use rand::RngCore;
        let mut key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        key
    }
}

#[derive(Default)]
struct LoginFailuresState {
    local_epoch: u64,
    local: HashMap<String, u32>,
    /// Replicated peer login failure snapshots: peer_id -> (epoch, ip -> count).
    peers: HashMap<String, (u64, HashMap<String, u32>)>,
}

impl LoginFailuresState {
    fn advance_to(&mut self, now_epoch: u64) {
        if self.local_epoch < now_epoch {
            self.local.clear();
            self.local_epoch = now_epoch;
        }
        self.peers
            .retain(|_, (epoch, _)| *epoch >= now_epoch && *epoch <= now_epoch.saturating_add(1));
    }
}

/// Live auth configuration shared by the guard middleware and the handlers that
/// change it. Nothing here touches the DB on the request path except session lookup.
pub struct AuthState {
    /// SHA-256 hex of the admin token; `None` = token auth off.
    pub admin_hash: ArcSwap<Option<String>>,
    /// Whether any user rows exist (auth is enforced iff token or users).
    pub has_users: AtomicBool,
    pub sso: ArcSwap<Option<SsoConfig>>,
    /// Epoch-aligned failed password logins (local + peer-replicated).
    login_failures: Mutex<LoginFailuresState>,
    /// 256-bit AEAD key used to seal stateless OIDC login-flow cookies.
    sso_cookie_key: [u8; 32],
    /// Cached OIDC discovery document for the configured issuer.
    pub(crate) discovery: Mutex<Option<crate::sso::Discovery>>,
    pub(crate) http: reqwest::Client,
}

impl AuthState {
    pub fn new(admin_hash: Option<String>, has_users: bool, sso: Option<SsoConfig>) -> Self {
        Self::with_cluster_secret(admin_hash, has_users, sso, None)
    }

    pub fn with_cluster_secret(
        admin_hash: Option<String>,
        has_users: bool,
        sso: Option<SsoConfig>,
        cluster_secret: Option<&str>,
    ) -> Self {
        AuthState {
            admin_hash: ArcSwap::from_pointee(admin_hash),
            has_users: AtomicBool::new(has_users),
            sso: ArcSwap::from_pointee(sso),
            login_failures: Mutex::new(LoginFailuresState {
                local_epoch: current_login_epoch(),
                ..Default::default()
            }),
            sso_cookie_key: derive_sso_cookie_key(cluster_secret),
            discovery: Mutex::new(None),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .expect("reqwest client"),
        }
    }

    pub(crate) fn sso_cookie_key(&self) -> &[u8; 32] {
        &self.sso_cookie_key
    }

    pub fn enabled(&self) -> bool {
        self.admin_hash.load().is_some() || self.has_users.load(Ordering::Relaxed)
    }

    pub fn set_sso(&self, cfg: Option<SsoConfig>) {
        self.sso.store(Arc::new(cfg));
        *self.discovery.lock().unwrap() = None;
    }

    /// Whether `ip` has exceeded the failed-login budget across local and peer nodes.
    fn login_blocked(&self, ip: &str) -> bool {
        self.login_blocked_at(ip, current_login_epoch())
    }

    fn login_blocked_at(&self, ip: &str, now_epoch: u64) -> bool {
        let mut state = self.login_failures.lock().unwrap();
        state.advance_to(now_epoch);
        let mut total = state.local.get(ip).copied().unwrap_or(0);
        for (_, counts) in state.peers.values() {
            total = total.saturating_add(counts.get(ip).copied().unwrap_or(0));
        }
        total >= LOGIN_MAX_FAILURES
    }

    fn record_login_failure(&self, ip: &str) {
        self.record_login_failure_at(ip, current_login_epoch());
    }

    fn record_login_failure_at(&self, ip: &str, now_epoch: u64) {
        let mut state = self.login_failures.lock().unwrap();
        state.advance_to(now_epoch);
        let count = state.local.entry(ip.to_string()).or_insert(0);
        *count = count.saturating_add(1);
    }

    fn clear_login_failures(&self, ip: &str) {
        self.clear_login_failures_at(ip, current_login_epoch());
    }

    fn clear_login_failures_at(&self, ip: &str, now_epoch: u64) {
        let mut state = self.login_failures.lock().unwrap();
        state.advance_to(now_epoch);
        state.local.remove(ip);
    }

    /// Export current epoch and local per-IP login failure counts for cluster gossip.
    pub fn export_login_failures(&self) -> (u64, Vec<(String, u32)>) {
        self.export_login_failures_at(current_login_epoch())
    }

    fn export_login_failures_at(&self, now_epoch: u64) -> (u64, Vec<(String, u32)>) {
        let mut state = self.login_failures.lock().unwrap();
        state.advance_to(now_epoch);
        let counts = state
            .local
            .iter()
            .map(|(ip, &count)| (ip.clone(), count))
            .collect();
        (state.local_epoch, counts)
    }

    /// Idempotently apply a peer's login failure snapshot for `epoch`.
    pub fn apply_peer_login_failures(
        &self,
        peer_id: &str,
        epoch: u64,
        counts: &[(String, u32)],
    ) {
        self.apply_peer_login_failures_at(peer_id, epoch, counts, current_login_epoch());
    }

    fn apply_peer_login_failures_at(
        &self,
        peer_id: &str,
        epoch: u64,
        counts: &[(String, u32)],
        now_epoch: u64,
    ) {
        let mut state = self.login_failures.lock().unwrap();
        state.advance_to(now_epoch);
        if epoch < now_epoch || epoch > now_epoch.saturating_add(1) {
            return;
        }
        if let Some((existing_epoch, _)) = state.peers.get(peer_id)
            && *existing_epoch > epoch
        {
            return;
        }
        let map: HashMap<String, u32> = counts
            .iter()
            .filter(|(_, count)| *count > 0)
            .map(|(ip, count)| (ip.clone(), *count))
            .collect();
        if map.is_empty() {
            state.peers.remove(peer_id);
        } else {
            state.peers.insert(peer_id.to_string(), (epoch, map));
        }
    }

    /// Drop any replicated login failure counts from a departed peer.
    pub fn prune_peer_login_failures(&self, peer_id: &str) {
        self.login_failures.lock().unwrap().peers.remove(peer_id);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthMethod {
    Open,
    Token,
    Session,
}

/// Who is making the request, attached to request extensions by [`guard`].
#[derive(Debug, Clone, Serialize)]
pub struct Principal {
    pub role: Role,
    pub method: AuthMethod,
    pub user: Option<User>,
}

fn unauthorized(msg: &str) -> Response {
    (StatusCode::UNAUTHORIZED, Json(json!({ "error": msg }))).into_response()
}

fn forbidden(required: Role) -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({ "error": format!("forbidden: requires the {} role", required.as_str()) })),
    )
        .into_response()
}

/// Admin token from `Authorization: Bearer`, `X-Admin-Token`, or `?access_token=`
/// (the latter for EventSource/SSE, which cannot set headers).
fn presented_token(headers: &HeaderMap, query: Option<&str>) -> Option<String> {
    headers
        .get("authorization")
        .and_then(|h| h.to_str().ok())
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        })
        .map(|s| s.trim().to_string())
        .or_else(|| {
            headers
                .get("x-admin-token")
                .and_then(|h| h.to_str().ok())
                .map(|s| s.trim().to_string())
        })
        .or_else(|| {
            query.and_then(|q| {
                q.split('&')
                    .find_map(|kv| kv.strip_prefix("access_token=").map(|v| v.to_string()))
            })
        })
}

/// Value of a cookie by name from the `Cookie` header(s).
pub fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get_all(COOKIE).iter().find_map(|h| {
        h.to_str().ok()?.split(';').find_map(|kv| {
            let (k, v) = kv.trim().split_once('=')?;
            (k == name).then(|| v.trim().to_string())
        })
    })
}

/// Requests arriving via HTTPS (through Raahi or another TLS-terminating proxy)
/// get `Secure` cookies; direct plain-HTTP access to the admin port does not, so
/// local/loopback use keeps working.
pub(crate) fn is_https(headers: &HeaderMap) -> bool {
    headers
        .get("x-forwarded-proto")
        .and_then(|h| h.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("https"))
}

pub fn session_cookie(headers: &HeaderMap, token: &str, max_age: i64) -> String {
    let secure = if is_https(headers) { "; Secure" } else { "" };
    format!("{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}")
}

/// Which role a request needs. Pure so it can be unit-tested.
pub fn required_role(method: &Method, path: &str, query: Option<&str>) -> Role {
    let p = path.strip_prefix("/api/v1").unwrap_or(path);
    if p.starts_with("/auth/") {
        return Role::Viewer; // logout, me, own password: any signed-in user
    }
    if p.starts_with("/discovery-sources") || p.ends_with("/discovery-sources") {
        return Role::Admin; // source configs may contain registry credentials
    }
    if p.starts_with("/config/") {
        return Role::Admin; // declarative apply/dump: the whole config, discovery sources included
    }
    let is_read = matches!(*method, Method::GET | Method::HEAD);
    let admin_only = p.starts_with("/users")
        || p.starts_with("/admin/")
        || p.starts_with("/sso/")
        || p == "/settings"
        || p == "/acme/cloudflare-token"
        || p == "/acme/eab"
        || p == "/import";
    if admin_only && (!is_read || p.starts_with("/users") || p.starts_with("/sso/")) {
        return Role::Admin;
    }
    if p == "/export" && query.is_some_and(|q| q.contains("include_secrets=true")) {
        return Role::Admin;
    }
    if is_read { Role::Viewer } else { Role::Editor }
}

/// Takes headers and query (not the request) so the future stays `Send`: the body
/// type is not `Sync`, and a `&Request` would be held across the session lookup.
async fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
    query: Option<&str>,
) -> Result<Principal, Response> {
    if !state.auth.enabled() {
        return Ok(Principal {
            role: Role::Admin,
            method: AuthMethod::Open,
            user: None,
        });
    }

    if let Some(token) = presented_token(headers, query) {
        let expected = state.auth.admin_hash.load();
        return match expected.as_ref() {
            Some(h) if digest_eq(&sha256_hex(&token), h) => Ok(Principal {
                role: Role::Admin,
                method: AuthMethod::Token,
                user: None,
            }),
            _ => Err(unauthorized("invalid admin token")),
        };
    }

    if let Some(cookie) = cookie_value(headers, SESSION_COOKIE) {
        return match state.store.session_user(&sha256_hex(&cookie)).await {
            Ok(Some(user)) => Ok(Principal {
                role: user.role,
                method: AuthMethod::Session,
                user: Some(user),
            }),
            Ok(None) => Err(unauthorized("session expired or invalid; sign in again")),
            Err(e) => {
                tracing::error!("session lookup failed: {e}");
                Err(ApiError::Store(e).into_response())
            }
        };
    }

    Err(unauthorized("authentication required"))
}

/// Authenticate, then authorize against [`required_role`]. Attaches the
/// [`Principal`] to request extensions for handlers that need it.
pub async fn guard(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let principal = match authenticate(&state, req.headers(), req.uri().query()).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };
    let required = required_role(req.method(), req.uri().path(), req.uri().query());
    if principal.role < required {
        return forbidden(required);
    }
    req.extensions_mut().insert(principal);
    next.run(req).await
}

fn client_ip(headers: &HeaderMap) -> String {
    headers
        .get("x-forwarded-for")
        .and_then(|h| h.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "direct".to_string())
}

pub fn random_hex(bytes: usize) -> String {
    use rand::RngCore;
    let mut buf = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

async fn hash_password(password: String) -> ApiResult<String> {
    tokio::task::spawn_blocking(move || bcrypt::hash(password, bcrypt::DEFAULT_COST))
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?
        .map_err(|e| ApiError::Internal(e.to_string()))
}

async fn verify_password(password: String, hash: String) -> bool {
    tokio::task::spawn_blocking(move || bcrypt::verify(password, &hash).unwrap_or(false))
        .await
        .unwrap_or(false)
}

fn validate_password(p: &str) -> ApiResult<()> {
    if p.chars().count() < MIN_PASSWORD_LEN {
        return Err(ApiError::BadRequest(format!(
            "password must be at least {MIN_PASSWORD_LEN} characters"
        )));
    }
    Ok(())
}

fn validate_email(e: &str) -> ApiResult<()> {
    let e = e.trim();
    if e.len() < 3 || !e.contains('@') || e.starts_with('@') || e.ends_with('@') {
        return Err(ApiError::BadRequest("invalid email address".into()));
    }
    Ok(())
}

/// Create a session for `user` and produce the matching `Set-Cookie` value.
pub async fn start_session(
    state: &AppState,
    headers: &HeaderMap,
    user: &User,
) -> ApiResult<String> {
    let token = random_hex(32);
    state
        .store
        .create_session(
            &sha256_hex(&token),
            user.id,
            chrono::Duration::seconds(SESSION_TTL_SECS),
        )
        .await?;
    state.store.touch_user_login(user.id).await?;
    Ok(session_cookie(headers, &token, SESSION_TTL_SECS))
}

// ---- public handlers -----------------------------------------------------------

/// Auth status for the UI's login screen (unauthenticated).
pub async fn status(State(s): State<AppState>) -> Json<Value> {
    let sso = s.auth.sso.load();
    Json(json!({
        "auth_enabled": s.auth.enabled(),
        "token_enabled": s.auth.admin_hash.load().is_some(),
        "users_exist": s.auth.has_users.load(Ordering::Relaxed),
        "sso": {
            "enabled": sso.is_some(),
            "label": sso.as_ref().as_ref().map(|c| c.label.clone()).filter(|l| !l.is_empty()).unwrap_or_else(|| "SSO".into()),
        },
    }))
}

#[derive(Deserialize)]
pub struct LoginBody {
    pub email: String,
    pub password: String,
}

/// Password login: sets the session cookie.
pub async fn login(
    State(s): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<LoginBody>,
) -> ApiResult<Response> {
    let ip = client_ip(&headers);
    if s.auth.login_blocked(&ip) {
        return Ok((
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": "too many failed sign-in attempts; try again later" })),
        )
            .into_response());
    }

    let user = s.store.get_user_by_email(&body.email).await?;
    let hash = match &user {
        Some(u) => s.store.get_user_password_hash(u.id).await?,
        None => None,
    };
    let ok = verify_password(
        body.password,
        hash.clone().unwrap_or_else(|| DUMMY_HASH.into()),
    )
    .await
        && hash.is_some();

    let Some(user) = user.filter(|_| ok) else {
        s.auth.record_login_failure(&ip);
        return Ok(unauthorized("invalid email or password"));
    };
    s.auth.clear_login_failures(&ip);

    let cookie = start_session(&s, &headers, &user).await?;
    Ok((
        [(SET_COOKIE, cookie)],
        Json(json!({ "user": user, "role": user.role, "method": AuthMethod::Session })),
    )
        .into_response())
}

/// End the current session (idempotent) and clear the cookie.
pub async fn logout(State(s): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    if let Some(cookie) = cookie_value(&headers, SESSION_COOKIE) {
        s.store.delete_session(&sha256_hex(&cookie)).await?;
    }
    Ok((
        [(SET_COOKIE, session_cookie(&headers, "", 0))],
        Json(json!({ "signed_out": true })),
    )
        .into_response())
}

/// The caller's identity and effective role.
pub async fn me(Extension(p): Extension<Principal>) -> Json<Principal> {
    Json(p)
}

#[derive(Deserialize)]
pub struct ChangePasswordBody {
    #[serde(default)]
    pub current_password: String,
    pub new_password: String,
}

/// Self-service password change for session users. The current password is
/// required whenever one is set (SSO-only accounts may set their first password).
pub async fn change_password(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Json(body): Json<ChangePasswordBody>,
) -> ApiResult<Json<Value>> {
    let user = p
        .user
        .ok_or_else(|| ApiError::BadRequest("password change requires a signed-in user".into()))?;
    validate_password(&body.new_password)?;
    if let Some(hash) = s.store.get_user_password_hash(user.id).await?
        && !verify_password(body.current_password, hash).await
    {
        return Err(ApiError::BadRequest("current password is incorrect".into()));
    }
    let hash = hash_password(body.new_password).await?;
    s.store.set_user_password_hash(user.id, &hash).await?;
    Ok(Json(json!({ "updated": true })))
}

// ---- users (admin) -------------------------------------------------------------

pub async fn list_users(State(s): State<AppState>) -> ApiResult<Json<Vec<User>>> {
    Ok(Json(s.store.list_users().await?))
}

pub async fn create_user(
    State(s): State<AppState>,
    Json(spec): Json<UserSpec>,
) -> ApiResult<Json<User>> {
    validate_email(&spec.email)?;
    let hash = match &spec.password {
        Some(p) => {
            validate_password(p)?;
            Some(hash_password(p.clone()).await?)
        }
        None => None,
    };
    if hash.is_none() && s.auth.sso.load().is_none() {
        return Err(ApiError::BadRequest(
            "a password is required until SSO is configured".into(),
        ));
    }
    let user = s
        .store
        .create_user(&spec.email, spec.name.trim(), spec.role, hash.as_deref())
        .await?;
    s.auth.has_users.store(true, Ordering::Relaxed);
    Ok(Json(user))
}

/// Refuse changes that would leave no admin user (the token may be disabled too).
async fn ensure_not_last_admin(
    s: &AppState,
    current: &User,
    new_role: Option<Role>,
) -> ApiResult<()> {
    if current.role == Role::Admin
        && new_role != Some(Role::Admin)
        && s.store.count_admins().await? <= 1
    {
        return Err(ApiError::BadRequest(
            "cannot remove or demote the last admin user".into(),
        ));
    }
    Ok(())
}

pub async fn update_user(
    State(s): State<AppState>,
    Path(id): Path<Id>,
    Json(spec): Json<UserSpec>,
) -> ApiResult<Json<User>> {
    validate_email(&spec.email)?;
    let current = s.store.get_user(id).await?.ok_or(ApiError::NotFound)?;
    ensure_not_last_admin(&s, &current, Some(spec.role)).await?;
    let hash = match &spec.password {
        Some(p) if !p.is_empty() => {
            validate_password(p)?;
            Some(hash_password(p.clone()).await?)
        }
        _ => None,
    };
    let user = s
        .store
        .update_user(
            id,
            &spec.email,
            spec.name.trim(),
            spec.role,
            hash.as_deref(),
        )
        .await?
        .ok_or(ApiError::NotFound)?;
    if hash.is_some() {
        // A reset password signs that user out everywhere.
        s.store.delete_user_sessions(id).await?;
    }
    Ok(Json(user))
}

pub async fn delete_user(State(s): State<AppState>, Path(id): Path<Id>) -> ApiResult<Json<Value>> {
    let current = s.store.get_user(id).await?.ok_or(ApiError::NotFound)?;
    ensure_not_last_admin(&s, &current, None).await?;
    if !s.store.delete_user(id).await? {
        return Err(ApiError::NotFound);
    }
    let remaining = s.store.count_users().await?;
    s.auth.has_users.store(remaining > 0, Ordering::Relaxed);
    Ok(Json(json!({ "deleted": true })))
}

// ---- admin token (admin) -------------------------------------------------------

/// Generate (or rotate) the admin token. The plaintext is returned exactly once.
pub async fn create_admin_token(State(s): State<AppState>) -> ApiResult<Json<Value>> {
    let token = random_hex(32);
    let hash = sha256_hex(&token);
    s.store.set_admin_token_hash(Some(&hash)).await?;
    s.auth.admin_hash.store(Arc::new(Some(hash)));
    Ok(Json(json!({
        "token": token,
        "note": "Store this token now — it is not retrievable later.",
    })))
}

/// Disable token auth. Users (if any) keep protecting the API.
pub async fn delete_admin_token(State(s): State<AppState>) -> ApiResult<Json<Value>> {
    s.store.set_admin_token_hash(None).await?;
    s.auth.admin_hash.store(Arc::new(None));
    Ok(Json(
        json!({ "auth_enabled": s.auth.enabled(), "token_enabled": false }),
    ))
}

// ---- sso settings (admin) ------------------------------------------------------

fn redact(cfg: &SsoConfig) -> Value {
    json!({
        "issuer": cfg.issuer,
        "client_id": cfg.client_id,
        "client_secret_set": !cfg.client_secret.is_empty(),
        "label": cfg.label,
        "auto_provision_role": cfg.auto_provision_role,
        "allowed_domains": cfg.allowed_domains,
    })
}

pub async fn get_sso_config(State(s): State<AppState>) -> Json<Value> {
    match s.auth.sso.load().as_ref() {
        Some(cfg) => Json(json!({ "enabled": true, "config": redact(cfg) })),
        None => Json(json!({ "enabled": false, "config": Value::Null })),
    }
}

#[derive(Deserialize)]
pub struct SsoConfigBody {
    pub issuer: String,
    pub client_id: String,
    /// Omit or leave empty to keep the stored secret.
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub auto_provision_role: Option<Role>,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
}

pub async fn set_sso_config(
    State(s): State<AppState>,
    Json(body): Json<SsoConfigBody>,
) -> ApiResult<Json<Value>> {
    let issuer = body.issuer.trim().trim_end_matches('/').to_string();
    let url = reqwest::Url::parse(&issuer)
        .map_err(|_| ApiError::BadRequest("issuer must be an absolute URL".into()))?;
    let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if url.scheme() != "https" && !(url.scheme() == "http" && loopback) {
        return Err(ApiError::BadRequest(
            "issuer must use https (http is allowed for localhost only)".into(),
        ));
    }
    if body.client_id.trim().is_empty() {
        return Err(ApiError::BadRequest("client_id is required".into()));
    }
    let existing = s.auth.sso.load();
    let client_secret = match body.client_secret.filter(|v| !v.is_empty()) {
        Some(v) => v,
        None => existing
            .as_ref()
            .as_ref()
            .map(|c| c.client_secret.clone())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| ApiError::BadRequest("client_secret is required".into()))?,
    };
    let cfg = SsoConfig {
        issuer,
        client_id: body.client_id.trim().to_string(),
        client_secret,
        label: body.label.trim().to_string(),
        auto_provision_role: body.auto_provision_role,
        allowed_domains: body
            .allowed_domains
            .iter()
            .map(|d| d.trim().trim_start_matches('@').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect(),
    };
    s.store.set_sso_config(Some(&cfg)).await?;
    s.auth.set_sso(Some(cfg.clone()));
    Ok(Json(json!({ "enabled": true, "config": redact(&cfg) })))
}

pub async fn delete_sso_config(State(s): State<AppState>) -> ApiResult<Json<Value>> {
    s.store.set_sso_config(None).await?;
    s.auth.set_sso(None);
    Ok(Json(json!({ "enabled": false, "config": Value::Null })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_matrix() {
        assert_eq!(
            required_role(&Method::POST, "/api/v1/applications", None),
            Role::Editor
        );
        assert_eq!(
            required_role(&Method::POST, "/api/v1/applications/test-upstream", None),
            Role::Editor
        );
        assert_eq!(
            required_role(&Method::PUT, "/api/v1/acme/eab", None),
            Role::Admin
        );
        assert_eq!(
            required_role(&Method::DELETE, "/api/v1/acme/eab", None),
            Role::Admin
        );
        assert_eq!(
            required_role(&Method::GET, "/api/v1/acme/eab", None),
            Role::Viewer
        );
        let get = Method::GET;
        let post = Method::POST;
        let put = Method::PUT;
        let del = Method::DELETE;
        assert_eq!(required_role(&get, "/api/v1/services", None), Role::Viewer);
        assert_eq!(
            required_role(&get, "/api/v1/events", Some("access_token=x")),
            Role::Viewer
        );
        assert_eq!(required_role(&post, "/api/v1/services", None), Role::Editor);
        assert_eq!(required_role(&del, "/api/v1/routes/3", None), Role::Editor);
        assert_eq!(required_role(&get, "/api/v1/settings", None), Role::Viewer);
        assert_eq!(required_role(&put, "/api/v1/settings", None), Role::Admin);
        assert_eq!(required_role(&get, "/api/v1/users", None), Role::Admin);
        assert_eq!(required_role(&post, "/api/v1/users", None), Role::Admin);
        assert_eq!(required_role(&get, "/api/v1/sso/config", None), Role::Admin);
        assert_eq!(
            required_role(&post, "/api/v1/admin/token", None),
            Role::Admin
        );
        assert_eq!(required_role(&post, "/api/v1/import", None), Role::Admin);
        assert_eq!(
            required_role(&post, "/api/v1/config/apply", None),
            Role::Admin
        );
        assert_eq!(
            required_role(&get, "/api/v1/config/current", None),
            Role::Admin
        );
        assert_eq!(required_role(&get, "/api/v1/config", None), Role::Viewer);
        assert_eq!(required_role(&get, "/api/v1/export", None), Role::Viewer);
        assert_eq!(
            required_role(&get, "/api/v1/export", Some("include_secrets=true")),
            Role::Admin
        );
        assert_eq!(
            required_role(&put, "/api/v1/acme/cloudflare-token", None),
            Role::Admin
        );
        assert_eq!(
            required_role(&get, "/api/v1/acme/cloudflare-token", None),
            Role::Viewer
        );
        assert_eq!(
            required_role(&get, "/api/v1/discovery/providers", None),
            Role::Viewer
        );
        assert_eq!(
            required_role(&get, "/api/v1/services/1/discovery-sources", None),
            Role::Admin
        );
        assert_eq!(
            required_role(&post, "/api/v1/discovery-sources/1/refresh", None),
            Role::Admin
        );
        // Self-service endpoints inside the guard need only a signed-in user.
        assert_eq!(
            required_role(&put, "/api/v1/auth/me/password", None),
            Role::Viewer
        );
        assert_eq!(
            required_role(&post, "/api/v1/auth/logout", None),
            Role::Viewer
        );
    }

    #[test]
    fn cookie_parsing() {
        let mut h = HeaderMap::new();
        h.insert(COOKIE, "a=1; raahi_session=abc123 ; b=2".parse().unwrap());
        assert_eq!(cookie_value(&h, SESSION_COOKIE).as_deref(), Some("abc123"));
        assert_eq!(cookie_value(&h, "missing"), None);
    }

    #[test]
    fn cookie_secure_flag_follows_forwarded_proto() {
        let mut h = HeaderMap::new();
        assert!(!session_cookie(&h, "t", 10).contains("Secure"));
        h.insert("x-forwarded-proto", "https".parse().unwrap());
        assert!(session_cookie(&h, "t", 10).ends_with("; Secure"));
    }

    #[test]
    fn cluster_login_failure_sync_blocks_idempotently_and_rolls_over() {
        let epoch = current_login_epoch();
        let a = AuthState::new(None, false, None);
        let b = AuthState::new(None, false, None);

        for _ in 0..6 {
            a.record_login_failure_at("1.2.3.4", epoch);
        }
        for _ in 0..4 {
            b.record_login_failure_at("1.2.3.4", epoch);
        }
        assert!(!a.login_blocked_at("1.2.3.4", epoch));
        assert!(!b.login_blocked_at("1.2.3.4", epoch));

        let (exp_epoch, exp_counts) = b.export_login_failures_at(epoch);
        assert_eq!(exp_epoch, epoch);

        // Applying twice must be idempotent (6 + 4 = 10, not 6 + 4 + 4).
        a.apply_peer_login_failures_at("node-b", exp_epoch, &exp_counts, epoch);
        assert!(a.login_blocked_at("1.2.3.4", epoch));
        a.apply_peer_login_failures_at("node-b", exp_epoch, &exp_counts, epoch);

        // Reducing node-b's count replaces its previous snapshot and unblocks node-a.
        a.apply_peer_login_failures_at("node-b", epoch, &[("1.2.3.4".into(), 3)], epoch);
        assert!(!a.login_blocked_at("1.2.3.4", epoch));

        // Applying a stale epoch is ignored.
        a.apply_peer_login_failures_at("node-b", epoch - 1, &[("1.2.3.4".into(), 99)], epoch);
        assert!(!a.login_blocked_at("1.2.3.4", epoch));

        // Prune removes peer contribution cleanly.
        a.apply_peer_login_failures_at("node-b", epoch, &[("1.2.3.4".into(), 5)], epoch);
        assert!(a.login_blocked_at("1.2.3.4", epoch));
        a.prune_peer_login_failures("node-b");
        assert!(!a.login_blocked_at("1.2.3.4", epoch));

        // Epoch rollover clears old counts.
        a.apply_peer_login_failures_at("node-b", epoch, &[("1.2.3.4".into(), 5)], epoch);
        assert!(!a.login_blocked_at("1.2.3.4", epoch + 1));
        assert!(a.export_login_failures_at(epoch + 1).1.is_empty());

        // Clear removes local failures only.
        a.record_login_failure_at("5.6.7.8", epoch + 1);
        a.clear_login_failures_at("5.6.7.8", epoch + 1);
        assert!(a.export_login_failures_at(epoch + 1).1.is_empty());
    }
}
