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

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use axum::extract::{ConnectInfo, Path, Request, State};
use axum::http::header::{COOKIE, SET_COOKIE};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use raahi_cluster::{CLUSTER_SECRET_HEADER, ClusterRole, derive_session_key, derive_sso_key};
use raahi_core::{ClusterAuthSnapshot, Id, Role, SsoConfig, User, UserSpec};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{Semaphore, watch};

use crate::error::{ApiError, ApiResult};
use crate::{AppState, digest_eq, sha256_hex};

pub const SESSION_COOKIE: &str = "raahi_session";
const CLUSTER_SESSION_PREFIX: &str = "cs1.";
pub(crate) const SESSION_TTL_SECS: i64 = 7 * 24 * 3600;
const MIN_PASSWORD_LEN: usize = 8;
/// Failed password logins allowed per client IP within [`LOGIN_WINDOW_SECS`].
const LOGIN_MAX_FAILURES: u32 = 10;
const LOGIN_WINDOW_SECS: u64 = 15 * 60;
/// Cap on distinct client IPs tracked per login-failure epoch to prevent memory DoS.
const MAX_LOGIN_FAILURE_IPS: usize = 4096;
/// Cap on retained session revocation entries.
const MAX_REVOKED_SESSIONS: usize = 4096;
/// Cap on in-flight Worker-local minted session cache entries awaiting next snapshot.
const MAX_LOCAL_MINTED_SESSIONS: usize = 4096;
/// Maximum reconciliation lifetime (seconds) for a newly minted Worker-local session
/// awaiting Primary snapshot propagation (never retained for 7 days, R3-1).
const LOCAL_MINTED_SESSION_TTL_SECS: u64 = 15;
/// Maximum retained superseded Primary incarnations tracked for stale RPC rejection.
const MAX_SUPERSEDED_INCARNATIONS: usize = 64;
/// Maximum concurrent bcrypt password verifications per node (bounds CPU / blocking pool).
const MAX_CONCURRENT_BCRYPT: usize = 8;
/// Maximum total admitted + queued password login verifications per node (R3-9).
const MAX_QUEUED_LOGINS: usize = 32;
/// Default Worker administrative authorization freshness limit in seconds (5 minutes, R3-10).
pub const DEFAULT_WORKER_AUTH_MAX_STALENESS_SECS: u64 = 300;
/// bcrypt hash of an unguessable string; verified against when the email is
/// unknown so a login attempt costs the same either way.
const DUMMY_HASH: &str = "$2b$12$C6UzMDM.H6dfI/f/IKxGhuRl0Zdk1o0yZ9Yq0N3v5pC1eWq3PQjJa";

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn current_login_epoch() -> u64 {
    now_unix_secs() / LOGIN_WINDOW_SECS
}

fn derive_sso_cookie_key(cluster_id: &str, cluster_secret: Option<&str>) -> [u8; 32] {
    if let Some(secret) = cluster_secret.filter(|s| !s.is_empty()) {
        derive_sso_key(cluster_id, secret)
    } else {
        use rand::RngCore;
        let mut key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        key
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ClusterSessionClaims {
    pub cluster_id: String,
    pub sid: String,
    pub user_id: Id,
    pub email: String,
    pub name: String,
    pub role: Role,
    pub exp_unix: u64,
}

#[derive(Clone)]
struct LocalMintedSession {
    user_id: Id,
    exp_unix: u64,
    /// Short explicit reconciliation deadline (R3-1): pending entries never outlive this.
    deadline_unix: u64,
    user: User,
    /// Primary incarnation + snapshot `cert_version` at which Primary persisted this
    /// session; once the Worker applies a snapshot from a NEW incarnation OR from the
    /// SAME incarnation with `cert_version >= min_cert_version`, `replicated_sessions`
    /// becomes strictly authoritative.
    incarnation: String,
    min_cert_version: u64,
}

#[derive(Default)]
struct LocalMintedState {
    applied_incarnation: String,
    applied_cert_version: u64,
    /// Incarnations already superseded by a newer Primary incarnation (R3-1).
    superseded_incarnations: HashSet<String>,
    sessions: HashMap<String, LocalMintedSession>,
}

/// Immutable atomic snapshot of Worker replicated auth state (prevents torn reads
/// across token/user/SSO/session transitions, Section 5).
#[derive(Clone, Default)]
struct WorkerAuthView {
    fail_closed: bool,
    admin_token_hash: Option<String>,
    has_users: bool,
    sso: Option<SsoConfig>,
    users: Vec<User>,
    sessions: HashMap<String, (Id, u64)>,
}

/// Per-IP `(reset_gen, count)` map for one login-failure epoch.
type LoginCountMap = HashMap<String, (u32, u32)>;

#[derive(Default)]
struct LoginFailuresState {
    local_epoch: u64,
    /// Local per-IP `(reset_gen, count)` in `local_epoch` (R3-17).
    local: LoginCountMap,
    /// In-flight uncompleted login verifications per IP (R3-9).
    in_flight: HashMap<String, u32>,
    /// Replicated peer login failure snapshots: peer_id -> (epoch, ip -> (reset_gen, count)).
    peers: HashMap<String, (u64, LoginCountMap)>,
}

impl LoginFailuresState {
    fn advance_to(&mut self, now_epoch: u64) {
        if self.local_epoch < now_epoch {
            self.local.clear();
            self.local_epoch = now_epoch;
        }
        let min_epoch = now_epoch.saturating_sub(1);
        let max_epoch = now_epoch.saturating_add(1);
        self.peers
            .retain(|_, (epoch, _)| *epoch >= min_epoch && *epoch <= max_epoch);
    }

    fn recorded_failures(&self, ip: &str) -> u32 {
        let mut total = self.local.get(ip).map_or(0, |(_, c)| *c);
        for (_, counts) in self.peers.values() {
            total = total.saturating_add(counts.get(ip).map_or(0, |(_, c)| *c));
        }
        total
    }
}

/// RAII reservation decrementing `in_flight[ip]` on completion or cancellation (R3-9).
pub(crate) struct LoginAttemptGuard {
    auth: Arc<AuthState>,
    ip: String,
}

impl Drop for LoginAttemptGuard {
    fn drop(&mut self) {
        if let Ok(mut state) = self.auth.login_failures.lock()
            && let Some(n) = state.in_flight.get_mut(&self.ip)
        {
            *n = n.saturating_sub(1);
            if *n == 0 {
                state.in_flight.remove(&self.ip);
            }
        }
    }
}

/// Immutable Primary/Standalone authorization view swapped atomically under
/// `primary_reconcile_lock` ONLY when `auth_version >= current.auth_version` (R6-1).
#[derive(Clone, Default)]
struct PrimaryAuthView {
    auth_version: u64,
    admin_token_hash: Option<String>,
    has_users: bool,
    sso: Option<SsoConfig>,
}

/// Live auth configuration shared by the guard middleware and the handlers that
/// change it. Nothing here touches the DB on the request path except session lookup.
pub struct AuthState {
    /// Logical cluster ID scoping derived session/SSO keys and claims (R2-11).
    pub cluster_id: String,
    /// `true` when running on a Worker node (uses atomic `worker_view` + freshness).
    worker_mode: bool,
    /// Sole versioned authorization view on Primary/Standalone nodes (never written
    /// directly by handlers; updated exclusively via `reconcile_primary_auth_fields`, R6-1).
    primary_view: ArcSwap<PrimaryAuthView>,
    primary_reconcile_lock: Mutex<()>,
    /// Atomic replicated auth view on Workers (single ArcSwap swap on update).
    worker_view: ArcSwap<WorkerAuthView>,
    /// Unix timestamp of the last authoritative confirmation from Primary (or cached
    /// snapshot's authenticated `saved_at_unix`, for status display).
    auth_confirmed_unix: AtomicU64,
    /// Monotonic confirmation timestamp used to evaluate live Worker auth freshness
    /// (immune to backward wall-clock adjustments, R4-14).
    auth_confirmed_instant: Mutex<Option<Instant>>,
    /// Maximum tolerated staleness (seconds) for Worker admin authorization (0 = disabled).
    worker_auth_max_staleness_secs: u64,
    /// Short-lived cache on Workers for sessions just minted by Primary via internal RPC
    /// before the snapshot carrying `(incarnation, min_cert_version)` arrives.
    local_minted_sessions: Mutex<LocalMintedState>,
    /// Epoch-aligned failed password logins (local + peer-replicated + in-flight).
    login_failures: Mutex<LoginFailuresState>,
    /// 256-bit AEAD key used to seal stateless OIDC login-flow cookies.
    sso_cookie_key: [u8; 32],
    /// Optional 256-bit AEAD key for cluster session cookies (`cs1.*`).
    cluster_session_key: Option<[u8; 32]>,
    /// Revoked cluster session IDs (`sid -> exp_unix`), replicated via gossip for fast convergence.
    revoked_sessions: Mutex<HashMap<String, u64>>,
    /// Trusted proxy peer IPs allowed to supply `X-Forwarded-For` for login throttling (R2-10, R3-11).
    trusted_proxies: Arc<Vec<IpAddr>>,
    /// Bounds concurrent bcrypt verifications (owned permits moved into blocking closures, R3-9).
    bcrypt_sem: Arc<Semaphore>,
    /// Bounds total admitted + queued login verification/forwarding requests (R3-9, R4-11).
    login_queue_sem: Arc<Semaphore>,
    /// Watch channel bumped on auth policy/user/token/session revocations so long-lived
    /// administrative SSE streams re-validate and terminate immediately (R4-5).
    auth_changed_tx: watch::Sender<u64>,
    /// Cached OIDC discovery document keyed by `sso_policy_digest` (R4-2).
    pub(crate) discovery: Mutex<Option<(String, crate::sso::Discovery)>>,
    pub(crate) http: reqwest::Client,
}

impl AuthState {
    pub fn new(admin_hash: Option<String>, has_users: bool, sso: Option<SsoConfig>) -> Self {
        Self::with_cluster_secret(admin_hash, has_users, sso, "standalone", None)
    }

    pub fn with_cluster_secret(
        admin_hash: Option<String>,
        has_users: bool,
        sso: Option<SsoConfig>,
        cluster_id: &str,
        cluster_secret: Option<&str>,
    ) -> Self {
        let cluster_session_key = cluster_secret
            .filter(|s| !s.is_empty())
            .map(|s| derive_session_key(cluster_id, s));
        let (auth_changed_tx, _) = watch::channel(0u64);
        AuthState {
            cluster_id: cluster_id.to_string(),
            worker_mode: false,
            primary_view: ArcSwap::from_pointee(PrimaryAuthView {
                auth_version: 0,
                admin_token_hash: admin_hash,
                has_users,
                sso,
            }),
            primary_reconcile_lock: Mutex::new(()),
            worker_view: ArcSwap::from_pointee(WorkerAuthView::default()),
            auth_confirmed_unix: AtomicU64::new(0),
            auth_confirmed_instant: Mutex::new(None),
            worker_auth_max_staleness_secs: DEFAULT_WORKER_AUTH_MAX_STALENESS_SECS,
            local_minted_sessions: Mutex::new(LocalMintedState::default()),
            login_failures: Mutex::new(LoginFailuresState {
                local_epoch: current_login_epoch(),
                ..Default::default()
            }),
            sso_cookie_key: derive_sso_cookie_key(cluster_id, cluster_secret),
            cluster_session_key,
            revoked_sessions: Mutex::new(HashMap::new()),
            trusted_proxies: Arc::new(Vec::new()),
            bcrypt_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_BCRYPT)),
            login_queue_sem: Arc::new(Semaphore::new(MAX_QUEUED_LOGINS)),
            auth_changed_tx,
            discovery: Mutex::new(None),
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("reqwest client"),
        }
    }

    /// Construct a Worker `AuthState` that fails closed until Primary's authoritative
    /// `ClusterAuthSnapshot` is applied via [`Self::apply_cluster_auth`].
    pub fn new_worker(cluster_id: &str, cluster_secret: Option<&str>) -> Self {
        let mut st = Self::with_cluster_secret(None, false, None, cluster_id, cluster_secret);
        st.worker_mode = true;
        st.worker_view.store(Arc::new(WorkerAuthView {
            fail_closed: true,
            ..Default::default()
        }));
        st
    }

    /// Configure trusted reverse-proxy IPs permitted to supply `X-Forwarded-For`.
    pub fn with_trusted_proxies(mut self, proxies: Vec<IpAddr>) -> Self {
        self.trusted_proxies = Arc::new(proxies);
        self
    }

    /// Override the maximum age (seconds) of Worker authorization state before
    /// admin requests fail closed with `503` (0 disables staleness expiry, R3-10).
    pub fn with_worker_auth_max_staleness(mut self, max_staleness_secs: u64) -> Self {
        self.worker_auth_max_staleness_secs = max_staleness_secs;
        self
    }

    pub fn is_trusted_proxy(&self, ip: IpAddr) -> bool {
        self.trusted_proxies.contains(&ip)
    }

    /// Subscribe to local auth state/revocation changes (used by admin SSE streams, R4-5).
    pub fn subscribe_auth_changes(&self) -> watch::Receiver<u64> {
        self.auth_changed_tx.subscribe()
    }

    pub fn bump_auth_generation(&self) {
        self.auth_changed_tx
            .send_modify(|v| *v = v.saturating_add(1));
    }

    /// Record live authoritative freshness confirmation from Primary (`200 OK` or `304`).
    /// Uses monotonic `Instant::now()` so backward wall-clock corrections never extend
    /// authorization freshness (R3-10, R4-14).
    pub fn confirm_auth_freshness(&self, confirmed_at_unix: u64) {
        self.auth_confirmed_unix
            .store(confirmed_at_unix, Ordering::Release);
        *self.auth_confirmed_instant.lock().unwrap() = Some(Instant::now());
    }

    /// Translate a persisted cache's authenticated `saved_at_unix` timestamp into a
    /// monotonic confirmation instant (rejecting future-skewed timestamps > 60s, R4-14).
    pub fn confirm_cached_auth_freshness(&self, saved_at_unix: u64) {
        let now = now_unix_secs();
        self.auth_confirmed_unix
            .store(saved_at_unix, Ordering::Release);
        let mut slot = self.auth_confirmed_instant.lock().unwrap();
        if saved_at_unix == 0 || saved_at_unix > now.saturating_add(60) {
            *slot = None;
            return;
        }
        let age_secs = now.saturating_sub(saved_at_unix);
        *slot = Instant::now().checked_sub(Duration::from_secs(age_secs));
    }

    /// Whether this node's authorization state is initialized and fresh enough to
    /// validate sessions. Returns `false` on a Worker that either has not yet received
    /// an initial authoritative snapshot (`fail_closed == true`, even when age-based
    /// staleness expiry is disabled) or whose authorization state has gone stale (R7-4, R8-3).
    pub fn worker_auth_available(&self) -> bool {
        if !self.worker_mode {
            return true;
        }
        !self.worker_view.load().fail_closed && !self.is_auth_stale()
    }

    pub fn auth_confirmed_unix(&self) -> u64 {
        self.auth_confirmed_unix.load(Ordering::Acquire)
    }

    /// Whether a Worker's administrative authorization state has exceeded its monotonic
    /// freshness deadline (R3-10, R4-14). Standalone/Primary nodes are always authoritative.
    pub fn is_auth_stale(&self) -> bool {
        if !self.worker_mode || self.worker_auth_max_staleness_secs == 0 {
            return false;
        }
        let view = self.worker_view.load();
        if view.fail_closed {
            return false;
        }
        match *self.auth_confirmed_instant.lock().unwrap() {
            Some(inst) => inst.elapsed().as_secs() > self.worker_auth_max_staleness_secs,
            None => true,
        }
    }

    /// Apply authoritative Primary auth state onto a Worker atomically (R3-1, R3-10, R4-14).
    /// When `from_cache` is `true`, `confirmed_at_unix` is the cache's persisted `saved_at_unix`
    /// translated into a monotonic elapsed age; when `false`, live `Instant::now()` is recorded.
    pub fn apply_cluster_auth_with_source(
        &self,
        auth: &ClusterAuthSnapshot,
        snapshot_incarnation: &str,
        snapshot_cert_version: u64,
        confirmed_at_unix: u64,
        from_cache: bool,
    ) {
        let now = now_unix_secs();
        let sess_map: HashMap<String, (Id, u64)> = auth
            .active_sessions
            .iter()
            .filter(|s| s.expires_at_unix > now)
            .map(|s| (s.sid_hash.clone(), (s.user_id, s.expires_at_unix)))
            .collect();
        let prev_sso_digest = self
            .worker_view
            .load()
            .sso
            .as_ref()
            .map(crate::sso::sso_policy_digest);
        let new_sso_digest = auth.sso.as_ref().map(crate::sso::sso_policy_digest);
        let sso_changed = prev_sso_digest != new_sso_digest;
        let new_view = WorkerAuthView {
            fail_closed: false,
            admin_token_hash: auth.admin_token_hash.clone(),
            has_users: auth.has_users,
            sso: auth.sso.clone(),
            users: auth.users.clone(),
            sessions: sess_map,
        };
        // Atomically swap the complete Worker auth view.
        self.worker_view.store(Arc::new(new_view));
        if sso_changed {
            *self.discovery.lock().unwrap() = None;
        }
        if from_cache {
            self.confirm_cached_auth_freshness(confirmed_at_unix);
        } else if confirmed_at_unix > 0 {
            self.confirm_auth_freshness(confirmed_at_unix);
        }
        self.advance_auth_watermark(snapshot_incarnation, snapshot_cert_version);
        self.bump_auth_generation();
    }

    /// Apply live authoritative Primary auth state onto a Worker atomically.
    pub fn apply_cluster_auth(
        &self,
        auth: &ClusterAuthSnapshot,
        snapshot_incarnation: &str,
        snapshot_cert_version: u64,
        confirmed_at_unix: u64,
    ) {
        self.apply_cluster_auth_with_source(
            auth,
            snapshot_incarnation,
            snapshot_cert_version,
            confirmed_at_unix,
            false,
        );
    }

    /// Advance the applied `(incarnation, cert_version)` watermark on a Worker and
    /// immediately invalidate pending sessions from superseded incarnations or
    /// covered revisions (R3-1).
    pub fn advance_auth_watermark(&self, snapshot_incarnation: &str, snapshot_cert_version: u64) {
        let now = now_unix_secs();
        let mut local = self.local_minted_sessions.lock().unwrap();
        let incarnation_changed = !snapshot_incarnation.is_empty()
            && !local.applied_incarnation.is_empty()
            && local.applied_incarnation != snapshot_incarnation;
        if incarnation_changed {
            let old = std::mem::take(&mut local.applied_incarnation);
            if local.superseded_incarnations.len() >= MAX_SUPERSEDED_INCARNATIONS {
                local.superseded_incarnations.clear();
            }
            local.superseded_incarnations.insert(old);
            // Any pending session from an older incarnation is now superseded by the new
            // authoritative Primary snapshot (R3-1).
            local
                .sessions
                .retain(|_, entry| entry.incarnation == snapshot_incarnation);
        }
        if !snapshot_incarnation.is_empty() {
            local.applied_incarnation = snapshot_incarnation.to_string();
        }
        local.applied_cert_version = snapshot_cert_version;
        let applied_inc = local.applied_incarnation.clone();
        local.sessions.retain(|_, entry| {
            entry.exp_unix > now
                && entry.deadline_unix > now
                && (entry.incarnation != applied_inc
                    || entry.min_cert_version > snapshot_cert_version)
        });
    }

    /// Cache a session just minted by Primary via internal RPC on a Worker for a short
    /// bounded reconciliation window (15s) until the snapshot carrying
    /// `(incarnation, min_cert_version)` arrives. Refuses obsolete incarnations (R3-1).
    pub(crate) fn register_local_cluster_session(
        &self,
        sid_hash: String,
        user_id: Id,
        exp_unix: u64,
        user: User,
        incarnation: String,
        min_cert_version: u64,
    ) {
        let now = now_unix_secs();
        if exp_unix <= now || incarnation.is_empty() {
            return;
        }
        let mut local = self.local_minted_sessions.lock().unwrap();
        // Reject delayed RPC responses from an already-superseded incarnation or revision (R3-1).
        if local.superseded_incarnations.contains(&incarnation) {
            return;
        }
        if incarnation == local.applied_incarnation
            && min_cert_version <= local.applied_cert_version
        {
            return;
        }
        local
            .sessions
            .retain(|_, entry| entry.exp_unix > now && entry.deadline_unix > now);
        if local.sessions.len() >= MAX_LOCAL_MINTED_SESSIONS
            && let Some(oldest) = local
                .sessions
                .iter()
                .min_by_key(|(_, e)| e.deadline_unix)
                .map(|(k, _)| k.clone())
        {
            local.sessions.remove(&oldest);
        }
        let deadline_unix = exp_unix.min(now.saturating_add(LOCAL_MINTED_SESSION_TTL_SECS));
        local.sessions.insert(
            sid_hash,
            LocalMintedSession {
                user_id,
                exp_unix,
                deadline_unix,
                user,
                incarnation,
                min_cert_version,
            },
        );
    }

    pub(crate) fn remove_local_cluster_session(&self, sid_hash: &str) {
        self.local_minted_sessions
            .lock()
            .unwrap()
            .sessions
            .remove(sid_hash);
    }

    pub(crate) fn verify_worker_session(
        &self,
        sid_hash: &str,
        claims: &ClusterSessionClaims,
    ) -> Option<User> {
        let now = now_unix_secs();
        let norm_claim_email = raahi_store::normalize_email(&claims.email);
        let view = self.worker_view.load();
        if view.fail_closed {
            return None;
        }
        if let Some(&(uid, exp)) = view.sessions.get(sid_hash)
            && uid == claims.user_id
            && exp > now
            && let Some(user) = view.users.iter().find(|u| u.id == uid)
            && raahi_store::normalize_email(&user.email) == norm_claim_email
        {
            return Some(user.clone());
        }
        let local = self.local_minted_sessions.lock().unwrap();
        if let Some(entry) = local.sessions.get(sid_hash)
            && entry.exp_unix > now
            && entry.deadline_unix > now
            && !local.superseded_incarnations.contains(&entry.incarnation)
            && (entry.incarnation != local.applied_incarnation
                || entry.min_cert_version > local.applied_cert_version)
            && entry.user_id == claims.user_id
            && raahi_store::normalize_email(&entry.user.email) == norm_claim_email
        {
            // Never allow an older replicated user record to elevate a newly minted
            // pending session's role: always take the more restrictive role and reject
            // if email identity disagrees (R4-4).
            let mut resolved = entry.user.clone();
            if entry.incarnation == local.applied_incarnation
                && let Some(live) = view.users.iter().find(|u| u.id == entry.user_id)
            {
                if raahi_store::normalize_email(&live.email) != norm_claim_email {
                    return None;
                }
                resolved.role = resolved.role.min(live.role);
            }
            return Some(resolved);
        }
        None
    }

    pub fn find_replicated_user_by_email(&self, email: &str) -> Option<User> {
        let norm = raahi_store::normalize_email(email);
        self.worker_view
            .load()
            .users
            .iter()
            .find(|u| raahi_store::normalize_email(&u.email) == norm)
            .cloned()
    }

    pub fn find_replicated_user_by_id(&self, id: Id) -> Option<User> {
        self.worker_view
            .load()
            .users
            .iter()
            .find(|u| u.id == id)
            .cloned()
    }

    pub(crate) fn sso_cookie_key(&self) -> &[u8; 32] {
        &self.sso_cookie_key
    }

    pub fn enabled(&self) -> bool {
        if self.worker_mode {
            let view = self.worker_view.load();
            return view.fail_closed || view.admin_token_hash.is_some() || view.has_users;
        }
        let view = self.primary_view.load();
        view.admin_token_hash.is_some() || view.has_users
    }

    pub fn has_users(&self) -> bool {
        if self.worker_mode {
            self.worker_view.load().has_users
        } else {
            self.primary_view.load().has_users
        }
    }

    pub fn admin_token_hash(&self) -> Option<String> {
        if self.worker_mode {
            self.worker_view.load().admin_token_hash.clone()
        } else {
            self.primary_view.load().admin_token_hash.clone()
        }
    }

    pub fn current_sso(&self) -> Option<SsoConfig> {
        if self.worker_mode {
            self.worker_view.load().sso.clone()
        } else {
            self.primary_view.load().sso.clone()
        }
    }

    #[cfg(test)]
    pub(crate) fn set_sso_for_test(&self, cfg: Option<SsoConfig>) {
        let cur = self.primary_view.load();
        self.reconcile_primary_auth_fields(
            cur.auth_version.saturating_add(1),
            cur.admin_token_hash.clone(),
            cur.has_users,
            cfg,
        );
    }

    /// Highest SQLite `settings.auth_version` reflected in Primary's in-memory auth state.
    pub fn primary_auth_version(&self) -> u64 {
        self.primary_view.load().auth_version
    }

    /// Exclusive version-aware writer of Primary/Standalone in-memory authorization state
    /// (`admin_token_hash`, `has_users`, `sso`). Atomically replaces `PrimaryAuthView`
    /// under `primary_reconcile_lock` ONLY when `auth_version >= current.auth_version`,
    /// preventing late/out-of-order handlers from overwriting newer reconciled state (R5-2, R6-1).
    pub fn reconcile_primary_auth_fields(
        &self,
        auth_version: u64,
        admin_hash: Option<String>,
        has_users: bool,
        sso: Option<SsoConfig>,
    ) {
        if self.worker_mode {
            return;
        }
        let _guard = self.primary_reconcile_lock.lock().unwrap();
        let current = self.primary_view.load();
        if auth_version < current.auth_version {
            return;
        }
        let prev_sso_digest = current.sso.as_ref().map(crate::sso::sso_policy_digest);
        let new_sso_digest = sso.as_ref().map(crate::sso::sso_policy_digest);
        let sso_changed = prev_sso_digest != new_sso_digest;
        let changed =
            current.admin_token_hash != admin_hash || current.has_users != has_users || sso_changed;
        if sso_changed {
            *self.discovery.lock().unwrap() = None;
        }
        self.primary_view.store(Arc::new(PrimaryAuthView {
            auth_version,
            admin_token_hash: admin_hash,
            has_users,
            sso,
        }));
        drop(_guard);
        if changed {
            self.bump_auth_generation();
        }
    }

    /// Reconcile Primary's in-memory auth state from a freshly built [`ClusterAuthSnapshot`].
    pub fn reconcile_primary_auth_snapshot(&self, snap: &ClusterAuthSnapshot, auth_version: u64) {
        self.reconcile_primary_auth_fields(
            auth_version,
            snap.admin_token_hash.clone(),
            snap.has_users,
            snap.sso.clone(),
        );
    }

    #[cfg(test)]
    pub(crate) fn seal_cluster_session(&self, user: &User) -> Option<(String, String, u64)> {
        let sid = random_hex(16);
        let exp_unix = now_unix_secs().saturating_add(SESSION_TTL_SECS as u64);
        let (cookie, sid_hash) = self.seal_cluster_session_with_sid(user, sid, exp_unix)?;
        Some((cookie, sid_hash, exp_unix))
    }

    pub(crate) fn seal_cluster_session_with_sid(
        &self,
        user: &User,
        sid: String,
        exp_unix: u64,
    ) -> Option<(String, String)> {
        let key = self.cluster_session_key?;
        let sid_hash = sha256_hex(&sid);
        let claims = ClusterSessionClaims {
            cluster_id: self.cluster_id.clone(),
            sid,
            user_id: user.id,
            email: user.email.clone(),
            name: user.name.clone(),
            role: user.role,
            exp_unix,
        };
        let plaintext = serde_json::to_vec(&claims).ok()?;
        let mut nonce_bytes = [0u8; 12];
        use rand::RngCore;
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_slice())
            .ok()?;
        let mut raw = Vec::with_capacity(12 + ciphertext.len());
        raw.extend_from_slice(&nonce_bytes);
        raw.extend_from_slice(&ciphertext);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw);
        Some((format!("{CLUSTER_SESSION_PREFIX}{encoded}"), sid_hash))
    }

    pub(crate) fn has_cluster_session_key(&self) -> bool {
        self.cluster_session_key.is_some()
    }

    pub(crate) fn open_cluster_session(&self, cookie: &str) -> Option<ClusterSessionClaims> {
        let key = self.cluster_session_key?;
        let encoded = cookie.strip_prefix(CLUSTER_SESSION_PREFIX)?;
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded)
            .ok()?;
        if raw.len() <= 12 {
            return None;
        }
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&key));
        let plaintext = cipher
            .decrypt(Nonce::from_slice(&raw[..12]), &raw[12..])
            .ok()?;
        let claims: ClusterSessionClaims = serde_json::from_slice(&plaintext).ok()?;
        if claims.cluster_id != self.cluster_id {
            return None;
        }
        if claims.exp_unix <= now_unix_secs() {
            return None;
        }
        if self.is_session_revoked(&claims.sid) {
            return None;
        }
        Some(claims)
    }

    pub fn revoke_session(&self, sid: &str, exp_unix: u64) {
        let now = now_unix_secs();
        if exp_unix <= now {
            return;
        }
        let mut map = self.revoked_sessions.lock().unwrap();
        map.retain(|_, exp| *exp > now);
        if map.len() >= MAX_REVOKED_SESSIONS
            && let Some(oldest) = map
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| k.clone())
        {
            map.remove(&oldest);
        }
        map.insert(sid.to_string(), exp_unix);
        drop(map);
        self.bump_auth_generation();
    }

    pub fn is_session_revoked(&self, sid: &str) -> bool {
        let now = now_unix_secs();
        let mut map = self.revoked_sessions.lock().unwrap();
        map.retain(|_, exp| *exp > now);
        map.contains_key(sid)
    }

    pub fn export_session_revocations(&self) -> Vec<(String, u64)> {
        let now = now_unix_secs();
        let mut map = self.revoked_sessions.lock().unwrap();
        map.retain(|_, exp| *exp > now);
        map.iter().map(|(k, &v)| (k.clone(), v)).collect()
    }

    pub fn apply_peer_session_revocations(
        &self,
        _peer_id: &str,
        revocations: &[(String, u64)],
    ) -> bool {
        let now = now_unix_secs();
        let mut map = self.revoked_sessions.lock().unwrap();
        map.retain(|_, exp| *exp > now);
        let mut changed = false;
        for (sid, exp) in revocations {
            if *exp > now {
                if map.len() >= MAX_REVOKED_SESSIONS
                    && !map.contains_key(sid)
                    && let Some(oldest) =
                        map.iter().min_by_key(|(_, e)| **e).map(|(k, _)| k.clone())
                {
                    map.remove(&oldest);
                }
                if map.get(sid).copied() != Some(*exp) {
                    changed = true;
                }
                map.insert(sid.clone(), *exp);
            }
        }
        if changed {
            drop(map);
            self.bump_auth_generation();
        }
        true
    }

    /// Whether `ip` has exceeded the failed-login budget across local and peer nodes.
    pub(crate) fn login_blocked(&self, ip: &str) -> bool {
        self.login_blocked_at(ip, current_login_epoch())
    }

    fn login_blocked_at(&self, ip: &str, now_epoch: u64) -> bool {
        let mut state = self.login_failures.lock().unwrap();
        state.advance_to(now_epoch);
        let in_flight = state.in_flight.get(ip).copied().unwrap_or(0);
        state.recorded_failures(ip).saturating_add(in_flight) >= LOGIN_MAX_FAILURES
    }

    /// Atomically reserve an in-flight login attempt for `ip` if `(recorded + in_flight) < LOGIN_MAX_FAILURES` (R3-9).
    pub(crate) fn try_reserve_login_attempt(
        self: &Arc<Self>,
        ip: &str,
    ) -> Option<LoginAttemptGuard> {
        let now_epoch = current_login_epoch();
        let mut state = self.login_failures.lock().unwrap();
        state.advance_to(now_epoch);
        let in_flight = state.in_flight.get(ip).copied().unwrap_or(0);
        if state.recorded_failures(ip).saturating_add(in_flight) >= LOGIN_MAX_FAILURES {
            return None;
        }
        *state.in_flight.entry(ip.to_string()).or_insert(0) += 1;
        Some(LoginAttemptGuard {
            auth: self.clone(),
            ip: ip.to_string(),
        })
    }

    /// Check recorded failures only (used after acquiring a bcrypt permit while holding a reservation).
    fn recorded_login_blocked(&self, ip: &str) -> bool {
        let now_epoch = current_login_epoch();
        let mut state = self.login_failures.lock().unwrap();
        state.advance_to(now_epoch);
        state.recorded_failures(ip) >= LOGIN_MAX_FAILURES
    }

    pub(crate) fn record_login_failure(&self, ip: &str) {
        self.record_login_failure_at(ip, current_login_epoch());
    }

    fn record_login_failure_at(&self, ip: &str, now_epoch: u64) {
        let mut state = self.login_failures.lock().unwrap();
        state.advance_to(now_epoch);
        if !state.local.contains_key(ip)
            && state.local.len() >= MAX_LOGIN_FAILURE_IPS
            && let Some(coldest) = state
                .local
                .iter()
                .min_by_key(|(_, (_, c))| *c)
                .map(|(k, _)| k.clone())
        {
            state.local.remove(&coldest);
        }
        let (_, count) = state.local.entry(ip.to_string()).or_insert((0, 0));
        *count = count.saturating_add(1);
    }

    pub(crate) fn clear_login_failures(&self, ip: &str) {
        self.clear_login_failures_at(ip, current_login_epoch());
    }

    fn clear_login_failures_at(&self, ip: &str, now_epoch: u64) {
        let mut state = self.login_failures.lock().unwrap();
        state.advance_to(now_epoch);
        if let Some((rgen, count)) = state.local.get_mut(ip) {
            // Bump per-IP reset generation and set count=0 so peers clear THIS IP
            // even while other IPs still have failures in this epoch (R3-17).
            *rgen = rgen.saturating_add(1);
            *count = 0;
        }
    }

    /// Export current epoch and local per-IP login failure counts (with reset generations)
    /// for cluster gossip (R3-17).
    pub fn export_login_failures(&self) -> (u64, Vec<(String, u32)>) {
        self.export_login_failures_at(current_login_epoch())
    }

    fn export_login_failures_at(&self, now_epoch: u64) -> (u64, Vec<(String, u32)>) {
        let mut state = self.login_failures.lock().unwrap();
        state.advance_to(now_epoch);
        // If no IP has active failures left in this epoch, return empty so `lf:<epoch>`
        // vanishes cleanly (zero wire cost and clears all entries on peers).
        if !state.local.values().any(|(_, c)| *c > 0) {
            return (state.local_epoch, Vec::new());
        }
        let counts = state
            .local
            .iter()
            .filter(|(_, (rgen, count))| *count > 0 || *rgen > 0)
            .map(|(ip, &(rgen, count))| {
                let key = if rgen == 0 {
                    ip.clone()
                } else {
                    format!("{ip}#{rgen}")
                };
                (key, count)
            })
            .collect();
        (state.local_epoch, counts)
    }

    /// Idempotently apply a peer's login failure snapshot for `epoch`.
    ///
    /// Uses per-IP `(reset_gen, count)` so truncated gossip payloads never erase counts
    /// (monotonic `max` within same `reset_gen`), while intentional per-IP clears
    /// (higher `reset_gen` with `count == 0`) propagate even when other IPs remain (R3-17).
    pub fn apply_peer_login_failures(
        &self,
        peer_id: &str,
        epoch: u64,
        counts: &[(String, u32)],
    ) -> bool {
        self.apply_peer_login_failures_at(peer_id, epoch, counts, current_login_epoch());
        true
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
        let min_epoch = now_epoch.saturating_sub(1);
        let max_epoch = now_epoch.saturating_add(1);
        if epoch < min_epoch || epoch > max_epoch {
            return;
        }
        if let Some((existing_epoch, _)) = state.peers.get(peer_id)
            && *existing_epoch > epoch
        {
            return;
        }
        if counts.is_empty() {
            // Clear peer counts for this epoch while retaining `epoch` as the watermark
            // so stale `epoch - 1` messages cannot be replayed after a clear.
            state
                .peers
                .insert(peer_id.to_string(), (epoch, HashMap::new()));
            return;
        }
        let parsed: Vec<(String, u32, u32)> = counts
            .iter()
            .filter_map(|(raw_key, count)| {
                let (ip, rgen) = parse_login_key_with_gen(raw_key)?;
                if *count == 0 && rgen == 0 {
                    return None;
                }
                Some((ip, rgen, *count))
            })
            .take(MAX_LOGIN_FAILURE_IPS)
            .collect();
        if parsed.is_empty() {
            state
                .peers
                .insert(peer_id.to_string(), (epoch, HashMap::new()));
            return;
        }
        match state.peers.get_mut(peer_id) {
            Some((existing_epoch, existing_map)) if *existing_epoch == epoch => {
                for (ip, rgen, count) in parsed {
                    if !existing_map.contains_key(&ip)
                        && existing_map.len() >= MAX_LOGIN_FAILURE_IPS
                    {
                        continue;
                    }
                    existing_map
                        .entry(ip)
                        .and_modify(|(cur_gen, cur_count)| {
                            if rgen > *cur_gen {
                                *cur_gen = rgen;
                                *cur_count = count;
                            } else if rgen == *cur_gen {
                                *cur_count = (*cur_count).max(count);
                            }
                        })
                        .or_insert((rgen, count));
                }
            }
            _ => {
                let mut map = HashMap::with_capacity(parsed.len());
                for (ip, rgen, count) in parsed {
                    map.insert(ip, (rgen, count));
                }
                state.peers.insert(peer_id.to_string(), (epoch, map));
            }
        }
    }

    /// Drop any replicated login failure counts from a departed peer.
    pub fn prune_peer_login_failures(&self, peer_id: &str) {
        self.login_failures.lock().unwrap().peers.remove(peer_id);
    }
}

fn is_valid_login_key(key: &str) -> bool {
    key == "direct" || key.parse::<IpAddr>().is_ok()
}

fn parse_login_key_with_gen(raw: &str) -> Option<(String, u32)> {
    if let Some((ip, gen_s)) = raw.rsplit_once('#') {
        if is_valid_login_key(ip)
            && let Ok(rgen) = gen_s.parse::<u32>()
        {
            return Some((ip.to_string(), rgen));
        }
        return None;
    }
    if is_valid_login_key(raw) {
        Some((raw.to_string(), 0))
    } else {
        None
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
    /// Verified active session token hash (for mandatory session checks on sensitive
    /// self-service mutations like `change_password`, R5-5).
    #[serde(skip)]
    pub(crate) session_hash: Option<String>,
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

/// Reconcile Primary/Standalone in-memory `AuthState` whenever SQLite's committed
/// `settings.auth_version` is ahead of memory (R5-2). Cheap PK lookup on admin requests.
pub(crate) async fn reconcile_primary_auth_if_stale(state: &AppState) -> ApiResult<()> {
    if state.cluster.role() == ClusterRole::Worker {
        return Ok(());
    }
    let db_ver = state.store.auth_version().await?;
    if db_ver > state.auth.primary_auth_version() {
        let snap = state.store.read_primary_auth_snapshot().await?;
        state.auth.reconcile_primary_auth_fields(
            snap.auth_version,
            snap.admin_token_hash,
            snap.has_users,
            snap.sso,
        );
    }
    Ok(())
}

/// Takes headers and query (not the request) so the future stays `Send`: the body
/// type is not `Sync`, and a `&Request` would be held across the session lookup.
pub(crate) async fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
    query: Option<&str>,
) -> Result<Principal, Box<Response>> {
    if state.cluster.role() == ClusterRole::Worker {
        if state.auth.is_auth_stale() {
            return Err(Box::new(
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(
                        json!({ "error": "worker authorization state is stale; primary unreachable" }),
                    ),
                )
                    .into_response(),
            ));
        }
    } else if let Err(err) = reconcile_primary_auth_if_stale(state).await {
        tracing::error!("primary auth reconciliation failed: {err:?}");
        return Err(Box::new(err.into_response()));
    }

    if !state.auth.enabled() {
        return Ok(Principal {
            role: Role::Admin,
            method: AuthMethod::Open,
            user: None,
            session_hash: None,
        });
    }

    if let Some(token) = presented_token(headers, query) {
        let expected = state.auth.admin_token_hash();
        return match expected.as_deref() {
            Some(h) if digest_eq(&sha256_hex(&token), h) => Ok(Principal {
                role: Role::Admin,
                method: AuthMethod::Token,
                user: None,
                session_hash: None,
            }),
            _ => Err(Box::new(unauthorized("invalid admin token"))),
        };
    }

    if let Some(cookie) = cookie_value(headers, SESSION_COOKIE) {
        if cookie.starts_with(CLUSTER_SESSION_PREFIX) {
            let Some(claims) = state.auth.open_cluster_session(&cookie) else {
                return Err(Box::new(unauthorized(
                    "session expired or invalid; sign in again",
                )));
            };
            let sid_hash = sha256_hex(&claims.sid);
            // Verify the session is still durably active AND bound to the same user & email
            // (fixes R2-1 cross-DB privilege escalation, R2-2 password reset, R2-3 durable logout).
            let live_user = if state.cluster.role() == ClusterRole::Worker {
                state.auth.verify_worker_session(&sid_hash, &claims)
            } else {
                match state.store.session_user(&sid_hash).await {
                    Ok(Some(user))
                        if user.id == claims.user_id
                            && raahi_store::normalize_email(&user.email)
                                == raahi_store::normalize_email(&claims.email) =>
                    {
                        Some(user)
                    }
                    Ok(_) => None,
                    Err(e) => {
                        tracing::error!("session user lookup failed: {e}");
                        return Err(Box::new(ApiError::Store(e).into_response()));
                    }
                }
            };
            let Some(user) = live_user else {
                return Err(Box::new(unauthorized(
                    "session expired or invalid; sign in again",
                )));
            };
            return Ok(Principal {
                role: user.role,
                method: AuthMethod::Session,
                user: Some(user),
                session_hash: Some(sid_hash),
            });
        }

        if state.cluster.role() == ClusterRole::Worker {
            return Err(Box::new(unauthorized(
                "session expired or invalid; sign in again",
            )));
        }

        let local_hash = sha256_hex(&cookie);
        return match state.store.session_user(&local_hash).await {
            Ok(Some(user)) => Ok(Principal {
                role: user.role,
                method: AuthMethod::Session,
                user: Some(user),
                session_hash: Some(local_hash),
            }),
            Ok(None) => Err(Box::new(unauthorized(
                "session expired or invalid; sign in again",
            ))),
            Err(e) => {
                tracing::error!("session lookup failed: {e}");
                Err(Box::new(ApiError::Store(e).into_response()))
            }
        };
    }

    Err(Box::new(unauthorized("authentication required")))
}

/// Authenticate, then authorize against [`required_role`]. Attaches the
/// [`Principal`] to request extensions for handlers that need it.
pub async fn guard(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let principal = match authenticate(&state, req.headers(), req.uri().query()).await {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let required = required_role(req.method(), req.uri().path(), req.uri().query());
    if principal.role < required {
        return forbidden(required);
    }
    req.extensions_mut().insert(principal);
    next.run(req).await
}

/// Derive the client IP for login throttling: only honor `X-Forwarded-For` when the
/// direct TCP peer is explicitly listed in `auth.trusted_proxies`. Walks the chain
/// right-to-left, stripping trusted proxy hops to pick the first untrusted client IP (R2-10, R3-11).
fn client_ip(auth: &AuthState, peer: Option<SocketAddr>, headers: &HeaderMap) -> String {
    match peer {
        Some(addr) => {
            if auth.is_trusted_proxy(addr.ip()) {
                let chain: Vec<IpAddr> = headers
                    .get_all("x-forwarded-for")
                    .iter()
                    .filter_map(|h| h.to_str().ok())
                    .flat_map(|v| v.split(','))
                    .map(str::trim)
                    .filter_map(|s| s.parse::<IpAddr>().ok())
                    .collect();
                if let Some(untrusted) = chain.iter().rev().find(|ip| !auth.is_trusted_proxy(**ip))
                {
                    return untrusted.to_string();
                }
                if let Some(first) = chain.first() {
                    return first.to_string();
                }
            }
            addr.ip().to_string()
        }
        None => "direct".to_string(),
    }
}

pub fn random_hex(bytes: usize) -> String {
    use rand::RngCore;
    let mut buf = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) async fn hash_password(password: String) -> ApiResult<String> {
    tokio::task::spawn_blocking(move || bcrypt::hash(password, bcrypt::DEFAULT_COST))
        .await
        .map_err(|e| ApiError::Internal(e.to_string()))?
        .map_err(|e| ApiError::Internal(e.to_string()))
}

/// Run bcrypt verification holding an owned semaphore permit inside the blocking
/// closure so cancelling the async future never releases concurrency early (R3-9).
pub(crate) async fn verify_password(auth: &AuthState, password: String, hash: String) -> bool {
    let Ok(permit) = auth.bcrypt_sem.clone().acquire_owned().await else {
        return false;
    };
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        bcrypt::verify(password, &hash).unwrap_or(false)
    })
    .await
    .unwrap_or(false)
}

pub(crate) fn validate_password(p: &str) -> ApiResult<()> {
    if p.chars().count() < MIN_PASSWORD_LEN {
        return Err(ApiError::BadRequest(format!(
            "password must be at least {MIN_PASSWORD_LEN} characters"
        )));
    }
    Ok(())
}

pub(crate) fn validate_email(e: &str) -> ApiResult<()> {
    let e = e.trim();
    if e.len() < 3 || !e.contains('@') || e.starts_with('@') || e.ends_with('@') {
        return Err(ApiError::BadRequest("invalid email address".into()));
    }
    Ok(())
}

/// Minted session material returned by Primary for internal Worker auth/SSO RPCs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MintedClusterSession {
    pub user: User,
    pub session_token: String,
    pub sid_hash: String,
    pub expires_at_unix: u64,
    #[serde(default)]
    pub primary_incarnation: String,
    pub cert_version: u64,
}

/// Distinguishes session issuance requested directly on Primary/Standalone from
/// sessions delegated by a Worker over internal RPC (R6-4, R7-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionAudience {
    /// Direct Primary/Standalone login or SSO callback: validated directly against
    /// Primary SQLite, so a persistent cluster snapshot publication failure MUST NOT
    /// lock administrators out from signing into Primary to repair the failure (R7-1).
    PrimaryLocal,
    /// Worker-delegated login or SSO RPC: Workers require replicated publication to
    /// validate the session, so publication failure deletes the session and returns 503 (R6-4).
    WorkerDelegated,
}

/// Conditionally mint a durable password-authenticated session ONLY if
/// `users.password_hash` still equals `expected_hash` inside a single SQLite
/// transaction (R3-2), sealing the cluster cookie AFTER the transaction with the
/// authoritative returned `live_user` (R6-6). For [`SessionAudience::WorkerDelegated`],
/// cleans up the session and returns `503` on publication failure (R6-4); for
/// [`SessionAudience::PrimaryLocal`], keeps the authoritative local session so admins
/// can still sign into Primary to repair an oversized/dirty snapshot (R7-1).
pub(crate) async fn mint_authoritative_session_if_password_matches(
    state: &AppState,
    user: &User,
    expected_hash: &str,
    audience: SessionAudience,
) -> ApiResult<Option<MintedClusterSession>> {
    if state.cluster.role() == ClusterRole::Worker {
        return Err(ApiError::Internal(
            "worker nodes must not mint sessions locally".into(),
        ));
    }
    let use_cluster_cookie = state.auth.has_cluster_session_key();
    let sid = if use_cluster_cookie {
        random_hex(16)
    } else {
        random_hex(32)
    };
    let sid_hash = sha256_hex(&sid);
    let exp_unix = now_unix_secs().saturating_add(SESSION_TTL_SECS as u64);

    let Some(live_user) = state
        .store
        .create_session_if_password_matches(
            &sid_hash,
            user.id,
            expected_hash,
            chrono::Duration::seconds(SESSION_TTL_SECS),
        )
        .await?
    else {
        return Ok(None);
    };

    let session_token = if use_cluster_cookie {
        let Some((cookie, _)) = state
            .auth
            .seal_cluster_session_with_sid(&live_user, sid, exp_unix)
        else {
            if let Err(del_err) = state.store.delete_session(&sid_hash).await {
                tracing::warn!("failed to clean up unsealed session: {del_err}");
            }
            return Err(ApiError::Internal("failed to seal cluster session".into()));
        };
        cookie
    } else {
        sid
    };

    let cert_version = if state.cluster.role() == ClusterRole::Primary {
        match crate::notify_auth_changed(state).await {
            Ok(ver) => ver,
            Err(err) => match audience {
                SessionAudience::WorkerDelegated => {
                    if let Err(del_err) = state.store.delete_session(&sid_hash).await {
                        tracing::warn!(
                            "failed to clean up unpublishable delegated session: {del_err}"
                        );
                    }
                    return Err(err);
                }
                SessionAudience::PrimaryLocal => {
                    tracing::warn!(
                        "primary-local login succeeded while cluster snapshot publication failed ({err:?}); keeping authoritative local session for repair"
                    );
                    0
                }
            },
        }
    } else {
        0
    };

    Ok(Some(MintedClusterSession {
        user: live_user,
        session_token,
        sid_hash,
        expires_at_unix: exp_unix,
        primary_incarnation: state.primary_incarnation.clone(),
        cert_version,
    }))
}

/// Atomically validate persisted SSO policy, resolve/auto-provision the user, insert
/// the durable session, and bump `settings.auth_version` inside a single SQLite write
/// transaction, then seal and return the session (eliminates R5-7 policy-change race).
pub(crate) async fn mint_sso_session_atomic(
    state: &AppState,
    email: &str,
    name: &str,
    expected_digest: &str,
    role_cap: Option<Role>,
    audience: SessionAudience,
) -> ApiResult<Result<MintedClusterSession, String>> {
    if state.cluster.role() == ClusterRole::Worker {
        return Err(ApiError::Internal(
            "worker nodes must not mint SSO sessions locally".into(),
        ));
    }
    let use_cluster_cookie = state.auth.has_cluster_session_key();
    let sid = if use_cluster_cookie {
        random_hex(16)
    } else {
        random_hex(32)
    };
    let sid_hash = sha256_hex(&sid);
    let expected = expected_digest.to_string();

    let tx_res = state
        .store
        .resolve_sso_user_and_create_session(
            email,
            name,
            &sid_hash,
            chrono::Duration::seconds(SESSION_TTL_SECS),
            move |live_sso| {
                let Some(mut live) = live_sso.cloned() else {
                    return Err("SSO configuration changed or was disabled during sign-in".into());
                };
                if !digest_eq(&crate::sso::sso_policy_digest(&live), &expected) {
                    return Err("SSO configuration changed or was disabled during sign-in".into());
                }
                if let (Some(allowed), Some(cap)) = (live.auto_provision_role, role_cap) {
                    live.auto_provision_role = Some(allowed.min(cap));
                }
                Ok(live)
            },
        )
        .await?;

    let (user, expires_at, provisioned) = match tx_res {
        Ok(triple) => triple,
        Err(reason) => return Ok(Err(reason)),
    };

    if provisioned {
        reconcile_primary_auth_if_stale(state).await?;
        tracing::info!(
            "sso: auto-provisioned {} as {}",
            user.email,
            user.role.as_str()
        );
    }

    let exp_unix = expires_at.timestamp().max(0) as u64;
    let session_token = if use_cluster_cookie {
        let Some((cookie, _)) = state
            .auth
            .seal_cluster_session_with_sid(&user, sid, exp_unix)
        else {
            let _ = state.store.delete_session(&sid_hash).await;
            return Err(ApiError::Internal("failed to seal cluster session".into()));
        };
        cookie
    } else {
        sid
    };

    let cert_version = if state.cluster.role() == ClusterRole::Primary {
        match crate::notify_auth_changed(state).await {
            Ok(ver) => ver,
            Err(err) => match audience {
                SessionAudience::WorkerDelegated => {
                    if let Err(del_err) = state.store.delete_session(&sid_hash).await {
                        tracing::warn!(
                            "failed to clean up unpublishable delegated SSO session: {del_err}"
                        );
                    }
                    return Err(err);
                }
                SessionAudience::PrimaryLocal => {
                    tracing::warn!(
                        "primary-local SSO login succeeded while cluster snapshot publication failed ({err:?}); keeping authoritative local session for repair"
                    );
                    0
                }
            },
        }
    } else {
        0
    };

    Ok(Ok(MintedClusterSession {
        user,
        session_token,
        sid_hash,
        expires_at_unix: exp_unix,
        primary_incarnation: state.primary_incarnation.clone(),
        cert_version,
    }))
}

/// Verify credentials against Primary's SQLite database and mint a durable session.
/// Reserves an in-flight login slot, bounds the admission queue, moves the bcrypt
/// permit into the blocking task, re-checks failure budget, and conditionally inserts
/// the session only if the verified password hash is still current (R3-2, R3-9).
pub(crate) async fn verify_credentials_and_mint(
    s: &AppState,
    email: &str,
    password: String,
    ip: &str,
    audience: SessionAudience,
) -> ApiResult<Result<MintedClusterSession, StatusCode>> {
    let Ok(_queue_permit) = s.auth.login_queue_sem.try_acquire() else {
        return Ok(Err(StatusCode::TOO_MANY_REQUESTS));
    };
    let Some(_attempt_guard) = s.auth.try_reserve_login_attempt(ip) else {
        return Ok(Err(StatusCode::TOO_MANY_REQUESTS));
    };
    let Ok(bcrypt_permit) = s.auth.bcrypt_sem.clone().acquire_owned().await else {
        return Ok(Err(StatusCode::SERVICE_UNAVAILABLE));
    };
    if s.auth.recorded_login_blocked(ip) {
        return Ok(Err(StatusCode::TOO_MANY_REQUESTS));
    }

    let user = s.store.get_user_by_email(email).await?;
    let hash = match &user {
        Some(u) => s.store.get_user_password_hash(u.id).await?,
        None => None,
    };
    let verify_hash = hash.clone().unwrap_or_else(|| DUMMY_HASH.into());
    let ok = tokio::task::spawn_blocking(move || {
        let _permit = bcrypt_permit;
        bcrypt::verify(password, &verify_hash).unwrap_or(false)
    })
    .await
    .unwrap_or(false)
        && hash.is_some();

    let Some((user, expected_hash)) = user.zip(hash).filter(|_| ok) else {
        s.auth.record_login_failure(ip);
        return Ok(Err(StatusCode::UNAUTHORIZED));
    };
    let Some(minted) =
        mint_authoritative_session_if_password_matches(s, &user, &expected_hash, audience).await?
    else {
        // Password was reset or user deleted while bcrypt verification was in flight (R3-2).
        return Ok(Err(StatusCode::UNAUTHORIZED));
    };
    s.auth.clear_login_failures(ip);
    Ok(Ok(minted))
}

// ---- public handlers -----------------------------------------------------------

/// Auth status for the UI's login screen (unauthenticated).
/// Reconciles Primary/Standalone state from committed SQLite before reporting (R6-5).
pub async fn status(State(s): State<AppState>) -> ApiResult<Json<Value>> {
    reconcile_primary_auth_if_stale(&s).await?;
    let sso = s.auth.current_sso();
    Ok(Json(json!({
        "auth_enabled": s.auth.enabled(),
        "token_enabled": s.auth.admin_token_hash().is_some(),
        "users_exist": s.auth.has_users(),
        "sso": {
            "enabled": sso.is_some(),
            "label": sso.as_ref().map(|c| c.label.clone()).filter(|l| !l.is_empty()).unwrap_or_else(|| "SSO".into()),
        },
    })))
}

#[derive(Deserialize)]
pub struct LoginBody {
    pub email: String,
    pub password: String,
}

/// Password login: sets the session cookie.
///
/// On Worker nodes, NEVER reads local SQLite or self-issues cookies (R2-1):
/// forwards authentication to Primary's `/internal/cluster/auth/login`.
pub async fn login(
    State(s): State<AppState>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Json(body): Json<LoginBody>,
) -> ApiResult<Response> {
    let ip = client_ip(
        &s.auth,
        peer.map(|Extension(ConnectInfo(addr))| addr),
        &headers,
    );
    if s.auth.login_blocked(&ip) {
        return Ok((
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": "too many failed sign-in attempts; try again later" })),
        )
            .into_response());
    }

    if s.cluster.role() == ClusterRole::Worker {
        // R7-4 & R8-3: Refuse Worker login when authorization state is uninitialized
        // (`fail_closed`) or stale, before forwarding credentials to Primary.
        if !s.auth.worker_auth_available() {
            return Ok((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": "worker authorization state is unavailable or stale; sign in again once synchronized" })),
            )
                .into_response());
        }
        // Bound Worker outbound login forwarding concurrency and per-IP bursts (R4-11).
        let Ok(_queue_permit) = s.auth.login_queue_sem.try_acquire() else {
            return Ok((
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({ "error": "too many concurrent sign-in attempts; try again later" })),
            )
                .into_response());
        };
        let Some(_attempt_guard) = s.auth.try_reserve_login_attempt(&ip) else {
            return Ok((
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({ "error": "too many failed sign-in attempts; try again later" })),
            )
                .into_response());
        };
        let Some(primary_url) = s.primary_url.as_deref() else {
            return Ok((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": "worker has no primary_url configured for authentication" })),
            )
                .into_response());
        };
        let url = format!(
            "{}/internal/cluster/auth/login",
            primary_url.trim_end_matches('/')
        );
        let mut req = s.auth.http.post(&url).json(&json!({
            "email": body.email,
            "password": body.password,
            "client_ip": ip,
        }));
        if let Some(token) = s.cluster_rpc_token.as_deref() {
            req = req.header(CLUSTER_SECRET_HEADER, token);
        }
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!("worker login forwarding to primary failed: {e}");
                return Ok((
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({ "error": "authentication service temporarily unavailable" })),
                )
                    .into_response());
            }
        };
        if resp.status() == StatusCode::TOO_MANY_REQUESTS {
            return Ok((
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({ "error": "too many failed sign-in attempts; try again later" })),
            )
                .into_response());
        }
        if resp.status() == StatusCode::UNAUTHORIZED {
            return Ok(unauthorized("invalid email or password"));
        }
        if !resp.status().is_success() {
            return Ok((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": "primary authentication failed" })),
            )
                .into_response());
        }
        let minted: MintedClusterSession = resp
            .json()
            .await
            .map_err(|e| ApiError::Internal(format!("invalid login response from primary: {e}")))?;
        s.auth.register_local_cluster_session(
            minted.sid_hash,
            minted.user.id,
            minted.expires_at_unix,
            minted.user.clone(),
            minted.primary_incarnation,
            minted.cert_version,
        );
        let cookie = session_cookie(&headers, &minted.session_token, SESSION_TTL_SECS);
        return Ok((
            [(SET_COOKIE, cookie)],
            Json(json!({ "user": minted.user, "role": minted.user.role, "method": AuthMethod::Session })),
        )
            .into_response());
    }

    match verify_credentials_and_mint(
        &s,
        &body.email,
        body.password,
        &ip,
        SessionAudience::PrimaryLocal,
    )
    .await?
    {
        Ok(minted) => {
            let cookie = session_cookie(&headers, &minted.session_token, SESSION_TTL_SECS);
            Ok((
                [(SET_COOKIE, cookie)],
                Json(json!({ "user": minted.user, "role": minted.user.role, "method": AuthMethod::Session })),
            )
                .into_response())
        }
        Err(StatusCode::TOO_MANY_REQUESTS) => Ok((
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({ "error": "too many failed sign-in attempts; try again later" })),
        )
            .into_response()),
        Err(_) => Ok(unauthorized("invalid email or password")),
    }
}

/// End the current session (idempotent) and clear the cookie.
///
/// Durably removes the session from Primary's SQLite store (forwarding from Workers
/// via `/internal/cluster/auth/logout`) AND gossips fast revocation (R2-3).
pub async fn logout(State(s): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    if let Some(cookie) = cookie_value(&headers, SESSION_COOKIE) {
        if let Some(claims) = s.auth.open_cluster_session(&cookie) {
            let sid_hash = sha256_hex(&claims.sid);
            s.auth.revoke_session(&claims.sid, claims.exp_unix);
            s.auth.remove_local_cluster_session(&sid_hash);
            if s.cluster.role() == ClusterRole::Worker {
                if let Some(primary_url) = s.primary_url.as_deref() {
                    let url = format!(
                        "{}/internal/cluster/auth/logout",
                        primary_url.trim_end_matches('/')
                    );
                    let mut req = s.auth.http.post(&url).json(&json!({
                        "sid": claims.sid,
                        "sid_hash": sid_hash,
                        "exp_unix": claims.exp_unix,
                    }));
                    if let Some(token) = s.cluster_rpc_token.as_deref() {
                        req = req.header(CLUSTER_SECRET_HEADER, token);
                    }
                    match req.send().await {
                        Ok(r) if r.status().is_success() => {}
                        Ok(r) => {
                            tracing::warn!(
                                status = %r.status(),
                                "worker logout forwarding to primary rejected"
                            );
                            return Ok((
                                StatusCode::SERVICE_UNAVAILABLE,
                                [(SET_COOKIE, session_cookie(&headers, "", 0))],
                                Json(json!({ "error": "primary logout failed; session revoked locally only" })),
                            )
                                .into_response());
                        }
                        Err(e) => {
                            tracing::warn!("worker logout forwarding to primary failed: {e}");
                            return Ok((
                                StatusCode::SERVICE_UNAVAILABLE,
                                [(SET_COOKIE, session_cookie(&headers, "", 0))],
                                Json(json!({ "error": "primary unreachable for durable logout" })),
                            )
                                .into_response());
                        }
                    }
                }
            } else {
                s.store.delete_session(&sid_hash).await?;
                let _ = crate::notify_auth_changed(&s).await;
            }
        } else if s.cluster.role() != ClusterRole::Worker {
            s.store.delete_session(&sha256_hex(&cookie)).await?;
            s.auth.bump_auth_generation();
        }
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
/// Conditionally updates the hash inside a single SQLite transaction only if both
/// the verified password hash and the mandatory initiating session remain current (R4-3, R5-5).
pub async fn change_password(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    headers: HeaderMap,
    Json(body): Json<ChangePasswordBody>,
) -> ApiResult<Response> {
    let user = p
        .user
        .ok_or_else(|| ApiError::BadRequest("password change requires a signed-in user".into()))?;
    let Some(active_session_hash) = p.session_hash.as_deref() else {
        return Ok(unauthorized(
            "active session required before changing password",
        ));
    };
    validate_password(&body.new_password)?;
    let expected_hash = s.store.get_user_password_hash(user.id).await?;
    if let Some(hash) = expected_hash.clone()
        && !verify_password(&s.auth, body.current_password, hash).await
    {
        return Err(ApiError::BadRequest("current password is incorrect".into()));
    }
    // Re-check in-memory cluster session revocation/expiry after bcrypt completes
    // (never allow a revoked cookie to skip session verification, R5-5).
    if let Some(c) = cookie_value(&headers, SESSION_COOKIE)
        && c.starts_with(CLUSTER_SESSION_PREFIX)
        && s.auth.open_cluster_session(&c).is_none()
    {
        return Ok(unauthorized(
            "session expired or revoked; sign in again before changing password",
        ));
    }
    let new_hash = hash_password(body.new_password).await?;
    let updated = s
        .store
        .set_user_password_if_matches(
            user.id,
            expected_hash.as_deref(),
            &new_hash,
            active_session_hash,
        )
        .await?;
    if !updated {
        return Ok(unauthorized(
            "credentials or session changed; sign in again before changing password",
        ));
    }
    s.auth.bump_auth_generation();
    let _ = crate::notify_auth_changed(&s).await;
    Ok(Json(json!({ "updated": true })).into_response())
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
    reconcile_primary_auth_if_stale(&s).await?;
    let hash = match &spec.password {
        Some(p) => {
            validate_password(p)?;
            Some(hash_password(p.clone()).await?)
        }
        None => None,
    };
    if hash.is_none() && s.auth.current_sso().is_none() {
        return Err(ApiError::BadRequest(
            "a password is required until SSO is configured".into(),
        ));
    }
    let user = s
        .store
        .create_user(&spec.email, spec.name.trim(), spec.role, hash.as_deref())
        .await?;
    reconcile_primary_auth_if_stale(&s).await?;
    let _ = crate::notify_auth_changed(&s).await;
    Ok(Json(user))
}

pub async fn update_user(
    State(s): State<AppState>,
    Path(id): Path<Id>,
    Json(spec): Json<UserSpec>,
) -> ApiResult<Json<User>> {
    validate_email(&spec.email)?;
    let hash = match &spec.password {
        Some(p) if !p.is_empty() => {
            validate_password(p)?;
            Some(hash_password(p.clone()).await?)
        }
        _ => None,
    };
    // Enforce last-admin invariant + update + session clear inside one BEGIN IMMEDIATE tx (R6-2).
    let user = s
        .store
        .update_user_checked(
            id,
            &spec.email,
            spec.name.trim(),
            spec.role,
            hash.as_deref(),
        )
        .await?
        .ok_or(ApiError::NotFound)?;
    s.auth.bump_auth_generation();
    let _ = crate::notify_auth_changed(&s).await;
    Ok(Json(user))
}

pub async fn delete_user(State(s): State<AppState>, Path(id): Path<Id>) -> ApiResult<Json<Value>> {
    // Enforce last-admin invariant + delete inside one BEGIN IMMEDIATE tx (R6-2).
    if !s.store.delete_user_checked(id).await? {
        return Err(ApiError::NotFound);
    }
    reconcile_primary_auth_if_stale(&s).await?;
    s.auth.bump_auth_generation();
    let _ = crate::notify_auth_changed(&s).await;
    Ok(Json(json!({ "deleted": true })))
}

// ---- admin token (admin) -------------------------------------------------------

/// Generate (or rotate) the admin token. The plaintext is returned exactly once.
pub async fn create_admin_token(State(s): State<AppState>) -> ApiResult<Json<Value>> {
    let token = random_hex(32);
    let hash = sha256_hex(&token);
    s.store.set_admin_token_hash(Some(&hash)).await?;
    reconcile_primary_auth_if_stale(&s).await?;
    let _ = crate::notify_auth_changed(&s).await;
    Ok(Json(json!({
        "token": token,
        "note": "Store this token now — it is not retrievable later.",
    })))
}

/// Disable token auth. Users (if any) keep protecting the API.
pub async fn delete_admin_token(State(s): State<AppState>) -> ApiResult<Json<Value>> {
    s.store.set_admin_token_hash(None).await?;
    reconcile_primary_auth_if_stale(&s).await?;
    let _ = crate::notify_auth_changed(&s).await;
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

pub async fn get_sso_config(State(s): State<AppState>) -> ApiResult<Json<Value>> {
    reconcile_primary_auth_if_stale(&s).await?;
    Ok(match s.auth.current_sso() {
        Some(cfg) => Json(json!({ "enabled": true, "config": redact(&cfg) })),
        None => Json(json!({ "enabled": false, "config": Value::Null })),
    })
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
    reconcile_primary_auth_if_stale(&s).await?;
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
    let existing = s.auth.current_sso();
    let client_secret = match body.client_secret.filter(|v| !v.is_empty()) {
        Some(v) => v,
        None => existing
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
    reconcile_primary_auth_if_stale(&s).await?;
    let _ = crate::notify_auth_changed(&s).await;
    Ok(Json(json!({ "enabled": true, "config": redact(&cfg) })))
}

pub async fn delete_sso_config(State(s): State<AppState>) -> ApiResult<Json<Value>> {
    s.store.set_sso_config(None).await?;
    reconcile_primary_auth_if_stale(&s).await?;
    let _ = crate::notify_auth_changed(&s).await;
    Ok(Json(json!({ "enabled": false, "config": Value::Null })))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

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

        // Truncated peer update omitting 1.2.3.4 within the same epoch MUST NOT erase
        // 1.2.3.4's recorded failures (R2-20 monotonic merge).
        a.apply_peer_login_failures_at("node-b", epoch, &[("9.9.9.9".into(), 2)], epoch);
        assert!(a.login_blocked_at("1.2.3.4", epoch));

        // R3-17: Per-IP clear on node-b (while another IP 9.9.9.9 still has failures)
        // MUST clear 1.2.3.4 on node-a while keeping 9.9.9.9 intact.
        b.record_login_failure_at("9.9.9.9", epoch);
        b.clear_login_failures_at("1.2.3.4", epoch);
        let (clr_epoch, clr_counts) = b.export_login_failures_at(epoch);
        assert!(!clr_counts.is_empty());
        a.apply_peer_login_failures_at("node-b", clr_epoch, &clr_counts, epoch);
        assert!(
            !a.login_blocked_at("1.2.3.4", epoch),
            "per-IP clear tombstone must unblock 1.2.3.4 even while 9.9.9.9 remains"
        );

        // Explicit empty snapshot (vanished `lf:<epoch>` key) clears peer entries and unblocks.
        a.apply_peer_login_failures_at("node-b", epoch, &[], epoch);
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

    #[test]
    fn cluster_sessions_are_isolated_by_cluster_id_and_spoofed_xff_ignored() {
        let a = AuthState::with_cluster_secret(None, true, None, "cluster-a", Some("same-secret"));
        let b = AuthState::with_cluster_secret(None, true, None, "cluster-b", Some("same-secret"));
        let user = User {
            id: 1,
            email: "admin@example.com".into(),
            name: "Admin".into(),
            role: Role::Admin,
            has_password: true,
            created_at: chrono::Utc::now(),
            last_login_at: None,
        };
        let (cookie, _, _) = a.seal_cluster_session(&user).expect("cluster session");
        assert!(a.open_cluster_session(&cookie).is_some());
        assert!(
            b.open_cluster_session(&cookie).is_none(),
            "cluster-b must reject session cookie sealed for cluster-a even with same secret"
        );

        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "203.0.113.5".parse().unwrap());
        let untrusted_peer: SocketAddr = "198.51.100.9:12345".parse().unwrap();
        assert_eq!(client_ip(&a, Some(untrusted_peer), &h), "198.51.100.9");

        let trusted_state = AuthState::new(None, false, None).with_trusted_proxies(vec![
            "198.51.100.9".parse().unwrap(),
            "198.51.100.10".parse().unwrap(),
        ]);
        assert_eq!(
            client_ip(&trusted_state, Some(untrusted_peer), &h),
            "203.0.113.5"
        );

        // R3-11: Appending reverse proxy chain: client spoofs leftmost 1.1.1.1,
        // edge proxy appends real client 203.0.113.77, internal trusted hop appends 198.51.100.10.
        // Walking right-to-left over trusted proxies must select 203.0.113.77!
        let mut h_chain = HeaderMap::new();
        h_chain.insert(
            "x-forwarded-for",
            "1.1.1.1, 203.0.113.77, 198.51.100.10".parse().unwrap(),
        );
        assert_eq!(
            client_ip(&trusted_state, Some(untrusted_peer), &h_chain),
            "203.0.113.77"
        );
    }

    #[test]
    fn worker_pending_sessions_invalidated_on_incarnation_change_and_stale_rpc_rejected() {
        // R3-1: Worker caches a pending session from incarnation A, then Primary restarts
        // to incarnation B (which excludes that session). Worker MUST reject the pending
        // session AND reject delayed RPC responses from superseded incarnation A.
        let worker = AuthState::new_worker("c1", Some("sec"));
        let admin = User {
            id: 1,
            email: "admin@example.com".into(),
            name: "Admin".into(),
            role: Role::Admin,
            has_password: true,
            created_at: chrono::Utc::now(),
            last_login_at: None,
        };
        let (cookie, sid_hash, exp) = worker.seal_cluster_session(&admin).unwrap();
        let claims = worker.open_cluster_session(&cookie).unwrap();

        worker.apply_cluster_auth(
            &ClusterAuthSnapshot {
                admin_token_hash: None,
                has_users: true,
                sso: None,
                users: vec![admin.clone()],
                active_sessions: vec![],
            },
            "inc-A",
            5,
            now_unix_secs(),
        );
        worker.register_local_cluster_session(
            sid_hash.clone(),
            admin.id,
            exp,
            admin.clone(),
            "inc-A".into(),
            6,
        );
        assert!(worker.verify_worker_session(&sid_hash, &claims).is_some());

        // Primary restarts to inc-B and deletes admin's sessions.
        worker.apply_cluster_auth(
            &ClusterAuthSnapshot {
                admin_token_hash: None,
                has_users: true,
                sso: None,
                users: vec![admin.clone()],
                active_sessions: vec![],
            },
            "inc-B",
            1,
            now_unix_secs(),
        );
        assert!(
            worker.verify_worker_session(&sid_hash, &claims).is_none(),
            "R3-1: pending session from old inc-A must be rejected after inc-B snapshot"
        );

        // Delayed RPC response from superseded inc-A cannot re-install a pending session!
        worker.register_local_cluster_session(
            sid_hash.clone(),
            admin.id,
            exp,
            admin.clone(),
            "inc-A".into(),
            7,
        );
        assert!(
            worker.verify_worker_session(&sid_hash, &claims).is_none(),
            "R3-1: delayed RPC from superseded inc-A must not install pending session"
        );

        // R4-4: Worker has stale replicated Admin at inc-B rev 1; Primary demoted user
        // to Viewer and minted a session at inc-B rev 2. Pending verification MUST NOT
        // inherit the older Admin role — it must return Viewer!
        let mut demoted = admin;
        demoted.role = Role::Viewer;
        let (demoted_cookie, demoted_sid_hash, demoted_exp) =
            worker.seal_cluster_session(&demoted).unwrap();
        let demoted_claims = worker.open_cluster_session(&demoted_cookie).unwrap();
        worker.register_local_cluster_session(
            demoted_sid_hash.clone(),
            demoted.id,
            demoted_exp,
            demoted,
            "inc-B".into(),
            2,
        );
        let resolved = worker
            .verify_worker_session(&demoted_sid_hash, &demoted_claims)
            .expect("pending viewer session should resolve");
        assert_eq!(
            resolved.role,
            Role::Viewer,
            "R4-4: pending session must never inherit older higher replicated role"
        );
    }

    #[tokio::test]
    async fn revoked_cluster_session_cannot_complete_self_service_password_change() {
        // R5-5: Revoking a clustered session after middleware auth (so open_cluster_session
        // returns None) must NEVER disable the active-session check in change_password.
        let store = raahi_store::Store::connect("sqlite::memory:")
            .await
            .unwrap();
        let old_hash = hash_password("initial-password-123".into()).await.unwrap();
        let user = store
            .create_user("selfpw@example.com", "Self", Role::Viewer, Some(&old_hash))
            .await
            .unwrap();
        let config = raahi_proxy::config_handle(raahi_core::ProxyConfig::default());
        let (_, discovery_handle, publisher, discovery_registry) =
            raahi_discovery::DiscoveryService::new(
                "sqlite::memory:".into(),
                store.clone(),
                config.clone(),
            );
        let (tx, _) = tokio::sync::broadcast::channel(8);
        let (_sd_tx, sd_rx) = tokio::sync::watch::channel(false);
        let auth = Arc::new(AuthState::with_cluster_secret(
            None,
            true,
            None,
            "cluster-pw",
            Some("secret-pw"),
        ));
        let state = AppState {
            store: store.clone(),
            config,
            metrics: Arc::new(raahi_proxy::Metrics::new()),
            cert_handle: raahi_proxy::CertHandle::new(raahi_proxy::CertStore::from_certs(
                vec![],
                None,
            )),
            acme_handle: raahi_acme::AcmeHandle::default(),
            discovery_handle,
            discovery_registry,
            publisher,
            ui_dir: None,
            auth: auth.clone(),
            cluster: raahi_cluster::ClusterHandle::standalone("primary"),
            peer_client: raahi_cluster::PeerClient::default_with_secret(None),
            cluster_rpc_token: None,
            cluster_telemetry_token: None,
            primary_incarnation: "inc-pw".into(),
            primary_url: None,
            cert_version: Arc::new(AtomicU64::new(0)),
            cluster_events_tx: tx,
            cluster_snapshot: Arc::new(ArcSwap::from_pointee(None)),
            applied_state: Arc::new(ArcSwap::from_pointee(crate::AppliedClusterState::default())),
            snapshot_build_lock: Arc::new(tokio::sync::Mutex::new(())),
            snapshot_dirty: Arc::new(AtomicBool::new(false)),
            published_cfg_version: Arc::new(AtomicU64::new(0)),
            published_cert_version: Arc::new(AtomicU64::new(0)),
            published_auth_version: Arc::new(AtomicU64::new(0)),
            committed_sync: Arc::new(crate::CommittedSyncState::default()),
            snapshot_builds: Arc::new(AtomicU64::new(0)),
            snapshot_notify: Arc::new(tokio::sync::Notify::new()),
            sync_status: Arc::new(raahi_cluster::SnapshotSyncStatus::default()),
            listener_restart_required: Arc::new(AtomicBool::new(false)),
            listener_drift_reasons: Arc::new(std::sync::RwLock::new(Vec::new())),
            http3_bind_failed: Arc::new(AtomicBool::new(false)),
            ready: Arc::new(AtomicBool::new(true)),
            shutdown_rx: sd_rx,
        };

        let (cookie, sid_hash, exp) = auth.seal_cluster_session(&user).unwrap();
        let claims = auth.open_cluster_session(&cookie).unwrap();
        store
            .create_session(&sid_hash, user.id, chrono::Duration::hours(1))
            .await
            .unwrap();

        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            format!("{SESSION_COOKIE}={cookie}").parse().unwrap(),
        );

        // Authenticate first (simulating middleware passing before concurrent logout).
        let principal = authenticate(&state, &headers, None).await.unwrap();
        assert_eq!(principal.session_hash.as_deref(), Some(sid_hash.as_str()));

        // Case 1: Session is revoked in-memory via gossip (open_cluster_session -> None)
        // even while DB row still exists: change_password MUST return 401!
        auth.revoke_session(&claims.sid, exp);
        assert!(auth.open_cluster_session(&cookie).is_none());
        let resp = change_password(
            State(state.clone()),
            Extension(principal.clone()),
            headers.clone(),
            Json(ChangePasswordBody {
                current_password: "initial-password-123".into(),
                new_password: "hijacked-password-999".into(),
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "R5-5: revoked cluster session must return 401 and never skip session check"
        );
        assert_eq!(
            store
                .get_user_password_hash(user.id)
                .await
                .unwrap()
                .as_deref(),
            Some(old_hash.as_str())
        );

        // Case 2: Fresh session deleted from SQLite (even if cookie header is absent) ->
        // mandatory active_session_hash check in SQLite still rejects with 401!
        let (cookie2, sid_hash2, _) = auth.seal_cluster_session(&user).unwrap();
        store
            .create_session(&sid_hash2, user.id, chrono::Duration::hours(1))
            .await
            .unwrap();
        let mut headers2 = HeaderMap::new();
        headers2.insert(
            axum::http::header::COOKIE,
            format!("{SESSION_COOKIE}={cookie2}").parse().unwrap(),
        );
        let principal2 = authenticate(&state, &headers2, None).await.unwrap();
        store.delete_session(&sid_hash2).await.unwrap();
        let resp2 = change_password(
            State(state),
            Extension(principal2),
            HeaderMap::new(),
            Json(ChangePasswordBody {
                current_password: "initial-password-123".into(),
                new_password: "hijacked-password-999".into(),
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            resp2.status(),
            StatusCode::UNAUTHORIZED,
            "R5-5: deleted SQLite session must return 401 even without cookie header"
        );
        assert_eq!(
            store
                .get_user_password_hash(user.id)
                .await
                .unwrap()
                .as_deref(),
            Some(old_hash.as_str())
        );
    }
}
