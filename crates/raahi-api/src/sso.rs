//! OpenID Connect single sign-on for the admin UI: authorization-code flow with
//! PKCE, discovery-driven endpoints, and id_token verification against the
//! provider's JWKS. Works with any compliant provider (Google, Keycloak, Authentik,
//! Pocket ID, Auth0, Zitadel, ...).
//!
//! Login state is sealed in an AEAD-encrypted `HttpOnly` cookie keyed from the
//! cluster secret (or a random per-process key in standalone mode), so OIDC
//! start and callback can land on any node without shared session storage.
//! Errors redirect back to the UI with `?sso_error=`.

use axum::extract::{Query, State};
use axum::http::header::SET_COOKIE;
use axum::http::{HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Redirect, Response};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use raahi_core::SsoConfig;
use serde::{Deserialize, Serialize};

use crate::auth::{
    MintedClusterSession, SESSION_TTL_SECS, cookie_value, is_https, random_hex, session_cookie,
    start_session,
};
use crate::error::{ApiError, ApiResult};
use crate::{AppState, digest_eq};

/// Deterministic digest binding a delegated Worker SSO resolution to the exact
/// active SSO policy on Primary (prevents stale/disabled SSO sessions, R3-5).
pub fn sso_policy_digest(cfg: &SsoConfig) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(cfg.issuer.as_bytes());
    h.update(b"\0");
    h.update(cfg.client_id.as_bytes());
    h.update(b"\0");
    h.update(cfg.client_secret.as_bytes());
    h.update(b"\0");
    if let Some(role) = cfg.auto_provision_role {
        h.update(role.as_str().as_bytes());
    }
    h.update(b"\0");
    let mut domains = cfg.allowed_domains.clone();
    domains.sort();
    for d in domains {
        h.update(d.as_bytes());
        h.update(b"\0");
    }
    h.finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub const SSO_FLOW_COOKIE: &str = "raahi_sso_flow";
const FLOW_TTL_SECS: i64 = 10 * 60;
const CALLBACK_PATH: &str = "/api/v1/auth/sso/callback";
const NONCE_LEN: usize = 12;

/// One in-flight login, sealed inside `raahi_sso_flow` by `/auth/sso/start`
/// and opened by the callback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SealedLogin {
    state: String,
    nonce: String,
    pkce_verifier: String,
    redirect_uri: String,
    exp_unix: i64,
    /// Binds this OIDC flow to the exact active SSO configuration policy (R4-2).
    #[serde(default)]
    policy_digest: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
}

/// Fetch or reuse the OIDC discovery document keyed strictly by `sso_policy_digest(cfg)`.
/// Validates `doc.issuer == cfg.issuer` and refuses to populate the cache if SSO
/// configuration changed or was disabled while the discovery HTTP request was in flight (R4-2).
async fn discover(s: &AppState, cfg: &SsoConfig) -> ApiResult<Discovery> {
    let digest = sso_policy_digest(cfg);
    if let Some((cached_digest, d)) = s.auth.discovery.lock().unwrap().clone()
        && digest_eq(&cached_digest, &digest)
    {
        return Ok(d);
    }
    let url = format!("{}/.well-known/openid-configuration", cfg.issuer);
    let doc: Discovery = s
        .auth
        .http
        .get(&url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| ApiError::Internal(format!("OIDC discovery {url}: {e}")))?
        .json()
        .await
        .map_err(|e| ApiError::Internal(format!("OIDC discovery {url}: invalid document: {e}")))?;

    if doc.issuer.trim_end_matches('/') != cfg.issuer.trim_end_matches('/') {
        return Err(ApiError::Internal(format!(
            "OIDC discovery issuer mismatch: expected {}, got {}",
            cfg.issuer, doc.issuer
        )));
    }
    // Re-check active SSO policy before caching so an in-flight discovery for a
    // superseded provider can never overwrite or leak into the new provider's cache (R4-2).
    let still_active = s
        .auth
        .current_sso()
        .is_some_and(|live| digest_eq(&sso_policy_digest(&live), &digest));
    if !still_active {
        return Err(ApiError::Forbidden(
            "SSO configuration changed or was disabled during sign-in".into(),
        ));
    }
    *s.auth.discovery.lock().unwrap() = Some((digest, doc.clone()));
    Ok(doc)
}

/// The URL clients used to reach us, honouring the proxy's forwarded headers so
/// the redirect URI matches what is registered at the IdP.
fn external_base(headers: &HeaderMap) -> String {
    let hv = |name: &str| {
        headers
            .get(name)
            .and_then(|h| h.to_str().ok())
            .map(|v| v.split(',').next().unwrap_or("").trim().to_string())
            .filter(|v| !v.is_empty())
    };
    let scheme = hv("x-forwarded-proto").unwrap_or_else(|| "http".into());
    let host = hv("x-forwarded-host")
        .or_else(|| hv("host"))
        .unwrap_or_else(|| "localhost".into());
    format!("{scheme}://{host}")
}

fn b64url(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn b64url_decode(s: &str) -> Result<Vec<u8>, String> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| "malformed sign-in cookie".into())
}

fn seal_flow(key: &[u8; 32], flow: &SealedLogin) -> Result<String, String> {
    use rand::RngCore;
    let plaintext = serde_json::to_vec(flow).map_err(|e| format!("encode flow: {e}"))?;
    let mut nonce = [0u8; NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let cipher = ChaCha20Poly1305::new(key.into());
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext.as_slice())
        .map_err(|_| "encrypt flow failed".to_string())?;
    let mut combined = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    combined.extend_from_slice(&nonce);
    combined.extend_from_slice(&ciphertext);
    Ok(b64url(&combined))
}

fn open_flow(key: &[u8; 32], token: &str, now_unix: i64) -> Result<SealedLogin, String> {
    let raw = b64url_decode(token)?;
    if raw.len() <= NONCE_LEN {
        return Err("sign-in expired or invalid; try again".into());
    }
    let (nonce, ciphertext) = raw.split_at(NONCE_LEN);
    let cipher = ChaCha20Poly1305::new(key.into());
    let plaintext = cipher
        .decrypt(Nonce::from_slice(nonce), ciphertext)
        .map_err(|_| "sign-in expired or invalid; try again".to_string())?;
    let flow: SealedLogin = serde_json::from_slice(&plaintext)
        .map_err(|_| "sign-in expired or invalid; try again".to_string())?;
    if flow.exp_unix <= now_unix {
        return Err("sign-in expired; try again".into());
    }
    Ok(flow)
}

fn flow_cookie(headers: &HeaderMap, token: &str, max_age: i64) -> String {
    let secure = if is_https(headers) { "; Secure" } else { "" };
    format!("{SSO_FLOW_COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}")
}

fn clear_flow_cookie(headers: &HeaderMap, mut resp: Response) -> Response {
    if let Ok(val) = HeaderValue::from_str(&flow_cookie(headers, "", 0)) {
        resp.headers_mut().append(SET_COOKIE, val);
    }
    resp
}

fn ui_error(msg: &str) -> Response {
    let q: String = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("sso_error", msg)
        .finish();
    Redirect::to(&format!("/?{q}")).into_response()
}

/// Begin the login: stash state/nonce/PKCE and redirect to the provider.
pub async fn start(State(s): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    let cfg = s
        .auth
        .current_sso()
        .ok_or_else(|| ApiError::BadRequest("SSO is not configured".into()))?;
    let disc = discover(&s, &cfg).await?;

    let state = random_hex(32);
    let nonce = random_hex(32);
    let pkce_verifier = random_hex(32); // 64 unreserved chars, within RFC 7636 bounds
    let challenge = {
        use sha2::{Digest, Sha256};
        b64url(&Sha256::digest(pkce_verifier.as_bytes()))
    };
    let redirect_uri = format!("{}{CALLBACK_PATH}", external_base(&headers));

    let sealed = seal_flow(
        s.auth.sso_cookie_key(),
        &SealedLogin {
            state: state.clone(),
            nonce: nonce.clone(),
            pkce_verifier,
            redirect_uri: redirect_uri.clone(),
            exp_unix: chrono::Utc::now().timestamp() + FLOW_TTL_SECS,
            policy_digest: sso_policy_digest(&cfg),
        },
    )
    .map_err(ApiError::Internal)?;
    let cookie = flow_cookie(&headers, &sealed, FLOW_TTL_SECS);

    let mut url = url::Url::parse(&disc.authorization_endpoint)
        .map_err(|e| ApiError::Internal(format!("bad authorization_endpoint: {e}")))?;
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &cfg.client_id)
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("scope", "openid email profile")
        .append_pair("state", &state)
        .append_pair("nonce", &nonce)
        .append_pair("code_challenge", &challenge)
        .append_pair("code_challenge_method", "S256");
    Ok(([(SET_COOKIE, cookie)], Redirect::to(url.as_str())).into_response())
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

#[derive(Deserialize)]
struct TokenResponse {
    id_token: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

/// Claims we use from the id_token.
#[derive(Debug, Deserialize)]
pub struct IdClaims {
    pub nonce: Option<String>,
    pub email: Option<String>,
    pub email_verified: Option<bool>,
    pub name: Option<String>,
    pub preferred_username: Option<String>,
}

/// Verify an id_token's signature (against `jwks`), issuer, audience, expiry, and
/// nonce; return its claims.
pub fn verify_id_token(
    id_token: &str,
    jwks: &serde_json::Value,
    issuer: &str,
    client_id: &str,
    nonce: &str,
) -> Result<IdClaims, String> {
    use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};

    let header = decode_header(id_token).map_err(|e| format!("malformed id_token: {e}"))?;
    let keys = jwks["keys"].as_array().ok_or("JWKS has no keys")?;
    let jwk = match &header.kid {
        Some(kid) => keys.iter().find(|k| k["kid"].as_str() == Some(kid)),
        None if keys.len() == 1 => keys.first(),
        None => None,
    }
    .ok_or("no JWKS key matches the id_token kid")?;

    let key = match jwk["kty"].as_str() {
        Some("RSA") => DecodingKey::from_rsa_components(
            jwk["n"].as_str().ok_or("RSA jwk missing n")?,
            jwk["e"].as_str().ok_or("RSA jwk missing e")?,
        )
        .map_err(|e| format!("bad RSA jwk: {e}"))?,
        Some("EC") => DecodingKey::from_ec_components(
            jwk["x"].as_str().ok_or("EC jwk missing x")?,
            jwk["y"].as_str().ok_or("EC jwk missing y")?,
        )
        .map_err(|e| format!("bad EC jwk: {e}"))?,
        other => return Err(format!("unsupported jwk kty {other:?}")),
    };
    if !matches!(
        header.alg,
        Algorithm::RS256
            | Algorithm::RS384
            | Algorithm::RS512
            | Algorithm::PS256
            | Algorithm::PS384
            | Algorithm::PS512
            | Algorithm::ES256
            | Algorithm::ES384
    ) {
        return Err(format!("unsupported id_token alg {:?}", header.alg));
    }

    let mut validation = Validation::new(header.alg);
    validation.set_issuer(&[issuer]);
    validation.set_audience(&[client_id]);
    validation.set_required_spec_claims(&["exp", "iss", "aud"]);
    let data = decode::<IdClaims>(id_token, &key, &validation)
        .map_err(|e| format!("id_token rejected: {e}"))?;

    if data.claims.nonce.as_deref() != Some(nonce) {
        return Err("id_token nonce mismatch".into());
    }
    Ok(data.claims)
}

/// Map verified claims to a user and produce the `Set-Cookie` header value.
///
/// On Worker nodes, ALWAYS delegates user resolution and durable session minting
/// to Primary's `/internal/cluster/sso/resolve` so sessions are persisted in
/// Primary's SQLite and immediately usable on both Worker and Primary.
async fn resolve_and_start_session(
    s: &AppState,
    headers: &HeaderMap,
    cfg: &SsoConfig,
    claims: &IdClaims,
) -> Result<String, String> {
    let email = claims
        .email
        .as_deref()
        .map(str::trim)
        .filter(|e| !e.is_empty())
        .ok_or("the identity provider did not return an email address")?;
    if claims.email_verified == Some(false) {
        return Err("the identity provider reports this email as unverified".into());
    }
    if s.cluster.role() == raahi_cluster::ClusterRole::Worker {
        let Some(primary_url) = s.primary_url.as_deref() else {
            return Err("worker has no primary_url configured for SSO sign-in".into());
        };
        let name = claims
            .name
            .clone()
            .or_else(|| claims.preferred_username.clone())
            .unwrap_or_default();
        let url = format!(
            "{}/internal/cluster/sso/resolve",
            primary_url.trim_end_matches('/')
        );
        let mut req = s.auth.http.post(&url).json(&serde_json::json!({
            "email": email,
            "name": name.trim(),
            "role": cfg.auto_provision_role.unwrap_or(raahi_core::Role::Viewer),
            "issuer": cfg.issuer,
            "client_id": cfg.client_id,
            "policy_digest": sso_policy_digest(cfg),
        }));
        if let Some(token) = s.cluster_rpc_token.as_deref() {
            req = req.header(raahi_cluster::CLUSTER_SECRET_HEADER, token);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("primary SSO user resolution failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!(
                "primary rejected SSO sign-in ({})",
                resp.status()
            ));
        }
        let minted: MintedClusterSession = resp
            .json()
            .await
            .map_err(|e| format!("invalid SSO session response from primary: {e}"))?;
        s.auth.register_local_cluster_session(
            minted.sid_hash,
            minted.user.id,
            minted.expires_at_unix,
            minted.user,
            minted.primary_incarnation,
            minted.cert_version,
        );
        return Ok(session_cookie(headers, &minted.session_token, SESSION_TTL_SECS));
    }

    // Re-validate active SSO policy immediately before resolving/minting a Primary-local
    // session so disabling or rotating SSO mid-callback cannot mint a session (R4-2).
    let expected_digest = sso_policy_digest(cfg);
    let still_active = s
        .auth
        .current_sso()
        .is_some_and(|live| digest_eq(&sso_policy_digest(&live), &expected_digest));
    if !still_active {
        return Err("SSO configuration changed or was disabled during sign-in".into());
    }

    let user = if let Some(u) = s
        .store
        .get_user_by_email(email)
        .await
        .map_err(|e| e.to_string())?
    {
        u
    } else {
        let Some(role) = cfg.auto_provision_role else {
            return Err(format!(
                "no Raahi account for {email}; ask an admin to add you"
            ));
        };
        if !cfg.domain_allowed(email) {
            return Err(format!("{email} is not in an allowed domain"));
        }
        let name = claims
            .name
            .clone()
            .or_else(|| claims.preferred_username.clone())
            .unwrap_or_default();
        crate::mark_auth_mutation_pending(s);
        let user = s
            .store
            .create_user(email, name.trim(), role, None)
            .await
            .map_err(|e| e.to_string())?;
        s.auth
            .has_users
            .store(true, std::sync::atomic::Ordering::Relaxed);
        s.auth.bump_auth_generation();
        crate::notify_auth_changed(s).await;
        tracing::info!("sso: auto-provisioned {} as {}", user.email, role.as_str());
        user
    };
    // Final check immediately before minting the durable session (R4-2).
    let still_active_final = s
        .auth
        .current_sso()
        .is_some_and(|live| digest_eq(&sso_policy_digest(&live), &expected_digest));
    if !still_active_final {
        return Err("SSO configuration changed or was disabled during sign-in".into());
    }
    start_session(s, headers, &user)
        .await
        .map_err(|e| format!("could not create a session: {e:?}"))
}

/// Provider redirect target: exchange the code, verify the id_token, sign in.
pub async fn callback(
    State(s): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let resp = callback_inner(&s, &headers, q).await;
    clear_flow_cookie(&headers, resp)
}

async fn callback_inner(s: &AppState, headers: &HeaderMap, q: CallbackQuery) -> Response {
    if let Some(err) = q.error {
        let desc = q.error_description.unwrap_or_default();
        return ui_error(format!("sign-in cancelled by provider: {err} {desc}").trim());
    }
    let (Some(code), Some(state)) = (q.code, q.state) else {
        return ui_error("missing code or state in provider response");
    };
    let Some(raw_cookie) = cookie_value(headers, SSO_FLOW_COOKIE) else {
        return ui_error("sign-in expired or missing cookie; try again");
    };
    let flow = match open_flow(
        s.auth.sso_cookie_key(),
        &raw_cookie,
        chrono::Utc::now().timestamp(),
    ) {
        Ok(flow) => flow,
        Err(msg) => return ui_error(&msg),
    };
    if !digest_eq(&flow.state, &state) {
        return ui_error("sign-in expired or state mismatch; try again");
    }
    let Some(cfg) = s.auth.current_sso() else {
        return ui_error("SSO is not configured");
    };
    if !flow.policy_digest.is_empty() && !digest_eq(&flow.policy_digest, &sso_policy_digest(&cfg)) {
        return ui_error("SSO configuration changed; start sign-in again");
    }

    match complete(s, &cfg, &flow, &code).await {
        Ok(claims) => match resolve_and_start_session(s, headers, &cfg, &claims).await {
            Ok(cookie) => ([(SET_COOKIE, cookie)], Redirect::to("/")).into_response(),
            Err(msg) => ui_error(&msg),
        },
        Err(msg) => {
            tracing::warn!("sso: {msg}");
            ui_error(&msg)
        }
    }
}

async fn complete(
    s: &AppState,
    cfg: &SsoConfig,
    flow: &SealedLogin,
    code: &str,
) -> Result<IdClaims, String> {
    let disc = discover(s, cfg)
        .await
        .map_err(|_| "OIDC discovery failed".to_string())?;
    let resp: TokenResponse = s
        .auth
        .http
        .post(&disc.token_endpoint)
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &flow.redirect_uri),
            ("client_id", &cfg.client_id),
            ("client_secret", &cfg.client_secret),
            ("code_verifier", &flow.pkce_verifier),
        ])
        .send()
        .await
        .map_err(|e| format!("token exchange failed: {e}"))?
        .json()
        .await
        .map_err(|e| format!("token endpoint returned invalid JSON: {e}"))?;
    if let Some(err) = resp.error {
        return Err(format!(
            "token exchange rejected: {err} {}",
            resp.error_description.unwrap_or_default()
        ));
    }
    let id_token = resp.id_token.ok_or("token response had no id_token")?;

    let jwks: serde_json::Value = s
        .auth
        .http
        .get(&disc.jwks_uri)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| format!("JWKS fetch failed: {e}"))?
        .json()
        .await
        .map_err(|e| format!("JWKS invalid: {e}"))?;

    verify_id_token(&id_token, &jwks, &disc.issuer, &cfg.client_id, &flow.nonce)
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use serde_json::json;

    /// ES256 signer plus the matching JWKS, built from a fresh rcgen key pair.
    fn signer() -> (EncodingKey, serde_json::Value) {
        use rcgen::PublicKeyData;
        let kp = rcgen::KeyPair::generate().unwrap(); // ECDSA P-256
        let point = kp.der_bytes(); // uncompressed point: 0x04 || X || Y
        assert_eq!(point.len(), 65);
        let jwks = json!({ "keys": [{
            "kty": "EC", "crv": "P-256", "kid": "k1", "alg": "ES256",
            "x": b64url(&point[1..33]), "y": b64url(&point[33..65]),
        }]});
        (EncodingKey::from_ec_der(&kp.serialize_der()), jwks)
    }

    fn token(key: &EncodingKey, claims: serde_json::Value) -> String {
        let mut h = Header::new(Algorithm::ES256);
        h.kid = Some("k1".into());
        encode(&h, &claims, key).unwrap()
    }

    fn exp() -> i64 {
        chrono::Utc::now().timestamp() + 300
    }

    #[test]
    fn verifies_a_good_token() {
        let (key, jwks) = signer();
        let t = token(
            &key,
            json!({
                "iss": "https://idp.example", "aud": "raahi", "exp": exp(),
                "nonce": "n1", "email": "a@example.com", "email_verified": true, "name": "A",
            }),
        );
        let c = verify_id_token(&t, &jwks, "https://idp.example", "raahi", "n1").unwrap();
        assert_eq!(c.email.as_deref(), Some("a@example.com"));
        assert_eq!(c.name.as_deref(), Some("A"));
    }

    #[test]
    fn rejects_wrong_nonce_audience_issuer_and_signature() {
        let (key, jwks) = signer();
        let good =
            json!({ "iss": "https://idp.example", "aud": "raahi", "exp": exp(), "nonce": "n1" });
        let t = token(&key, good.clone());
        assert!(verify_id_token(&t, &jwks, "https://idp.example", "raahi", "other").is_err());
        assert!(verify_id_token(&t, &jwks, "https://idp.example", "not-raahi", "n1").is_err());
        assert!(verify_id_token(&t, &jwks, "https://evil.example", "raahi", "n1").is_err());

        let (other_key, _) = signer();
        let forged = token(&other_key, good);
        assert!(verify_id_token(&forged, &jwks, "https://idp.example", "raahi", "n1").is_err());

        let expired = token(
            &key,
            json!({
                "iss": "https://idp.example", "aud": "raahi", "nonce": "n1",
                "exp": chrono::Utc::now().timestamp() - 600,
            }),
        );
        assert!(verify_id_token(&expired, &jwks, "https://idp.example", "raahi", "n1").is_err());
    }

    #[test]
    fn external_base_prefers_forwarded_headers() {
        let mut h = HeaderMap::new();
        h.insert("host", "127.0.0.1:19080".parse().unwrap());
        assert_eq!(external_base(&h), "http://127.0.0.1:19080");
        h.insert("x-forwarded-host", "raahi.example.com".parse().unwrap());
        h.insert("x-forwarded-proto", "https".parse().unwrap());
        assert_eq!(external_base(&h), "https://raahi.example.com");
    }

    #[test]
    fn sealed_flow_cookie_roundtrips_across_nodes_and_rejects_tampering() {
        let node_a = crate::auth::AuthState::with_cluster_secret(
            None,
            false,
            None,
            "cluster-a",
            Some("shared-cluster-secret"),
        );
        let node_b = crate::auth::AuthState::with_cluster_secret(
            None,
            false,
            None,
            "cluster-a",
            Some("shared-cluster-secret"),
        );
        let other = crate::auth::AuthState::with_cluster_secret(
            None,
            false,
            None,
            "cluster-a",
            Some("wrong-secret"),
        );
        let other_cluster = crate::auth::AuthState::with_cluster_secret(
            None,
            false,
            None,
            "cluster-b",
            Some("shared-cluster-secret"),
        );

        let now = 1_700_000_000;
        let flow = SealedLogin {
            state: "state-123".into(),
            nonce: "nonce-456".into(),
            pkce_verifier: "verifier-789".into(),
            redirect_uri: "https://raahi.example.com/api/v1/auth/sso/callback".into(),
            exp_unix: now + FLOW_TTL_SECS,
            policy_digest: "digest-1".into(),
        };

        let token = seal_flow(node_a.sso_cookie_key(), &flow).unwrap();

        // Separate instance sharing cluster_secret opens the cookie cleanly.
        let opened = open_flow(node_b.sso_cookie_key(), &token, now).unwrap();
        assert_eq!(opened, flow);
        assert!(digest_eq(&opened.state, "state-123"));
        assert!(!digest_eq(&opened.state, "wrong-state"));

        // Different secret or different cluster_id fails authentication (R2-11).
        assert!(open_flow(other.sso_cookie_key(), &token, now).is_err());
        assert!(open_flow(other_cluster.sso_cookie_key(), &token, now).is_err());

        // Expired token fails.
        assert!(open_flow(node_b.sso_cookie_key(), &token, now + FLOW_TTL_SECS).is_err());

        // Tampered token fails authentication.
        let mut raw = b64url_decode(&token).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0x01;
        let tampered = b64url(&raw);
        assert!(open_flow(node_b.sso_cookie_key(), &tampered, now).is_err());

        // Secure flag tracks x-forwarded-proto; clear cookie zeroes Max-Age.
        let mut headers = HeaderMap::new();
        assert!(!flow_cookie(&headers, &token, FLOW_TTL_SECS).contains("Secure"));
        headers.insert("x-forwarded-proto", "https".parse().unwrap());
        let set = flow_cookie(&headers, &token, FLOW_TTL_SECS);
        assert!(set.contains("HttpOnly"));
        assert!(set.contains("SameSite=Lax"));
        assert!(set.contains("Max-Age=600"));
        assert!(set.ends_with("; Secure"));
        assert!(flow_cookie(&headers, "", 0).contains("Max-Age=0"));
    }

    #[tokio::test]
    async fn delayed_discovery_for_superseded_provider_cannot_poison_cache() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicU64};
        use axum::{Router, routing::get};
        use tokio::net::TcpListener;
        use tokio::sync::{Notify, broadcast, watch};

        let entered_a = Arc::new(Notify::new());
        let release_a = Arc::new(Notify::new());

        let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_a = listener_a.local_addr().unwrap();
        let issuer_a = format!("http://{addr_a}");
        let issuer_a_resp = issuer_a.clone();
        let entered_a_srv = entered_a.clone();
        let release_a_srv = release_a.clone();
        let srv_a = tokio::spawn(async move {
            let app = Router::new().route(
                "/.well-known/openid-configuration",
                get(move || {
                    let iss = issuer_a_resp.clone();
                    let entered = entered_a_srv.clone();
                    let release = release_a_srv.clone();
                    async move {
                        entered.notify_one();
                        release.notified().await;
                        axum::Json(json!({
                            "issuer": iss,
                            "authorization_endpoint": format!("{iss}/auth"),
                            "token_endpoint": format!("{iss}/token"),
                            "jwks_uri": format!("{iss}/jwks"),
                        }))
                    }
                }),
            );
            let _ = axum::serve(listener_a, app).await;
        });

        let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_b = listener_b.local_addr().unwrap();
        let issuer_b = format!("http://{addr_b}");
        let issuer_b_resp = issuer_b.clone();
        let srv_b = tokio::spawn(async move {
            let app = Router::new().route(
                "/.well-known/openid-configuration",
                get(move || {
                    let iss = issuer_b_resp.clone();
                    async move {
                        axum::Json(json!({
                            "issuer": iss,
                            "authorization_endpoint": format!("{iss}/auth"),
                            "token_endpoint": format!("{iss}/token"),
                            "jwks_uri": format!("{iss}/jwks"),
                        }))
                    }
                }),
            );
            let _ = axum::serve(listener_b, app).await;
        });

        let cfg_a = SsoConfig {
            issuer: issuer_a.clone(),
            client_id: "client-a".into(),
            client_secret: "secret-a".into(),
            label: "Provider A".into(),
            auto_provision_role: None,
            allowed_domains: vec![],
        };
        let cfg_b = SsoConfig {
            issuer: issuer_b.clone(),
            client_id: "client-b".into(),
            client_secret: "secret-b".into(),
            label: "Provider B".into(),
            auto_provision_role: None,
            allowed_domains: vec![],
        };

        let store = raahi_store::Store::connect("sqlite::memory:").await.unwrap();
        let config = raahi_proxy::config_handle(raahi_core::ProxyConfig::default());
        let (_, discovery_handle, publisher, discovery_registry) =
            raahi_discovery::DiscoveryService::new(
                "sqlite::memory:".into(),
                store.clone(),
                config.clone(),
            );
        let (tx, _) = broadcast::channel(8);
        let (_sd_tx, sd_rx) = watch::channel(false);
        let state = AppState {
            store,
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
            auth: Arc::new(crate::auth::AuthState::new(None, false, Some(cfg_a.clone()))),
            cluster: raahi_cluster::ClusterHandle::standalone("test"),
            peer_client: raahi_cluster::PeerClient::default_with_secret(None),
            cluster_rpc_token: None,
            cluster_telemetry_token: None,
            primary_incarnation: String::new(),
            primary_url: None,
            cert_version: Arc::new(AtomicU64::new(0)),
            cluster_events_tx: tx,
            cluster_snapshot: Arc::new(arc_swap::ArcSwap::from_pointee(None)),
            applied_state: Arc::new(arc_swap::ArcSwap::from_pointee(
                crate::AppliedClusterState::default(),
            )),
            snapshot_build_lock: Arc::new(tokio::sync::Mutex::new(())),
            snapshot_dirty: Arc::new(AtomicBool::new(false)),
            published_cfg_version: Arc::new(AtomicU64::new(0)),
            published_cert_version: Arc::new(AtomicU64::new(0)),
            snapshot_notify: Arc::new(Notify::new()),
            sync_status: Arc::new(raahi_cluster::SnapshotSyncStatus::default()),
            listener_restart_required: Arc::new(AtomicBool::new(false)),
            listener_drift_reasons: Arc::new(std::sync::RwLock::new(Vec::new())),
            http3_bind_failed: Arc::new(AtomicBool::new(false)),
            ready: Arc::new(AtomicBool::new(true)),
            shutdown_rx: sd_rx,
        };

        // Start discovery for Provider A while Provider A is active.
        let state_a = state.clone();
        let cfg_a_task = cfg_a.clone();
        let task_a = tokio::spawn(async move { discover(&state_a, &cfg_a_task).await });

        // Wait until Provider A's HTTP handler is executing, then switch SSO to Provider B!
        entered_a.notified().await;
        state.auth.set_sso(Some(cfg_b.clone()));
        release_a.notify_one();

        let res_a = task_a.await.unwrap();
        assert!(
            matches!(res_a, Err(ApiError::Forbidden(_))),
            "R4-2: delayed discovery for superseded Provider A must fail, got {res_a:?}"
        );
        assert!(
            state.auth.discovery.lock().unwrap().is_none(),
            "R4-2: delayed discovery for Provider A must NOT poison discovery cache"
        );

        // Discovery for Provider B succeeds and caches Provider B's endpoints.
        let doc_b = discover(&state, &cfg_b).await.unwrap();
        assert_eq!(doc_b.issuer, issuer_b);
        assert_eq!(doc_b.token_endpoint, format!("{issuer_b}/token"));

        srv_a.abort();
        srv_b.abort();
    }
}
