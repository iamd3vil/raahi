//! Declarative config endpoints: `POST /config/apply` reconciles the store
//! against a name-keyed config file (JSON, YAML or HUML); `GET /config/current`
//! renders the current state as one.

use std::collections::HashSet;

use axum::Json;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::http::header::CONTENT_TYPE;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use raahi_core::*;
use raahi_discovery::DiscoveryRegistry;
use raahi_store::{ApplyReport, Store};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::{
    hash_password, reconcile_primary_auth_if_stale, validate_email, validate_password,
};
use crate::error::{ApiError, ApiResult};
use crate::handlers::{
    LISTENER_NOTE, ensure_wasm_module_exists_in_store, stored_secret,
    validate_acme_certificate_in_store, validate_discovery_source_with_registry,
    validate_plugin_config, validate_route_paths,
};
use crate::{AppState, notify_auth_changed, reload, reload_certs, sha256_hex};

#[derive(Deserialize)]
pub struct ApplyQuery {
    #[serde(default)]
    dry_run: bool,
}

pub async fn apply(
    State(s): State<AppState>,
    Query(q): Query<ApplyQuery>,
    headers: HeaderMap,
    body: String,
) -> ApiResult<Json<Value>> {
    let format = match headers.get(CONTENT_TYPE) {
        None => ConfigFormat::Json,
        Some(v) => v
            .to_str()
            .ok()
            .and_then(ConfigFormat::from_content_type)
            .ok_or_else(|| {
                ApiError::BadRequest(
                    "Content-Type must be application/json, application/yaml or application/huml"
                        .into(),
                )
            })?,
    };
    let mut doc = parse_config(&body, format)
        .map_err(|e| ApiError::BadRequest(format!("invalid config: {e}")))?;
    prepare(&s.store, &s.discovery_registry, &mut doc).await?;

    let report = s.store.apply_config(&doc, q.dry_run).await?;
    if !report.dry_run && !report.changes.is_empty() {
        reload(&s).await?;
        if report.touched("certificate") || report.active_cert_changed {
            reload_certs(&s).await?;
        }
        if report.touched("certificate") || report.touched("acme") || report.touched("acme_eab") {
            s.acme_handle.trigger();
        }
        if report.touched("discovery_source") {
            s.discovery_handle.trigger(None).await;
        }
        if report.touched("admin_token") || report.touched("sso") || report.touched("user") {
            reconcile_primary_auth_if_stale(&s).await?;
            let _ = notify_auth_changed(&s).await;
        }
    }
    let mut out = json!(report);
    if report.touched("stream_route") || report.listeners_changed {
        out["note"] = json!(LISTENER_NOTE);
    }
    Ok(Json(out))
}

/// Validate and apply a parsed declarative config document directly against SQLite
/// during process startup (`raahi --config <FILE>`). Uses the exact same validation
/// and transactional reconciliation as `POST /api/v1/config/apply`.
pub async fn apply_startup_config(
    store: &Store,
    discovery_registry: &DiscoveryRegistry,
    doc: &mut ConfigDoc,
) -> ApiResult<ApplyReport> {
    prepare(store, discovery_registry, doc).await?;
    Ok(store.apply_config(doc, false).await?)
}

/// The same per-entity checks the CRUD endpoints run, plus converting credential
/// secrets to their stored form. Runs before the store transaction so bcrypt
/// doesn't hold SQLite's write lock.
async fn prepare(
    store: &Store,
    discovery_registry: &DiscoveryRegistry,
    doc: &mut ConfigDoc,
) -> ApiResult<()> {
    // 1. Validate and normalize WASM modules before plugin validation so a single
    //    config file can declare both a WASM module and a plugin that uses it.
    let declared_wasm_names: Option<HashSet<String>> = if let Some(modules) = &mut doc.wasm_modules
    {
        let mut names = HashSet::with_capacity(modules.len());
        for m in modules {
            let name = m.name.trim().to_string();
            if name.is_empty() {
                return Err(ApiError::BadRequest("wasm module needs a name".into()));
            }
            if m.file.as_deref().is_some_and(|f| !f.trim().is_empty()) {
                return Err(ApiError::BadRequest(format!(
                    "wasm module '{name}': 'file' is resolved locally by 'raahi apply' and 'raahi --config'; pass 'wasm_base64' or 'wat' when calling the HTTP API directly"
                )));
            }
            let has_b64 = m
                .wasm_base64
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            let has_wat = m.wat.as_deref().is_some_and(|s| !s.trim().is_empty());
            if has_b64 && has_wat {
                return Err(ApiError::BadRequest(format!(
                    "wasm module '{name}': provide only one of wasm_base64 or wat"
                )));
            }
            if has_b64 {
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(m.wasm_base64.as_deref().unwrap().trim())
                    .map_err(|e| {
                        ApiError::BadRequest(format!("wasm module '{name}': invalid base64: {e}"))
                    })?;
                raahi_proxy::validate_wasm(&bytes)
                    .map_err(|e| ApiError::BadRequest(format!("wasm module '{name}': {e}")))?;
            } else if has_wat {
                let bytes = raahi_proxy::wat_to_wasm(m.wat.as_deref().unwrap())
                    .map_err(|e| ApiError::BadRequest(format!("wasm module '{name}': {e}")))?;
                raahi_proxy::validate_wasm(&bytes)
                    .map_err(|e| ApiError::BadRequest(format!("wasm module '{name}': {e}")))?;
                m.wasm_base64 = Some(base64::engine::general_purpose::STANDARD.encode(&bytes));
                m.wat = None;
            }
            m.name = name.clone();
            names.insert(name);
        }
        Some(names)
    } else {
        None
    };

    // 2. Validate and normalize ACME EAB entries before certificate validation so
    //    ZeroSSL EAB + ZeroSSL certificate can be declared together.
    let mut declared_eab_dirs: Option<HashSet<String>> = None;
    if let Some(acme) = &mut doc.acme
        && let Some(eab) = &mut acme.eab
    {
        let mut dirs = HashSet::with_capacity(eab.len());
        for entry in eab {
            raahi_acme::validate_directory_url(&entry.directory_url).map_err(|e| {
                ApiError::BadRequest(format!("acme eab '{}': {e}", entry.directory_url))
            })?;
            let normalized_dir =
                raahi_acme::normalize_directory_url(&entry.directory_url).to_string();
            entry.directory_url = normalized_dir.clone();
            if entry.key_id.trim().is_empty() {
                return Err(ApiError::BadRequest(format!(
                    "acme eab '{normalized_dir}': key_id is required"
                )));
            }
            if let Some(hmac) = entry
                .hmac_key
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let normalized = raahi_acme::normalize_eab_credentials(&AcmeEabCredentials {
                    directory_url: entry.directory_url.clone(),
                    key_id: entry.key_id.clone(),
                    hmac_key: hmac.to_string(),
                })
                .map_err(|e| ApiError::BadRequest(format!("acme eab '{normalized_dir}': {e}")))?;
                entry.directory_url = normalized.directory_url;
                entry.key_id = normalized.key_id;
                entry.hmac_key = Some(normalized.hmac_key);
            } else {
                entry.key_id = entry.key_id.trim().to_string();
                entry.hmac_key = None;
            }
            dirs.insert(entry.directory_url.clone());
        }
        declared_eab_dirs = Some(dirs);
    }

    // 3. Validate global listener settings.
    if let Some(settings) = &doc.settings {
        if let Some(addr) = &settings.proxy_http_addr {
            let trimmed = addr.trim();
            if trimmed.parse::<std::net::SocketAddr>().is_err() {
                return Err(ApiError::BadRequest(format!(
                    "settings.proxy_http_addr '{addr}' is not a valid socket address (host:port)"
                )));
            }
        }
        if let Some(addr) = &settings.proxy_https_addr {
            let trimmed = addr.trim();
            if !trimmed.is_empty() && trimmed.parse::<std::net::SocketAddr>().is_err() {
                return Err(ApiError::BadRequest(format!(
                    "settings.proxy_https_addr '{addr}' is not a valid socket address (host:port)"
                )));
            }
        }
        if let Some(addr) = &settings.admin_addr {
            let trimmed = addr.trim();
            if trimmed.parse::<std::net::SocketAddr>().is_err() {
                return Err(ApiError::BadRequest(format!(
                    "settings.admin_addr '{addr}' is not a valid socket address (host:port)"
                )));
            }
        }
    }

    // 4. Validate and prepare management auth (admin_token, SSO, users).
    if let Some(auth) = &mut doc.auth {
        if let Some(token) = &mut auth.admin_token {
            let trimmed = token.trim();
            *token = if trimmed.is_empty() {
                String::new()
            } else {
                sha256_hex(trimmed)
            };
        }
        let existing_sso = store.get_sso_config().await?;
        let effective_sso_enabled = if let Some(sso) = &auth.sso {
            if sso.enabled {
                let issuer = sso.issuer.trim().trim_end_matches('/');
                let url = reqwest::Url::parse(issuer).map_err(|_| {
                    ApiError::BadRequest("auth.sso: issuer must be an absolute URL".into())
                })?;
                let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
                if url.scheme() != "https" && !(url.scheme() == "http" && loopback) {
                    return Err(ApiError::BadRequest(
                        "auth.sso: issuer must use https (http is allowed for localhost only)"
                            .into(),
                    ));
                }
                if sso.client_id.trim().is_empty() {
                    return Err(ApiError::BadRequest(
                        "auth.sso: client_id is required".into(),
                    ));
                }
                if sso.client_secret.as_deref().is_none_or(str::is_empty)
                    && existing_sso
                        .as_ref()
                        .is_none_or(|c| c.client_secret.is_empty())
                {
                    return Err(ApiError::BadRequest(
                        "auth.sso: client_secret is required".into(),
                    ));
                }
                true
            } else {
                false
            }
        } else {
            existing_sso.is_some()
        };

        if let Some(users) = &mut auth.users {
            for u in users {
                validate_email(&u.email)
                    .map_err(|e| context(e, &format!("auth.users '{}'", u.email)))?;
                let normalized_email = raahi_store::normalize_email(&u.email);
                let existing = store.get_user_by_email(&normalized_email).await?;
                let existing_hash = match &existing {
                    Some(e) => store.get_user_password_hash(e.id).await?,
                    None => None,
                };
                match u.password.as_deref() {
                    Some(pw) => {
                        validate_password(pw)
                            .map_err(|e| context(e, &format!("auth.users '{}'", u.email)))?;
                        let unchanged = if let Some(ref hash) = existing_hash {
                            let pw_owned = pw.to_string();
                            let hash_owned = hash.clone();
                            tokio::task::spawn_blocking(move || {
                                bcrypt::verify(pw_owned, &hash_owned).unwrap_or(false)
                            })
                            .await
                            .unwrap_or(false)
                        } else {
                            false
                        };
                        u.password = if unchanged {
                            existing_hash
                        } else {
                            Some(hash_password(pw.to_string()).await?)
                        };
                    }
                    None => {
                        if existing.is_none() && !effective_sso_enabled {
                            return Err(ApiError::BadRequest(format!(
                                "auth.users '{}': a password is required until SSO is configured",
                                u.email
                            )));
                        }
                    }
                }
            }
        }
    }

    for svc in doc.services.iter().flatten() {
        for d in &svc.discovery {
            validate_discovery_source_with_registry(discovery_registry, &d.spec())
                .map_err(|e| context(e, &svc.name))?;
        }
    }

    let global = doc
        .plugins
        .iter()
        .flatten()
        .map(|p| (p, "(global)".to_string()));
    let service = doc.services.iter().flatten().flat_map(|s| {
        s.plugins
            .iter()
            .map(|p| (p, format!("on service {}", s.name)))
    });
    let route = doc.routes.iter().flatten().flat_map(|r| {
        r.plugins
            .iter()
            .map(|p| (p, format!("on route {}", r.name)))
    });
    // Collected so no closure-holding iterator lives across the awaits below.
    let plugins: Vec<_> = global.chain(service).chain(route).collect();
    for (p, owner) in plugins {
        let what = format!("plugin {} {owner}", p.plugin_type.as_str());
        validate_plugin_config(p.plugin_type, &p.config).map_err(|e| context(e, &what))?;
        if p.plugin_type == PluginType::Wasm {
            if let Some(names) = &declared_wasm_names {
                let name = p.config["module"].as_str().unwrap_or("");
                if !names.contains(name) {
                    return Err(ApiError::BadRequest(format!(
                        "{what}: wasm module '{name}' not found"
                    )));
                }
            } else {
                ensure_wasm_module_exists_in_store(store, p.plugin_type, &p.config)
                    .await
                    .map_err(|e| context(e, &what))?;
            }
        }
    }

    for r in doc.routes.iter().flatten() {
        validate_route_paths(&r.paths).map_err(|e| context(e, &format!("route {}", r.name)))?;
        if r.splits.iter().any(|sp| sp.weight < 1) {
            return Err(ApiError::BadRequest(format!(
                "route {}: split weights must be >= 1",
                r.name
            )));
        }
    }
    for r in doc.stream_routes.iter().flatten() {
        if r.listen_addr.parse::<std::net::SocketAddr>().is_err() {
            return Err(ApiError::BadRequest(format!(
                "stream route {}: listen_addr '{}' is not a valid socket address (host:port)",
                r.name, r.listen_addr
            )));
        }
    }

    if let Some(certs) = &doc.certificates {
        let existing = store.list_certificates().await?;
        for c in certs {
            let what = format!("certificate {}", c.name);
            if let Some(config) = &c.acme_config {
                if c.cert_pem.is_some() || c.key_pem.is_some() {
                    return Err(ApiError::BadRequest(format!(
                        "{what}: ACME certificates must not include cert_pem or key_pem"
                    )));
                }
                let dir = raahi_acme::normalize_directory_url(&config.directory_url);
                let eab_in_doc = declared_eab_dirs
                    .as_ref()
                    .is_some_and(|dirs| dirs.contains(dir));
                if eab_in_doc {
                    raahi_acme::validate_config(&c.sni, config)
                        .map_err(|e| ApiError::BadRequest(format!("{what}: {e}")))?;
                } else {
                    validate_acme_certificate_in_store(store, &c.sni, config)
                        .await
                        .map_err(|e| context(e, &what))?;
                }
            } else if c.cert_pem.is_some() || c.key_pem.is_some() {
                // Validate the pair that will be stored, filling an omitted half
                // from the existing manual certificate.
                let stored = existing
                    .iter()
                    .find(|e| e.name == c.name && e.acme_config.is_none());
                let cert = c
                    .cert_pem
                    .as_deref()
                    .or(stored.map(|e| e.cert_pem.as_str()));
                let key = c.key_pem.as_deref().or(stored.map(|e| e.key_pem.as_str()));
                raahi_proxy::validate_cert(cert.unwrap_or(""), key.unwrap_or(""))
                    .map_err(|e| ApiError::BadRequest(format!("{what}: {e}")))?;
            }
        }
    }

    if let Some(consumers) = &mut doc.consumers {
        let existing = store.list_all_credentials().await?;
        for c in consumers {
            for cr in &mut c.credentials {
                let what = format!(
                    "{} credential for {}",
                    cr.credential_type.as_str(),
                    c.username
                );
                if cr.credential_type == CredentialType::KeyAuth {
                    cr.secret = None;
                    continue;
                }
                let Some(secret) = cr.secret.as_deref() else {
                    if cr.algorithm.is_some() {
                        return Err(ApiError::BadRequest(format!(
                            "{what}: algorithm needs a secret"
                        )));
                    }
                    continue; // keep the stored secret
                };
                // Re-hashing would change the stored bcrypt hash on every apply;
                // keep it while the password still matches.
                let current = existing.iter().find(|e| {
                    e.credential_type == cr.credential_type && e.identifier == cr.identifier
                });
                let unchanged = cr.credential_type == CredentialType::BasicAuth
                    && current
                        .and_then(|e| e.secret.as_deref())
                        .is_some_and(|hash| bcrypt::verify(secret, hash).unwrap_or(false));
                cr.secret = if unchanged {
                    current.and_then(|e| e.secret.clone())
                } else {
                    stored_secret(cr.credential_type, Some(secret), cr.algorithm.as_deref())
                        .map_err(|e| context(e, &what))?
                };
                cr.algorithm = None;
            }
        }
    }
    Ok(())
}

/// Prefix a validation error with the entity it came from.
fn context(error: ApiError, what: &str) -> ApiError {
    match error {
        ApiError::BadRequest(m) => ApiError::BadRequest(format!("{what}: {m}")),
        other => other,
    }
}

#[derive(Deserialize)]
pub struct CurrentQuery {
    format: Option<String>,
}

pub async fn current(
    State(s): State<AppState>,
    Query(q): Query<CurrentQuery>,
) -> ApiResult<Response> {
    let format = match q.format.as_deref() {
        None => ConfigFormat::Yaml,
        Some(name) => ConfigFormat::from_name(name)
            .ok_or_else(|| ApiError::BadRequest("format must be one of json, yaml, huml".into()))?,
    };
    let doc = s.store.current_config().await?;
    let text = render_config(&doc, format).map_err(ApiError::Internal)?;
    Ok(([(CONTENT_TYPE, format.content_type())], text).into_response())
}
