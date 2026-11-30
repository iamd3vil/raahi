//! Input specs for create/update operations. These are the user-settable subsets of
//! the entities (no `id`, no server-managed timestamps), deserialized directly from
//! API request bodies and consumed by the store. Updates are full replacements (PUT).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::Id;
use crate::model::*;

pub(crate) fn d_http() -> Protocol {
    Protocol::Http
}
pub(crate) fn d_connect() -> u64 {
    5_000
}
pub(crate) fn d_read() -> u64 {
    60_000
}
pub(crate) fn d_write() -> u64 {
    60_000
}
pub(crate) fn d_retries() -> u32 {
    1
}
pub(crate) fn d_weight() -> u32 {
    100
}
pub(crate) fn d_true() -> bool {
    true
}
pub(crate) fn d_obj() -> serde_json::Value {
    serde_json::json!({})
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServiceSpec {
    pub name: String,
    #[serde(default)]
    pub kind: ServiceKind,
    /// Absolute directory on the Raahi host. Required for static services.
    #[serde(default)]
    pub root: Option<String>,
    #[serde(default)]
    pub spa_fallback: bool,
    #[serde(default = "d_http")]
    pub protocol: Protocol,
    #[serde(default = "d_connect")]
    pub connect_timeout_ms: u64,
    #[serde(default = "d_read")]
    pub read_timeout_ms: u64,
    #[serde(default = "d_write")]
    pub write_timeout_ms: u64,
    #[serde(default = "d_retries")]
    pub retries: u32,
    #[serde(default)]
    pub lb_algorithm: LbAlgorithm,
    #[serde(default)]
    pub upstream_authority: Option<String>,
    #[serde(default)]
    pub tls_sni: Option<String>,
    /// Optional HTTP health-check path (e.g. `/healthz`); unset = TCP check.
    #[serde(default)]
    pub health_path: Option<String>,
}

impl ServiceSpec {
    pub fn validate(&self) -> Result<(), String> {
        match self.kind {
            ServiceKind::Static => {
                let root = self.root.as_deref().ok_or("static services require root")?;
                if root.trim().is_empty()
                    || root.contains('\0')
                    || !std::path::Path::new(root).is_absolute()
                {
                    return Err("static root must be an absolute directory path".into());
                }
            }
            ServiceKind::Proxy if self.root.is_some() || self.spa_fallback => {
                return Err("root and spa_fallback are only supported for static services".into());
            }
            ServiceKind::Proxy => {}
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TargetSpec {
    pub host: String,
    pub port: u16,
    #[serde(default = "d_weight")]
    pub weight: u32,
    #[serde(default)]
    pub priority: u16,
    #[serde(default = "d_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiscoverySourceSpec {
    pub name: String,
    pub provider: String,
    #[serde(default = "d_obj")]
    pub config: serde_json::Value,
    #[serde(default = "d_true")]
    pub enabled: bool,
    #[serde(default = "d_stale_after")]
    pub stale_after_ms: u64,
    #[serde(default = "d_removal_grace")]
    pub removal_grace_ms: u64,
}

pub(crate) fn d_stale_after() -> u64 {
    300_000
}

pub(crate) fn d_removal_grace() -> u64 {
    60_000
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouteSpec {
    pub name: String,
    pub service_id: Id,
    #[serde(default)]
    pub priority: i32,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub methods: Vec<String>,
    /// Header conditions (name -> exact value, `"*"` = any value).
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Weighted traffic splits; non-empty overrides `service_id`.
    #[serde(default)]
    pub splits: Vec<RouteSplit>,
    #[serde(default)]
    pub strip_path: bool,
    #[serde(default)]
    pub preserve_host: bool,
    #[serde(default = "d_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StreamRouteSpec {
    pub name: String,
    /// Local address the listener binds (must parse as a socket address).
    pub listen_addr: String,
    pub service_id: Id,
    #[serde(default = "d_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginSpec {
    #[serde(rename = "type")]
    pub plugin_type: PluginType,
    pub scope: PluginScope,
    #[serde(default)]
    pub service_id: Option<Id>,
    #[serde(default)]
    pub route_id: Option<Id>,
    #[serde(default = "d_obj")]
    pub config: serde_json::Value,
    #[serde(default)]
    pub ordering: i32,
    #[serde(default = "d_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsumerSpec {
    pub username: String,
    /// Group names for the `acl` plugin.
    #[serde(default)]
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialSpec {
    #[serde(rename = "type")]
    pub credential_type: CredentialType,
    /// API key (key-auth), username (basic-auth), or key claim value (jwt).
    pub identifier: String,
    /// basic-auth: plaintext password (hashed before storage).
    /// jwt: HMAC secret (HS*) or RSA public key PEM (RS256).
    /// key-auth: unused.
    #[serde(default)]
    pub secret: Option<String>,
    /// jwt only: HS256 (default) / HS384 / HS512 / RS256.
    #[serde(default)]
    pub algorithm: Option<String>,
}

/// Upload spec for a WASM module: either raw wasm (base64) or WAT source text.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmModuleSpec {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub wasm_base64: Option<String>,
    #[serde(default)]
    pub wat: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateSpec {
    pub name: String,
    #[serde(default)]
    pub sni: Vec<String>,
    #[serde(default)]
    pub cert_pem: String,
    #[serde(default)]
    pub key_pem: String,
    #[serde(default)]
    pub acme_config: Option<AcmeConfig>,
}

/// The import document — the same shape `GET /export` produces. Entity ids inside
/// are the *exporting* instance's ids; the importer remaps them.
#[derive(Debug, Clone, Deserialize)]
pub struct ImportDoc {
    pub raahi_export_version: u32,
    #[serde(default)]
    pub settings: Option<SettingsSpec>,
    #[serde(default)]
    pub services: Vec<ImportService>,
    #[serde(default)]
    pub discovery_sources: Vec<ImportDiscoverySource>,
    #[serde(default)]
    pub routes: Vec<Route>,
    #[serde(default)]
    pub stream_routes: Vec<StreamRoute>,
    #[serde(default)]
    pub plugins: Vec<Plugin>,
    #[serde(default)]
    pub consumers: Vec<ImportConsumer>,
    /// Raw values: certificates without `key_pem` (redacted exports) are skipped.
    #[serde(default)]
    pub certificates: Vec<serde_json::Value>,
    /// Raw values: `{name, description, wasm_base64}`.
    #[serde(default)]
    pub wasm_modules: Vec<serde_json::Value>,
    #[serde(default)]
    pub acme: Option<ImportAcmeState>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportAcmeState {
    #[serde(default)]
    pub eab_credentials: Vec<AcmeEabCredentials>,
    #[serde(default)]
    pub cloudflare_api_token: Option<String>,
    #[serde(default)]
    pub accounts: Vec<ImportAcmeAccount>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportAcmeAccount {
    pub directory_url: String,
    #[serde(default)]
    pub email: Option<String>,
    pub credentials: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ImportDiscoverySource {
    pub service_id: Id,
    pub source: DiscoverySource,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ImportService {
    pub service: Service,
    #[serde(default)]
    pub targets: Vec<Target>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ImportConsumer {
    pub consumer: Consumer,
    #[serde(default)]
    pub credentials: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettingsSpec {
    pub proxy_http_addr: String,
    #[serde(default)]
    pub proxy_https_addr: Option<String>,
    pub admin_addr: String,
    #[serde(default)]
    pub default_lb: LbAlgorithm,
    #[serde(default)]
    pub active_certificate_id: Option<Id>,
    #[serde(default)]
    pub http3_enabled: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_http3_defaults_to_false_for_legacy_payloads() {
        assert!(!Settings::default().http3_enabled);

        let legacy = serde_json::json!({
            "proxy_http_addr": "0.0.0.0:8080",
            "proxy_https_addr": "0.0.0.0:8443",
            "admin_addr": "127.0.0.1:9080",
            "default_lb": "round_robin",
            "active_certificate_id": null
        });
        let settings: Settings = serde_json::from_value(legacy.clone()).unwrap();
        assert!(!settings.http3_enabled);

        let spec: SettingsSpec = serde_json::from_value(serde_json::json!({
            "proxy_http_addr": "0.0.0.0:8080",
            "admin_addr": "127.0.0.1:9080"
        }))
        .unwrap();
        assert!(!spec.http3_enabled);

        let doc: ImportDoc = serde_json::from_value(serde_json::json!({
            "raahi_export_version": 1,
            "settings": legacy
        }))
        .unwrap();
        assert!(!doc.settings.unwrap().http3_enabled);

        let enabled: SettingsSpec = serde_json::from_value(serde_json::json!({
            "proxy_http_addr": "0.0.0.0:8080",
            "admin_addr": "127.0.0.1:9080",
            "http3_enabled": true
        }))
        .unwrap();
        assert!(enabled.http3_enabled);
    }
}
