//! Cluster configuration types, domain-separated key derivation, URL policy validation,
//! and fail-closed secret verification.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// HTTP header carrying the derived cluster RPC authentication token on internal endpoints.
pub const CLUSTER_SECRET_HEADER: &str = "X-Raahi-Cluster-Secret";

/// Headers returned on `/internal/cluster/snapshot` (both `200` and `304`) so Workers
/// update advertised revision numbers even when content is unchanged.
pub const HEADER_CONFIG_VERSION: &str = "x-raahi-config-version";
pub const HEADER_CERT_VERSION: &str = "x-raahi-cert-version";
pub const HEADER_INCARNATION: &str = "x-raahi-incarnation";

type HmacSha256 = Hmac<Sha256>;

/// Node role within a Raahi cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClusterRole {
    #[default]
    Standalone,
    Primary,
    Worker,
}

impl fmt::Display for ClusterRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl ClusterRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standalone => "standalone",
            Self::Primary => "primary",
            Self::Worker => "worker",
        }
    }
}

impl FromStr for ClusterRole {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "standalone" => Ok(Self::Standalone),
            "primary" => Ok(Self::Primary),
            "worker" => Ok(Self::Worker),
            other => Err(format!(
                "invalid cluster role '{other}' (expected standalone, primary, or worker)"
            )),
        }
    }
}

/// Configuration for cluster membership, gossip, snapshot sync, and peer RPC.
#[derive(Clone, Serialize, Deserialize)]
pub struct ClusterConfig {
    pub role: ClusterRole,
    pub node_id: String,
    pub cluster_id: String,
    pub gossip_addr: Option<SocketAddr>,
    pub advertise_addr: Option<SocketAddr>,
    pub seeds: Vec<String>,
    pub secret: Option<String>,
    pub primary_url: Option<String>,
    pub peer_admin_url: Option<String>,
    pub gossip_interval: Duration,
    pub snapshot_cache_path: Option<PathBuf>,
    /// Explicit opt-in to permit plaintext `http://` for non-loopback cluster URLs
    /// (for independently encrypted private overlays like WireGuard/mesh). Defaults to `false`.
    #[serde(default)]
    pub allow_insecure_http: bool,
    /// Minimum number of live gossip peers that must acknowledge an ACME TLS-ALPN-01
    /// challenge before signaling readiness to the CA (0 = all currently live peers, R4-10).
    #[serde(default)]
    pub min_alpn_peers: usize,
}

impl fmt::Debug for ClusterConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClusterConfig")
            .field("role", &self.role)
            .field("node_id", &self.node_id)
            .field("cluster_id", &self.cluster_id)
            .field("gossip_addr", &self.gossip_addr)
            .field("advertise_addr", &self.advertise_addr)
            .field("seeds", &self.seeds)
            .field("secret", &self.secret.as_ref().map(|_| "<redacted>"))
            .field("primary_url", &self.primary_url)
            .field("peer_admin_url", &self.peer_admin_url)
            .field("gossip_interval", &self.gossip_interval)
            .field("snapshot_cache_path", &self.snapshot_cache_path)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .finish()
    }
}

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            role: ClusterRole::Standalone,
            node_id: default_node_id(),
            cluster_id: "raahi".to_string(),
            gossip_addr: None,
            advertise_addr: None,
            seeds: Vec::new(),
            secret: None,
            primary_url: None,
            peer_admin_url: None,
            gossip_interval: Duration::from_millis(200),
            snapshot_cache_path: None,
            allow_insecure_http: false,
            min_alpn_peers: 0,
        }
    }
}

impl ClusterConfig {
    /// Address advertised to peers for Chitchat gossip (defaults to `gossip_addr`).
    pub fn effective_advertise_addr(&self) -> Option<SocketAddr> {
        self.advertise_addr.or(self.gossip_addr)
    }

    /// Returns the derived privileged replication/auth RPC token if a secret is configured.
    pub fn rpc_token(&self) -> Option<String> {
        normalize_secret(self.secret.as_deref())
            .map(|secret| derive_rpc_token(&self.cluster_id, secret))
    }

    /// Returns the derived least-privileged telemetry RPC token (for metrics/requests scatter-gather).
    pub fn telemetry_token(&self) -> Option<String> {
        normalize_secret(self.secret.as_deref())
            .map(|secret| derive_telemetry_token(&self.cluster_id, secret))
    }

    /// Backwards-compatible alias for [`Self::rpc_token`].
    pub fn cluster_secret_header_value(&self) -> Option<String> {
        self.rpc_token()
    }

    /// Derives the 32-byte ChaCha20-Poly1305 key used by [`crate::EncryptedUdpTransport`].
    pub fn gossip_aead_key(&self) -> Option<[u8; 32]> {
        normalize_secret(self.secret.as_deref())
            .map(|secret| derive_gossip_key(&self.cluster_id, secret))
    }

    /// Computes the Chitchat `cluster_id`.
    pub fn chitchat_cluster_id(&self) -> String {
        match normalize_secret(self.secret.as_deref()) {
            Some(secret) => {
                let tag = hex::encode(
                    &hmac_sha256(secret, b"raahi-chitchat-id-v1:", &self.cluster_id)[..8],
                );
                format!("{}:{tag}", self.cluster_id)
            }
            None => self.cluster_id.clone(),
        }
    }
}

fn hmac_sha256(secret: &str, domain: &[u8], context: &str) -> [u8; 32] {
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts keys of any length");
    mac.update(domain);
    mac.update(context.as_bytes());
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    out
}

/// Derive the 32-byte ChaCha20-Poly1305 key for authenticated/encrypted gossip UDP packets.
pub fn derive_gossip_key(cluster_id: &str, secret: &str) -> [u8; 32] {
    hmac_sha256(secret, b"raahi-gossip-aead-v1:", cluster_id)
}

/// Derive the privileged bearer token for snapshot replication and primary auth RPCs.
pub fn derive_rpc_token(cluster_id: &str, secret: &str) -> String {
    hex::encode(hmac_sha256(secret, b"raahi-cluster-rpc-v1:", cluster_id))
}

/// Derive the read-only telemetry bearer token for `/internal/cluster/{metrics,requests}`.
/// Separated from [`derive_rpc_token`] so peer telemetry scatter-gather cannot be used to
/// fetch snapshots or invoke privileged primary auth endpoints.
pub fn derive_telemetry_token(cluster_id: &str, secret: &str) -> String {
    hex::encode(hmac_sha256(
        secret,
        b"raahi-cluster-telemetry-v1:",
        cluster_id,
    ))
}

/// Derive the 32-byte AEAD key for authenticated snapshot disk cache envelopes.
pub fn derive_cache_key(cluster_id: &str, secret: &str) -> [u8; 32] {
    hmac_sha256(secret, b"raahi-snapshot-cache-v1:", cluster_id)
}

/// Derive the cluster-scoped 32-byte AEAD key for stateless OIDC flow cookies.
pub fn derive_sso_key(cluster_id: &str, secret: &str) -> [u8; 32] {
    hmac_sha256(secret, b"raahi-sso-cookie-v2:", cluster_id)
}

/// Derive the cluster-scoped 32-byte AEAD key for stateless cluster admin session cookies.
pub fn derive_session_key(cluster_id: &str, secret: &str) -> [u8; 32] {
    hmac_sha256(secret, b"raahi-cluster-session-v2:", cluster_id)
}

/// Fail-closed constant-time verification for `X-Raahi-Cluster-Secret`.
///
/// When `expected_token` is `None` or empty, this ALWAYS returns `false`.
pub fn verify_cluster_secret(expected_token: Option<&str>, got: Option<&str>) -> bool {
    let Some(expected) = normalize_secret(expected_token) else {
        return false;
    };
    let Some(got) = got.filter(|s| !s.is_empty()) else {
        return false;
    };
    let expected_hash = Sha256::digest(expected.as_bytes());
    let got_hash = Sha256::digest(got.as_bytes());
    expected_hash.ct_eq(&got_hash).into()
}

/// Validate a peer or primary HTTP base URL with strict transport policy.
///
/// Requires `https://` for non-loopback hosts unless `allow_insecure_http` is true.
/// Loopback hosts (`localhost`, `127.0.0.0/8`, `::1`) permit `http://` for local dev/tests.
pub fn validate_peer_url_with_policy(raw: &str, allow_insecure_http: bool) -> Result<String, String> {
    let trimmed = raw.trim();
    let parsed = url::Url::parse(trimmed).map_err(|e| format!("invalid peer URL '{trimmed}': {e}"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "peer URL '{trimmed}' must use http or https scheme"
        ));
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(format!("peer URL '{trimmed}' must include a host"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!(
            "peer URL '{trimmed}' must not embed credentials"
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(format!(
            "peer URL '{trimmed}' must not contain a query string or fragment"
        ));
    }
    let normalized = parsed.as_str().trim_end_matches('/').to_string();
    if parsed.scheme() == "http" && !is_loopback_url(&normalized) && !allow_insecure_http {
        return Err(format!(
            "plaintext http:// is rejected for non-loopback cluster URL '{trimmed}' (use https:// or opt in with --allow-insecure-cluster-http)"
        ));
    }
    Ok(normalized)
}

/// Validate a peer or primary URL with the default secure transport policy (HTTPS required
/// for non-loopback hosts).
pub fn validate_peer_url(raw: &str) -> Result<String, String> {
    validate_peer_url_with_policy(raw, false)
}

/// Returns `true` if `raw` points to a loopback host (`localhost`, `127.0.0.0/8`, `::1`).
pub fn is_loopback_url(raw: &str) -> bool {
    let Ok(parsed) = url::Url::parse(raw.trim()) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let clean = host.trim_start_matches('[').trim_end_matches(']');
    clean.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn normalize_secret(secret: Option<&str>) -> Option<&str> {
    secret.filter(|s| !s.is_empty())
}

/// Generates a random 128-bit hex incarnation identifier.
pub fn random_incarnation() -> String {
    let mut rnd = [0u8; 16];
    rand::rng().fill_bytes(&mut rnd);
    hex::encode(rnd)
}

/// Generates a default node identifier from the local hostname and a short random hex suffix.
pub fn default_node_id() -> String {
    let host = std::env::var("HOSTNAME")
        .ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "node".to_string());
    let clean_host: String = host
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let mut rnd = [0u8; 3];
    rand::rng().fill_bytes(&mut rnd);
    format!("{clean_host}-{}", hex::encode(rnd))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_roundtrip_and_display() {
        for (raw, expected) in [
            ("standalone", ClusterRole::Standalone),
            ("PRIMARY", ClusterRole::Primary),
            (" Worker ", ClusterRole::Worker),
        ] {
            assert_eq!(ClusterRole::from_str(raw).unwrap(), expected);
        }
        assert_eq!(ClusterRole::Standalone.to_string(), "standalone");
        assert_eq!(ClusterRole::Primary.to_string(), "primary");
        assert_eq!(ClusterRole::Worker.to_string(), "worker");
        assert!(ClusterRole::from_str("leader").is_err());
    }

    #[test]
    fn secret_verification_fails_closed_when_unconfigured() {
        assert!(!verify_cluster_secret(None, None));
        assert!(!verify_cluster_secret(None, Some("anything")));
        assert!(!verify_cluster_secret(Some(""), None));
        assert!(!verify_cluster_secret(Some(""), Some("")));
        assert!(verify_cluster_secret(Some("s3cr3t"), Some("s3cr3t")));
        assert!(!verify_cluster_secret(Some("s3cr3t"), None));
        assert!(!verify_cluster_secret(Some("s3cr3t"), Some("s3cr3T")));
        assert!(!verify_cluster_secret(Some("s3cr3t"), Some("short")));
    }

    #[test]
    fn derived_keys_are_domain_and_cluster_separated_and_redacted() {
        let cfg = ClusterConfig {
            secret: Some("super-secret-value".into()),
            ..ClusterConfig::default()
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("super-secret-value"));
        assert!(dbg.contains("<redacted>"));

        let rpc = cfg.rpc_token().unwrap();
        let tel = cfg.telemetry_token().unwrap();
        assert_ne!(rpc, "super-secret-value");
        assert_ne!(rpc, tel);

        let gossip_key = derive_gossip_key("cluster-a", "super-secret-value");
        let sso_a = derive_sso_key("cluster-a", "super-secret-value");
        let sso_b = derive_sso_key("cluster-b", "super-secret-value");
        let sess_a = derive_session_key("cluster-a", "super-secret-value");
        let sess_b = derive_session_key("cluster-b", "super-secret-value");
        let cache_a = derive_cache_key("cluster-a", "super-secret-value");
        assert_ne!(gossip_key, sso_a);
        assert_ne!(gossip_key, sess_a);
        assert_ne!(sso_a, sess_a);
        assert_ne!(sso_a, sso_b, "SSO keys must be scoped to cluster_id");
        assert_ne!(sess_a, sess_b, "session keys must be scoped to cluster_id");
        assert_ne!(cache_a, gossip_key);
    }

    #[test]
    fn peer_url_validation_requires_https_for_non_loopback_by_default() {
        assert_eq!(
            validate_peer_url("https://10.0.0.1:9100/").unwrap(),
            "https://10.0.0.1:9100"
        );
        assert_eq!(
            validate_peer_url("http://127.0.0.1:9100").unwrap(),
            "http://127.0.0.1:9100"
        );
        // Non-loopback plaintext HTTP rejected by default (R2-7).
        assert!(validate_peer_url("http://10.0.0.1:9100").is_err());
        // Allowed only with explicit insecure opt-in.
        assert_eq!(
            validate_peer_url_with_policy("http://10.0.0.1:9100", true).unwrap(),
            "http://10.0.0.1:9100"
        );
        assert!(validate_peer_url("ftp://10.0.0.1:9100").is_err());
        assert!(validate_peer_url("https://user:pass@10.0.0.1:9100").is_err());
        assert!(validate_peer_url("https://10.0.0.1:9100?a=b").is_err());
    }
}
