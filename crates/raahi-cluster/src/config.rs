//! Cluster configuration types and secret verification helpers.

use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// HTTP header carrying the shared cluster secret on internal endpoints.
pub const CLUSTER_SECRET_HEADER: &str = "X-Raahi-Cluster-Secret";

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
#[derive(Debug, Clone, Serialize, Deserialize)]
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
        }
    }
}

impl ClusterConfig {
    /// Address advertised to peers for Chitchat gossip (defaults to `gossip_addr`).
    pub fn effective_advertise_addr(&self) -> Option<SocketAddr> {
        self.advertise_addr.or(self.gossip_addr)
    }

    /// Returns the effective cluster secret header value if a non-empty secret is configured.
    pub fn cluster_secret_header_value(&self) -> Option<String> {
        normalize_secret(self.secret.as_deref()).map(ToOwned::to_owned)
    }

    /// Computes the Chitchat `cluster_id`.
    ///
    /// When a non-empty shared secret is configured, domain-separates the cluster ID
    /// with a truncated HMAC-SHA256 tag so nodes with a mismatched secret are rejected
    /// during the Chitchat handshake.
    pub fn chitchat_cluster_id(&self) -> String {
        match normalize_secret(self.secret.as_deref()) {
            Some(secret) => {
                let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
                    .expect("HMAC accepts keys of any length");
                mac.update(b"raahi-chitchat-v1:");
                mac.update(self.cluster_id.as_bytes());
                let digest = mac.finalize().into_bytes();
                let tag = hex::encode(&digest[..8]);
                format!("{}:{tag}", self.cluster_id)
            }
            None => self.cluster_id.clone(),
        }
    }
}

/// Constant-time check for `X-Raahi-Cluster-Secret`.
///
/// When `expected` is `None` (or empty), authentication is disabled and this returns `true`.
pub fn verify_cluster_secret(expected: Option<&str>, got: Option<&str>) -> bool {
    let Some(expected) = normalize_secret(expected) else {
        return true;
    };
    let Some(got) = got else {
        return false;
    };
    // Compare SHA-256 digests in constant time so neither content nor length leaks.
    let expected_hash = Sha256::digest(expected.as_bytes());
    let got_hash = Sha256::digest(got.as_bytes());
    expected_hash.ct_eq(&got_hash).into()
}

fn normalize_secret(secret: Option<&str>) -> Option<&str> {
    secret.filter(|s| !s.is_empty())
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
    fn secret_verification_is_exact_and_optional() {
        assert!(verify_cluster_secret(None, None));
        assert!(verify_cluster_secret(None, Some("anything")));
        assert!(verify_cluster_secret(Some(""), None));
        assert!(verify_cluster_secret(Some("s3cr3t"), Some("s3cr3t")));
        assert!(!verify_cluster_secret(Some("s3cr3t"), None));
        assert!(!verify_cluster_secret(Some("s3cr3t"), Some("s3cr3T")));
        assert!(!verify_cluster_secret(Some("s3cr3t"), Some("short")));
    }

    #[test]
    fn chitchat_cluster_id_domain_separates_by_secret() {
        let base = ClusterConfig::default();
        assert_eq!(base.chitchat_cluster_id(), "raahi");

        let a = ClusterConfig {
            secret: Some("alpha".into()),
            ..ClusterConfig::default()
        };
        let b = ClusterConfig {
            secret: Some("beta".into()),
            ..ClusterConfig::default()
        };
        let a2 = ClusterConfig {
            secret: Some("alpha".into()),
            ..ClusterConfig::default()
        };

        assert_eq!(a.chitchat_cluster_id(), a2.chitchat_cluster_id());
        assert_ne!(a.chitchat_cluster_id(), b.chitchat_cluster_id());
        assert!(a.chitchat_cluster_id().starts_with("raahi:"));
    }

    #[test]
    fn default_node_id_is_non_empty() {
        let id1 = default_node_id();
        let id2 = default_node_id();
        assert!(!id1.is_empty());
        assert_ne!(id1, id2);
    }
}
