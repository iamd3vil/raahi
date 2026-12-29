use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Deterministic short SHA-256 digest identifying one TLS-ALPN-01 challenge
/// certificate + private key pair (R3-8).
pub fn alpn_cert_digest(cert_pem: &str, key_pem: &str) -> String {
    let mut h = Sha256::new();
    h.update(cert_pem.as_bytes());
    h.update(b"\0");
    h.update(key_pem.as_bytes());
    h.finalize()
        .iter()
        .take(16)
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Async callback invoked by ACME after inserting a local TLS-ALPN-01 challenge
/// certificate and before calling `challenge.set_ready()`, allowing clustered
/// deployments to wait for peer propagation acknowledgements of the exact
/// `(domain, expected_digest)` pair (R3-8).
pub type AlpnPropagationBarrier =
    Arc<dyn Fn(&str, &str) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlpnChallengeCertificate {
    pub cert_pem: String,
    pub key_pem: String,
}

impl AlpnChallengeCertificate {
    pub fn digest(&self) -> String {
        alpn_cert_digest(&self.cert_pem, &self.key_pem)
    }
}

#[derive(Default)]
struct RegistryState {
    local: HashMap<String, AlpnChallengeCertificate>,
    peers: HashMap<String, HashMap<String, AlpnChallengeCertificate>>,
    propagation_barrier: Option<AlpnPropagationBarrier>,
}

#[derive(Clone, Default)]
pub struct AlpnChallengeRegistry {
    inner: Arc<RwLock<RegistryState>>,
    local_version: Arc<AtomicU64>,
}

impl AlpnChallengeRegistry {
    pub fn insert(&self, domain: &str, certificate: AlpnChallengeCertificate) {
        self.inner
            .write()
            .expect("ACME challenge registry poisoned")
            .local
            .insert(domain.to_ascii_lowercase(), certificate);
        self.local_version.fetch_add(1, Ordering::Release);
    }

    pub fn get(&self, domain: &str) -> Option<AlpnChallengeCertificate> {
        let key = domain.to_ascii_lowercase();
        let state = self.inner.read().expect("ACME challenge registry poisoned");
        if let Some(cert) = state.local.get(&key) {
            return Some(cert.clone());
        }
        state
            .peers
            .values()
            .find_map(|entries| entries.get(&key).cloned())
    }

    pub fn is_empty(&self) -> bool {
        let state = self.inner.read().expect("ACME challenge registry poisoned");
        state.local.is_empty() && state.peers.values().all(HashMap::is_empty)
    }

    pub fn remove(&self, domain: &str) {
        let removed = self
            .inner
            .write()
            .expect("ACME challenge registry poisoned")
            .local
            .remove(&domain.to_ascii_lowercase());
        if removed.is_some() {
            self.local_version.fetch_add(1, Ordering::Release);
        }
    }

    /// Snapshot of locally-inserted challenges only (for gossip export without re-gossiping peers).
    pub fn local_snapshot(&self) -> HashMap<String, AlpnChallengeCertificate> {
        self.inner
            .read()
            .expect("ACME challenge registry poisoned")
            .local
            .clone()
    }

    /// Monotonic version bumped whenever local challenges change.
    pub fn local_version(&self) -> u64 {
        self.local_version.load(Ordering::Acquire)
    }

    /// Replace all replicated challenges associated with `peer_id`.
    pub fn replace_peer_challenges(
        &self,
        peer_id: &str,
        entries: HashMap<String, AlpnChallengeCertificate>,
    ) {
        let mut state = self
            .inner
            .write()
            .expect("ACME challenge registry poisoned");
        if entries.is_empty() {
            state.peers.remove(peer_id);
        } else {
            let normalized = entries
                .into_iter()
                .map(|(domain, cert)| (domain.to_ascii_lowercase(), cert))
                .collect();
            state.peers.insert(peer_id.to_string(), normalized);
        }
    }

    /// Remove all replicated challenges associated with `peer_id`.
    pub fn remove_peer(&self, peer_id: &str) {
        self.inner
            .write()
            .expect("ACME challenge registry poisoned")
            .peers
            .remove(peer_id);
    }

    /// Install an optional async propagation barrier invoked before ACME signals
    /// TLS-ALPN-01 readiness to the CA.
    pub fn set_propagation_barrier(&self, barrier: AlpnPropagationBarrier) {
        self.inner
            .write()
            .expect("ACME challenge registry poisoned")
            .propagation_barrier = Some(barrier);
    }

    /// Wait for a locally inserted TLS-ALPN-01 challenge matching `expected_digest`
    /// to propagate to cluster peers, if a propagation barrier is installed.
    /// Returns `true` immediately in standalone mode (no barrier).
    pub async fn wait_propagated(&self, domain: &str, expected_digest: &str) -> bool {
        let barrier = self
            .inner
            .read()
            .expect("ACME challenge registry poisoned")
            .propagation_barrier
            .clone();
        match barrier {
            Some(f) => f(&domain.to_ascii_lowercase(), expected_digest).await,
            None => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AcmeChallenge;

    #[test]
    fn challenge_domains_are_case_insensitive() {
        let registry = AlpnChallengeRegistry::default();
        assert_eq!(registry.local_version(), 0);
        registry.insert(
            "Example.COM",
            AlpnChallengeCertificate {
                cert_pem: "cert".into(),
                key_pem: "key".into(),
            },
        );
        assert_eq!(registry.local_version(), 1);
        assert_eq!(registry.get("example.com").unwrap().cert_pem, "cert");
        assert!(!registry.is_empty());

        registry.remove("missing.com");
        assert_eq!(registry.local_version(), 1);

        registry.remove("EXAMPLE.com");
        assert_eq!(registry.local_version(), 2);
        assert!(registry.get("example.com").is_none());
        assert!(registry.is_empty());
    }

    #[test]
    fn peer_challenges_are_isolated_from_local_snapshot_and_version() {
        let registry = AlpnChallengeRegistry::default();
        let peer_cert = AlpnChallengeCertificate {
            cert_pem: "peer-cert".into(),
            key_pem: "peer-key".into(),
        };
        let local_cert = AlpnChallengeCertificate {
            cert_pem: "local-cert".into(),
            key_pem: "local-key".into(),
        };

        let mut peer_entries = HashMap::new();
        peer_entries.insert("Peer.Example.COM".into(), peer_cert.clone());
        registry.replace_peer_challenges("node-b", peer_entries);

        assert_eq!(registry.local_version(), 0);
        assert!(registry.local_snapshot().is_empty());
        assert!(!registry.is_empty());
        assert_eq!(registry.get("peer.example.com"), Some(peer_cert.clone()));

        // Local entries take precedence over peer entries for the same domain.
        registry.insert("peer.example.com", local_cert.clone());
        assert_eq!(registry.local_version(), 1);
        assert_eq!(registry.get("peer.example.com"), Some(local_cert));
        assert_eq!(registry.local_snapshot().len(), 1);

        // Removing the local entry falls back to the peer entry.
        registry.remove("peer.example.com");
        assert_eq!(registry.local_version(), 2);
        assert_eq!(registry.get("peer.example.com"), Some(peer_cert));

        // Removing the peer clears it cleanly.
        registry.remove_peer("node-b");
        assert!(registry.get("peer.example.com").is_none());
        assert!(registry.is_empty());

        // Serde roundtrip for certificate.
        let orig = AlpnChallengeCertificate {
            cert_pem: "c".into(),
            key_pem: "k".into(),
        };
        let json = serde_json::to_string(&orig).unwrap();
        let back: AlpnChallengeCertificate = serde_json::from_str(&json).unwrap();
        assert_eq!(back, orig);
    }

    #[test]
    fn challenge_names_follow_acme_conventions() {
        assert_eq!(
            serde_json::to_string(&AcmeChallenge::Dns01).unwrap(),
            "\"dns-01\""
        );
        assert_eq!(
            serde_json::to_string(&AcmeChallenge::TlsAlpn01).unwrap(),
            "\"tls-alpn-01\""
        );
    }
}
