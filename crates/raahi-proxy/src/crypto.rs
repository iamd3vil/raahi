//! The process-wide rustls crypto provider.
//!
//! Raahi uses rustls's *ring* provider for cipher suites, signatures, certificate
//! verification and randomness. On top of that it adds the hybrid post-quantum key
//! exchange `X25519MLKEM768` from Graviola, which ring doesn't implement, and prefers
//! it over the classical groups. Clients that don't offer it get the same X25519 /
//! P-256 / P-384 key exchange as before.
//!
//! Graviola needs specific CPU features (x86_64: AES-NI, AVX2, ADX, BMI2, PCLMULQDQ;
//! aarch64: the ARMv8 crypto extensions) and panics without them, so the hybrid group
//! is only added after a runtime CPU check. On other CPUs and architectures the
//! provider is plain ring.

use rustls::NamedGroup;
use rustls::crypto::{CryptoProvider, SupportedKxGroup};

/// Install Raahi's provider as the rustls process default.
///
/// Call this at startup before anything else touches rustls. Pingora's TLS listener
/// and upstream connector and reqwest all build their configs from the process
/// default, and Pingora installs plain ring if no default is set yet. Later calls are
/// no-ops.
///
/// Returns whether the installed default prefers post-quantum key exchange. That is
/// false on an unsupported CPU, or if another provider was installed first.
pub fn install_crypto_provider() -> bool {
    let _ = provider().install_default();
    CryptoProvider::get_default().is_some_and(|p| prefers_post_quantum(p))
}

/// Raahi's rustls provider: ring, with `X25519MLKEM768` preferred when the CPU
/// supports Graviola.
pub fn provider() -> CryptoProvider {
    let mut provider = rustls::crypto::ring::default_provider();
    if let Some(hybrid) = post_quantum_kx_group() {
        provider.kx_groups.insert(0, hybrid);
    }
    provider
}

fn prefers_post_quantum(provider: &CryptoProvider) -> bool {
    provider
        .kx_groups
        .first()
        .is_some_and(|g| g.name() == NamedGroup::X25519MLKEM768)
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(crate) fn post_quantum_kx_group() -> Option<&'static dyn SupportedKxGroup> {
    graviola::util::is_cpu_supported().then_some(rustls_graviola::kx::X25519MLKEM768)
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(crate) fn post_quantum_kx_group() -> Option<&'static dyn SupportedKxGroup> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_group_is_preferred_when_cpu_supports_graviola() {
        let provider = provider();
        let names: Vec<NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
        if post_quantum_kx_group().is_some() {
            assert_eq!(
                names,
                [
                    NamedGroup::X25519MLKEM768,
                    NamedGroup::X25519,
                    NamedGroup::secp256r1,
                    NamedGroup::secp384r1,
                ]
            );
        } else {
            assert_eq!(
                names,
                [
                    NamedGroup::X25519,
                    NamedGroup::secp256r1,
                    NamedGroup::secp384r1
                ]
            );
        }
    }
}
