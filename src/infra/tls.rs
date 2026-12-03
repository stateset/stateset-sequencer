//! Process-wide TLS provider for outbound connections.
//!
//! Recording traffic now to decrypt once a quantum computer exists is the
//! threat a post-quantum key exchange answers, so every outbound TLS client
//! (JWKS fetches, anchoring RPC, webhooks) offers an ML-KEM group first.
//!
//! This covers connections the sequencer opens. Connections it accepts are
//! terminated by whatever fronts it (ingress, load balancer or mesh), which
//! is configured outside this process.

use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::{CipherSuite, SupportedCipherSuite};

use crate::crypto::pqc_signing::PROFILE_CNSA2;

/// Key-exchange groups in preference order for a security profile.
///
/// - `cnsa-2.0`: ML-KEM-1024 (CNSA 2.0), then ECDH on P-384 (CNSA 1.0) for
///   servers with no post-quantum support. Nothing else is offered: X25519,
///   P-256 and the ML-KEM-768 hybrids are outside both suites, and NSA's
///   guidance is to remove them rather than leave them as defaults.
/// - every other profile: the hybrid X25519MLKEM768 group first, which is the
///   post-quantum group servers most widely support today, then the library
///   defaults.
fn kx_groups(profile: &str) -> Vec<&'static dyn SupportedKxGroup> {
    if profile == PROFILE_CNSA2 {
        return vec![kx_group::MLKEM1024, kx_group::SECP384R1];
    }
    aws_lc_rs::default_provider().kx_groups
}

/// Cipher suites for a security profile. `cnsa-2.0` keeps only AES-256-GCM
/// with SHA-384, in TLS 1.3 and in the TLS 1.2 ECDHE suites CNSA 1.0 allows.
fn cipher_suites(profile: &str) -> Vec<SupportedCipherSuite> {
    let all = aws_lc_rs::default_provider().cipher_suites;
    if profile != PROFILE_CNSA2 {
        return all;
    }
    all.into_iter()
        .filter(|suite| {
            matches!(
                suite.suite(),
                CipherSuite::TLS13_AES_256_GCM_SHA384
                    | CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
                    | CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
            )
        })
        .collect()
}

/// Build the provider for a security profile.
pub fn crypto_provider(profile: &str) -> CryptoProvider {
    CryptoProvider {
        kx_groups: kx_groups(profile),
        cipher_suites: cipher_suites(profile),
        ..aws_lc_rs::default_provider()
    }
}

/// Install the provider as the process default. Returns `false` when another
/// provider was installed first, in which case that one stays in effect.
pub fn install_crypto_provider(profile: &str) -> bool {
    crypto_provider(profile).install_default().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;

    fn names(profile: &str) -> Vec<NamedGroup> {
        kx_groups(profile)
            .iter()
            .map(|group| group.name())
            .collect()
    }

    #[test]
    fn default_profiles_offer_a_post_quantum_hybrid_first() {
        for profile in ["legacy", "hybrid", "pqc-strict"] {
            assert_eq!(names(profile)[0], NamedGroup::X25519MLKEM768, "{profile}");
        }
    }

    #[test]
    fn cnsa2_offers_only_ml_kem_1024_and_p384() {
        assert_eq!(
            names(PROFILE_CNSA2),
            vec![NamedGroup::MLKEM1024, NamedGroup::secp384r1]
        );
    }

    #[test]
    fn cnsa2_offers_only_aes_256_gcm_sha384() {
        let suites: Vec<CipherSuite> = cipher_suites(PROFILE_CNSA2)
            .iter()
            .map(|suite| suite.suite())
            .collect();
        assert!(suites.contains(&CipherSuite::TLS13_AES_256_GCM_SHA384));
        assert_eq!(suites.len(), 3);
        for suite in suites {
            assert!(
                format!("{suite:?}").ends_with("AES_256_GCM_SHA384"),
                "{suite:?}"
            );
        }
        assert!(cipher_suites("hybrid").len() > 3);
    }
}
