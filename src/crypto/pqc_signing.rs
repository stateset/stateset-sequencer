//! Post-quantum signature verification for VES-PQC-1.
//!
//! Extends the classical Ed25519 signing module with hybrid (Ed25519 + ML-DSA)
//! and PQC-strict (ML-DSA only) signature verification, at two FIPS 204
//! parameter sets:
//!
//! - ML-DSA-65 (NIST category 3), the original VES-PQC-1 schemes.
//! - ML-DSA-87 (NIST category 5), the parameter set CNSA 2.0 requires. The
//!   `cnsa-2.0` security profile accepts only these.
//!
//! The sequencer verifies incoming signatures but does not sign events itself
//! (agents sign events). The sequencer signs receipts using its own key.

use crate::crypto::hash::Hash256;
use crate::crypto::signing::{AgentVerifyingKey, PublicKey32, Signature64, SigningError};

#[cfg(feature = "pqc")]
use crate::crypto::pqc_backend::{
    ml_dsa_65_public_key_from_seed, ml_dsa_87_public_key_from_seed, sign_ml_dsa_65, sign_ml_dsa_87,
    verify_ml_dsa_65, verify_ml_dsa_87,
};

/// Signature scheme identifier matching the proto `SignatureScheme` enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum SignatureScheme {
    /// Legacy Ed25519 only.
    Unspecified = 0,
    /// Ed25519 only.
    Ed25519 = 1,
    /// ML-DSA-65 only (PQC-strict).
    MlDsa65 = 2,
    /// Ed25519 + ML-DSA-65 hybrid.
    Ed25519MlDsa65 = 3,
    /// ML-DSA-87 only (CNSA 2.0).
    MlDsa87 = 4,
    /// Ed25519 + ML-DSA-87 hybrid (CNSA 2.0 transition).
    Ed25519MlDsa87 = 5,
    /// A scheme identifier this sequencer does not implement.
    ///
    /// An unknown identifier must never be read as `Unspecified`: that would
    /// verify the event as legacy Ed25519 and drop the post-quantum check the
    /// sender asked for. Every profile and every key rejects this value.
    Unsupported = -1,
}

impl SignatureScheme {
    /// Parse from proto i32 value.
    pub fn from_i32(value: i32) -> Self {
        match value {
            0 => Self::Unspecified,
            1 => Self::Ed25519,
            2 => Self::MlDsa65,
            3 => Self::Ed25519MlDsa65,
            4 => Self::MlDsa87,
            5 => Self::Ed25519MlDsa87,
            _ => Self::Unsupported,
        }
    }

    pub fn is_pqc(&self) -> bool {
        matches!(
            self,
            Self::MlDsa65 | Self::Ed25519MlDsa65 | Self::MlDsa87 | Self::Ed25519MlDsa87
        )
    }

    /// Whether the scheme has no classical component.
    pub fn is_strict_pqc(&self) -> bool {
        matches!(self, Self::MlDsa65 | Self::MlDsa87)
    }

    /// Whether the scheme is ML-DSA-87 alone, the only signature CNSA 2.0
    /// approves. The Ed25519 + ML-DSA-87 hybrid does not qualify: NSA's
    /// December 2026 advisory lists EdDSA among the algorithms to replace.
    pub fn is_cnsa2(&self) -> bool {
        matches!(self, Self::MlDsa87)
    }
}

/// Key algorithm identifier matching the proto `KeyAlgorithm` enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum KeyAlgorithm {
    Unspecified = 0,
    Ed25519 = 1,
    X25519 = 2,
    MlDsa65 = 3,
    MlKem768 = 4,
    Ed25519MlDsa65 = 5,
    X25519MlKem768 = 6,
    MlDsa87 = 7,
    MlKem1024 = 8,
    Ed25519MlDsa87 = 9,
    X25519MlKem1024 = 10,
    /// An algorithm identifier this sequencer does not implement. Never
    /// registered and never treated as legacy Ed25519.
    Unsupported = -1,
}

impl KeyAlgorithm {
    pub fn from_i32(value: i32) -> Self {
        match value {
            1 => Self::Ed25519,
            2 => Self::X25519,
            3 => Self::MlDsa65,
            4 => Self::MlKem768,
            0 => Self::Unspecified,
            5 => Self::Ed25519MlDsa65,
            6 => Self::X25519MlKem768,
            7 => Self::MlDsa87,
            8 => Self::MlKem1024,
            9 => Self::Ed25519MlDsa87,
            10 => Self::X25519MlKem1024,
            _ => Self::Unsupported,
        }
    }

    /// Whether this algorithm includes ML-DSA signing material.
    pub fn has_ml_dsa(&self) -> bool {
        matches!(
            self,
            Self::MlDsa65 | Self::Ed25519MlDsa65 | Self::MlDsa87 | Self::Ed25519MlDsa87
        )
    }

    /// Whether this algorithm includes Ed25519 signing material.
    pub fn has_ed25519(&self) -> bool {
        matches!(
            self,
            Self::Ed25519 | Self::Ed25519MlDsa65 | Self::Ed25519MlDsa87
        )
    }

    pub fn is_pqc(&self) -> bool {
        matches!(
            self,
            Self::MlDsa65
                | Self::MlKem768
                | Self::Ed25519MlDsa65
                | Self::X25519MlKem768
                | Self::MlDsa87
                | Self::MlKem1024
                | Self::Ed25519MlDsa87
                | Self::X25519MlKem1024
        )
    }

    /// Whether the algorithm has no classical component.
    pub fn is_strict_pqc(&self) -> bool {
        matches!(
            self,
            Self::MlDsa65 | Self::MlKem768 | Self::MlDsa87 | Self::MlKem1024
        )
    }

    /// Whether the algorithm is a CNSA 2.0 parameter set (ML-DSA-87 or
    /// ML-KEM-1024) with no classical component. Hybrids with Ed25519 or
    /// X25519 do not qualify: neither curve is approved by CNSA 2.0 or 1.0.
    pub fn is_cnsa2(&self) -> bool {
        matches!(self, Self::MlDsa87 | Self::MlKem1024)
    }

    /// Whether registering this algorithm requires a proof of possession.
    pub fn requires_proof_of_possession(&self) -> bool {
        self.has_ml_dsa()
    }
}

/// Security profile that admits only the CNSA 2.0 parameter sets.
pub const PROFILE_CNSA2: &str = "cnsa-2.0";

/// Security profiles the sequencer accepts, weakest first.
pub const SECURITY_PROFILES: &[&str] = &["legacy", "hybrid", "pqc-strict", PROFILE_CNSA2];

pub fn validate_signature_scheme_for_profile(
    scheme: SignatureScheme,
    profile: &str,
) -> Result<(), SigningError> {
    if scheme == SignatureScheme::Unsupported {
        return Err(SigningError::VerificationFailed);
    }
    match profile {
        PROFILE_CNSA2 if !scheme.is_cnsa2() => Err(SigningError::VerificationFailed),
        "pqc-strict" if !scheme.is_strict_pqc() => Err(SigningError::VerificationFailed),
        "hybrid" if !scheme.is_pqc() => Err(SigningError::VerificationFailed),
        _ => Ok(()),
    }
}

pub fn validate_key_algorithm_for_profile(
    algorithm: KeyAlgorithm,
    profile: &str,
) -> Result<(), SigningError> {
    if algorithm == KeyAlgorithm::Unsupported {
        return Err(SigningError::VerificationFailed);
    }
    match profile {
        PROFILE_CNSA2 if !algorithm.is_cnsa2() => Err(SigningError::VerificationFailed),
        "pqc-strict" if !algorithm.is_strict_pqc() => Err(SigningError::VerificationFailed),
        "hybrid" if !algorithm.is_pqc() => Err(SigningError::VerificationFailed),
        _ => Ok(()),
    }
}

/// Parsed public key bundle for algorithm-aware verification.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct PublicKeyBundle {
    pub ed25519_public_key: Option<PublicKey32>,
    pub ml_dsa_65_public_key: Option<Vec<u8>>,
    pub x25519_public_key: Option<Vec<u8>>,
    pub ml_kem_768_public_key: Option<Vec<u8>>,
    /// Post-quantum signing key for algorithms above ML-DSA-65 (ML-DSA-87).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signing_public_key: Option<Vec<u8>>,
    /// Post-quantum encryption key for algorithms above ML-KEM-768 (ML-KEM-1024).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_encryption_public_key: Option<Vec<u8>>,
}

/// Algorithm-aware verification key.
///
/// Returned by the key registry and used by the signature verification
/// dispatch in the VES sequencer.
#[derive(Debug)]
pub enum VerificationKey {
    /// Classical Ed25519 only.
    Legacy(AgentVerifyingKey),
    /// Hybrid Ed25519 + ML-DSA-65.
    Hybrid {
        ed25519: AgentVerifyingKey,
        ml_dsa_65_public_key: Vec<u8>,
    },
    /// PQC-strict ML-DSA-65 only.
    Strict { ml_dsa_65_public_key: Vec<u8> },
    /// Hybrid Ed25519 + ML-DSA-87 (CNSA 2.0 transition).
    Hybrid87 {
        ed25519: AgentVerifyingKey,
        ml_dsa_87_public_key: Vec<u8>,
    },
    /// ML-DSA-87 only (CNSA 2.0).
    Strict87 { ml_dsa_87_public_key: Vec<u8> },
}

impl VerificationKey {
    /// Build from key algorithm and raw material.
    pub fn from_key_entry(
        algorithm: KeyAlgorithm,
        public_key: &[u8],
        public_key_bundle: Option<&PublicKeyBundle>,
    ) -> Result<Self, SigningError> {
        match algorithm {
            KeyAlgorithm::Ed25519 | KeyAlgorithm::Unspecified => {
                if public_key.len() != 32 {
                    return Err(SigningError::InvalidPublicKeyFormat);
                }
                let mut pk = [0u8; 32];
                pk.copy_from_slice(public_key);
                Ok(Self::Legacy(AgentVerifyingKey::from_bytes(&pk)?))
            }
            KeyAlgorithm::Ed25519MlDsa65 => {
                let bundle = public_key_bundle.ok_or(SigningError::InvalidPublicKeyFormat)?;
                let ed25519_pk = bundle
                    .ed25519_public_key
                    .ok_or(SigningError::InvalidPublicKeyFormat)?;
                let ml_dsa_pk = bundle
                    .ml_dsa_65_public_key
                    .as_ref()
                    .ok_or(SigningError::InvalidPublicKeyFormat)?;
                Ok(Self::Hybrid {
                    ed25519: AgentVerifyingKey::from_bytes(&ed25519_pk)?,
                    ml_dsa_65_public_key: ml_dsa_pk.clone(),
                })
            }
            KeyAlgorithm::MlDsa65 => {
                let ml_dsa_pk = public_key_bundle
                    .and_then(|b| b.ml_dsa_65_public_key.as_ref())
                    .ok_or(SigningError::InvalidPublicKeyFormat)?;
                Ok(Self::Strict {
                    ml_dsa_65_public_key: ml_dsa_pk.clone(),
                })
            }
            KeyAlgorithm::Ed25519MlDsa87 => {
                let bundle = public_key_bundle.ok_or(SigningError::InvalidPublicKeyFormat)?;
                let ed25519_pk = bundle
                    .ed25519_public_key
                    .ok_or(SigningError::InvalidPublicKeyFormat)?;
                let ml_dsa_pk = bundle
                    .pq_signing_public_key
                    .as_ref()
                    .ok_or(SigningError::InvalidPublicKeyFormat)?;
                Ok(Self::Hybrid87 {
                    ed25519: AgentVerifyingKey::from_bytes(&ed25519_pk)?,
                    ml_dsa_87_public_key: ml_dsa_pk.clone(),
                })
            }
            KeyAlgorithm::MlDsa87 => {
                let ml_dsa_pk = public_key_bundle
                    .and_then(|b| b.pq_signing_public_key.as_ref())
                    .ok_or(SigningError::InvalidPublicKeyFormat)?;
                Ok(Self::Strict87 {
                    ml_dsa_87_public_key: ml_dsa_pk.clone(),
                })
            }
            _ => Err(SigningError::InvalidPublicKeyFormat),
        }
    }
}

/// Parsed signature bundle for multi-algorithm verification.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ParsedSignatureBundle {
    #[serde(default, deserialize_with = "bytes_or_hex::deserialize")]
    pub ed25519_signature: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "bytes_or_hex::deserialize")]
    pub ml_dsa_65_signature: Option<Vec<u8>>,
    /// Post-quantum signature for schemes above ML-DSA-65 (ML-DSA-87).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "bytes_or_hex::deserialize"
    )]
    pub pq_signature: Option<Vec<u8>>,
}

/// Reads signature material as either a byte array (the stored form) or a
/// hex string with an optional `0x` prefix (what REST clients send).
/// Serialization is unchanged, so stored bundles keep their bytes.
mod bytes_or_hex {
    use serde::{Deserialize, Deserializer};

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Repr {
        Bytes(Vec<u8>),
        Hex(String),
    }

    pub(super) fn deserialize<'de, D>(deserializer: D) -> Result<Option<Vec<u8>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        match Option::<Repr>::deserialize(deserializer)? {
            None => Ok(None),
            Some(Repr::Bytes(bytes)) => Ok(Some(bytes)),
            Some(Repr::Hex(text)) => {
                let text = text.trim();
                let digits = text.strip_prefix("0x").unwrap_or(text);
                if digits.is_empty() {
                    return Ok(None);
                }
                hex::decode(digits)
                    .map(Some)
                    .map_err(|_| serde::de::Error::custom("signature material must be hex"))
            }
        }
    }
}

impl ParsedSignatureBundle {
    /// Extract Ed25519 signature as a fixed-size array, if present and valid.
    pub fn ed25519_sig_64(&self) -> Option<Signature64> {
        self.ed25519_signature.as_ref().and_then(|s| {
            if s.len() == 64 {
                let mut arr = [0u8; 64];
                arr.copy_from_slice(s);
                Some(arr)
            } else {
                None
            }
        })
    }
}

/// Verify a signature against a verification key, dispatching by scheme.
///
/// # Errors
///
/// Returns [`SigningError::VerificationFailed`] if any required component fails.
pub fn verify_with_key(
    event_signing_hash: &Hash256,
    scheme: SignatureScheme,
    legacy_signature: &[u8],
    bundle: Option<&ParsedSignatureBundle>,
    verification_key: &VerificationKey,
) -> Result<(), SigningError> {
    match (scheme, verification_key) {
        // Legacy: Ed25519 only
        (SignatureScheme::Unspecified | SignatureScheme::Ed25519, VerificationKey::Legacy(vk)) => {
            if legacy_signature.len() != 64 {
                return Err(SigningError::InvalidSignatureFormat);
            }
            let mut sig = [0u8; 64];
            sig.copy_from_slice(legacy_signature);
            vk.verify(event_signing_hash, &sig)
        }

        // Hybrid: both Ed25519 and ML-DSA-65 must verify
        (
            SignatureScheme::Ed25519MlDsa65,
            VerificationKey::Hybrid {
                ed25519,
                ml_dsa_65_public_key,
            },
        ) => {
            let sig_bundle = bundle.ok_or(SigningError::InvalidSignatureFormat)?;

            // Verify Ed25519 component
            let ed_sig = sig_bundle
                .ed25519_sig_64()
                .ok_or(SigningError::InvalidSignatureFormat)?;
            ed25519.verify(event_signing_hash, &ed_sig)?;

            // Verify ML-DSA-65 component
            #[cfg(feature = "pqc")]
            {
                let ml_dsa_sig_bytes = sig_bundle
                    .ml_dsa_65_signature
                    .as_ref()
                    .ok_or(SigningError::InvalidSignatureFormat)?;
                verify_ml_dsa_65(event_signing_hash, ml_dsa_sig_bytes, ml_dsa_65_public_key)?;
                Ok(())
            }
            #[cfg(not(feature = "pqc"))]
            {
                let _ = ml_dsa_65_public_key;
                Err(SigningError::SigningFailed(
                    "PQC feature not enabled".to_string(),
                ))
            }
        }

        // PQC-strict: ML-DSA-65 only
        (
            SignatureScheme::MlDsa65,
            VerificationKey::Strict {
                ml_dsa_65_public_key,
            },
        ) => {
            let sig_bundle = bundle.ok_or(SigningError::InvalidSignatureFormat)?;

            #[cfg(feature = "pqc")]
            {
                let ml_dsa_sig_bytes = sig_bundle
                    .ml_dsa_65_signature
                    .as_ref()
                    .ok_or(SigningError::InvalidSignatureFormat)?;
                verify_ml_dsa_65(event_signing_hash, ml_dsa_sig_bytes, ml_dsa_65_public_key)?;
                Ok(())
            }
            #[cfg(not(feature = "pqc"))]
            {
                let _ = (ml_dsa_65_public_key, sig_bundle);
                Err(SigningError::SigningFailed(
                    "PQC feature not enabled".to_string(),
                ))
            }
        }

        // CNSA 2.0 transition hybrid: both Ed25519 and ML-DSA-87 must verify
        (
            SignatureScheme::Ed25519MlDsa87,
            VerificationKey::Hybrid87 {
                ed25519,
                ml_dsa_87_public_key,
            },
        ) => {
            let sig_bundle = bundle.ok_or(SigningError::InvalidSignatureFormat)?;

            let ed_sig = sig_bundle
                .ed25519_sig_64()
                .ok_or(SigningError::InvalidSignatureFormat)?;
            ed25519.verify(event_signing_hash, &ed_sig)?;

            #[cfg(feature = "pqc")]
            {
                let ml_dsa_sig_bytes = sig_bundle
                    .pq_signature
                    .as_ref()
                    .ok_or(SigningError::InvalidSignatureFormat)?;
                verify_ml_dsa_87(event_signing_hash, ml_dsa_sig_bytes, ml_dsa_87_public_key)?;
                Ok(())
            }
            #[cfg(not(feature = "pqc"))]
            {
                let _ = ml_dsa_87_public_key;
                Err(SigningError::SigningFailed(
                    "PQC feature not enabled".to_string(),
                ))
            }
        }

        // CNSA 2.0: ML-DSA-87 only
        (
            SignatureScheme::MlDsa87,
            VerificationKey::Strict87 {
                ml_dsa_87_public_key,
            },
        ) => {
            let sig_bundle = bundle.ok_or(SigningError::InvalidSignatureFormat)?;

            #[cfg(feature = "pqc")]
            {
                let ml_dsa_sig_bytes = sig_bundle
                    .pq_signature
                    .as_ref()
                    .ok_or(SigningError::InvalidSignatureFormat)?;
                verify_ml_dsa_87(event_signing_hash, ml_dsa_sig_bytes, ml_dsa_87_public_key)?;
                Ok(())
            }
            #[cfg(not(feature = "pqc"))]
            {
                let _ = (ml_dsa_87_public_key, sig_bundle);
                Err(SigningError::SigningFailed(
                    "PQC feature not enabled".to_string(),
                ))
            }
        }

        // SECURITY: Reject legacy/Ed25519-only schemes against hybrid or strict keys.
        // A hybrid key MUST require scheme=3 (Ed25519MlDsa65).
        // A strict key MUST require scheme=2 (MlDsa65).
        // Allowing scheme downgrade would let an attacker bypass ML-DSA-65 verification
        // by simply setting agent_signature_scheme=0 in the event.
        (
            SignatureScheme::Unspecified | SignatureScheme::Ed25519,
            VerificationKey::Hybrid { .. }
            | VerificationKey::Strict { .. }
            | VerificationKey::Hybrid87 { .. }
            | VerificationKey::Strict87 { .. },
        ) => Err(SigningError::VerificationFailed),

        // Every other pairing fails, including a scheme at one ML-DSA
        // parameter set presented against a key at the other.
        _ => Err(SigningError::VerificationFailed),
    }
}

// ===========================================================================
// Sequencer receipt signing (hybrid)
// ===========================================================================

/// Sequencer signing key material for receipt signing.
#[derive(Clone)]
pub struct SequencerSigningConfig {
    /// Ed25519 signing key for legacy and hybrid receipts.
    pub ed25519_key: Option<crate::crypto::signing::AgentSigningKey>,
    /// ML-DSA seed for hybrid, strict and CNSA 2.0 receipts. The receipt
    /// scheme selects the parameter set; FIPS 204 key generation binds the
    /// parameter set into the expansion, so one seed yields unrelated
    /// ML-DSA-65 and ML-DSA-87 keys.
    #[cfg(feature = "pqc")]
    pub ml_dsa_seed: Option<[u8; 32]>,
    /// Active signature scheme for receipts.
    pub receipt_scheme: SignatureScheme,
}

/// SECURITY: Zeroize the ML-DSA seed on drop to prevent key material
/// from lingering in memory after the config is no longer needed.
impl Drop for SequencerSigningConfig {
    fn drop(&mut self) {
        #[cfg(feature = "pqc")]
        if let Some(ref mut seed) = self.ml_dsa_seed {
            // Volatile write to prevent compiler optimization
            for byte in seed.iter_mut() {
                unsafe { std::ptr::write_volatile(byte, 0) };
            }
        }
    }
}

impl SequencerSigningConfig {
    /// Sign a receipt hash according to the configured scheme.
    ///
    /// Returns `(scheme, legacy_signature, bundle)`.
    pub fn sign_receipt(
        &self,
        receipt_hash: &Hash256,
    ) -> Result<(SignatureScheme, Vec<u8>, Option<ParsedSignatureBundle>), SigningError> {
        match self.receipt_scheme {
            SignatureScheme::Unspecified | SignatureScheme::Ed25519 => {
                let key = self
                    .ed25519_key
                    .as_ref()
                    .ok_or(SigningError::SigningFailed(
                        "No Ed25519 signing key configured".to_string(),
                    ))?;
                let sig = key.sign(receipt_hash);
                Ok((SignatureScheme::Ed25519, sig.to_vec(), None))
            }

            #[cfg(feature = "pqc")]
            SignatureScheme::Ed25519MlDsa65 => {
                let ed_key = self
                    .ed25519_key
                    .as_ref()
                    .ok_or(SigningError::SigningFailed(
                        "No Ed25519 signing key configured".to_string(),
                    ))?;
                let ed_sig = ed_key.sign(receipt_hash);

                let ml_seed = self.ml_dsa_seed.ok_or(SigningError::SigningFailed(
                    "No ML-DSA seed configured".to_string(),
                ))?;
                let ml_sig = sign_ml_dsa_65(&ml_seed, receipt_hash)?;

                Ok((
                    SignatureScheme::Ed25519MlDsa65,
                    ed_sig.to_vec(),
                    Some(ParsedSignatureBundle {
                        ed25519_signature: Some(ed_sig.to_vec()),
                        ml_dsa_65_signature: Some(ml_sig),
                        pq_signature: None,
                    }),
                ))
            }

            #[cfg(feature = "pqc")]
            SignatureScheme::MlDsa65 => {
                let ml_seed = self.ml_dsa_seed.ok_or(SigningError::SigningFailed(
                    "No ML-DSA seed configured".to_string(),
                ))?;
                let ml_sig = sign_ml_dsa_65(&ml_seed, receipt_hash)?;

                Ok((
                    SignatureScheme::MlDsa65,
                    Vec::new(),
                    Some(ParsedSignatureBundle {
                        ed25519_signature: None,
                        ml_dsa_65_signature: Some(ml_sig),
                        pq_signature: None,
                    }),
                ))
            }

            #[cfg(feature = "pqc")]
            SignatureScheme::Ed25519MlDsa87 => {
                let ed_key = self
                    .ed25519_key
                    .as_ref()
                    .ok_or(SigningError::SigningFailed(
                        "No Ed25519 signing key configured".to_string(),
                    ))?;
                let ed_sig = ed_key.sign(receipt_hash);

                let ml_seed = self.ml_dsa_seed.ok_or(SigningError::SigningFailed(
                    "No ML-DSA seed configured".to_string(),
                ))?;
                let ml_sig = sign_ml_dsa_87(&ml_seed, receipt_hash)?;

                Ok((
                    SignatureScheme::Ed25519MlDsa87,
                    ed_sig.to_vec(),
                    Some(ParsedSignatureBundle {
                        ed25519_signature: Some(ed_sig.to_vec()),
                        ml_dsa_65_signature: None,
                        pq_signature: Some(ml_sig),
                    }),
                ))
            }

            #[cfg(feature = "pqc")]
            SignatureScheme::MlDsa87 => {
                let ml_seed = self.ml_dsa_seed.ok_or(SigningError::SigningFailed(
                    "No ML-DSA seed configured".to_string(),
                ))?;
                let ml_sig = sign_ml_dsa_87(&ml_seed, receipt_hash)?;

                Ok((
                    SignatureScheme::MlDsa87,
                    Vec::new(),
                    Some(ParsedSignatureBundle {
                        ed25519_signature: None,
                        ml_dsa_65_signature: None,
                        pq_signature: Some(ml_sig),
                    }),
                ))
            }

            #[cfg(feature = "pqc")]
            SignatureScheme::Unsupported => Err(SigningError::SigningFailed(
                "unsupported receipt signature scheme".to_string(),
            )),

            #[cfg(not(feature = "pqc"))]
            _ => Err(SigningError::SigningFailed(
                "PQC feature not enabled for receipt signing".to_string(),
            )),
        }
    }

    /// The ML-DSA public key that verifies this sequencer's receipts, at the
    /// parameter set the receipt scheme uses. `None` for Ed25519-only receipts.
    ///
    /// Clients pin this key (`mlDsa65PublicKey` or `mlDsa87PublicKey` in their
    /// sequencer public key bundle) to check receipts.
    #[cfg(feature = "pqc")]
    pub fn ml_dsa_public_key(&self) -> Option<Vec<u8>> {
        let seed = self.ml_dsa_seed.as_ref()?;
        match self.receipt_scheme {
            SignatureScheme::MlDsa65 | SignatureScheme::Ed25519MlDsa65 => {
                Some(ml_dsa_65_public_key_from_seed(seed))
            }
            SignatureScheme::MlDsa87 | SignatureScheme::Ed25519MlDsa87 => {
                Some(ml_dsa_87_public_key_from_seed(seed))
            }
            _ => None,
        }
    }
}

impl std::fmt::Debug for SequencerSigningConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SequencerSigningConfig")
            .field("receipt_scheme", &self.receipt_scheme)
            .finish_non_exhaustive()
    }
}

// ML-DSA Keypair trait used by SequencerSigningConfig

/// Verify a proof-of-possession bundle for a key registration.
///
/// Returns `Ok(())` if the PoP is valid for the given algorithm and key material.
pub fn verify_proof_of_possession(
    algorithm: KeyAlgorithm,
    public_key: &[u8],
    public_key_bundle: Option<&PublicKeyBundle>,
    pop: &[u8],
    pop_bundle: Option<&ParsedSignatureBundle>,
) -> Result<(), SigningError> {
    #[cfg(not(feature = "pqc"))]
    let _ = (public_key_bundle, pop_bundle);

    match algorithm {
        KeyAlgorithm::Ed25519 | KeyAlgorithm::Unspecified => {
            // Legacy: Ed25519 PoP = sign(public_key)
            if public_key.len() != 32 || pop.len() != 64 {
                return Err(SigningError::InvalidSignatureFormat);
            }
            let mut pk = [0u8; 32];
            pk.copy_from_slice(public_key);
            let challenge = compute_pop_challenge(&pk);
            let mut sig = [0u8; 64];
            sig.copy_from_slice(pop);
            let vk = AgentVerifyingKey::from_bytes(&pk)?;
            vk.verify(&challenge, &sig)
        }

        #[cfg(feature = "pqc")]
        KeyAlgorithm::Ed25519MlDsa65 => {
            let bundle = public_key_bundle.ok_or(SigningError::InvalidPublicKeyFormat)?;
            let pop_b = pop_bundle.ok_or(SigningError::InvalidSignatureFormat)?;

            let ed_pk = bundle
                .ed25519_public_key
                .ok_or(SigningError::InvalidPublicKeyFormat)?;
            let ml_pk = bundle
                .ml_dsa_65_public_key
                .as_ref()
                .ok_or(SigningError::InvalidPublicKeyFormat)?;

            // Challenge = SHA-256("VES_POP_V1" || ed25519_pk || ml_dsa_65_pk)
            let mut pk_bytes = Vec::with_capacity(32 + ml_pk.len());
            pk_bytes.extend_from_slice(&ed_pk);
            pk_bytes.extend_from_slice(ml_pk);
            let challenge = compute_pop_challenge(&pk_bytes);

            // Verify Ed25519 component
            let ed_sig = pop_b
                .ed25519_sig_64()
                .ok_or(SigningError::InvalidSignatureFormat)?;
            let ed_vk = AgentVerifyingKey::from_bytes(&ed_pk)?;
            ed_vk.verify(&challenge, &ed_sig)?;

            // Verify ML-DSA-65 component
            let ml_sig = pop_b
                .ml_dsa_65_signature
                .as_ref()
                .ok_or(SigningError::InvalidSignatureFormat)?;
            verify_ml_dsa_65(&challenge, ml_sig, ml_pk)?;

            Ok(())
        }

        #[cfg(feature = "pqc")]
        KeyAlgorithm::MlDsa65 => {
            let ml_pk = public_key_bundle
                .and_then(|b| b.ml_dsa_65_public_key.as_ref())
                .ok_or(SigningError::InvalidPublicKeyFormat)?;
            let challenge = compute_pop_challenge(ml_pk);
            let ml_sig_from_bundle = pop_bundle.and_then(|b| b.ml_dsa_65_signature.clone());
            let ml_sig = ml_sig_from_bundle
                .or_else(|| {
                    if pop.is_empty() {
                        None
                    } else {
                        Some(pop.to_vec())
                    }
                })
                .ok_or(SigningError::InvalidSignatureFormat)?;
            verify_ml_dsa_65(&challenge, &ml_sig, ml_pk)
        }

        #[cfg(feature = "pqc")]
        KeyAlgorithm::Ed25519MlDsa87 => {
            let bundle = public_key_bundle.ok_or(SigningError::InvalidPublicKeyFormat)?;
            let pop_b = pop_bundle.ok_or(SigningError::InvalidSignatureFormat)?;

            let ed_pk = bundle
                .ed25519_public_key
                .ok_or(SigningError::InvalidPublicKeyFormat)?;
            let ml_pk = bundle
                .pq_signing_public_key
                .as_ref()
                .ok_or(SigningError::InvalidPublicKeyFormat)?;
            let challenge =
                compute_pop_challenge_v2(POP_ALG_ED25519_ML_DSA_87, Some(&ed_pk), ml_pk);

            let ed_sig = pop_b
                .ed25519_sig_64()
                .ok_or(SigningError::InvalidSignatureFormat)?;
            let ed_vk = AgentVerifyingKey::from_bytes(&ed_pk)?;
            ed_vk.verify(&challenge, &ed_sig)?;

            let ml_sig = pop_b
                .pq_signature
                .as_ref()
                .ok_or(SigningError::InvalidSignatureFormat)?;
            verify_ml_dsa_87(&challenge, ml_sig, ml_pk)
        }

        #[cfg(feature = "pqc")]
        KeyAlgorithm::MlDsa87 => {
            let ml_pk = public_key_bundle
                .and_then(|b| b.pq_signing_public_key.as_ref())
                .ok_or(SigningError::InvalidPublicKeyFormat)?;
            let challenge = compute_pop_challenge_v2(POP_ALG_ML_DSA_87, None, ml_pk);
            let ml_sig = pop_bundle
                .and_then(|b| b.pq_signature.clone())
                .or_else(|| (!pop.is_empty()).then(|| pop.to_vec()))
                .ok_or(SigningError::InvalidSignatureFormat)?;
            verify_ml_dsa_87(&challenge, &ml_sig, ml_pk)
        }

        _ => Err(SigningError::InvalidPublicKeyFormat),
    }
}

/// Compute PoP challenge: SHA-256("VES_POP_V1" || public_key_bytes).
fn compute_pop_challenge(public_key_bytes: &[u8]) -> Hash256 {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"VES_POP_V1");
    hasher.update(public_key_bytes);
    hasher.finalize().into()
}

/// Algorithm label bound into the ML-DSA-87 proof-of-possession challenge.
#[cfg(feature = "pqc")]
const POP_ALG_ML_DSA_87: &str = "mldsa87";
/// Algorithm label bound into the hybrid ML-DSA-87 proof-of-possession challenge.
#[cfg(feature = "pqc")]
const POP_ALG_ED25519_ML_DSA_87: &str = "ed25519+mldsa87";

/// Compute the algorithm-bound PoP challenge used above ML-DSA-65:
/// SHA-256("VES_POP_V2" || algorithm || 0x00 || [ed25519_pk] || pq_pk).
///
/// Binding the algorithm label stops a proof made for one algorithm being
/// replayed to register the same key bytes under another.
#[cfg(feature = "pqc")]
fn compute_pop_challenge_v2(
    algorithm: &str,
    ed25519_public_key: Option<&PublicKey32>,
    pq_public_key: &[u8],
) -> Hash256 {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"VES_POP_V2");
    hasher.update(algorithm.as_bytes());
    hasher.update([0u8]);
    if let Some(ed_pk) = ed25519_public_key {
        hasher.update(ed_pk);
    }
    hasher.update(pq_public_key);
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::signing::AgentSigningKey;

    #[test]
    fn legacy_verify_with_key_roundtrip() {
        let sk = AgentSigningKey::generate();
        let vk = VerificationKey::Legacy(sk.public_key());
        let hash = [42u8; 32];
        let sig = sk.sign(&hash);
        assert!(verify_with_key(&hash, SignatureScheme::Ed25519, &sig, None, &vk).is_ok());
    }

    #[test]
    fn legacy_verify_wrong_key_fails() {
        let sk1 = AgentSigningKey::generate();
        let sk2 = AgentSigningKey::generate();
        let vk = VerificationKey::Legacy(sk2.public_key());
        let hash = [42u8; 32];
        let sig = sk1.sign(&hash);
        assert!(verify_with_key(&hash, SignatureScheme::Ed25519, &sig, None, &vk).is_err());
    }

    #[test]
    fn signature_scheme_from_i32() {
        assert_eq!(SignatureScheme::from_i32(0), SignatureScheme::Unspecified);
        assert_eq!(SignatureScheme::from_i32(1), SignatureScheme::Ed25519);
        assert_eq!(SignatureScheme::from_i32(2), SignatureScheme::MlDsa65);
        assert_eq!(
            SignatureScheme::from_i32(3),
            SignatureScheme::Ed25519MlDsa65
        );
        assert_eq!(SignatureScheme::from_i32(4), SignatureScheme::MlDsa87);
        assert_eq!(
            SignatureScheme::from_i32(5),
            SignatureScheme::Ed25519MlDsa87
        );
        // Unknown identifiers (including the reserved SLH-DSA values) must not
        // collapse to legacy Ed25519.
        assert_eq!(SignatureScheme::from_i32(6), SignatureScheme::Unsupported);
        assert_eq!(SignatureScheme::from_i32(99), SignatureScheme::Unsupported);
    }

    #[test]
    fn key_algorithm_from_i32() {
        assert_eq!(KeyAlgorithm::from_i32(5), KeyAlgorithm::Ed25519MlDsa65);
        assert!(KeyAlgorithm::Ed25519MlDsa65.has_ml_dsa());
        assert!(KeyAlgorithm::Ed25519MlDsa65.has_ed25519());
        assert!(!KeyAlgorithm::MlDsa65.has_ed25519());
        assert!(KeyAlgorithm::MlDsa65.has_ml_dsa());
    }

    #[test]
    fn verification_key_from_legacy() {
        let sk = AgentSigningKey::generate();
        let pk = sk.public_key_bytes();
        let vk = VerificationKey::from_key_entry(KeyAlgorithm::Ed25519, &pk, None).unwrap();
        assert!(matches!(vk, VerificationKey::Legacy(_)));
    }

    #[test]
    fn legacy_pop_challenge_deterministic() {
        let c1 = compute_pop_challenge(&[1u8; 32]);
        let c2 = compute_pop_challenge(&[1u8; 32]);
        assert_eq!(c1, c2);
        let c3 = compute_pop_challenge(&[2u8; 32]);
        assert_ne!(c1, c3);
    }

    // -----------------------------------------------------------------------
    // PQC verification dispatch tests (require `pqc` feature)
    // -----------------------------------------------------------------------

    #[cfg(feature = "pqc")]
    mod pqc_tests {
        use super::*;
        use crate::crypto::signing::AgentSigningKey;
        use sha2::{Digest, Sha256};

        const TEST_VECTOR_SIGNING_SEED: [u8; 32] = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c,
            0x1d, 0x1e, 0x1f, 0x20,
        ];

        fn generate_hybrid_keypair() -> (AgentSigningKey, [u8; 32], Vec<u8>) {
            let ed_key = AgentSigningKey::generate();
            let mut ml_seed = [0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut ml_seed);
            let ml_pk = ml_dsa_65_public_key_from_seed(&ml_seed);
            (ed_key, ml_seed, ml_pk)
        }

        fn hybrid_sign(
            hash: &[u8; 32],
            ed_key: &AgentSigningKey,
            ml_seed: &[u8; 32],
        ) -> (Vec<u8>, ParsedSignatureBundle) {
            let ed_sig = ed_key.sign(hash);
            let ml_sig = sign_ml_dsa_65(ml_seed, hash).unwrap();
            let legacy = ed_sig.to_vec();
            let bundle = ParsedSignatureBundle {
                ed25519_signature: Some(ed_sig.to_vec()),
                ml_dsa_65_signature: Some(ml_sig),
                pq_signature: None,
            };
            (legacy, bundle)
        }

        #[test]
        fn hybrid_verify_with_key_roundtrip() {
            let (ed_key, ml_seed, ml_pk) = generate_hybrid_keypair();
            let ed_pk = ed_key.public_key_bytes();
            let bundle = PublicKeyBundle {
                ed25519_public_key: Some(ed_pk),
                ml_dsa_65_public_key: Some(ml_pk),
                x25519_public_key: None,
                ml_kem_768_public_key: None,
                ..Default::default()
            };
            let vk = VerificationKey::from_key_entry(
                KeyAlgorithm::Ed25519MlDsa65,
                &ed_pk,
                Some(&bundle),
            )
            .unwrap();

            let hash = [0xAAu8; 32];
            let (legacy_sig, sig_bundle) = hybrid_sign(&hash, &ed_key, &ml_seed);
            assert!(verify_with_key(
                &hash,
                SignatureScheme::Ed25519MlDsa65,
                &legacy_sig,
                Some(&sig_bundle),
                &vk,
            )
            .is_ok());
        }

        #[test]
        fn hybrid_verify_wrong_ml_dsa_key_fails() {
            let (ed_key, ml_seed, _ml_pk) = generate_hybrid_keypair();
            let (_, _, wrong_ml_pk) = generate_hybrid_keypair();
            let ed_pk = ed_key.public_key_bytes();

            let bundle = PublicKeyBundle {
                ed25519_public_key: Some(ed_pk),
                ml_dsa_65_public_key: Some(wrong_ml_pk),
                x25519_public_key: None,
                ml_kem_768_public_key: None,
                ..Default::default()
            };
            let vk = VerificationKey::from_key_entry(
                KeyAlgorithm::Ed25519MlDsa65,
                &ed_pk,
                Some(&bundle),
            )
            .unwrap();

            let hash = [0xBBu8; 32];
            let (legacy_sig, sig_bundle) = hybrid_sign(&hash, &ed_key, &ml_seed);
            assert!(verify_with_key(
                &hash,
                SignatureScheme::Ed25519MlDsa65,
                &legacy_sig,
                Some(&sig_bundle),
                &vk,
            )
            .is_err());
        }

        #[test]
        fn strict_verify_with_key_roundtrip() {
            let mut ml_seed = [0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut ml_seed);
            let ml_pk = ml_dsa_65_public_key_from_seed(&ml_seed);

            let bundle = PublicKeyBundle {
                ed25519_public_key: None,
                ml_dsa_65_public_key: Some(ml_pk.clone()),
                x25519_public_key: None,
                ml_kem_768_public_key: None,
                ..Default::default()
            };
            let vk =
                VerificationKey::from_key_entry(KeyAlgorithm::MlDsa65, &[0u8; 32], Some(&bundle))
                    .unwrap();

            let hash = [0xCCu8; 32];
            let sig_bundle = ParsedSignatureBundle {
                ed25519_signature: None,
                ml_dsa_65_signature: Some(sign_ml_dsa_65(&ml_seed, &hash).unwrap()),
                pq_signature: None,
            };

            assert!(
                verify_with_key(&hash, SignatureScheme::MlDsa65, &[], Some(&sig_bundle), &vk,)
                    .is_ok()
            );
        }

        #[test]
        fn strict_verify_wrong_key_fails() {
            let mut ml_seed1 = [0u8; 32];
            let mut ml_seed2 = [0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut ml_seed1);
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut ml_seed2);
            let wrong_pk = ml_dsa_65_public_key_from_seed(&ml_seed2);

            let bundle = PublicKeyBundle {
                ed25519_public_key: None,
                ml_dsa_65_public_key: Some(wrong_pk),
                x25519_public_key: None,
                ml_kem_768_public_key: None,
                ..Default::default()
            };
            let vk =
                VerificationKey::from_key_entry(KeyAlgorithm::MlDsa65, &[0u8; 32], Some(&bundle))
                    .unwrap();

            let hash = [0xDDu8; 32];
            let sig_bundle = ParsedSignatureBundle {
                ed25519_signature: None,
                ml_dsa_65_signature: Some(sign_ml_dsa_65(&ml_seed1, &hash).unwrap()),
                pq_signature: None,
            };

            assert!(
                verify_with_key(&hash, SignatureScheme::MlDsa65, &[], Some(&sig_bundle), &vk,)
                    .is_err()
            );
        }

        #[test]
        fn hybrid_key_rejects_legacy_signature_scheme() {
            let (ed_key, _ml_seed, ml_pk) = generate_hybrid_keypair();
            let ed_pk = ed_key.public_key_bytes();
            let bundle = PublicKeyBundle {
                ed25519_public_key: Some(ed_pk),
                ml_dsa_65_public_key: Some(ml_pk),
                x25519_public_key: None,
                ml_kem_768_public_key: None,
                ..Default::default()
            };
            let vk = VerificationKey::from_key_entry(
                KeyAlgorithm::Ed25519MlDsa65,
                &ed_pk,
                Some(&bundle),
            )
            .unwrap();

            // Sign with Ed25519 only (legacy scheme) — MUST be rejected
            // to prevent scheme downgrade attack
            let hash = [0xEEu8; 32];
            let ed_sig = ed_key.sign(&hash);

            assert!(
                verify_with_key(&hash, SignatureScheme::Ed25519, &ed_sig, None, &vk,).is_err(),
                "Hybrid key must reject legacy Ed25519-only signatures"
            );
        }

        #[test]
        fn strict_key_rejects_legacy_signature_scheme() {
            let mut ml_seed = [0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut ml_seed);
            let ml_pk = ml_dsa_65_public_key_from_seed(&ml_seed);

            let bundle = PublicKeyBundle {
                ed25519_public_key: None,
                ml_dsa_65_public_key: Some(ml_pk),
                x25519_public_key: None,
                ml_kem_768_public_key: None,
                ..Default::default()
            };
            let vk =
                VerificationKey::from_key_entry(KeyAlgorithm::MlDsa65, &[0u8; 32], Some(&bundle))
                    .unwrap();

            // Strict key must reject Ed25519-only scheme
            let ed_key = AgentSigningKey::generate();
            let hash = [0xFFu8; 32];
            let ed_sig = ed_key.sign(&hash);

            assert!(
                verify_with_key(&hash, SignatureScheme::Ed25519, &ed_sig, None, &vk,).is_err(),
                "Strict key must reject Ed25519-only signatures"
            );
        }

        #[test]
        fn fixed_seed_public_key_is_deterministic() {
            let pk1 = ml_dsa_65_public_key_from_seed(&TEST_VECTOR_SIGNING_SEED);
            let pk2 = ml_dsa_65_public_key_from_seed(&TEST_VECTOR_SIGNING_SEED);
            assert_eq!(pk1, pk2);
            assert!(!pk1.is_empty());
        }

        #[test]
        fn fixed_seed_public_key_matches_known_vector_digest() {
            let public_key = ml_dsa_65_public_key_from_seed(&TEST_VECTOR_SIGNING_SEED);
            assert_eq!(public_key.len(), 1952);

            let digest = Sha256::digest(&public_key);
            assert_eq!(
                format!("0x{}", hex::encode(digest)),
                "0xe933697f7a3d671b8c294452465230d4d433d337afd25b99dba884175541a855"
            );
        }

        #[test]
        fn sequencer_signing_config_hybrid_receipt() {
            let ed_key = AgentSigningKey::generate();
            let mut ml_seed = [0u8; 32];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut ml_seed);

            let config = SequencerSigningConfig {
                ed25519_key: Some(ed_key),
                ml_dsa_seed: Some(ml_seed),
                receipt_scheme: SignatureScheme::Ed25519MlDsa65,
            };

            let hash = [0xFFu8; 32];
            let (scheme, legacy_sig, bundle) = config.sign_receipt(&hash).unwrap();
            assert_eq!(scheme, SignatureScheme::Ed25519MlDsa65);
            assert_eq!(legacy_sig.len(), 64);
            let bundle = bundle.expect("hybrid receipt should have bundle");
            assert!(bundle.ed25519_signature.is_some());
            assert!(bundle.ml_dsa_65_signature.is_some());
        }

        #[test]
        fn hybrid_pop_verification_roundtrip() {
            let (ed_key, ml_seed, ml_pk) = generate_hybrid_keypair();
            let ed_pk = ed_key.public_key_bytes();

            let bundle = PublicKeyBundle {
                ed25519_public_key: Some(ed_pk),
                ml_dsa_65_public_key: Some(ml_pk.clone()),
                x25519_public_key: None,
                ml_kem_768_public_key: None,
                ..Default::default()
            };

            // Generate PoP: sign SHA-256("VES_POP_V1" || ed_pk || ml_pk)
            let mut pk_bytes = Vec::with_capacity(32 + ml_pk.len());
            pk_bytes.extend_from_slice(&ed_pk);
            pk_bytes.extend_from_slice(&ml_pk);
            let challenge = compute_pop_challenge(&pk_bytes);
            let (_, pop_bundle) = hybrid_sign(&challenge, &ed_key, &ml_seed);

            assert!(verify_proof_of_possession(
                KeyAlgorithm::Ed25519MlDsa65,
                &ed_pk,
                Some(&bundle),
                pop_bundle.ed25519_signature.as_ref().unwrap(),
                Some(&pop_bundle),
            )
            .is_ok());
        }

        // ------------------------------------------------------------------
        // CNSA 2.0: ML-DSA-87
        // ------------------------------------------------------------------

        fn strict87_bundle(seed: &[u8; 32]) -> PublicKeyBundle {
            PublicKeyBundle {
                pq_signing_public_key: Some(ml_dsa_87_public_key_from_seed(seed)),
                ..Default::default()
            }
        }

        fn pq_only(signature: Vec<u8>) -> ParsedSignatureBundle {
            ParsedSignatureBundle {
                pq_signature: Some(signature),
                ..Default::default()
            }
        }

        /// The key, proof of possession and signature below were produced by
        /// the client implementation (`stateset-crypto` in stateset-icommerce)
        /// from the same seed. ML-DSA signing here is deterministic, so
        /// matching digests mean the two implementations agree on key
        /// derivation, the `VES_POP_V2` challenge and the signature encoding.
        #[test]
        fn ml_dsa_87_matches_client_known_answers() {
            let public_key = ml_dsa_87_public_key_from_seed(&TEST_VECTOR_SIGNING_SEED);
            assert_eq!(public_key.len(), 2592);
            assert_eq!(
                hex::encode(Sha256::digest(&public_key)),
                "5a4abf269018c43865203aeea0502971b94198d7f4a0b640114caf2d68eb1c90"
            );

            let challenge = compute_pop_challenge_v2(POP_ALG_ML_DSA_87, None, &public_key);
            let pop = sign_ml_dsa_87(&TEST_VECTOR_SIGNING_SEED, &challenge).unwrap();
            assert_eq!(pop.len(), 4627);
            assert_eq!(
                hex::encode(Sha256::digest(&pop)),
                "1e4423a92aaa05395922b947c27d7133ed096a617f36f67a2828807c70b9e616"
            );

            let signature = sign_ml_dsa_87(&TEST_VECTOR_SIGNING_SEED, &[0x42u8; 32]).unwrap();
            assert_eq!(
                hex::encode(Sha256::digest(&signature)),
                "7fd3d9732b1a79f636a7b904e86f913e6ffc753be358d47dfebd66c182a1d6d0"
            );
        }

        #[test]
        fn strict87_verify_roundtrip_and_tamper() {
            let seed = [7u8; 32];
            let bundle = strict87_bundle(&seed);
            let vk =
                VerificationKey::from_key_entry(KeyAlgorithm::MlDsa87, &[0u8; 32], Some(&bundle))
                    .unwrap();
            let hash = [0x11u8; 32];
            let sig = pq_only(sign_ml_dsa_87(&seed, &hash).unwrap());

            assert!(verify_with_key(&hash, SignatureScheme::MlDsa87, &[], Some(&sig), &vk).is_ok());
            assert!(verify_with_key(
                &[0x12u8; 32],
                SignatureScheme::MlDsa87,
                &[],
                Some(&sig),
                &vk
            )
            .is_err());
            let other = pq_only(sign_ml_dsa_87(&[8u8; 32], &hash).unwrap());
            assert!(
                verify_with_key(&hash, SignatureScheme::MlDsa87, &[], Some(&other), &vk).is_err()
            );
        }

        #[test]
        fn hybrid87_requires_both_components() {
            let ed_key = AgentSigningKey::generate();
            let ed_pk = ed_key.public_key_bytes();
            let seed = [9u8; 32];
            let bundle = PublicKeyBundle {
                ed25519_public_key: Some(ed_pk),
                pq_signing_public_key: Some(ml_dsa_87_public_key_from_seed(&seed)),
                ..Default::default()
            };
            let vk = VerificationKey::from_key_entry(
                KeyAlgorithm::Ed25519MlDsa87,
                &ed_pk,
                Some(&bundle),
            )
            .unwrap();
            let hash = [0x33u8; 32];
            let ed_sig = ed_key.sign(&hash).to_vec();
            let pq_sig = sign_ml_dsa_87(&seed, &hash).unwrap();

            let good = ParsedSignatureBundle {
                ed25519_signature: Some(ed_sig.clone()),
                ml_dsa_65_signature: None,
                pq_signature: Some(pq_sig.clone()),
            };
            assert!(verify_with_key(
                &hash,
                SignatureScheme::Ed25519MlDsa87,
                &ed_sig,
                Some(&good),
                &vk
            )
            .is_ok());

            // A valid Ed25519 half cannot stand in for the ML-DSA-87 half.
            let no_pq = ParsedSignatureBundle {
                ed25519_signature: Some(ed_sig.clone()),
                ..Default::default()
            };
            assert!(verify_with_key(
                &hash,
                SignatureScheme::Ed25519MlDsa87,
                &ed_sig,
                Some(&no_pq),
                &vk
            )
            .is_err());
            // Nor can the scheme be lowered to Ed25519 against a hybrid key.
            assert!(
                verify_with_key(&hash, SignatureScheme::Ed25519, &ed_sig, Some(&good), &vk)
                    .is_err()
            );
            let bad_pq = ParsedSignatureBundle {
                ed25519_signature: Some(ed_sig.clone()),
                ml_dsa_65_signature: None,
                pq_signature: Some(sign_ml_dsa_87(&[1u8; 32], &hash).unwrap()),
            };
            assert!(verify_with_key(
                &hash,
                SignatureScheme::Ed25519MlDsa87,
                &ed_sig,
                Some(&bad_pq),
                &vk
            )
            .is_err());
        }

        #[test]
        fn parameter_sets_do_not_cross_verify() {
            let seed = [5u8; 32];
            let hash = [0x44u8; 32];

            // ML-DSA-65 signature and scheme against an ML-DSA-87 key.
            let vk87 = VerificationKey::from_key_entry(
                KeyAlgorithm::MlDsa87,
                &[0u8; 32],
                Some(&strict87_bundle(&seed)),
            )
            .unwrap();
            let sig65 = ParsedSignatureBundle {
                ml_dsa_65_signature: Some(sign_ml_dsa_65(&seed, &hash).unwrap()),
                ..Default::default()
            };
            assert!(
                verify_with_key(&hash, SignatureScheme::MlDsa65, &[], Some(&sig65), &vk87).is_err()
            );

            // ML-DSA-87 scheme against an ML-DSA-65 key.
            let bundle65 = PublicKeyBundle {
                ml_dsa_65_public_key: Some(ml_dsa_65_public_key_from_seed(&seed)),
                ..Default::default()
            };
            let vk65 =
                VerificationKey::from_key_entry(KeyAlgorithm::MlDsa65, &[0u8; 32], Some(&bundle65))
                    .unwrap();
            let sig87 = pq_only(sign_ml_dsa_87(&seed, &hash).unwrap());
            assert!(
                verify_with_key(&hash, SignatureScheme::MlDsa87, &[], Some(&sig87), &vk65).is_err()
            );

            // An ML-DSA-65 public key cannot be registered as ML-DSA-87.
            let mislabeled = PublicKeyBundle {
                pq_signing_public_key: Some(ml_dsa_65_public_key_from_seed(&seed)),
                ..Default::default()
            };
            let vk = VerificationKey::from_key_entry(
                KeyAlgorithm::MlDsa87,
                &[0u8; 32],
                Some(&mislabeled),
            )
            .unwrap();
            assert!(
                verify_with_key(&hash, SignatureScheme::MlDsa87, &[], Some(&sig87), &vk).is_err()
            );
        }

        #[test]
        fn unsupported_identifiers_never_verify_as_legacy() {
            // A legacy key with a valid Ed25519 signature, presented under a
            // scheme this sequencer does not implement (SLH-DSA hybrid = 7).
            let sk = AgentSigningKey::generate();
            let vk = VerificationKey::Legacy(sk.public_key());
            let hash = [0x55u8; 32];
            let sig = sk.sign(&hash);
            let scheme = SignatureScheme::from_i32(7);
            assert_eq!(scheme, SignatureScheme::Unsupported);
            assert!(verify_with_key(&hash, scheme, &sig, None, &vk).is_err());
            for profile in SECURITY_PROFILES {
                assert!(validate_signature_scheme_for_profile(scheme, profile).is_err());
            }

            let algorithm = KeyAlgorithm::from_i32(11);
            assert_eq!(algorithm, KeyAlgorithm::Unsupported);
            for profile in SECURITY_PROFILES {
                assert!(validate_key_algorithm_for_profile(algorithm, profile).is_err());
            }
            assert!(
                VerificationKey::from_key_entry(algorithm, &sk.public_key_bytes(), None).is_err()
            );
        }

        #[test]
        fn cnsa2_profile_admits_only_ml_dsa_87_and_ml_kem_1024() {
            use KeyAlgorithm as K;
            use SignatureScheme as S;
            assert!(validate_signature_scheme_for_profile(S::MlDsa87, PROFILE_CNSA2).is_ok());
            for scheme in [
                S::Unspecified,
                S::Ed25519,
                S::MlDsa65,
                S::Ed25519MlDsa65,
                // EdDSA is not a CNSA algorithm, so the hybrid is refused too.
                S::Ed25519MlDsa87,
            ] {
                assert!(validate_signature_scheme_for_profile(scheme, PROFILE_CNSA2).is_err());
            }
            for algorithm in [K::MlDsa87, K::MlKem1024] {
                assert!(validate_key_algorithm_for_profile(algorithm, PROFILE_CNSA2).is_ok());
            }
            for algorithm in [
                K::Unspecified,
                K::Ed25519,
                K::X25519,
                K::MlDsa65,
                K::MlKem768,
                K::Ed25519MlDsa65,
                K::X25519MlKem768,
                K::Ed25519MlDsa87,
                K::X25519MlKem1024,
            ] {
                assert!(validate_key_algorithm_for_profile(algorithm, PROFILE_CNSA2).is_err());
            }
            // pqc-strict admits either parameter set but no classical share.
            assert!(validate_signature_scheme_for_profile(S::MlDsa87, "pqc-strict").is_ok());
            assert!(
                validate_signature_scheme_for_profile(S::Ed25519MlDsa87, "pqc-strict").is_err()
            );
            assert!(validate_signature_scheme_for_profile(S::Ed25519MlDsa87, "hybrid").is_ok());
        }

        #[test]
        fn pop_87_is_bound_to_algorithm_and_key() {
            let seed = [3u8; 32];
            let bundle = strict87_bundle(&seed);
            let pk = bundle.pq_signing_public_key.clone().unwrap();
            let challenge = compute_pop_challenge_v2(POP_ALG_ML_DSA_87, None, &pk);
            let pop = pq_only(sign_ml_dsa_87(&seed, &challenge).unwrap());

            assert!(verify_proof_of_possession(
                KeyAlgorithm::MlDsa87,
                &[0u8; 32],
                Some(&bundle),
                &[],
                Some(&pop),
            )
            .is_ok());

            // The strict proof does not register the same key as a hybrid.
            let ed_key = AgentSigningKey::generate();
            let ed_pk = ed_key.public_key_bytes();
            let hybrid_bundle = PublicKeyBundle {
                ed25519_public_key: Some(ed_pk),
                pq_signing_public_key: Some(pk.clone()),
                ..Default::default()
            };
            let replayed = ParsedSignatureBundle {
                ed25519_signature: Some(ed_key.sign(&challenge).to_vec()),
                ml_dsa_65_signature: None,
                pq_signature: pop.pq_signature.clone(),
            };
            assert!(verify_proof_of_possession(
                KeyAlgorithm::Ed25519MlDsa87,
                &ed_pk,
                Some(&hybrid_bundle),
                &[],
                Some(&replayed),
            )
            .is_err());

            // A proof over the legacy V1 challenge is refused.
            let v1 = pq_only(sign_ml_dsa_87(&seed, &compute_pop_challenge(&pk)).unwrap());
            assert!(verify_proof_of_possession(
                KeyAlgorithm::MlDsa87,
                &[0u8; 32],
                Some(&bundle),
                &[],
                Some(&v1),
            )
            .is_err());

            // Hybrid proof: both halves over the hybrid challenge.
            let hybrid_challenge =
                compute_pop_challenge_v2(POP_ALG_ED25519_ML_DSA_87, Some(&ed_pk), &pk);
            let hybrid_pop = ParsedSignatureBundle {
                ed25519_signature: Some(ed_key.sign(&hybrid_challenge).to_vec()),
                ml_dsa_65_signature: None,
                pq_signature: Some(sign_ml_dsa_87(&seed, &hybrid_challenge).unwrap()),
            };
            assert!(verify_proof_of_possession(
                KeyAlgorithm::Ed25519MlDsa87,
                &ed_pk,
                Some(&hybrid_bundle),
                &[],
                Some(&hybrid_pop),
            )
            .is_ok());
        }

        #[test]
        fn cnsa2_receipt_is_ml_dsa_87_and_verifies_with_published_key() {
            let seed = [0x5Au8; 32];
            let config = SequencerSigningConfig {
                ed25519_key: Some(AgentSigningKey::generate()),
                ml_dsa_seed: Some(seed),
                receipt_scheme: SignatureScheme::MlDsa87,
            };
            let hash = [0xEEu8; 32];
            let (scheme, legacy_sig, bundle) = config.sign_receipt(&hash).unwrap();
            assert_eq!(scheme, SignatureScheme::MlDsa87);
            assert!(
                legacy_sig.is_empty(),
                "no classical signature under cnsa-2.0"
            );
            let bundle = bundle.unwrap();
            assert!(bundle.ed25519_signature.is_none());
            assert!(bundle.ml_dsa_65_signature.is_none());

            let public_key = config.ml_dsa_public_key().unwrap();
            assert_eq!(public_key.len(), 2592);
            assert!(
                verify_ml_dsa_87(&hash, bundle.pq_signature.as_ref().unwrap(), &public_key).is_ok()
            );
        }

        #[test]
        fn rest_clients_may_send_hex_signature_material() {
            let parsed: ParsedSignatureBundle = serde_json::from_str(
                r#"{"ed25519_signature":null,"ml_dsa_65_signature":"","pq_signature":"0x0a0B"}"#,
            )
            .unwrap();
            assert_eq!(parsed.pq_signature, Some(vec![0x0a, 0x0b]));
            assert!(parsed.ml_dsa_65_signature.is_none());
            assert!(
                serde_json::from_str::<ParsedSignatureBundle>(r#"{"pq_signature":"zz"}"#).is_err()
            );
        }

        #[test]
        fn stored_bundles_without_new_fields_still_parse() {
            // Rows written before ML-DSA-87 support have no pq_* fields, and
            // bundles without ML-DSA-87 material must serialize as before.
            let old_sig = r#"{"ed25519_signature":[1,2],"ml_dsa_65_signature":null}"#;
            let parsed: ParsedSignatureBundle = serde_json::from_str(old_sig).unwrap();
            assert!(parsed.pq_signature.is_none());
            assert_eq!(serde_json::to_string(&parsed).unwrap(), old_sig);

            let old_key = r#"{"ed25519_public_key":null,"ml_dsa_65_public_key":[9],"x25519_public_key":null,"ml_kem_768_public_key":null}"#;
            let parsed: PublicKeyBundle = serde_json::from_str(old_key).unwrap();
            assert!(parsed.pq_signing_public_key.is_none());
            assert_eq!(serde_json::to_string(&parsed).unwrap(), old_key);
        }
    }
}
