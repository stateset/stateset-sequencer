use crate::crypto::signing::SigningError;
use ml_dsa::signature::{Keypair, Signer, Verifier};
use ml_dsa::{
    EncodedVerifyingKey as MlDsaEncodedVerifyingKey, MlDsa65, MlDsa87, MlDsaParams,
    Signature as MlDsaSignature, SigningKey as MlDsaSigningKey, VerifyingKey as MlDsaVerifyingKey,
};

fn public_key_from_seed<P: MlDsaParams>(seed: &[u8; 32]) -> Vec<u8> {
    let signing_key = MlDsaSigningKey::<P>::from_seed(&(*seed).into());
    signing_key.verifying_key().encode().as_slice().to_vec()
}

fn sign<P: MlDsaParams>(seed: &[u8; 32], message: &[u8; 32]) -> Result<Vec<u8>, SigningError> {
    let signing_key = MlDsaSigningKey::<P>::from_seed(&(*seed).into());
    let signature: MlDsaSignature<P> = signing_key
        .try_sign(message)
        .map_err(|error| SigningError::SigningFailed(error.to_string()))?;
    Ok(signature.encode().as_slice().to_vec())
}

fn verify<P: MlDsaParams>(
    message: &[u8; 32],
    signature: &[u8],
    public_key: &[u8],
) -> Result<(), SigningError> {
    let encoded_vk = MlDsaEncodedVerifyingKey::<P>::try_from(public_key)
        .map_err(|_| SigningError::InvalidPublicKeyFormat)?;
    let vk = MlDsaVerifyingKey::<P>::decode(&encoded_vk);

    let sig = MlDsaSignature::<P>::try_from(signature)
        .map_err(|_| SigningError::InvalidSignatureFormat)?;

    vk.verify(message, &sig)
        .map_err(|_| SigningError::VerificationFailed)
}

pub(crate) fn ml_dsa_65_public_key_from_seed(seed: &[u8; 32]) -> Vec<u8> {
    public_key_from_seed::<MlDsa65>(seed)
}

pub(crate) fn ml_dsa_87_public_key_from_seed(seed: &[u8; 32]) -> Vec<u8> {
    public_key_from_seed::<MlDsa87>(seed)
}

pub(crate) fn sign_ml_dsa_65(seed: &[u8; 32], message: &[u8; 32]) -> Result<Vec<u8>, SigningError> {
    sign::<MlDsa65>(seed, message)
}

pub(crate) fn sign_ml_dsa_87(seed: &[u8; 32], message: &[u8; 32]) -> Result<Vec<u8>, SigningError> {
    sign::<MlDsa87>(seed, message)
}

pub(crate) fn verify_ml_dsa_65(
    message: &[u8; 32],
    signature: &[u8],
    public_key: &[u8],
) -> Result<(), SigningError> {
    verify::<MlDsa65>(message, signature, public_key)
}

pub(crate) fn verify_ml_dsa_87(
    message: &[u8; 32],
    signature: &[u8],
    public_key: &[u8],
) -> Result<(), SigningError> {
    verify::<MlDsa87>(message, signature, public_key)
}
