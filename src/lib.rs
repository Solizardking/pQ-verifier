//! A host-only research verifier. No wallet, signing, or Solana runtime code.
#![forbid(unsafe_code)]
pub mod commitment;
mod error;
pub mod registry_intent;
mod scheme;

pub use commitment::{authority_commitment, verify_inclusion, InclusionProof, PqPublicKey};
pub use error::RegistryError;
pub use scheme::{Family, SchemeId};

const MAX_KEYS: usize = 8;

/// An already authenticated record snapshot. This library does not fetch or
/// authenticate Solana accounts. Do not build this view from untrusted input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryRecord {
    pub authority: [u8; 32],
    pub commitment: [u8; 32],
    pub schemes: Vec<SchemeId>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum PqError {
    UnsupportedScheme(u16),
    BadPublicKey,
    BadSignature,
    VerificationFailed,
}

fn verify(
    scheme: SchemeId,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), PqError> {
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa44, Signature, VerifyingKey};

    if scheme != SchemeId::ML_DSA_44 {
        return Err(PqError::UnsupportedScheme(scheme.0));
    }
    let encoded_key = EncodedVerifyingKey::<MlDsa44>::try_from(public_key)
        .map_err(|_| PqError::BadPublicKey)?;
    let vk = VerifyingKey::<MlDsa44>::decode(&encoded_key);
    let encoded_sig = EncodedSignature::<MlDsa44>::try_from(signature)
        .map_err(|_| PqError::BadSignature)?;
    let sig = Signature::<MlDsa44>::decode(&encoded_sig).ok_or(PqError::BadSignature)?;
    vk.verify_with_context(message, &[], &sig)
        .then_some(())
        .ok_or(PqError::VerificationFailed)
}
