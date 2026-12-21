//! A host-only research verifier. No wallet, signing, or Solana runtime code.
#![forbid(unsafe_code)]
pub mod commitment;
mod error;
pub mod record;
pub mod registry_intent;
mod scheme;

pub use commitment::{authority_commitment, verify_inclusion, InclusionProof, PqPublicKey};
pub use error::RegistryError;
pub use record::RecordError;
pub use scheme::{Family, SchemeId};

const MAX_KEYS: usize = 8;

/// An already authenticated record snapshot. This library does not fetch or
/// authenticate Solana accounts. Do not build this view from untrusted input;
/// [`RegistryRecord::from_account_data`] checks the bytes, not where they came from.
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

/// Schemes this crate can verify, in registry id order. Each matches a scheme
/// the mainnet CLAWD PQ Key Registry accepts for registration.
pub const VERIFIABLE: [SchemeId; 4] = [
    SchemeId::FN_DSA_512,
    SchemeId::SLH_DSA_SHA2_128S,
    SchemeId::SLH_DSA_SHAKE_128S,
    SchemeId::ML_DSA_44,
];

/// Verifies `signature` over `message` in pure mode with an empty context,
/// the same convention as the PQai `clawd-pq-signatures` wrappers. Key and
/// signature lengths are checked exactly; anything else fails closed.
pub fn verify_signature(
    scheme: SchemeId,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), PqError> {
    let (Some(pk_len), Some(sig_len)) = (scheme.public_key_len(), scheme.signature_len()) else {
        return Err(PqError::UnsupportedScheme(scheme.0));
    };
    if public_key.len() != pk_len {
        return Err(PqError::BadPublicKey);
    }
    if signature.len() != sig_len {
        return Err(PqError::BadSignature);
    }
    match scheme {
        SchemeId::ML_DSA_44 => ml_dsa_44(public_key, message, signature),
        SchemeId::SLH_DSA_SHA2_128S => slh::<slh_dsa::Sha2_128s>(public_key, message, signature),
        SchemeId::SLH_DSA_SHAKE_128S => slh::<slh_dsa::Shake128s>(public_key, message, signature),
        SchemeId::FN_DSA_512 => fn_dsa_512(public_key, message, signature),
        other => Err(PqError::UnsupportedScheme(other.0)),
    }
}

fn ml_dsa_44(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), PqError> {
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa44, Signature, VerifyingKey};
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

fn slh<P: slh_dsa::ParameterSet>(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), PqError> {
    let vk = slh_dsa::VerifyingKey::<P>::try_from(public_key).map_err(|_| PqError::BadPublicKey)?;
    let sig = slh_dsa::Signature::<P>::try_from(signature).map_err(|_| PqError::BadSignature)?;
    vk.try_verify_with_context(message, &[], &sig)
        .map_err(|_| PqError::VerificationFailed)
}

fn fn_dsa_512(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), PqError> {
    use fn_dsa::{VerifyingKey, VerifyingKeyStandard, DOMAIN_NONE, HASH_ID_RAW};
    let vk = VerifyingKeyStandard::decode(public_key).ok_or(PqError::BadPublicKey)?;
    vk.verify(signature, &DOMAIN_NONE, &HASH_ID_RAW, message)
        .then_some(())
        .ok_or(PqError::VerificationFailed)
}
