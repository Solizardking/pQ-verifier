//! Experimental host reference for registry-bound ML-DSA-44 intents.
//! Does not execute actions or implement a Solana entrypoint.

use crate::{
    RegistryRecord, verify_inclusion, InclusionProof, PqPublicKey, SchemeId,
};

const DOMAIN: &[u8] = b"clawd:registry-intent:ml-dsa-44:v1\0";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Intent {
    pub genesis: [u8; 32],
    pub registry: [u8; 32],
    pub verifier: [u8; 32],
    pub authority: [u8; 32],
    pub commitment: [u8; 32],
    pub action_digest: [u8; 32],
    pub nonce: u64,
    pub expires_slot: u64,
}

impl Intent {
    /// Canonical fixed-width bytes, signed in pure ML-DSA with empty context.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(DOMAIN.len() + 208);
        bytes.extend(DOMAIN);
        for field in [
            self.genesis,
            self.registry,
            self.verifier,
            self.authority,
            self.commitment,
            self.action_digest,
        ] {
            bytes.extend(field);
        }
        bytes.extend(self.nonce.to_le_bytes());
        bytes.extend(self.expires_slot.to_le_bytes());
        bytes
    }
}

/// Values must be derived by a trusted integration, not accepted from the
/// signed envelope. An on-chain caller must bind these to its own program ID,
/// configured cluster/registry, authenticated registry PDA, and runtime clock.
pub struct Expected {
    pub genesis: [u8; 32],
    pub registry: [u8; 32],
    pub verifier: [u8; 32],
    pub authority: [u8; 32],
    pub action_digest: [u8; 32],
    pub current_slot: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum IntentError {
    BindingMismatch,
    Expired,
    NonceMismatch,
    NonceExhausted,
    UnregisteredKey,
    Signature(crate::PqError),
}

/// On success advances the caller's authority-scoped counter. A production
/// adapter needs a durable counter shared across rotations, updated atomically
/// with the authorized action. This in-memory function does not supply one.
pub fn verify_and_advance(
    intent: &Intent,
    expected: &Expected,
    record: &RegistryRecord,
    key: &PqPublicKey,
    proof: &InclusionProof,
    signature: &[u8],
    next_nonce: &mut u64,
) -> Result<(), IntentError> {
    if intent.genesis != expected.genesis
        || intent.registry != expected.registry
        || intent.verifier != expected.verifier
        || intent.authority != expected.authority
        || intent.action_digest != expected.action_digest
        || record.authority != expected.authority
        || intent.commitment != record.commitment
    {
        return Err(IntentError::BindingMismatch);
    }
    if expected.current_slot > intent.expires_slot {
        return Err(IntentError::Expired);
    }
    if intent.nonce != *next_nonce {
        return Err(IntentError::NonceMismatch);
    }
    let advanced = next_nonce.checked_add(1).ok_or(IntentError::NonceExhausted)?;
    if key.scheme != SchemeId::ML_DSA_44
        || proof.key_count as usize != record.schemes.len()
        || record.schemes.get(proof.index as usize) != Some(&SchemeId::ML_DSA_44)
        || !verify_inclusion(&record.authority, &record.commitment, key, proof)
    {
        return Err(IntentError::UnregisteredKey);
    }
    crate::verify(key.scheme, &key.key, &intent.signing_bytes(), signature)
        .map_err(IntentError::Signature)?;
    *next_nonce = advanced;
    Ok(())
}
