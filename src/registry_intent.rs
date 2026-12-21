//! Experimental host reference for registry-bound PQ intents.
//! Does not execute actions or implement a Solana entrypoint.
//!
//! Each scheme signs under its own domain, `clawd:registry-intent:<name>:v1`
//! followed by NUL, so a signature can never be read as one for another
//! scheme. The ML-DSA-44 bytes are unchanged from v0.1.

use crate::{
    RegistryRecord, verify_inclusion, InclusionProof, PqPublicKey, SchemeId, VERIFIABLE,
};

const DOMAIN: &[u8] = b"clawd:registry-intent:ml-dsa-44:v1\0";

/// Signing domain for a verifiable scheme; `None` for anything else.
pub fn domain(scheme: SchemeId) -> Option<Vec<u8>> {
    if !VERIFIABLE.contains(&scheme) {
        return None;
    }
    let mut d = b"clawd:registry-intent:".to_vec();
    d.extend(scheme.name().as_bytes());
    d.extend(b":v1\0");
    Some(d)
}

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
    /// ML-DSA-44 signing bytes (the v0.1 format).
    pub fn signing_bytes(&self) -> Vec<u8> {
        self.signing_bytes_with(DOMAIN)
    }

    /// Signing bytes under `scheme`'s domain; `None` if it is not verifiable.
    pub fn signing_bytes_for(&self, scheme: SchemeId) -> Option<Vec<u8>> {
        domain(scheme).map(|d| self.signing_bytes_with(&d))
    }

    fn signing_bytes_with(&self, domain: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(domain.len() + 208);
        bytes.extend(domain);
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
    PolicyMismatch,
    Signature(crate::PqError),
}

/// One PQ signature with the key and the registry inclusion proof it uses.
pub struct Signed<'a> {
    pub key: &'a PqPublicKey,
    pub proof: &'a InclusionProof,
    pub signature: &'a [u8],
}

/// Verifies one signature. On success advances the caller's authority-scoped
/// counter. A production adapter needs a durable counter shared across
/// rotations, updated atomically with the authorized action. This in-memory
/// function does not supply one.
pub fn verify_and_advance(
    intent: &Intent,
    expected: &Expected,
    record: &RegistryRecord,
    key: &PqPublicKey,
    proof: &InclusionProof,
    signature: &[u8],
    next_nonce: &mut u64,
) -> Result<(), IntentError> {
    verify_all_and_advance(
        intent,
        expected,
        record,
        &[Signed { key, proof, signature }],
        &[key.scheme],
        next_nonce,
    )
}

/// Hybrid PQ authorization: `required` lists the schemes that must ALL sign
/// (for example FN-DSA-512 and SLH-DSA-SHA2-128s), each with a key included
/// in the record's commitment. `signed` must hold exactly one signature per
/// required scheme, no more. The nonce advances once, only if every
/// signature verifies.
pub fn verify_all_and_advance(
    intent: &Intent,
    expected: &Expected,
    record: &RegistryRecord,
    signed: &[Signed<'_>],
    required: &[SchemeId],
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
    // The required set must be non-empty, verifiable, duplicate-free, and
    // matched one-to-one by the signatures supplied.
    if required.is_empty()
        || signed.len() != required.len()
        || required.iter().any(|s| !VERIFIABLE.contains(s))
        || (1..required.len()).any(|i| required[..i].contains(&required[i]))
    {
        return Err(IntentError::PolicyMismatch);
    }
    for s in required {
        if signed.iter().filter(|x| x.key.scheme == *s).count() != 1 {
            return Err(IntentError::PolicyMismatch);
        }
    }
    for x in signed {
        if x.proof.key_count as usize != record.schemes.len()
            || record.schemes.get(x.proof.index as usize) != Some(&x.key.scheme)
            || !verify_inclusion(&record.authority, &record.commitment, x.key, x.proof)
        {
            return Err(IntentError::UnregisteredKey);
        }
    }
    for x in signed {
        let bytes = intent
            .signing_bytes_for(x.key.scheme)
            .ok_or(IntentError::PolicyMismatch)?;
        crate::verify_signature(x.key.scheme, &x.key.key, &bytes, x.signature)
            .map_err(IntentError::Signature)?;
    }
    *next_nonce = advanced;
    Ok(())
}
