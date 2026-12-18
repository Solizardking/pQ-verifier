//! Merkle commitment over a set of PQ public keys.
//!
//! ```text
//! leaf   = SHA256("clawd-pqkr-v1:leaf" || scheme_id:u16 || pk_len:u32 || pk)
//! node   = SHA256("clawd-pqkr-v1:node" || left || right)
//! root   = binary Merkle tree over leaves sorted by scheme_id (strictly
//!          ascending, at most one key per scheme). A level with an odd
//!          count carries its last node up unchanged (it is never duplicated).
//! commit = SHA256("clawd-pqkr-v1:root" || authority:32 || key_count:u8 || root)
//! ```
//!
//! `commit` is what the registry stores. Binding the Ed25519 authority and
//! the key count into it stops a commitment being replayed under another
//! account and fixes the tree shape a proof must match.

use {
    crate::{scheme::SchemeId, RegistryError, MAX_KEYS},
    sha2::{Digest, Sha256},
};

/// Domain tag for leaves.
pub const LEAF_TAG: &[u8] = b"clawd-pqkr-v1:leaf";
/// Domain tag for interior nodes.
pub const NODE_TAG: &[u8] = b"clawd-pqkr-v1:node";
/// Domain tag for the authority-bound commitment.
pub const ROOT_TAG: &[u8] = b"clawd-pqkr-v1:root";

/// A PQ public key tagged with its scheme.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqPublicKey {
    pub scheme: SchemeId,
    pub key: Vec<u8>,
}

impl PqPublicKey {
    /// Checks the scheme is registrable and the key length matches.
    pub fn validate(&self) -> Result<(), RegistryError> {
        self.scheme.check_registrable()?;
        let expected = self.scheme.public_key_len().unwrap_or(0);
        if self.key.len() != expected {
            return Err(RegistryError::BadKeyLength {
                expected,
                got: self.key.len(),
            });
        }
        Ok(())
    }
}

/// Leaf hash of one key.
pub fn leaf_hash(key: &PqPublicKey) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(LEAF_TAG);
    h.update(key.scheme.to_le_bytes());
    h.update((key.key.len() as u32).to_le_bytes());
    h.update(&key.key);
    h.finalize().into()
}

/// Interior node hash.
pub fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(NODE_TAG);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Validates a key set: 1..=MAX_KEYS keys, registrable schemes, correct
/// lengths, strictly ascending scheme ids.
pub fn validate_key_set(keys: &[PqPublicKey]) -> Result<(), RegistryError> {
    if keys.is_empty() {
        return Err(RegistryError::NoKeys);
    }
    if keys.len() > MAX_KEYS {
        return Err(RegistryError::TooManyKeys);
    }
    for k in keys {
        k.validate()?;
    }
    validate_scheme_list(&keys.iter().map(|k| k.scheme).collect::<Vec<_>>())
}

/// Validates a scheme list as stored on chain (count bounds, registrable,
/// strictly ascending).
pub fn validate_scheme_list(schemes: &[SchemeId]) -> Result<(), RegistryError> {
    if schemes.is_empty() {
        return Err(RegistryError::NoKeys);
    }
    if schemes.len() > MAX_KEYS {
        return Err(RegistryError::TooManyKeys);
    }
    for s in schemes {
        s.check_registrable()?;
    }
    for w in schemes.windows(2) {
        if w[0] == w[1] {
            return Err(RegistryError::DuplicateScheme(w[0].0));
        }
        if w[0] > w[1] {
            return Err(RegistryError::SchemesNotSorted);
        }
    }
    Ok(())
}

/// Sorts keys by scheme id. Duplicates are left in place for
/// [`validate_key_set`] to reject.
pub fn sort_keys(keys: &mut [PqPublicKey]) {
    keys.sort_by_key(|k| k.scheme);
}

fn levels(leaves: Vec<[u8; 32]>) -> Vec<Vec<[u8; 32]>> {
    let mut out = vec![leaves];
    while out.last().map(|l| l.len()).unwrap_or(0) > 1 {
        let cur = out.last().unwrap();
        let mut next = Vec::with_capacity(cur.len().div_ceil(2));
        for pair in cur.chunks(2) {
            match pair {
                [l, r] => next.push(node_hash(l, r)),
                [single] => next.push(*single),
                _ => unreachable!(),
            }
        }
        out.push(next);
    }
    out
}

/// Merkle root over a validated, sorted key set.
pub fn merkle_root(keys: &[PqPublicKey]) -> Result<[u8; 32], RegistryError> {
    validate_key_set(keys)?;
    let lv = levels(keys.iter().map(leaf_hash).collect());
    Ok(lv.last().unwrap()[0])
}

/// The authority-bound commitment stored in the registry record.
pub fn authority_commitment(
    authority: &[u8; 32],
    keys: &[PqPublicKey],
) -> Result<[u8; 32], RegistryError> {
    let root = merkle_root(keys)?;
    Ok(commitment_from_root(authority, keys.len() as u8, &root))
}

/// Commitment from an already computed root.
pub fn commitment_from_root(authority: &[u8; 32], key_count: u8, root: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(ROOT_TAG);
    h.update(authority);
    h.update([key_count]);
    h.update(root);
    h.finalize().into()
}

/// One step of an inclusion proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProofStep {
    pub sibling: [u8; 32],
    /// True when the sibling is the left input to `node_hash`.
    pub sibling_is_left: bool,
}

/// Inclusion proof for the key at `index` in the sorted set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InclusionProof {
    pub index: u8,
    pub key_count: u8,
    pub steps: Vec<ProofStep>,
}

impl InclusionProof {
    /// Wire encoding: `index:u8 || key_count:u8 || n_steps:u8 ||
    /// n_steps * (side:u8 (1 = sibling left) || sibling:32)`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = vec![self.index, self.key_count, self.steps.len() as u8];
        for s in &self.steps {
            v.push(u8::from(s.sibling_is_left));
            v.extend_from_slice(&s.sibling);
        }
        v
    }

    /// Decodes [`Self::to_bytes`].
    pub fn from_bytes(b: &[u8]) -> Result<Self, RegistryError> {
        let bad = RegistryError::InvalidInstructionData;
        let (&index, rest) = b.split_first().ok_or(bad.clone())?;
        let (&key_count, rest) = rest.split_first().ok_or(bad.clone())?;
        let (&n, mut rest) = rest.split_first().ok_or(bad.clone())?;
        let mut steps = Vec::with_capacity(n as usize);
        for _ in 0..n {
            if rest.len() < 33 || rest[0] > 1 {
                return Err(bad);
            }
            let mut sibling = [0u8; 32];
            sibling.copy_from_slice(&rest[1..33]);
            steps.push(ProofStep {
                sibling,
                sibling_is_left: rest[0] == 1,
            });
            rest = &rest[33..];
        }
        if !rest.is_empty() {
            return Err(bad);
        }
        Ok(Self {
            index,
            key_count,
            steps,
        })
    }
}

/// Builds an inclusion proof for `keys[index]`.
pub fn inclusion_proof(
    keys: &[PqPublicKey],
    index: usize,
) -> Result<InclusionProof, RegistryError> {
    validate_key_set(keys)?;
    if index >= keys.len() {
        return Err(RegistryError::InvalidInstructionData);
    }
    let lv = levels(keys.iter().map(leaf_hash).collect());
    let mut steps = Vec::new();
    let mut i = index;
    for level in &lv[..lv.len() - 1] {
        let sib = i ^ 1;
        if sib < level.len() {
            steps.push(ProofStep {
                sibling: level[sib],
                sibling_is_left: sib < i,
            });
        }
        i /= 2;
    }
    Ok(InclusionProof {
        index: index as u8,
        key_count: keys.len() as u8,
        steps,
    })
}

/// Expected proof shape (sibling-is-left flags) for `index` in a tree of
/// `count` leaves, or `None` if out of range.
fn expected_shape(count: usize, index: usize) -> Option<Vec<bool>> {
    if index >= count || count == 0 {
        return None;
    }
    let mut shape = Vec::new();
    let (mut n, mut i) = (count, index);
    while n > 1 {
        let sib = i ^ 1;
        if sib < n {
            shape.push(sib < i);
        }
        i /= 2;
        n = n.div_ceil(2);
    }
    Some(shape)
}

/// Verifies that `key` is committed under `commitment` for `authority`.
/// The proof's sides must match the canonical shape for its
/// `(index, key_count)`, so a proof cannot be re-shaped.
pub fn verify_inclusion(
    authority: &[u8; 32],
    commitment: &[u8; 32],
    key: &PqPublicKey,
    proof: &InclusionProof,
) -> bool {
    if key.validate().is_err() || proof.key_count as usize > MAX_KEYS {
        return false;
    }
    let Some(shape) = expected_shape(proof.key_count as usize, proof.index as usize) else {
        return false;
    };
    if shape.len() != proof.steps.len()
        || shape
            .iter()
            .zip(&proof.steps)
            .any(|(left, s)| *left != s.sibling_is_left)
    {
        return false;
    }
    let mut acc = leaf_hash(key);
    for s in &proof.steps {
        acc = if s.sibling_is_left {
            node_hash(&s.sibling, &acc)
        } else {
            node_hash(&acc, &s.sibling)
        };
    }
    commitment_from_root(authority, proof.key_count, &acc) == *commitment
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(scheme: SchemeId, fill: u8) -> PqPublicKey {
        PqPublicKey {
            scheme,
            key: vec![fill; scheme.public_key_len().unwrap()],
        }
    }

    fn set(n: usize) -> Vec<PqPublicKey> {
        let schemes = [
            SchemeId::FN_DSA_512,
            SchemeId::SLH_DSA_SHA2_128S,
            SchemeId::SLH_DSA_SHAKE_128S,
            SchemeId::ML_DSA_44,
        ];
        schemes[..n]
            .iter()
            .enumerate()
            .map(|(i, s)| key(*s, i as u8 + 1))
            .collect()
    }

    #[test]
    fn proofs_verify_for_every_size_and_index() {
        let auth = [7u8; 32];
        for n in 1..=4 {
            let keys = set(n);
            let c = authority_commitment(&auth, &keys).unwrap();
            for i in 0..n {
                let p = inclusion_proof(&keys, i).unwrap();
                assert!(verify_inclusion(&auth, &c, &keys[i], &p), "n={n} i={i}");
                assert_eq!(InclusionProof::from_bytes(&p.to_bytes()).unwrap(), p);
                // Wrong authority fails.
                assert!(!verify_inclusion(&[8u8; 32], &c, &keys[i], &p));
                // Wrong key fails.
                let mut k2 = keys[i].clone();
                k2.key[0] ^= 1;
                assert!(!verify_inclusion(&auth, &c, &k2, &p));
                // Lying about key_count fails.
                let mut p2 = p.clone();
                p2.key_count = n as u8 + 1;
                assert!(!verify_inclusion(&auth, &c, &keys[i], &p2));
            }
        }
    }

    #[test]
    fn single_key_root_is_leaf() {
        let keys = set(1);
        assert_eq!(merkle_root(&keys).unwrap(), leaf_hash(&keys[0]));
    }

    #[test]
    fn rejects_bad_sets() {
        assert_eq!(merkle_root(&[]), Err(RegistryError::NoKeys));
        let mut keys = set(2);
        keys.swap(0, 1);
        assert_eq!(merkle_root(&keys), Err(RegistryError::SchemesNotSorted));
        let dup = vec![key(SchemeId::FN_DSA_512, 1), key(SchemeId::FN_DSA_512, 2)];
        assert_eq!(merkle_root(&dup), Err(RegistryError::DuplicateScheme(1)));
        let reserved = vec![PqPublicKey {
            scheme: SchemeId::AX_RESERVED,
            key: vec![0; 32],
        }];
        assert_eq!(
            merkle_root(&reserved),
            Err(RegistryError::UnknownScheme(0x40))
        );
        let short = vec![PqPublicKey {
            scheme: SchemeId::FN_DSA_512,
            key: vec![0; 10],
        }];
        assert_eq!(
            merkle_root(&short),
            Err(RegistryError::BadKeyLength {
                expected: 897,
                got: 10
            })
        );
    }
}
