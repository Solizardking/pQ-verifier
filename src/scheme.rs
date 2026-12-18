//! Scheme identifiers. Two bytes, little-endian on the wire.
//!
//! Ranges group families so a verifier can apply a family-level policy
//! (for example "require at least one hash-based key") without knowing every
//! parameter set:
//!
//! | range | family |
//! |---|---|
//! | `0x0001..=0x000F` | lattice, NTRU (Falcon / FN-DSA) |
//! | `0x0010..=0x001F` | hash-based, stateless (SLH-DSA, FIPS 205) |
//! | `0x0020..=0x002F` | lattice, module (ML-DSA, FIPS 204) |
//! | `0x0030..=0x003F` | hash-based, stateful (XMSS / LMS), reserved |
//! | `0x0040..=0x004F` | consensus-only schemes, reserved |

use crate::RegistryError;

/// Broad family of a scheme.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    /// NTRU lattices (Falcon / FN-DSA).
    LatticeNtru,
    /// Module lattices (ML-DSA).
    LatticeModule,
    /// Stateless hash-based (SLH-DSA). Security rests on hash functions only.
    HashStateless,
    /// Stateful hash-based (XMSS / LMS). Hash-only security, but a signer
    /// that ever reuses a one-time key index loses security.
    HashStateful,
    /// Reserved for consensus-only schemes such as Anza's Ax.
    ConsensusReserved,
}

/// A PQ signature scheme identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(transparent)]
pub struct SchemeId(pub u16);

impl SchemeId {
    /// Falcon-512 as implemented by the `fn-dsa` crate (logn = 9).
    /// FN-DSA (FIPS 206) is not final; encodings may change before it is.
    pub const FN_DSA_512: Self = Self(0x0001);
    /// Falcon-1024 (logn = 10). Reserved; not implemented.
    pub const FN_DSA_1024: Self = Self(0x0002);
    /// SLH-DSA-SHA2-128s (FIPS 205).
    pub const SLH_DSA_SHA2_128S: Self = Self(0x0010);
    /// SLH-DSA-SHAKE-128s (FIPS 205).
    pub const SLH_DSA_SHAKE_128S: Self = Self(0x0011);
    /// ML-DSA-44 (FIPS 204).
    pub const ML_DSA_44: Self = Self(0x0020);
    /// XMSS (RFC 8391). Reserved; not implemented.
    pub const XMSS_RESERVED: Self = Self(0x0030);
    /// LMS (RFC 8554). Reserved; not implemented.
    pub const LMS_RESERVED: Self = Self(0x0031);
    /// Anza's Ax consensus scheme. Reserved; no public byte-level spec was
    /// available when this was written.
    pub const AX_RESERVED: Self = Self(0x0040);

    /// Every id this version knows about, implemented or reserved.
    pub const ALL: [Self; 8] = [
        Self::FN_DSA_512,
        Self::FN_DSA_1024,
        Self::SLH_DSA_SHA2_128S,
        Self::SLH_DSA_SHAKE_128S,
        Self::ML_DSA_44,
        Self::XMSS_RESERVED,
        Self::LMS_RESERVED,
        Self::AX_RESERVED,
    ];

    /// Family of a known id.
    pub fn family(self) -> Option<Family> {
        Some(match self.0 {
            0x0001..=0x000F => Family::LatticeNtru,
            0x0010..=0x001F => Family::HashStateless,
            0x0020..=0x002F => Family::LatticeModule,
            0x0030..=0x003F => Family::HashStateful,
            0x0040..=0x004F => Family::ConsensusReserved,
            _ => return None,
        })
    }

    /// Public key length in bytes for implemented schemes; `None` for
    /// reserved or unknown ids.
    pub fn public_key_len(self) -> Option<usize> {
        match self {
            Self::FN_DSA_512 => Some(897),
            Self::SLH_DSA_SHA2_128S | Self::SLH_DSA_SHAKE_128S => Some(32),
            Self::ML_DSA_44 => Some(1312),
            _ => None,
        }
    }

    /// Signature length in bytes for implemented schemes (FN-DSA signatures
    /// are padded to a fixed size by the `fn-dsa` crate).
    pub fn signature_len(self) -> Option<usize> {
        match self {
            Self::FN_DSA_512 => Some(666),
            Self::SLH_DSA_SHA2_128S | Self::SLH_DSA_SHAKE_128S => Some(7856),
            Self::ML_DSA_44 => Some(2420),
            _ => None,
        }
    }

    /// Short stable name.
    pub fn name(self) -> &'static str {
        match self {
            Self::FN_DSA_512 => "fn-dsa-512",
            Self::FN_DSA_1024 => "fn-dsa-1024",
            Self::SLH_DSA_SHA2_128S => "slh-dsa-sha2-128s",
            Self::SLH_DSA_SHAKE_128S => "slh-dsa-shake-128s",
            Self::ML_DSA_44 => "ml-dsa-44",
            Self::XMSS_RESERVED => "xmss-reserved",
            Self::LMS_RESERVED => "lms-reserved",
            Self::AX_RESERVED => "ax-reserved",
            _ => "unknown",
        }
    }

    /// True when a key for this id may be registered in this version
    /// (implemented, with a known key length).
    pub fn is_registrable(self) -> bool {
        self.public_key_len().is_some()
    }

    /// Validates that the id is registrable.
    pub fn check_registrable(self) -> Result<(), RegistryError> {
        if self.is_registrable() {
            Ok(())
        } else {
            Err(RegistryError::UnknownScheme(self.0))
        }
    }

    /// Little-endian wire bytes.
    pub fn to_le_bytes(self) -> [u8; 2] {
        self.0.to_le_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn families_and_lengths() {
        assert_eq!(SchemeId::FN_DSA_512.family(), Some(Family::LatticeNtru));
        assert_eq!(
            SchemeId::SLH_DSA_SHA2_128S.family(),
            Some(Family::HashStateless)
        );
        assert_eq!(SchemeId::ML_DSA_44.family(), Some(Family::LatticeModule));
        assert_eq!(SchemeId::XMSS_RESERVED.family(), Some(Family::HashStateful));
        assert_eq!(SchemeId(0x1234).family(), None);
        assert!(!SchemeId::AX_RESERVED.is_registrable());
        assert!(SchemeId::SLH_DSA_SHAKE_128S.is_registrable());
        // Anza's Transaction v1 limit is 4,096 bytes. SLH-DSA-128s does not fit.
        assert!(SchemeId::FN_DSA_512.signature_len().unwrap() < 4096);
        assert!(SchemeId::ML_DSA_44.signature_len().unwrap() < 4096);
        assert!(SchemeId::SLH_DSA_SHA2_128S.signature_len().unwrap() > 4096);
    }
}
