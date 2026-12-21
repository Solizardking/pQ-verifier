//! Strict decoder for the 120-byte CLAWD PQ Key Registry account.
//!
//! The layout is the one deployed on Solana mainnet as program
//! `4Qsunqiug2kSojoMWPPtnfShe7U3M3KiWmnBWPBrDkig` (source `9eeb6f0`):
//!
//! ```text
//! off len field
//!   0   8 discriminator  b"CLWDPQKR"
//!   8   1 version        1
//!   9   1 key_count      1..=8
//!  10   6 reserved       zero
//!  16  32 authority
//!  48  32 commitment
//!  80  16 schemes        8 x u16 LE, strictly ascending, zero padded after key_count
//!  96   8 deposit
//! 104   8 registered_slot
//! 112   8 updated_slot
//! ```
//!
//! Decoding checks the bytes only. The caller must still authenticate that
//! they came from the expected PDA, owned by the expected program, at a
//! finalized slot. This crate performs no RPC and derives no PDA.

use crate::{commitment::validate_scheme_list, RegistryRecord, SchemeId, MAX_KEYS};

/// Mainnet program the layout was checked against. Informational: the
/// decoder cannot see the account owner.
pub const MAINNET_PROGRAM_ID: &str = "4Qsunqiug2kSojoMWPPtnfShe7U3M3KiWmnBWPBrDkig";
pub const DISCRIMINATOR: [u8; 8] = *b"CLWDPQKR";
pub const VERSION: u8 = 1;
pub const LEN: usize = 120;

/// Every field of a decoded account, beyond what intent verification needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedAccount {
    pub record: RegistryRecord,
    pub deposit_lamports: u64,
    pub registered_slot: u64,
    pub updated_slot: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordError {
    BadLength(usize),
    BadDiscriminator,
    BadVersion(u8),
    BadKeyCount(u8),
    NonZeroReserved,
    NonZeroPadding,
    BadSchemes,
    SlotOrder,
}

impl RegistryRecord {
    /// Decodes account data, rejecting anything the deployed program's
    /// `RegistryRecord::unpack` rejects, plus `registered_slot > updated_slot`.
    pub fn from_account_data(b: &[u8]) -> Result<DecodedAccount, RecordError> {
        if b.len() != LEN {
            return Err(RecordError::BadLength(b.len()));
        }
        if b[0..8] != DISCRIMINATOR {
            return Err(RecordError::BadDiscriminator);
        }
        if b[8] != VERSION {
            return Err(RecordError::BadVersion(b[8]));
        }
        let n = b[9] as usize;
        if n == 0 || n > MAX_KEYS {
            return Err(RecordError::BadKeyCount(b[9]));
        }
        if b[10..16].iter().any(|&x| x != 0) {
            return Err(RecordError::NonZeroReserved);
        }
        if b[80 + 2 * n..96].iter().any(|&x| x != 0) {
            return Err(RecordError::NonZeroPadding);
        }
        let schemes: Vec<SchemeId> = (0..n)
            .map(|i| SchemeId(u16::from_le_bytes([b[80 + 2 * i], b[81 + 2 * i]])))
            .collect();
        validate_scheme_list(&schemes).map_err(|_| RecordError::BadSchemes)?;
        let u64_at = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
        let (registered_slot, updated_slot) = (u64_at(104), u64_at(112));
        if registered_slot > updated_slot {
            return Err(RecordError::SlotOrder);
        }
        Ok(DecodedAccount {
            record: RegistryRecord {
                authority: b[16..48].try_into().unwrap(),
                commitment: b[48..80].try_into().unwrap(),
                schemes,
            },
            deposit_lamports: u64_at(96),
            registered_slot,
            updated_slot,
        })
    }
}
