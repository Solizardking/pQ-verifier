//! The strict account decoder against the registry's own vectors, vendored
//! from Solizardking/solana-os-pq at 9eeb6f0 (the mainnet-deployed commit):
//! tests/data/pq-key-registry-v1.json, sha256
//! 83f0d68c42611c7e8f50c55c66ae7fbe906d4b9663a83bd09d6229882fdf80f8.

use clawd_pq_verifier::{
    authority_commitment, PqPublicKey, RecordError, RegistryRecord, SchemeId,
};
use serde_json::Value;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn vectors() -> Value {
    serde_json::from_str(include_str!("data/pq-key-registry-v1.json")).unwrap()
}

#[test]
fn decodes_every_registry_vector_and_recomputes_its_commitment() {
    let v = vectors();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 4);
    for c in cases {
        let bytes = unhex(c["record"]["bytes_hex"].as_str().unwrap());
        let d = RegistryRecord::from_account_data(&bytes).unwrap();
        let authority: [u8; 32] = unhex(c["authority_hex"].as_str().unwrap()).try_into().unwrap();
        assert_eq!(d.record.authority, authority);
        assert_eq!(hex(&d.record.commitment), c["commitment_hex"].as_str().unwrap());
        assert_eq!(d.deposit_lamports, c["record"]["deposit_lamports"].as_u64().unwrap());
        assert_eq!(d.registered_slot, c["record"]["registered_slot"].as_u64().unwrap());
        assert_eq!(d.updated_slot, c["record"]["updated_slot"].as_u64().unwrap());

        let keys: Vec<PqPublicKey> = c["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| PqPublicKey {
                scheme: SchemeId(k["scheme_id"].as_u64().unwrap() as u16),
                key: unhex(k["public_key_hex"].as_str().unwrap()),
            })
            .collect();
        assert_eq!(d.record.schemes, keys.iter().map(|k| k.scheme).collect::<Vec<_>>());
        assert_eq!(authority_commitment(&authority, &keys).unwrap(), d.record.commitment);
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn rejects_everything_the_deployed_program_rejects() {
    let v = vectors();
    let good = unhex(v["cases"][3]["record"]["bytes_hex"].as_str().unwrap());
    assert!(RegistryRecord::from_account_data(&good).is_ok());
    let n = good[9] as usize;
    let mutate = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut b = good.clone();
        f(&mut b);
        RegistryRecord::from_account_data(&b)
    };
    assert_eq!(mutate(&|b| b.truncate(119)), Err(RecordError::BadLength(119)));
    assert_eq!(mutate(&|b| b.push(0)), Err(RecordError::BadLength(121)));
    assert_eq!(mutate(&|b| b[0] ^= 1), Err(RecordError::BadDiscriminator));
    assert_eq!(mutate(&|b| b[8] = 2), Err(RecordError::BadVersion(2)));
    assert_eq!(mutate(&|b| b[9] = 0), Err(RecordError::BadKeyCount(0)));
    assert_eq!(mutate(&|b| b[9] = 9), Err(RecordError::BadKeyCount(9)));
    assert_eq!(mutate(&|b| b[12] = 1), Err(RecordError::NonZeroReserved));
    assert_eq!(mutate(&|b| b[95] = 1), Err(RecordError::NonZeroPadding));
    // Swap the first two scheme ids: no longer ascending.
    assert_eq!(
        mutate(&|b| {
            let (a, c) = ([b[80], b[81]], [b[82], b[83]]);
            b[80..82].copy_from_slice(&c);
            b[82..84].copy_from_slice(&a);
        }),
        Err(RecordError::BadSchemes)
    );
    // ML-DSA-65 (0x0021) is on solana-os-pq main but not in the deployed program.
    assert_eq!(
        mutate(&|b| b[80 + 2 * (n - 1)..80 + 2 * n].copy_from_slice(&0x0021u16.to_le_bytes())),
        Err(RecordError::BadSchemes)
    );
    assert_eq!(
        mutate(&|b| {
            b[104..112].copy_from_slice(&10u64.to_le_bytes());
            b[112..120].copy_from_slice(&9u64.to_le_bytes());
        }),
        Err(RecordError::SlotOrder)
    );
}
