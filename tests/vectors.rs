//! Shared cross-implementation vectors (tests/data/registry-intent-v1.json).
//!
//! Every case is generated here from fixed public seeds and checked against
//! this crate. The file is then compared byte for byte with the checked-in
//! copy, so any change to signing bytes, domains, proofs or verdicts shows up
//! as a diff. Other implementations (the Crust verifier) replay the file.
//! Regenerate with `REGEN_VECTORS=1 cargo test --test vectors`.

mod common;

use clawd_pq_verifier::{
    authority_commitment,
    commitment::inclusion_proof,
    registry_intent::{domain, verify_all_and_advance, Expected, Intent, IntentError, Signed},
    PqPublicKey, RegistryRecord, SchemeId, VERIFIABLE,
};
use common::Signer;
use serde_json::{json, Value};

const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/registry-intent-v1.json");

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn verdict(r: Result<(), IntentError>) -> &'static str {
    match r {
        Ok(()) => "ok",
        Err(IntentError::BindingMismatch) => "BindingMismatch",
        Err(IntentError::Expired) => "Expired",
        Err(IntentError::NonceMismatch) => "NonceMismatch",
        Err(IntentError::NonceExhausted) => "NonceExhausted",
        Err(IntentError::UnregisteredKey) => "UnregisteredKey",
        Err(IntentError::PolicyMismatch) => "PolicyMismatch",
        Err(IntentError::Signature(_)) => "Signature",
    }
}

struct Case {
    name: &'static str,
    intent: Intent,
    expected: Expected,
    /// (key index, signature) pairs.
    signed: Vec<(usize, Vec<u8>)>,
    required: Vec<SchemeId>,
    next_nonce: u64,
    want: &'static str,
}

fn intent_json(i: &Intent) -> Value {
    json!({
        "genesis_hex": hex(&i.genesis), "registry_hex": hex(&i.registry),
        "verifier_hex": hex(&i.verifier), "authority_hex": hex(&i.authority),
        "commitment_hex": hex(&i.commitment), "action_digest_hex": hex(&i.action_digest),
        "nonce": i.nonce, "expires_slot": i.expires_slot,
    })
}

fn expected_json(e: &Expected) -> Value {
    json!({
        "genesis_hex": hex(&e.genesis), "registry_hex": hex(&e.registry),
        "verifier_hex": hex(&e.verifier), "authority_hex": hex(&e.authority),
        "action_digest_hex": hex(&e.action_digest), "current_slot": e.current_slot,
    })
}

#[test]
fn shared_vectors_match_this_crate_and_the_checked_in_file() {
    let authority = [0x11; 32];
    let signers: Vec<_> = VERIFIABLE.iter().map(|s| Signer::new(*s, b"vectors-v1")).collect();
    let keys: Vec<PqPublicKey> = signers.iter().map(Signer::public).collect();
    let record = RegistryRecord {
        authority,
        commitment: authority_commitment(&authority, &keys).unwrap(),
        schemes: keys.iter().map(|k| k.scheme).collect(),
    };
    let proofs: Vec<_> = (0..keys.len()).map(|i| inclusion_proof(&keys, i).unwrap()).collect();
    let expected = || Expected {
        genesis: [0x21; 32],
        registry: [0x22; 32],
        verifier: [0x23; 32],
        authority,
        action_digest: [0x25; 32],
        current_slot: 1_000,
    };
    let base = Intent {
        genesis: [0x21; 32],
        registry: [0x22; 32],
        verifier: [0x23; 32],
        authority,
        commitment: record.commitment,
        action_digest: [0x25; 32],
        nonce: 9,
        expires_slot: 2_000,
    };
    let sign = |i: usize, intent: &Intent| signers[i].sign(&intent.signing_bytes_for(keys[i].scheme).unwrap());
    let idx = |s: SchemeId| keys.iter().position(|k| k.scheme == s).unwrap();
    let (fn_i, sha2_i, shake_i, ml_i) = (
        idx(SchemeId::FN_DSA_512),
        idx(SchemeId::SLH_DSA_SHA2_128S),
        idx(SchemeId::SLH_DSA_SHAKE_128S),
        idx(SchemeId::ML_DSA_44),
    );

    let mut cases = Vec::new();
    for (name, i) in [
        ("ml-dsa-44 ok", ml_i),
        ("fn-dsa-512 ok", fn_i),
        ("slh-dsa-sha2-128s ok", sha2_i),
        ("slh-dsa-shake-128s ok", shake_i),
    ] {
        cases.push(Case {
            name,
            intent: base.clone(),
            expected: expected(),
            signed: vec![(i, sign(i, &base))],
            required: vec![keys[i].scheme],
            next_nonce: 9,
            want: "ok",
        });
    }
    cases.push(Case {
        name: "hybrid fn-dsa-512 AND slh-dsa-sha2-128s ok",
        intent: base.clone(),
        expected: expected(),
        signed: vec![(fn_i, sign(fn_i, &base)), (sha2_i, sign(sha2_i, &base))],
        required: vec![SchemeId::FN_DSA_512, SchemeId::SLH_DSA_SHA2_128S],
        next_nonce: 9,
        want: "ok",
    });
    cases.push(Case {
        name: "hybrid missing slh-dsa",
        intent: base.clone(),
        expected: expected(),
        signed: vec![(fn_i, sign(fn_i, &base))],
        required: vec![SchemeId::FN_DSA_512, SchemeId::SLH_DSA_SHA2_128S],
        next_nonce: 9,
        want: "PolicyMismatch",
    });
    let ml_sig = sign(ml_i, &base);
    let mut tampered = ml_sig.clone();
    tampered[1000] ^= 0x01;
    cases.push(Case {
        name: "ml-dsa-44 tampered signature",
        intent: base.clone(),
        expected: expected(),
        signed: vec![(ml_i, tampered)],
        required: vec![SchemeId::ML_DSA_44],
        next_nonce: 9,
        want: "Signature",
    });
    let mut wrong_genesis = expected();
    wrong_genesis.genesis = [0x99; 32];
    cases.push(Case {
        name: "ml-dsa-44 wrong cluster",
        intent: base.clone(),
        expected: wrong_genesis,
        signed: vec![(ml_i, ml_sig.clone())],
        required: vec![SchemeId::ML_DSA_44],
        next_nonce: 9,
        want: "BindingMismatch",
    });
    let mut late = expected();
    late.current_slot = 2_001;
    cases.push(Case {
        name: "ml-dsa-44 expired",
        intent: base.clone(),
        expected: late,
        signed: vec![(ml_i, ml_sig.clone())],
        required: vec![SchemeId::ML_DSA_44],
        next_nonce: 9,
        want: "Expired",
    });
    cases.push(Case {
        name: "ml-dsa-44 replay (nonce already used)",
        intent: base.clone(),
        expected: expected(),
        signed: vec![(ml_i, ml_sig.clone())],
        required: vec![SchemeId::ML_DSA_44],
        next_nonce: 10,
        want: "NonceMismatch",
    });
    // An FN-DSA key signing the ML-DSA-44 domain: domain separation must hold.
    cases.push(Case {
        name: "fn-dsa-512 signature over the ml-dsa-44 domain",
        intent: base.clone(),
        expected: expected(),
        signed: vec![(fn_i, signers[fn_i].sign(&base.signing_bytes()))],
        required: vec![SchemeId::FN_DSA_512],
        next_nonce: 9,
        want: "Signature",
    });

    let mut out = Vec::new();
    for c in &cases {
        let signed: Vec<_> = c
            .signed
            .iter()
            .map(|(i, s)| Signed { key: &keys[*i], proof: &proofs[*i], signature: s })
            .collect();
        let mut nonce = c.next_nonce;
        let got = verdict(verify_all_and_advance(&c.intent, &c.expected, &record, &signed, &c.required, &mut nonce));
        assert_eq!(got, c.want, "{}", c.name);
        assert_eq!(nonce, c.next_nonce + u64::from(got == "ok"), "{}", c.name);
        out.push(json!({
            "name": c.name,
            "intent": intent_json(&c.intent),
            "expected": expected_json(&c.expected),
            "signed": c.signed.iter().map(|(i, s)| json!({
                "key_index": i, "proof_hex": hex(&proofs[*i].to_bytes()), "signature_hex": hex(s),
            })).collect::<Vec<_>>(),
            "required_scheme_ids": c.required.iter().map(|s| s.0).collect::<Vec<_>>(),
            "next_nonce": c.next_nonce,
            "result": c.want,
        }));
    }
    let doc = json!({
        "format": "clawd-pq-verifier/registry-intent-vectors/v1",
        "note": "Synthetic, public test keys only. Never use them for anything real.",
        "signature_mode": "pure, empty context (FN-DSA: DOMAIN_NONE, HASH_ID_RAW)",
        "domains_hex": VERIFIABLE.iter().map(|s| (s.name().to_string(), serde_json::Value::from(hex(&domain(*s).unwrap()))))
            .collect::<serde_json::Map<_, _>>(),
        "record": {
            "authority_hex": hex(&record.authority),
            "commitment_hex": hex(&record.commitment),
            "scheme_ids": record.schemes.iter().map(|s| s.0).collect::<Vec<_>>(),
        },
        "keys": keys.iter().map(|k| json!({"scheme_id": k.scheme.0, "public_key_hex": hex(&k.key)}))
            .collect::<Vec<_>>(),
        "cases": out,
    });
    let text = serde_json::to_string_pretty(&doc).unwrap() + "\n";
    if std::env::var_os("REGEN_VECTORS").is_some() {
        std::fs::write(PATH, &text).unwrap();
    }
    let on_disk = std::fs::read_to_string(PATH).expect("missing vectors; run with REGEN_VECTORS=1");
    assert!(on_disk == text, "tests/data/registry-intent-v1.json is stale; regenerate it");
}
