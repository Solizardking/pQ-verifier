//! Portable public-vector receipt harness for clawd-pq-verifier.
//!
//! Read-only: verifies the pinned SHA-256 digests of the checked-in synthetic
//! vector files, decodes all 4 registry account vectors and recomputes their
//! commitments, replays all 11 registry-intent cases against
//! `verify_all_and_advance`, and emits a deterministic JSON receipt on stdout.
//! Never writes or regenerates vector files.

use clawd_pq_verifier::{
    InclusionProof, PqPublicKey, RegistryRecord, SchemeId, authority_commitment,
    registry_intent::{Expected, Intent, IntentError, Signed, verify_all_and_advance},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::time::Instant;

const INTENT_VECTOR_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/data/registry-intent-v1.json"
);
const REGISTRY_VECTOR_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/data/pq-key-registry-v1.json"
);

const EXPECTED_INTENT_SHA256: &str =
    "ddfcc44df95d43b19b79dce36d6db63b0ae0f9c2dec20602fd69020580d42558";
const EXPECTED_REGISTRY_SHA256: &str =
    "83f0d68c42611c7e8f50c55c66ae7fbe906d4b9663a83bd09d6229882fdf80f8";

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex_encode(&digest)
}

fn hex_decode(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn hex_decode_32(s: &str) -> [u8; 32] {
    hex_decode(s).try_into().expect("expected 32 bytes")
}

fn verdict_label(res: Result<(), IntentError>) -> &'static str {
    match res {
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

fn percentile_us(sorted_us: &[u64], pct: usize) -> u64 {
    if sorted_us.is_empty() {
        return 0;
    }
    let idx = (sorted_us.len().saturating_sub(1) * pct) / 100;
    sorted_us[idx]
}

fn parse_iterations() -> usize {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--iterations" {
            let val = args
                .next()
                .expect("--iterations requires a positive integer");
            let n: usize = val.parse().expect("valid usize for --iterations");
            assert!(n >= 1, "--iterations must be >= 1");
            return n;
        }
    }
    1
}

fn main() {
    let iterations = parse_iterations();

    let intent_raw = std::fs::read(INTENT_VECTOR_PATH).expect("read registry-intent-v1.json");
    let registry_raw = std::fs::read(REGISTRY_VECTOR_PATH).expect("read pq-key-registry-v1.json");

    let intent_sha256 = sha256_hex(&intent_raw);
    let registry_sha256 = sha256_hex(&registry_raw);

    assert_eq!(
        intent_sha256, EXPECTED_INTENT_SHA256,
        "registry-intent-v1.json SHA-256 mismatch"
    );
    assert_eq!(
        registry_sha256, EXPECTED_REGISTRY_SHA256,
        "pq-key-registry-v1.json SHA-256 mismatch"
    );

    let reg_doc: Value = serde_json::from_slice(&registry_raw).expect("parse registry vectors");
    let reg_cases = reg_doc["cases"].as_array().expect("registry cases array");
    let mut registry_results = Vec::with_capacity(reg_cases.len());

    for case in reg_cases {
        let name = case["name"].as_str().expect("case name");
        let bytes = hex_decode(case["record"]["bytes_hex"].as_str().expect("bytes_hex"));
        let decoded = RegistryRecord::from_account_data(&bytes).expect("decode registry record");
        let authority = hex_decode_32(case["authority_hex"].as_str().expect("authority_hex"));
        assert_eq!(decoded.record.authority, authority);
        assert_eq!(
            hex_encode(&decoded.record.commitment),
            case["commitment_hex"].as_str().expect("commitment_hex")
        );
        let keys: Vec<PqPublicKey> = case["keys"]
            .as_array()
            .expect("keys")
            .iter()
            .map(|k| PqPublicKey {
                scheme: SchemeId(k["scheme_id"].as_u64().expect("scheme_id") as u16),
                key: hex_decode(k["public_key_hex"].as_str().expect("public_key_hex")),
            })
            .collect();
        let recomputed = authority_commitment(&authority, &keys).expect("authority_commitment");
        assert_eq!(recomputed, decoded.record.commitment);
        registry_results.push(json!({
            "name": name,
            "byte_len": bytes.len(),
            "schemes": decoded.record.schemes.iter().map(|s| format!("0x{:04x}", s.0)).collect::<Vec<_>>(),
            "commitment_hex": hex_encode(&decoded.record.commitment),
            "matched": true,
        }));
    }

    let intent_doc: Value = serde_json::from_slice(&intent_raw).expect("parse intent vectors");
    let rec_v = &intent_doc["record"];
    let authority = hex_decode_32(rec_v["authority_hex"].as_str().expect("authority_hex"));
    let commitment = hex_decode_32(rec_v["commitment_hex"].as_str().expect("commitment_hex"));

    let keys: Vec<PqPublicKey> = intent_doc["keys"]
        .as_array()
        .expect("keys")
        .iter()
        .map(|k| PqPublicKey {
            scheme: SchemeId(k["scheme_id"].as_u64().expect("scheme_id") as u16),
            key: hex_decode(k["public_key_hex"].as_str().expect("public_key_hex")),
        })
        .collect();

    let record = RegistryRecord {
        authority,
        commitment,
        schemes: rec_v["scheme_ids"]
            .as_array()
            .expect("scheme_ids")
            .iter()
            .map(|s| SchemeId(s.as_u64().expect("scheme_id") as u16))
            .collect(),
    };

    let cases = intent_doc["cases"].as_array().expect("cases array");
    let mut intent_results = Vec::with_capacity(cases.len());

    for case in cases {
        let name = case["name"].as_str().expect("case name");
        let want = case["result"].as_str().expect("result");
        let next_nonce_in = case["next_nonce"].as_u64().expect("next_nonce");
        let required: Vec<SchemeId> = case["required_scheme_ids"]
            .as_array()
            .expect("required_scheme_ids")
            .iter()
            .map(|s| SchemeId(s.as_u64().expect("scheme_id") as u16))
            .collect();

        let intent_v = &case["intent"];
        let intent = Intent {
            genesis: hex_decode_32(intent_v["genesis_hex"].as_str().expect("genesis")),
            registry: hex_decode_32(intent_v["registry_hex"].as_str().expect("registry")),
            verifier: hex_decode_32(intent_v["verifier_hex"].as_str().expect("verifier")),
            authority: hex_decode_32(intent_v["authority_hex"].as_str().expect("authority")),
            commitment: hex_decode_32(intent_v["commitment_hex"].as_str().expect("commitment")),
            action_digest: hex_decode_32(
                intent_v["action_digest_hex"]
                    .as_str()
                    .expect("action_digest"),
            ),
            nonce: intent_v["nonce"].as_u64().expect("nonce"),
            expires_slot: intent_v["expires_slot"].as_u64().expect("expires_slot"),
        };

        let exp_v = &case["expected"];
        let expected = Expected {
            genesis: hex_decode_32(exp_v["genesis_hex"].as_str().expect("genesis")),
            registry: hex_decode_32(exp_v["registry_hex"].as_str().expect("registry")),
            verifier: hex_decode_32(exp_v["verifier_hex"].as_str().expect("verifier")),
            authority: hex_decode_32(exp_v["authority_hex"].as_str().expect("authority")),
            action_digest: hex_decode_32(
                exp_v["action_digest_hex"].as_str().expect("action_digest"),
            ),
            current_slot: exp_v["current_slot"].as_u64().expect("current_slot"),
        };

        let signed_owned: Vec<(usize, InclusionProof, Vec<u8>)> = case["signed"]
            .as_array()
            .expect("signed")
            .iter()
            .map(|s| {
                let proof_bytes = hex_decode(s["proof_hex"].as_str().expect("proof_hex"));
                let proof = InclusionProof::from_bytes(&proof_bytes).expect("parse proof");
                (
                    s["key_index"].as_u64().expect("key_index") as usize,
                    proof,
                    hex_decode(s["signature_hex"].as_str().expect("signature_hex")),
                )
            })
            .collect();

        let signed_refs: Vec<Signed<'_>> = signed_owned
            .iter()
            .map(|(ki, proof, sig)| Signed {
                key: &keys[*ki],
                proof,
                signature: sig.as_slice(),
            })
            .collect();

        let mut samples_us = Vec::with_capacity(iterations);
        let mut final_verdict = "";
        let mut final_nonce = next_nonce_in;

        for _ in 0..iterations {
            let mut nonce = next_nonce_in;
            let t0 = Instant::now();
            let res = verify_all_and_advance(
                &intent,
                &expected,
                &record,
                &signed_refs,
                &required,
                &mut nonce,
            );
            let elapsed_us = t0.elapsed().as_micros() as u64;
            samples_us.push(elapsed_us);
            final_verdict = verdict_label(res);
            final_nonce = nonce;
            assert_eq!(final_verdict, want, "case {name} verdict mismatch");
            let expected_nonce = if want == "ok" {
                next_nonce_in + 1
            } else {
                next_nonce_in
            };
            assert_eq!(final_nonce, expected_nonce, "case {name} nonce mismatch");
        }

        samples_us.sort_unstable();
        intent_results.push(json!({
            "name": name,
            "expected": want,
            "actual": final_verdict,
            "nonce_before": next_nonce_in,
            "nonce_after": final_nonce,
            "matched": true,
            "iterations": iterations,
            "p50_us": percentile_us(&samples_us, 50),
            "p95_us": percentile_us(&samples_us, 95),
            "p99_us": percentile_us(&samples_us, 99),
        }));
    }

    let receipt = json!({
        "schema": "clawd-pq-verifier.vector-receipt.v1",
        "crate": env!("CARGO_PKG_NAME"),
        "version": env!("CARGO_PKG_VERSION"),
        "arch": std::env::consts::ARCH,
        "os": std::env::consts::OS,
        "vectors": {
            "registry_intent_v1": {
                "bytes": intent_raw.len(),
                "sha256": intent_sha256,
                "cases_passed": intent_results.len(),
            },
            "pq_key_registry_v1": {
                "bytes": registry_raw.len(),
                "sha256": registry_sha256,
                "cases_passed": registry_results.len(),
            }
        },
        "registry_cases": registry_results,
        "intent_cases": intent_results,
        "scope_notice": "Synthetic public vectors only. Off-chain research reference; not a FIPS certification, security audit, or production authorization."
    });

    println!(
        "{}",
        serde_json::to_string_pretty(&receipt).expect("serialize receipt")
    );
}
