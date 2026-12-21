mod common;

use clawd_pq_verifier::{
    authority_commitment,
    commitment::inclusion_proof,
    registry_intent::{domain, verify_all_and_advance, Expected, Intent, IntentError, Signed},
    verify_signature, PqError, PqPublicKey, RegistryRecord, SchemeId, VERIFIABLE,
};
use common::Signer;

#[test]
fn every_registrable_scheme_verifies_and_rejects_tampering() {
    for scheme in VERIFIABLE {
        let signer = Signer::new(scheme, b"single");
        let key = signer.public();
        let msg = b"synthetic message";
        let sig = signer.sign(msg);
        assert_eq!(verify_signature(scheme, &key.key, msg, &sig), Ok(()), "{}", scheme.name());

        let mut bad = sig.clone();
        bad[sig.len() / 2] ^= 1;
        assert!(verify_signature(scheme, &key.key, msg, &bad).is_err(), "{}", scheme.name());
        assert!(verify_signature(scheme, &key.key, b"other", &sig).is_err(), "{}", scheme.name());
        assert_eq!(
            verify_signature(scheme, &key.key, msg, &sig[..sig.len() - 1]),
            Err(PqError::BadSignature)
        );
        assert_eq!(
            verify_signature(scheme, &key.key[1..], msg, &sig),
            Err(PqError::BadPublicKey)
        );
    }
    // Reserved and unknown schemes fail closed.
    for scheme in [SchemeId::FN_DSA_1024, SchemeId::XMSS_RESERVED, SchemeId(0x0021)] {
        assert_eq!(
            verify_signature(scheme, &[0; 32], b"m", &[0; 32]),
            Err(PqError::UnsupportedScheme(scheme.0))
        );
    }
}

#[test]
fn each_scheme_signs_under_its_own_domain() {
    let names: Vec<_> = VERIFIABLE.iter().map(|s| domain(*s).unwrap()).collect();
    assert_eq!(names[3], b"clawd:registry-intent:ml-dsa-44:v1\0".to_vec());
    for (i, a) in names.iter().enumerate() {
        assert!(a.ends_with(b":v1\0"));
        for b in &names[i + 1..] {
            assert_ne!(a, b);
        }
    }
    assert!(domain(SchemeId::XMSS_RESERVED).is_none());
}

struct Fixture {
    signers: Vec<Signer>,
    keys: Vec<PqPublicKey>,
    record: RegistryRecord,
    expected: Expected,
    intent: Intent,
}

fn fixture() -> Fixture {
    let authority = [7; 32];
    let signers: Vec<_> = [SchemeId::FN_DSA_512, SchemeId::SLH_DSA_SHA2_128S, SchemeId::ML_DSA_44]
        .into_iter()
        .map(|s| Signer::new(s, b"hybrid"))
        .collect();
    let keys: Vec<_> = signers.iter().map(Signer::public).collect();
    let record = RegistryRecord {
        authority,
        commitment: authority_commitment(&authority, &keys).unwrap(),
        schemes: keys.iter().map(|k| k.scheme).collect(),
    };
    let expected = Expected {
        genesis: [1; 32],
        registry: [2; 32],
        verifier: [3; 32],
        authority,
        action_digest: [5; 32],
        current_slot: 100,
    };
    let intent = Intent {
        genesis: expected.genesis,
        registry: expected.registry,
        verifier: expected.verifier,
        authority,
        commitment: record.commitment,
        action_digest: expected.action_digest,
        nonce: 3,
        expires_slot: 200,
    };
    Fixture { signers, keys, record, expected, intent }
}

#[test]
fn hybrid_quorum_needs_every_required_scheme() {
    let f = fixture();
    let proofs: Vec<_> = (0..3).map(|i| inclusion_proof(&f.keys, i).unwrap()).collect();
    let sigs: Vec<_> = f
        .signers
        .iter()
        .map(|s| s.sign(&f.intent.signing_bytes_for(s.public().scheme).unwrap()))
        .collect();
    let signed = |i: usize| Signed { key: &f.keys[i], proof: &proofs[i], signature: &sigs[i] };
    let required = [SchemeId::FN_DSA_512, SchemeId::SLH_DSA_SHA2_128S];

    // Falcon AND SLH-DSA: accepted once, nonce advances once.
    let mut nonce = 3;
    assert_eq!(
        verify_all_and_advance(&f.intent, &f.expected, &f.record, &[signed(0), signed(1)], &required, &mut nonce),
        Ok(())
    );
    assert_eq!(nonce, 4);
    assert_eq!(
        verify_all_and_advance(&f.intent, &f.expected, &f.record, &[signed(0), signed(1)], &required, &mut nonce),
        Err(IntentError::NonceMismatch),
        "replay"
    );

    let mut nonce = 3;
    let run = |s: &[Signed<'_>], req: &[SchemeId], n: &mut u64| {
        verify_all_and_advance(&f.intent, &f.expected, &f.record, s, req, n)
    };
    // Missing one, an extra one, a duplicate, a wrong one, an empty policy.
    assert_eq!(run(&[signed(0)], &required, &mut nonce), Err(IntentError::PolicyMismatch));
    assert_eq!(run(&[signed(0), signed(1), signed(2)], &required, &mut nonce), Err(IntentError::PolicyMismatch));
    assert_eq!(run(&[signed(0), signed(0)], &required, &mut nonce), Err(IntentError::PolicyMismatch));
    assert_eq!(run(&[signed(0), signed(2)], &required, &mut nonce), Err(IntentError::PolicyMismatch));
    assert_eq!(run(&[], &[], &mut nonce), Err(IntentError::PolicyMismatch));
    assert_eq!(
        run(&[signed(0), signed(1)], &[SchemeId::FN_DSA_512, SchemeId::FN_DSA_512], &mut nonce),
        Err(IntentError::PolicyMismatch)
    );

    // One bad signature fails the whole quorum and leaves the nonce alone.
    let mut bad = sigs[1].clone();
    bad[100] ^= 1;
    let bad_slh = Signed { key: &f.keys[1], proof: &proofs[1], signature: &bad };
    assert!(matches!(
        run(&[signed(0), bad_slh], &required, &mut nonce),
        Err(IntentError::Signature(_))
    ));
    assert_eq!(nonce, 3);

    // A signature made under another scheme's domain does not verify.
    let cross = f.signers[0].sign(&f.intent.signing_bytes());
    let cross = Signed { key: &f.keys[0], proof: &proofs[0], signature: &cross };
    assert!(matches!(
        run(&[cross], &[SchemeId::FN_DSA_512], &mut nonce),
        Err(IntentError::Signature(_))
    ));

    // A key outside the commitment is not registered, even with a valid signature.
    let outsider = Signer::new(SchemeId::FN_DSA_512, b"outsider");
    let outsider_key = outsider.public();
    let outsider_sig = outsider.sign(&f.intent.signing_bytes_for(SchemeId::FN_DSA_512).unwrap());
    let o = Signed { key: &outsider_key, proof: &proofs[0], signature: &outsider_sig };
    assert_eq!(run(&[o, signed(1)], &required, &mut nonce), Err(IntentError::UnregisteredKey));
    assert_eq!(nonce, 3);
}
