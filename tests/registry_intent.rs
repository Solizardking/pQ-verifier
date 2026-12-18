use ml_dsa::{MlDsa44, SigningKey};
use clawd_pq_verifier::PqPublicKey;
use clawd_pq_verifier::{
    authority_commitment, commitment::inclusion_proof, RegistryRecord, SchemeId,
};
use clawd_pq_verifier::{
    registry_intent::{verify_and_advance, Expected, Intent, IntentError},
};

#[test]
fn verifies_one_signature_and_rejects_replay_or_changed_intent() {
    let authority = [4; 32];
    // Fixed synthetic seed; deliberately public and never for account use.
    let signer = SigningKey::<MlDsa44>::from_seed(&[42u8; 32].into());
    let key = PqPublicKey {
        scheme: SchemeId::ML_DSA_44,
        key: signer.expanded_key().verifying_key().encode().to_vec(),
    };
    let other_scheme = PqPublicKey {
        scheme: SchemeId::FN_DSA_512,
        key: vec![17; 897],
    };
    let keys = [other_scheme, key.clone()];
    let proof = inclusion_proof(&keys, 1).unwrap();
    let record = RegistryRecord {
        authority,
        commitment: authority_commitment(&authority, &keys).unwrap(),
        schemes: keys.iter().map(|key| key.scheme).collect(),
    };
    let mut expect = Expected {
        genesis: [1; 32],
        registry: [2; 32],
        verifier: [3; 32],
        authority,
        action_digest: [5; 32],
        current_slot: 12,
    };
    let intent = Intent {
        genesis: expect.genesis,
        registry: expect.registry,
        verifier: expect.verifier,
        authority,
        commitment: record.commitment,
        action_digest: expect.action_digest,
        nonce: 7,
        expires_slot: 15,
    };
    let signature = signer.expanded_key().sign_deterministic(&intent.signing_bytes(), &[]).unwrap().encode();
    let mut nonce = 7;
    let mut wrong = intent.clone();
    wrong.genesis = [8; 32];
    assert_eq!(
        verify_and_advance(&wrong, &expect, &record, &key, &proof, &signature, &mut nonce),
        Err(IntentError::BindingMismatch)
    );
    wrong = intent.clone();
    wrong.action_digest = [9; 32];
    expect.action_digest = wrong.action_digest;
    assert!(matches!(
        verify_and_advance(&wrong, &expect, &record, &key, &proof, &signature, &mut nonce),
        Err(IntentError::Signature(_))
    ));
    expect.action_digest = intent.action_digest;
    expect.current_slot = 16;
    assert_eq!(
        verify_and_advance(&intent, &expect, &record, &key, &proof, &signature, &mut nonce),
        Err(IntentError::Expired)
    );
    expect.current_slot = 15;
    let mut other = key.clone();
    other.key[0] ^= 1;
    assert_eq!(
        verify_and_advance(&intent, &expect, &record, &other, &proof, &signature, &mut nonce),
        Err(IntentError::UnregisteredKey)
    );
    let mut bad_proof = proof.clone();
    bad_proof.steps[0].sibling[0] ^= 1;
    assert_eq!(
        verify_and_advance(&intent, &expect, &record, &key, &bad_proof, &signature, &mut nonce),
        Err(IntentError::UnregisteredKey)
    );
    assert!(matches!(
        verify_and_advance(&intent, &expect, &record, &key, &proof, &signature[..2419], &mut nonce),
        Err(IntentError::Signature(_))
    ));
    let mut rotated = record.clone();
    rotated.commitment = [0; 32];
    assert_eq!(
        verify_and_advance(&intent, &expect, &rotated, &key, &proof, &signature, &mut nonce),
        Err(IntentError::BindingMismatch)
    );
    assert_eq!(nonce, 7);
    verify_and_advance(&intent, &expect, &record, &key, &proof, &signature, &mut nonce).unwrap();
    assert_eq!(nonce, 8);
    assert_eq!(
        verify_and_advance(&intent, &expect, &record, &key, &proof, &signature, &mut nonce),
        Err(IntentError::NonceMismatch)
    );
    assert_eq!(nonce, 8);
}
