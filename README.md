# CLAWD pQ-verifier

A standalone Rust reference for verifying ML-DSA-44 signatures over intents bound to the CLAWD PQ Key Registry. Experimental, unaudited, and off-chain only. The deployed registry stores key commitments; publishing this library does not change what the registry verifies.

## Run the synthetic checks

With Rust 1.100.1 (tested):

```sh
cargo test --locked
```

The tests use disposable synthetic inputs. They cover key commitment inclusion, a valid signature, expiry, replay, and changes to the intent, key, proof, or commitment.

## What it verifies

The signed bytes are the ASCII domain `clawd:registry-intent:ml-dsa-44:v1` followed by a NUL byte, then six 32-byte fields: cluster genesis, registry program, verifier, authority, key commitment, and action digest. The next nonce and expiry slot follow as little-endian u64 values. Verification uses pure ML-DSA-44 with an empty context.

A successful check binds the signature to the expected context and checks the public key against the supplied commitment using the registry's Merkle format. It advances the supplied nonce only on success.

The caller must independently authenticate the current registry record, supply the trusted context and clock, and maintain a durable nonce across rotations. This crate performs no RPC, does not authenticate account ownership or derive a PDA, cannot submit transactions, and does not implement native EdgeNet TxV2, an sBPF verifier, or custody. Do not use it to authorize production actions or control funds.

## License and provenance

Apache-2.0. The verifier and commitment helpers are extracted and adapted from the Solana Clawd registry-intent research in `solana-os-pq`. See LICENSE and NOTICE. RustCrypto's `ml-dsa` implements the signature primitive.
