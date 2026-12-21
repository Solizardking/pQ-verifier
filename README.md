# CLAWD pQ-verifier

A standalone Rust reference for verifying post-quantum signatures over intents bound to the CLAWD PQ Key Registry. It covers all four schemes the deployed registry accepts, including hybrid policies that need more than one of them. Experimental, unaudited, and off-chain only. The deployed registry stores key commitments; publishing this library does not change what the registry verifies.

## Run the synthetic checks

With Rust 1.100.1 (tested; 1.97.0 also passes):

```sh
cargo test --locked
```

The whole suite takes about 15 seconds. Tests run optimized because the PQ crates are generic and SLH-DSA-128s signing takes minutes at opt-level 0; debug assertions and overflow checks stay on.

The tests use disposable synthetic keys from a fixed SHAKE256 seed:

- `tests/multi_scheme.rs`: every scheme accepts its own signature and rejects tampering and wrong lengths; each scheme has its own domain; hybrid quorums reject missing, extra, duplicate and unregistered signers, cross-domain signatures, and replay.
- `tests/record.rs`: decodes the registry's own account vectors (vendored from `solana-os-pq` at 9eeb6f0) and recomputes their commitments.
- `tests/vectors.rs`: rebuilds `tests/data/registry-intent-v1.json` and requires it to match byte for byte. Run with `REGEN_VECTORS=1` to rewrite it after an intended format change.

## Schemes

| ID | Scheme | Public key | Signature |
|---|---|---|---|
| 0x0001 | FN-DSA-512 (Falcon) | 897 | 666 (padded) |
| 0x0010 | SLH-DSA-SHA2-128s | 32 | 7856 |
| 0x0011 | SLH-DSA-SHAKE-128s | 32 | 7856 |
| 0x0020 | ML-DSA-44 | 1312 | 2420 |

These are the IDs the mainnet registry program accepts (source 9eeb6f0). ML-DSA-65 (0x0021) is on the registry's main branch but not deployed, so it is reported as unsupported here.

## What it verifies

The signed bytes are a per-scheme ASCII domain, `clawd:registry-intent:<scheme>:v1` followed by a NUL byte, then six 32-byte fields: cluster genesis, registry program, verifier, authority, key commitment, and action digest. The next nonce and expiry slot follow as little-endian u64 values. The ML-DSA-44 domain is unchanged from v0.1. All schemes sign in pure mode with an empty context; FN-DSA uses no domain and the raw-message hash ID. Distinct domains stop a signature made for one scheme from being replayed as another.

`verify_all_and_advance` checks, in order: binding to the expected context and record, expiry, nonce, the signer policy (exactly one signature for each required scheme, nothing extra), registry inclusion of every key under the record's commitment, then every signature. It advances the nonce once, and only if everything passes. `verify_and_advance` is the v0.1 single ML-DSA-44 call and still works as before.

`RegistryRecord::from_account_data` strictly decodes the 120-byte account the registry program writes and rejects any noncanonical field. It does not prove that the bytes came from the registry.

The caller must independently authenticate the current registry record, supply the trusted context and clock, and maintain a durable nonce across rotations. This crate performs no RPC, does not authenticate account ownership or derive a PDA, cannot submit transactions, and does not implement native EdgeNet TxV2, an sBPF verifier, or custody. Do not use it to authorize production actions or control funds.

## License and provenance

Apache-2.0. The verifier and commitment helpers are extracted and adapted from the Solana Clawd registry-intent research in `solana-os-pq`. See LICENSE and NOTICE. RustCrypto's `ml-dsa` and `slh-dsa` and Thomas Pornin's `fn-dsa` implement the signature primitives.
