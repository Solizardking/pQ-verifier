# CLAWD pQ-verifier

A standalone Rust reference for verifying post-quantum signatures over intents bound to the CLAWD PQ Key Registry. It covers all four schemes the deployed registry accepts, including hybrid policies that need more than one of them. Experimental, unaudited, and off-chain only. The deployed registry stores key commitments; publishing this library does not change what the registry verifies.

## Run the synthetic checks

Tested with Rust 1.101.0 (also tested on 1.100.1 and 1.97.0):

```sh
cargo test --locked --all-targets
cargo clippy --locked --all-targets -- -D warnings
```

The suite runs 11 tests across 5 targets (`lib`, `multi_scheme`, `record`, `registry_intent`, `vectors`). A cold build + run takes ~17 seconds; a warm re-run takes ~2.5 seconds. Tests run at `opt-level = 3` because the PQ crates are generic and SLH-DSA-128s signing takes minutes unoptimized; debug assertions and overflow checks remain enabled.

### Portable public-vector receipt harness

To verify the pinned synthetic vector digests, decode all 4 registry account vectors, replay all 11 intent cases, and emit a JSON receipt with per-case timings without touching any checked-in fixtures:

```sh
cargo run --locked --release --example vector_receipt -- --iterations 20
```

Pinned vector digests (preserved byte-for-byte; never run `REGEN_VECTORS` casually):

- `tests/data/registry-intent-v1.json` (100,090 bytes): SHA-256 `ddfcc44df95d43b19b79dce36d6db63b0ae0f9c2dec20602fd69020580d42558`
- `tests/data/pq-key-registry-v1.json` (21,195 bytes): SHA-256 `83f0d68c42611c7e8f50c55c66ae7fbe906d4b9663a83bd09d6229882fdf80f8`

The tests use disposable synthetic keys from a fixed SHAKE256 seed:

- `tests/multi_scheme.rs`: every scheme accepts its own signature and rejects tampering and wrong lengths; each scheme has its own domain; hybrid quorums reject missing, extra, duplicate and unregistered signers, cross-domain signatures, and replay.
- `tests/record.rs`: decodes the registry's own account vectors (vendored from `solana-os-pq` at `9eeb6f0`) and recomputes their commitments.
- `tests/vectors.rs`: rebuilds `tests/data/registry-intent-v1.json` and requires it to match byte for byte. Do not use `REGEN_VECTORS=1` except for a separately versioned, owner-reviewed format change.

## Schemes

| ID | Scheme / Profile | Public key | Signature | Standard status |
|---|---|---:|---:|---|
| `0x0001` | FN-DSA-512 (`fn-dsa` 0.4.0 padded draft) | 897 | 666 | Pre-standard draft (distinct from Falcon round-3 and pending FIPS 206) |
| `0x0010` | SLH-DSA-SHA2-128s | 32 | 7856 | FIPS 205 parameter set |
| `0x0011` | SLH-DSA-SHAKE-128s | 32 | 7856 | FIPS 205 parameter set |
| `0x0020` | ML-DSA-44 | 1312 | 2420 | FIPS 204 parameter set |

These are the IDs the mainnet registry program accepts (source `9eeb6f0`). ML-DSA-65 (`0x0021`) is on the registry's main branch but not deployed, so it is reported as unsupported here.

## What it verifies

The signed bytes are a per-scheme ASCII domain, `clawd:registry-intent:<scheme>:v1` followed by a NUL byte, then six 32-byte fields: cluster genesis, registry program, verifier, authority, key commitment, and action digest. The next nonce and expiry slot follow as little-endian u64 values. The ML-DSA-44 domain is unchanged from v0.1. All schemes sign in pure mode with an empty context; FN-DSA uses no domain (`DOMAIN_NONE`) and the raw-message hash ID (`HASH_ID_RAW`). Distinct domains stop a signature made for one scheme from being replayed as another.

`verify_all_and_advance` checks, in order: binding to the expected context and record, expiry, nonce, nonce exhaustion, the signer policy (exactly one signature for each required scheme, nothing extra), registry inclusion of every key under the record's commitment, then every signature. It advances the nonce once, and only if everything passes. `verify_and_advance` is the v0.1 single-signature call and still works as before.

`RegistryRecord::from_account_data` strictly decodes the 120-byte account the registry program writes and rejects any noncanonical field. It does not prove that the bytes came from the registry.

## Scope & dependency audit notes

- **No certification or audit:** A 100% vector pass proves conformance to the tested synthetic vectors only. It is not a FIPS 204/205/206 validation, a security audit, or a claim of complete post-quantum safety.
- **No on-chain or custody role:** The caller must independently authenticate the current registry record, supply the trusted context and clock, and maintain a durable nonce across rotations. This crate performs no RPC, does not authenticate account ownership or derive a PDA, cannot submit transactions, and does not implement native EdgeNet TxV2, an sBPF verifier, or custody. Do not use it to authorize production actions or control funds.
- **Dependencies:** Runtime dependencies (`fn-dsa =0.4.0`, `slh-dsa =0.2.0`, `ml-dsa =0.1.3`, `sha2 =0.10.9`, `thiserror =2.0.21`) have 0 RustSec advisories as of 2026-12-30. Dev-dependency `serde_json =1.0.145` has 3 RustSec advisories (`RUSTSEC-2026-0649`, `RUSTSEC-2026-0650`, `RUSTSEC-2026-0659`, fixed in `>=1.0.157`), tracked for a separate pinned dev-dependency update PR.

## License and provenance

Apache-2.0. The verifier and commitment helpers are extracted and adapted from the Solana Clawd registry-intent research in `solana-os-pq`. See `LICENSE` and `NOTICE`. RustCrypto's `ml-dsa` and `slh-dsa` and Thomas Pornin's `fn-dsa` implement the signature primitives.
