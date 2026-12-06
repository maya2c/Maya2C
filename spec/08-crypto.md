# 8. Cryptographic suites — v0.1.0

| Suite | Standard | Parameters | Sizes (B) | Use |
|---|---|---|---|---|
| ML-DSA-65 | FIPS 204 | security category 3 | pk 1952, sig 3309 | transaction signature, lattice half |
| ML-DSA-87 | FIPS 204 | security category 5, context `maya2c validator v1` | pk 2592, sig 4627 | validator and BFT vote signature (ADR-051 option 3) |
| SLH-DSA-SHA2-128s | FIPS 205 | category 1, "small" | pk 32, sig 7856 | transaction signature, hash-based half |
| ML-KEM-768 | FIPS 203 | category 3 | ek 1184, ct 1088 | p2p handshake |
| BLAKE3 | BLAKE3 spec | 32-byte output | — | ids, addresses, state root |

- **CRY-1** Only ML-DSA-65 is compiled from FIPS 204 (invariant 4); a key or signature of another parameter set cannot be decoded. *(external vectors: crates/crypto-pq/tests/acvp_tests.rs)*
- **CRY-2** The hybrid signature is the ML-DSA-65 signature followed by the SLH-DSA-SHA2-128s signature, both over the same bytes (TX-3). *(external vectors: crates/node/tests/suite_parity_tests.rs)*
- **CRY-3** Only parameter sets named in the signature-suite registry are compiled; an unknown suite byte is a decode error, never a fallback (invariant 29). *(external vectors: crates/crypto-pq/src/suite/tests.rs)*
- **CRY-4** Validator keys (genesis `bft.validators`, staking registration, BFT votes, attestations and certificates) are ML-DSA-87 through the `ml-dsa` backend (invariant 4), signed deterministically under the FIPS 204 context `maya2c validator v1`; a signature under any other context, including the empty one transaction and suite keys use, does not verify. *(external vectors: crates/crypto-pq/src/suite/validator.rs)*
- **CRY-7** Every consensus key names its suite in a one-byte id: the `RegisterValidator` payload (`0 suite key bond commission possession`) and the `k:key:<id>` record (`suite ‖ key`) accept only the validator suites (`0x11`, ML-DSA-87 under the validator context, today); a council record (version 2, `(suite key)*`) and every council approval (`member suite sig`) accept only the council suites (`0x10` today). Any other byte is a decode error. A validator id is the hash of the key bytes alone, and the BFT frame signature bound is the largest signature of any validator suite (ADR-153). *(external vectors: crates/node/src/core/staking_payload.rs)*
- **CRY-5** A suite sunset is refused when, after every scheduled sunset takes effect, no permitted lattice suite (`0x1_`) or no permitted hash-based suite (`0x2_`) would remain without a sunset, unless that family has at least one emergency sunset among its entries and the other family keeps a suite without a sunset; hybrids (`0x3_`) count toward neither family. The rule reads the set of entries, never their order. The suite that is the governance default (or, at genesis, the compiled default `0x11`) is never sunset (ADR-082 amendment 2026-11-24). *(external vectors: crates/crypto-pq/src/agility/tests.rs)*
- **CRY-6** `DefaultSignatureSuite` names a registered suite permitted on mainnet with at least 192 bits of claimed post-quantum security (NIST category 3): `0x10`, `0x11` or `0x21` today; any other byte is refused at proposal and at execution (ADR-082 amendment 2026-11-24). *(external vectors: crates/node/tests/suite_parity_tests.rs)*

Evidence outside `spec/tests/`: `crates/crypto-pq/tests/acvp_tests.rs`
(NIST ACVP vectors), `kem_kat_tests.rs`, and `spec/tests/keys.json`, whose
addresses both the reference and the TypeScript verifier recompute.

Deprecation lifecycle and hash agility: [docs/CRYPTO_WATCH.md](../docs/CRYPTO_WATCH.md).
