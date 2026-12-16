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
- **CRY-8** A suite sunset is refused when, after every scheduled sunset takes effect, no permitted pure lattice suite (`0x1_`) or no permitted suite containing SLH-DSA (`0x2_`, or a hybrid `0x3_`) would remain without a sunset, unless that family has an emergency sunset of one of its own pure suites (`0x1_` or `0x2_`) among its entries and the other family keeps a suite without a sunset. A hybrid holds the hash-based floor and never the lattice one, and an emergency sunset of a hybrid opens neither family. The rule reads the set of entries, never their order. The default suite, pinned to `0x30` (CRY-9), is never sunset, by an ordinary or an emergency entry, from genesis, a vote or the council (ADR-082 amendments 2026-11-24 and 2026-12-06; owner decision 2). *(external vectors: crates/crypto-pq/src/agility/tests.rs)*
- **CRY-9** The default signature suite is held to a family floor, not a strength floor: it names a registered suite permitted on mainnet that a forger must break in two independent signature families, which today is the hybrid `0x30` alone. `DefaultSignatureSuite` is pinned to the compiled default `0x30` (min = max; CON-27), so no vote changes it, and a table value naming any other suite, a one-family suite of any strength included, is refused when read (ADR-082 amendments 2026-11-24, 2026-12-06 and 2026-12-07; owner decision 2; ADR-180). *(external vectors: crates/node/tests/suite_parity_tests.rs)*

Evidence outside `spec/tests/`: `crates/crypto-pq/tests/acvp_tests.rs`
(NIST ACVP vectors), `kem_kat_tests.rs`, and `spec/tests/keys.json`, whose
addresses both the reference and the TypeScript verifier recompute.

Deprecation lifecycle and hash agility: [docs/CRYPTO_WATCH.md](../docs/CRYPTO_WATCH.md).
