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

## Key derivation

An account key derived from a retained chain key or mnemonic is the image of
that seed under the fixed functions below. A holder who kept the seed can
recompute the key and show that it is theirs, which is what any later
ownership proof after a suite is retired would rest on (ADR-159); no such
proof is built today. A key whose maker did not keep the seed (today the
genesis ceremony's root, treasury and council keys and `l1-wallet generate`,
ADR-159) is outside that promise, and council (0x10) keys, made from a fresh
`ξ` with no context, are outside these rules altogether. Consensus sees
only public keys, so none of these functions is checked by a node, but each
is pinned by `spec/tests/keys.json`: changing one moves every account derived
under it.

Notation: `‖` is concatenation, `BLAKE3(x)` the 32-byte hash,
`BLAKE3-XOF(x, n)` its first `n` output bytes, `derive-key(c, x, n)` the
first `n` bytes of BLAKE3's derive-key mode with context string `c` (32 when
`n` is omitted). Domain strings are ASCII, without a terminator.

| Step | Domain or context |
|---|---|
| 0x30 lattice seed | `custom-l1-node.hybrid-seed.ml-dsa-65.v1` |
| 0x30 hash seed | `custom-l1-node.hybrid-seed.slh-dsa-sha2-128s.v1` |
| 0x30 hash-half expansion | `maya2c.slh-dsa-sha2-128s.seed.v1` |
| 0x10 `ξ` | `maya2c 2026-09-21 suite 0x10 ml-dsa-65 xi v1` |
| 0x11 `ξ` | `maya2c 2026-09-21 suite 0x11 ml-dsa-87 xi v1` |
| 0x20 seeds | `maya2c 2026-09-21 suite 0x20 slh-dsa-sha2-128s seeds v1` |
| 0x21 seeds | `maya2c 2026-09-21 suite 0x21 slh-dsa-shake-256f seeds v1` |
| untagged address (TX-2) | `custom-l1-node.address.v3` |
| suite-tagged address | `maya2c 2026-09-21 suite-tagged account address v1` |
| validator id | `maya2c validator id v1` |

- **CRY-10** A 32-byte chain key `K` names one account key per suite. **0x30:** `s_L = BLAKE3("custom-l1-node.hybrid-seed.ml-dsa-65.v1" ‖ K)` and `s_H = BLAKE3("custom-l1-node.hybrid-seed.slh-dsa-sha2-128s.v1" ‖ K)`; the ML-DSA-65 half is `ML-DSA.KeyGen_internal(ξ = s_L)` (FIPS 204), and the SLH-DSA-SHA2-128s half is `slh_keygen_internal(SK.seed, SK.prf, PK.seed)` (FIPS 205) over the three 16-byte thirds, in that order, of `BLAKE3-XOF("maya2c.slh-dsa-sha2-128s.seed.v1" ‖ s_H, 48)`; the public key is `ml_dsa_pk ‖ slh_pk`, 1,984 bytes. **0x10, 0x11:** `ξ = derive-key(context, K)` and the key is `ML-DSA.KeyGen_internal(ξ)` for ML-DSA-65 or ML-DSA-87. **0x20, 0x21:** `derive-key(context, K, 3n)` split into thirds as `SK.seed ‖ SK.prf ‖ PK.seed`, with `n = 16` for SLH-DSA-SHA2-128s and `n = 32` for SLH-DSA-SHAKE-256f. **Addresses:** an untagged frame's sender is TX-2's `BLAKE3("custom-l1-node.address.v3" ‖ pk)`; a suite-tagged sender is `derive-key("maya2c 2026-09-21 suite-tagged account address v1", suite ‖ pk)`. One 0x30 key therefore controls two addresses, one per frame family. *(external vectors: spec/tests/keys.json)*
- **CRY-11** A validator key is `ML-DSA.KeyGen_internal(ξ)` over ML-DSA-87, where `ξ` is the validator's own 32-byte seed with no domain step: `ξ` is what the sealed keystore holds and what a backup must keep. Its id is `derive-key("maya2c validator id v1", pk)` (CRY-7). The 0x11 account key reaches `ξ` through a context, so one 32-byte secret used as both a chain key and a validator seed gives two different keys. *(external vectors: spec/tests/keys.json)*
- **CRY-12** A wallet turns a BIP-39 mnemonic into chain keys. The seed is PBKDF2-HMAC-SHA512 with 2,048 iterations and 64 bytes of output; the password is the mnemonic's English-wordlist words joined by single spaces, and the salt is `"mnemonic" ‖ passphrase`, the passphrase as its UTF-8 bytes. The wallet does not NFKD-normalise the passphrase, so a passphrase already in NFKD, which includes every ASCII one, gives BIP-39's seed. From the seed, SLIP-0010 over the ed25519 curve: the master is `I = HMAC-SHA512("ed25519 seed", seed)`, each child is `I = HMAC-SHA512(c, 0x00 ‖ k ‖ index as 4 bytes big-endian)` with `k = I[0..32]` and `c = I[32..64]` of the parent, and every index is hardened (a non-hardened index is refused). The account path is `m/44'/2992'/account'/0'/index'` (SLIP-44 coin type 2992), and `K` is `k` at that path. A generated mnemonic has 24 words (256 bits). A key made without a mnemonic (`l1-wallet generate`) has a 32-byte chain key from health-tested OS entropy as its only seed, and its keystore holds the expanded key, not that chain key. No standard defines hierarchical derivation for ML-DSA or SLH-DSA, so another BIP-39 wallet given the same words derives none of these keys. *(external vectors: spec/tests/keys.json)*

`spec/tests/keys.json` §`derivation` carries, for two mnemonics, every
intermediate value above and the public key and addresses of each of the five
post-quantum suites, plus one validator seed with its key and id. The node
test that writes it (`crates/node/tests/conformance.rs`) derives through the
wallet's and the node's own code and checks each intermediate against them.
`crates/spec-ref` recomputes every BLAKE3 step and address. The TypeScript
verifier also recomputes the BIP-39 and SLIP-0010 steps, and the first 32
bytes of each ML-DSA key (`ρ`, the first output of FIPS 204's
`H(ξ ‖ k ‖ l)`), with `node:crypto`. The SLH-DSA keys' `PK.seed` is the
first `n` bytes of the public key, so both checkers confirm it too.

### Two seeds (split custody)

CRY-10 derives both halves of a 0x30 key from one chain key. The halves need
not share one: the lattice half and the hash half can be held by two parties,
each with its own seed, and neither party learns the other's. A thief then has
to obtain both seeds, or break both signature families. This is a wallet
arrangement. A node sees the same 1,984-byte key and 11,165-byte signature as
for a single-seed key and cannot tell the two apart, so no consensus rule
changes.

- **CRY-13** A 0x30 key may take its two halves from two chain keys. The lattice holder computes `s_L` from its chain key `K_A` and the hash holder computes `s_H` from its chain key `K_B`, each with CRY-10's step for its half and nothing else; the key is `ml_dsa_pk(s_L) ‖ slh_pk(s_H)`, and `K_A = K_B` gives exactly the CRY-10 key. Each holder signs the same bytes on its own with its half, and the 0x30 signature is the lattice holder's signature followed by the hash holder's (CRY-2). Both halves sign deterministically with an empty FIPS context, as every 0x30 signer does: the txid hashes the signature bytes (TX-3), so a hedged half would give one transaction a second txid each time it was re-signed. Either holder may run the whole CRY-10 derivation on its own chain key and discard the other half; the half it keeps is the same. Both addresses of CRY-10 apply to the joined key. *(external vectors: spec/tests/split_keys.json)*

`spec/tests/split_keys.json` pins one split key. Its lattice holder is
`keys.json` account `d0` and its hash holder is `d1`, so each half equals the
matching half of that account's own 0x30 key. It carries both seeds, the hash
half's seed expansion, both public-key halves, both addresses, a message, and
the two half-signatures. `crates/crypto-pq/tests/split_hybrid_tests.rs`
writes it. That test makes the lattice half with the `ml-dsa` crate directly
and the hash half with `sig::signing_key_from_seed`, and only verifies through
the 0x30 suite. It also checks that each half signs the same bytes twice, and
that a half from any third seed, a lone half or swapped halves are refused.
`crates/spec-ref` recomputes the hash steps, the links to `d0` and `d1`, and
the addresses. The TypeScript verifier does the same, rebuilds the ML-DSA-65
half from `s_L`, and verifies both half-signatures with `node:crypto` where
the Node runtime has ML-DSA and SLH-DSA (it prints when it does not).

Recovery is per half. Proving control of a split account after a suite is
retired would take two seed proofs, one from each holder. That rescue path is
not built (ADR-159).

Evidence outside `spec/tests/`: `crates/crypto-pq/tests/acvp_tests.rs`
(NIST ACVP vectors), `kem_kat_tests.rs`, and `spec/tests/keys.json`, whose
addresses both the reference and the TypeScript verifier recompute.

Deprecation lifecycle and hash agility: [docs/CRYPTO_WATCH.md](../docs/CRYPTO_WATCH.md).
