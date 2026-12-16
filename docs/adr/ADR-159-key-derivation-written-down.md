# ADR-159: Key derivation written down and pinned by vectors

- **Status:** proposed, 2026-12-05. Lands before genesis. The mainnet genesis keys are made under it only once the ceremony change that derives them from a retained seed lands (build-map item L8.3); as of this ADR the ceremony does not.
- **Decision owner:** Eric, owner decision 2026-11-30 (hook X3: every mainnet key from a seed, under a written derivation).
- **Related:** ADR-007 (signature suites), ADR-051 option 3 (ML-DSA-87 validator keys), ADR-153 (suite id on consensus keys), spec/08 CRY-4, CRY-7 and CRY-10 to CRY-12, spec/02 TX-2.

## Context

An account key derived from a retained chain key or a mnemonic is a fixed function of that seed. Not every key maker keeps the seed (see "What it records that was implicit"). The functions were spread across four places:

- the node's hybrid (`crates/node/src/crypto/hybrid.rs`);
- the suite registry (`crates/crypto-pq/src/suite/*`);
- the SLH-DSA seed expansion (`crates/crypto-pq/src/sig.rs`);
- the wallet's BIP-39 and SLIP-0010 code (`apps/wallet-gui/core/src/hd.rs`).

None was in the spec. `spec/tests/keys.json` pinned four hybrid keys from fixed seeds, but nothing pinned the steps between a mnemonic and those seeds, or the keys of the other four post-quantum suites.

If a signature family breaks after genesis, an account can only be rescued if its holder can show they know the seed behind the key. That needs a derivation that is written down and that never changes. Keys made under an unwritten function, or under one that drifted between releases, cannot be rescued that way.

## Decision

**spec/08 §"Key derivation" states what the code does today. `keys.json` pins every step, and three independent implementations recompute it.**

- **CRY-10, chain key to account keys.** One 32-byte chain key names a key in each of the five post-quantum suites (0x10, 0x11, 0x20, 0x21 and 0x30). The domain strings are listed in spec/08. The two halves of 0x30 come from two domain-separated seeds, so the halves are independent.
- **CRY-11, validator keys.** A validator key is ML-DSA-87 `KeyGen_internal` of its own seed `ξ`, with no domain step. The validator id is the derive-key hash of the public key (CRY-7).
- **CRY-12, mnemonic to chain key.** A wallet derives the chain key with BIP-39 (PBKDF2-HMAC-SHA512, 2,048 iterations) followed by hardened-only SLIP-0010 over ed25519, at `m/44'/2992'/account'/0'/index'`.
- **Vectors.** `keys.json` §`derivation` holds two mnemonics, with every intermediate value, the five suites' public keys, the untagged and suite-tagged addresses, and one validator seed with its key and id.
  - The node test that writes the section derives through the wallet, node and crypto-pq code.
  - `crates/spec-ref` recomputes the BLAKE3 steps.
  - `spec/verifier-ts` recomputes everything except full lattice and SLH-DSA key generation, using `node:crypto` for PBKDF2, HMAC-SHA512 and SHAKE256.

Nothing in consensus changes. No node checks a derivation, because consensus sees only public keys.

## What it records that was implicit

- **Some key makers discard the seed, so their keys cannot be rescued by a seed proof.** As of this ADR:
  - `bins/genesis-ceremony` makes the root and treasury keys with `KeySource::hybrid_key` (`entropy.rs`). Its seed is ADR-183's mix: a BLAKE3 derive-key over fresh OS bytes, the key's role and the optional dice. That seed is the chain key `K`; the 0x30 key is derived from it under CRY-10 and only the expanded secret key is written. `K` is dropped.
  - It makes the council (0x10) keys with `KeySource::council_key`, which uses the same ADR-183 mix directly as the ML-DSA-65 `ξ`. That `ξ` never passes through CRY-10's 0x10 context and is never written out. No CRY rule covers council keys: they are out of scope here.
  - `l1-wallet generate` draws the chain key that CRY-12 names, but its keystore stores the expanded `HybridSigningKey`, not `K`.

  None of these keys can be recomputed from a seed its holder kept. CRY-10 to CRY-12 cover only accounts whose holder retains the chain key or the mnemonic, which today means the wallet's mnemonic path. Build-map item L8.3 owns the genesis side: the ceremony must derive every genesis key from a mnemonic or a retained `K` under CRY-10/CRY-12, or from a retained `ξ` in CRY-11's shape, and record which. Until it lands, the X3 hook is met for wallet accounts only.
- **The wallet does not NFKD-normalise the passphrase.** BIP-39 says it should. `hd::seed_from_mnemonic` calls `to_seed_normalized`, which uses the passphrase bytes as given. Every ASCII passphrase is already NFKD, so the two agree for those. A non-ASCII passphrase typed as NFC on one device and NFD on another gives two different seeds with no error. The spec says exactly what the code does. Whether to normalise, or to refuse a passphrase that is not already NFKD, is a separate wallet change. It must be settled before L8.3 makes any genesis key under CRY-12, because changing it afterwards moves every account with such a passphrase. It is filed in `BACKLOG.md`.
- **One 0x30 key controls two addresses.** An untagged (v5) frame names its sender under TX-2's domain. A suite-tagged frame names it under the suite-tagged context. Both are in the vectors.
- **Validator seeds have no mnemonic path.** The 32-byte `ξ` is itself the backup. A mnemonic route for validators would be a new design, and this ADR does not add one.

## Consequences

- Changing any domain string, the coin type or the path shape moves every account derived under it. The vectors make such a change fail CI in three languages.
- A later rescue path can name CRY-10 and CRY-12 as the statement it proves. That path is not built.
- CRY-10 defines both 0x30 halves from one `K`. The split-custody branch (X18, build-map item L1.4), with two independently held seeds, a "two seeds" subsection, the half-signature concatenation vector and the deterministic-signing vector, follows in a separate change. It is not in this ADR.
- Rejected: a new PQ-native hierarchical scheme. No standard exists for ML-DSA or SLH-DSA, and replacing a working derivation before genesis would move every testnet account for no gain in what can be proven.
