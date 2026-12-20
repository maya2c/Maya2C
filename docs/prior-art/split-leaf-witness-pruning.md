# Prior art: Two-part transaction leaf (body and witness committed apart)

**Search status:** searched 2026-12-07 (WebSearch, 3 queries; sources cited below).

Feature: hook X11. Registry row on master: feature bit 52 `WITNESS_PROOF`, reserved (`spec/11-registry.md` R4). Design: PR #654 with ADR-171, open and not merged on 2026-12-07.

**Queries:** "ZIP-244 transaction identifier authorizing data commitment auth digest"; "EIP-8288 STARK replace post-quantum signatures history"; "BIP 141 witness commitment wtxid coinbase segregated witness".

## Who else does something similar

| Project | What it does | Source |
|---|---|---|
| Zcash, ZIP 244 (NU5) | The txid commits to everything except the authorizing data. A separate auth digest commits to the signatures and proofs, and the block commits to a Merkle root of those auth digests (`hashAuthDataRoot`). The pair (txid, auth commitment) covers every byte of a v5 transaction. | [ZIP 244](https://zips.z.cash/zip-0244), [Zebra issue #2048](https://github.com/ZcashFoundation/zebra/issues/2048) |
| Bitcoin, BIP 141 (SegWit, 2017) | The txid leaves the witness out. A wtxid includes it, and the block commits to a witness root through an output of the coinbase transaction. | [BIP 141](https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki) |
| Ethereum, EIP-8288 (draft, June 2026) | Transactions list post-quantum signatures and proofs as dependencies. A block carries one recursive STARK proving them all, so individual signatures need not stay in permanent history. Still a draft with no reference implementation. | [Ethereum Magicians thread](https://ethereum-magicians.org/t/eip-8288-frame-type-for-pq-sig-and-stark-aggregation/28723) |

Also named in an internal search on 2026-11-30 and not re-checked in this run: leanSig, Mina.

## What Maya2C has (checked on master `9ce5f6add`, 2026-12-07)

- On master: the `WITNESS_PROOF` bit is reserved and refused by every decoder. The transaction leaf is still the single-part form.
- In PR #654 (not merged): every frame's leaf becomes `H(body_id ‖ witness_id)`. `body_id` hashes the body without signatures, and `witness_id` hashes the suite signature, hybrid halves and multisig approvals. The txid is unchanged.

## How the Maya2C version differs

- The split is in place before any history exists. Zcash and Bitcoin added it by upgrade; Ethereum's draft would add it later.
- The leaf binds both ids, so a header commits to the signatures as well as the body.
- Replacing signatures with a proof is not built. Only the commitment shape and a reserved feature bit exist.

**Verdict: exists (Zcash ZIP 244, Bitcoin SegWit; Ethereum EIP-8288 for the proof replacement). Describe it plainly and name the prior work. No novelty wording of any kind.**

Allowed, once PR #654 is merged and its tests are recorded: "the block commits to transaction bodies and signatures separately, as Zcash and Bitcoin SegWit do, so signatures can later be replaced by a proof."

**forbidden**: "first", "only", "unprecedented", "new combination", "world's first", "signature-free history".
