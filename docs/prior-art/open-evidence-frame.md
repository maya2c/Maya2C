# Prior art: One evidence frame with a kind byte (equivocation, invalid transition, account single voice)

**Search status:** searched 2026-12-07 (WebSearch, 4 queries; sources cited below).

Feature: hook X15. Registry rows on master: evidence kinds 1 (invalid state transition) and 2 (account single voice), TxKind 73 `VoiceBond`, feature bits 55 `EVIDENCE_TRANSITION` and 56 `SINGLE_VOICE`, and two single-voice key kinds, all reserved (`spec/11-registry.md` R1, R4, R9). Kind 0 is consensus equivocation.

**Queries:** "Fraud and data availability proofs light clients Al-Bassam Sonnino Buterin 2018"; "Cosmos SDK x/evidence module equivocation evidence type handler"; "accountable assertions Ruffing Kate Schröder 2015 double-authentication preventing signatures"; "hash-based double-authentication-preventing signature post-quantum key extraction equivocation".

## Who else does something similar

| Project | What it does | Source |
|---|---|---|
| Al-Bassam, Sonnino, Buterin (2018) | Fraud proofs and data-availability proofs let light clients reject invalid blocks without trusting an honest majority of producers. | [arXiv 1809.09044](https://arxiv.org/abs/1809.09044) |
| Cosmos SDK `x/evidence` | A router of typed evidence: each evidence type registers a handler. Equivocation is the built-in type; others can be added. | [x/evidence docs](https://docs.cosmos.network/sdk/latest/modules/evidence/README) |
| Accountable assertions (Ruffing, Kate, Schröder, CCS 2015) | Two contradictory assertions in one context reveal the signer's key, so equivocation forfeits a deposit. Built on a Merkle-tree construction. | [accas implementation](https://github.com/real-or-random/accas), [Liar, Liar, Coins on Fire!](https://www.semanticscholar.org/paper/Liar,-Liar,-Coins-on-Fire!:-Penalizing-Equivocation-Ruffing-Kate/ed2df18c9c0c255ef1531917768e132aba94bb7c) |
| Double-authentication-preventing signatures, post-quantum work | A generic DAPS construction with a post-quantum instantiation, and a lattice-based DAPS. | [ePrint 2018/790](https://eprint.iacr.org/2018/790), [DAPS in the standard model](https://link.springer.com/chapter/10.1007/978-3-030-57990-6_17) |

Also named in an internal search on 2026-11-30 and not re-checked in this run: Polkadot slashing for backing invalid parachain blocks, Babylon's extractable one-time signatures.

## What Maya2C has (checked on master `9ce5f6add`, 2026-12-07)

- On master: evidence kinds 1 and 2, TxKind 73 and feature bits 55 and 56 are reserved and refused by the decoder that reads each. The single-voice key kinds are reserved only: no bond record, frame or decoder exists, so nothing reads them yet. Only kind 0 behaviour exists.
- Not built: an invalid-transition verifier, a single-voice bond, or any hash-based single-voice key.

## How the Maya2C version differs

- One frame shape serves the base layer's validators and any bonded account. Typed evidence (Cosmos), fraud proofs (2018 paper) and key-extracting equivocation penalties (accountable assertions, DAPS) all exist separately.
- The single-voice key kind is meant to be hash-based. Post-quantum DAPS constructions exist in the literature; a deployed hash-based one was not found in this search.

**Verdict: partial prior art in every part. Describe plainly with the prior work named. No novelty wording, including "new combination", until a non-zero kind is built and activated.**

**forbidden**: "first", "only", "unprecedented", "world's first", "new combination", "fraud-proof chain".
