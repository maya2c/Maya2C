# Prior art: Algorithm-split custody of a hybrid key (lattice half and hash half held apart)

**Search status:** searched 2026-12-07 (WebSearch, 2 queries; sources cited below).

Feature: hook X18. Design: PR #738 (spec/08 CRY-13, vectors in `spec/tests/split_keys.json`, an ADR-159 addendum), open and not merged on 2026-12-07. No consensus rule changes: a node sees the same suite 0x30 key and signature either way.

**Queries:** "IETF composite ML-DSA signatures draft lamps composite-sigs"; "split hybrid post-quantum signature two independent signers lattice half hash-based half custody 2-of-2".

## Who else does something similar

| Project | What it does | Source |
|---|---|---|
| IETF LAMPS composite ML-DSA (draft -19, April 2026) | A composite signature pairs ML-DSA with a classical algorithm and is treated as one algorithm with one key holder. | [draft-ietf-lamps-pq-composite-sigs](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-sigs/) |
| Signature-Agnostic MPC Custody (arXiv, 2026) | Threshold authorization without threshold signatures: each member signs under its own registered key, and quorums may mix schemes. | [arXiv 2607.08226](https://arxiv.org/html/2607.08226v1) |
| DiLizium | A two-party Dilithium variant: an interactive 2-of-2 within one lattice scheme. | [DiLizium (PMC)](https://www.ncbi.nlm.nih.gov/pmc/articles/PMC8391916/) |
| Parallel hybrid signatures (Future Internet, 2026) | Falcon-512 and ML-DSA-65 signed independently in parallel for blockchain transactions; one holder. | [doi 10.3390/fi18100574](https://doi.org/10.3390/fi18100574) |

Also named in an internal search on 2026-11-30 and not re-checked in this run: MuSig2, FROST and two-party ECDSA (invisible 2-of-2 for classical keys).

This search found no published scheme that gives the lattice half and the hash-based half of one hybrid key to two different holders.

## What Maya2C has (checked on master `9ce5f6add`, 2026-12-07)

- On master: suite 0x30 (ML-DSA-65 with SLH-DSA-SHA2-128s); its two halves are signed independently over the same bytes.
- In PR #738: CRY-13 lets each half come from its own seed, requires deterministic signing for each half, and pins one split key with vectors checked by two implementations. Rescue with two seed proofs is not built.

## How the Maya2C version differs

- Invisible 2-of-2 custody exists for classical keys through interactive protocols, and mixed-scheme quorums exist as separate keys.
- The proposed difference: the split is by algorithm family inside the default account format, with no interactive protocol, no extra bytes and no on-chain marker.

**Verdict: partial prior art. The split by algorithm family was not found. Wording may describe it as "a new combination of known parts", once PR #738 is merged.**

Allowed, once merged: "the two halves of a default hybrid key can be held by two parties; a forger must get each half, either by stealing it or by breaking that half's signature family; a new combination of known parts."

Suite 0x30 verifies both halves, so each half falls on its own path: a stolen hash-based seed plus a broken lattice family forges a signature, and so does the reverse. Wording must not suggest that a forger needs both seeds, or a break of both families.

**forbidden**: "first", "only", "unprecedented", "world's first", "threshold signature", "unhackable", "quantum-proof", "needs both keys", "a thief needs both", "a break of both families".
