# ADR-171: The two-part transaction leaf

- **Status:** proposed, 2026-12-06. Lands before genesis with the re-freeze; it changes the genesis block format (CON-3).
- **Decision owner:** Eric. Hook X11 was accepted on 2026-11-30, with the technical default that it replaces #654's v8-only leaf. Two reviewers before merge (consensus rule).
- **Related:** spec/05 CON-3, spec/01 ENC-8, spec/11 R11; invariant 24; ADR-013 (v7/v8 live from genesis), ADR-143 (signed header); audit CT-03 (TX-01).

## Context

A block's `tx_root` is a Merkle root over one leaf per transaction, and the
header, which the block id and the proof of work cover, commits to it.
Invariant 24 checks `tx_root` before anything else, so a relay cannot file a
different body under an honest block id.

Until now the leaf was `derive_key("custom-l1-node tx leaf v1", txid)`. That
covers what the txid covers. For v5, v6 and v7 the txid hashes the
signatures. For a v8 (multisig) frame it deliberately does not: any quorum of
one policy authorizes the same spend, and an id that hashed the approvals
would give one spend one id per quorum. So the header did not commit to which
quorum signed. A body with other approvals passed `check_tx_root` under an
honest header (audit CT-03). #654 closed that with a v8-only leaf over
`txid ‖ blake3(frame)`.

A separate reason argues for a different leaf on every frame. A hybrid
signature is 11,165 bytes, most of every transaction. If the block commits to
the body and the signatures as two separate hashes, a later activation can
replace the signatures of old blocks with one proof and drop them from
history, and every body remains provable against its header. Zcash ZIP-244
(a txid without authorizing data, plus a separate auth commitment) and
Bitcoin SegWit (a witness commitment) make the same split. Zcash's "Poisoned
Sync" bug shows the risk: a split in which the header did not bind the
witness. Here the leaf binds both halves.

## Decision

**Every frame's leaf is `derive_key("custom-l1-node tx leaf v2", body_id ‖
witness_id)`.**

- `body_id = blake3("custom-l1-node.txid.v1" ‖ kind ‖ body)`. This is the
  txid preimage with every signature left out: the same domain, kind byte and
  body as ENC-8.
- `witness_id = derive_key("maya2c tx witness v1", suite ‖ hybrid ‖
  approvals)`. It covers the frame's three authorization sections, each
  exactly as the wire encoding writes it, with `0x00` for a section the frame
  does not carry:
  - `suite = 0x00 | 0x01 ‖ sig_len_u32 ‖ sig` (v7);
  - `hybrid = 0x00 | 0x01 ‖ ml_dsa_sig ‖ slh_dsa_sig` (v5, v6);
  - `approvals = count_u8 ‖ (index_u8 ‖ sig_len_u32 ‖ sig)*` (v8).
- A v8 frame's approvals are in strictly increasing member index. The decoder
  already refuses any other order, so the witness has exactly one encoding
  per quorum.
- `txid()` is unchanged. Wallets, RPC, the mempool and every child that
  spends by id see no difference.
- The v1 context is retired and never reused (spec/11 R11). The v8-only
  context `custom-l1-node tx leaf witness v1` from #654 never reached master
  and is dropped.
- `Transaction::body_id()`, `Transaction::witness_id()` and
  `core::transaction_leaf(body_id, witness_id)` are public. An inclusion
  prover needs the two ids, not the whole frame. The txid alone proves
  nothing.

## Consequences

- **The genesis format changes once, before any block exists.** Every
  `tx_root` and every block id computed under v1 changes. Nothing is
  deployed under v1 on a value-bearing chain.
- **Two quorums over one spend share a txid and differ in leaf.** A body
  carrying the other quorum under an honest header fails `check_tx_root`
  (invariant 24). This closes CT-03 for v8 and holds by construction for any
  later frame that keeps signatures out of its id.
- **Cost:** two extra BLAKE3 calls per transaction (the witness and the
  body are hashed apart, and the leaf hashes 64 bytes instead of 32). The
  signature bytes are hashed twice when the txid is also computed: once for
  the id and once for the witness. There is no benchmark of this; it is
  small next to signature verification, which is MISSING as a measured ratio.
- **No new feature bit.** Dropping signatures from history is a later
  activation with its own ADR. It may then bind the header extension slot
  that ADR-155 reserves (a witness-proof root). Nothing in this ADR
  activates it.
- **Light clients** that rebuild a leaf from a txid must move to the two ids.
  The node exports both; spec-ref (`header::tx_leaf`, `wire::body_id`,
  `multisig::body_id`) and the TypeScript verifier implement them from the
  spec text.

## Verification

- `crates/node/tests/tx_root_witness_tests.rs`: every frame kind's leaf
  equals one recomputed from its wire bytes and the spec text (v5 signed and
  unsigned, v6, v7 signed and unsigned, v8). One txid under two quorums gives
  two leaves and two block ids. Swapped approvals, a forged approval and a
  flipped hybrid signature under an honest header fail `check_tx_root`.
  Approvals out of member order do not decode. An inclusion proof needs both
  ids.
- `spec/tests/headers.json`: three v5 frames, plus two 2-of-3 v8 quorums
  over one spend with one txid and two leaves, plus a mismatch case for the
  other quorum under the first one's header. The node (`conformance.rs`),
  spec-ref and the TypeScript verifier all replay them.

## Not claimed

Signature dropping, aggregation and witness proofs do not exist. This ADR
only puts the split in the format before history exists. It is described
with its prior art (ZIP-244, SegWit) and with no novelty word.
