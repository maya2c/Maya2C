# ADR-184: Conflicting-quorum tripwire and the node-local halt flag

- Status: Accepted (re-freeze; node policy, no validity rule changes)
- Date: 2026-12-06; amended 2026-12-07 (one trigger removed, see "Amendment")
- Related: ADR-027 (DAG-BFT in the node), ADR-038 (attestations and checkpoints),
  ADR-052 (catch-up by certificate replay), ADR-082 (the schedule halt),
  ADR-077 (AI proposes, never acts)

## Context

Under DAG-BFT a certificate is a vertex with a quorum of committee signatures,
and a checkpoint is a block with a quorum of attestations. With at most f
faulty members, quorum intersection makes two certificates for one
`(epoch, round, author)` slot with different vertices impossible, and two
checkpoints for one height naming different blocks likewise. When such a pair
appears anyway, more than f committee keys have signed both
sides: the keys were captured, or there is a safety bug. Signatures can no
longer say which side is honest.

Before this ADR the node saw such evidence and carried on:

- `certsync::fetch_epoch` verified a peer's conflicting copy of a logged slot,
  counted it in `Fetched::equivocations`, and continued ("counted, not logged,
  not used"). A test pinned that behaviour.
- The live engine drops any certificate for a slot it already holds before
  looking at it, so a second quorum arriving by gossip was never even seen.

So two finalized histories could form while every node stayed up. The
project's stated rule for its worst cases, a supermajority of validator keys
captured or a break of both signature families, is that the chain halts
rather than forks. Nothing made that true for BFT safety faults.

## Decision

1. **A persistent node-local halt flag** (`crates/node/src/consensus/halt.rs`):
   `halt.json` in the node's DAG-BFT directory (`<data-dir>/bft`), written
   durably (temporary file, fsync, rename). It records a reason, one line of
   detail and the evidence file's name. The first reason wins: a second trip
   never overwrites it. An unreadable flag still halts. Nothing in the node
   clears it; the operator does, with `maya2c-node --clear-halt`, after
   reviewing the evidence. The reason is an enum so a later halt (for
   example an operator-triggered emergency halt, not built here) sets the same
   flag with a reason of its own; every consumer reads only whether the flag exists.

2. **A halted node takes no part in finality and keeps serving reads.** The
   driver proposes, votes, attests and builds nothing; `certsync` fetches
   nothing; the binary's checkpoint import (startup catch-up and the follow
   loop) imports nothing. `get_bft_status` reports `halted: true` (also set by
   the ADR-082 schedule halt). RPC reads and the mempool continue. On the BFT
   topic a halted node relays evidence frames only: every other BFT frame is
   left unjudged, and the gossip guard does not relay an unjudged frame.

3. **Two triggers, both two quorum-valid artifacts for one slot with
   different content** (`crates/node/src/consensus/bft/tripwire.rs`,
   `driver/halt.rs`):
   - a gossiped certificate for a slot the engine holds, with a different
     vertex digest and a quorum of valid signatures (checked before the
     engine, which would drop it unread). A re-broadcast is recognised by its
     votes and signatures before any hashing, and the same vertex under other
     signatures is not a conflict;
   - a peer's certificate during certificate replay that conflicts with the
     logged copy, both verified (`certsync`): the fetch fails and the node
     halts. At startup the engine opens from the flag. On a running node (a
     follower's live rescue) the replay runs beside an engine that is still
     signing, so the binary's rescue branch calls `BftDriver::adopt_halt`
     after any failed replay: the running engine reads the flag, stops at
     once, gossips the evidence and reports `halted`.

   **Not a trigger:** one quorum checkpoint that names another block than
   the node's own at that height. It proves only that this node's history
   differs from what a quorum finalized, which a determinism bug or a damaged
   data directory also produces. That node keeps the existing path (follow
   the attested blocks, resync from a peer), not a halt that outlives a
   restart. Two quorum checkpoints for one `(epoch, height)` naming different
   blocks would be a trigger of the same kind as the certificate pair; it is
   not built (see Consequences), and evidence kind 2 is reserved for it.

4. **Evidence is kept and gossiped, and every receiver verifies it itself.**
   The evidence (the two certificates) is written beside the flag as
   `halt-evidence-<hash>.bin`, and gossiped on the BFT topic as a frame with
   its own first byte (`0xA9`). Gossip relays it only after the BFT loop
   verifies it against the committee of its epoch. A receiver halts on a
   certificate pair, or its compact vote pair, after verifying both quorums;
   nothing about the receiver's own history enters. Forged or same-vertex
   evidence halts nobody. A frame of kind 2 (a lone checkpoint, in the first
   draft) is refused at decode and not relayed.
   - **Compact form.** A vote signs `(epoch, round, author, digest)` and
     nothing else, so two digests with a quorum of votes each prove exactly
     what the two certificates prove. When the certificates exceed the 5 MiB
     frame bound (whoever holds the captured keys authors both vertices and
     can make them near-full on purpose), the node gossips this vote pair
     instead (kind 3) and keeps the full pair on disk. A committee whose
     votes alone exceed the bound gets a notice and no gossip.
   - **Ids are four bytes.** Every validator id in an evidence frame (the
     slot author, each voter) is a u32, and `0xFFFFFFFF`
     or an id above this build's 16-bit index is refused at decode, as for
     every other id on the DAG-BFT wire (spec CON-19, ADR-155). Evidence is
     kept on disk and an undecodable frame is judged forged, so a narrower id
     here would make a later, wider committee's evidence look forged to old
     nodes.
   - **Again, not once.** A halted node gossips its evidence at the halt, at
     every restart, and again every 60 s of its ticks
     (`tripwire::EVIDENCE_REGOSSIP_MS`): the binary drops a publish that finds
     no peer in the mesh without a word, so one publish at boot often reaches
     nobody.

5. **No float, no wall clock, no `HashMap` order** in any of it; the record has
   no timestamp (the file's own time suffices for an operator).

## Consequences

- "Halt rather than fork" now holds for BFT safety faults a node can see.
  It is a fail-stop: once more than f keys are captured, liveness is given up
  on purpose. Bringing the chain back is a human decision (re-key, re-genesis
  or clearing the flag), never an automatic one, and never an AI's (ADR-077).
- A determinism bug that makes one node's block differ from a quorum
  checkpoint does **not** halt that node. A persistent halt there would turn
  every open determinism split, and every damaged data directory, into a
  fail-stop that needs an operator, with nothing gained: one quorum against
  one local history says the local node is wrong, not that the committee
  signed both sides. Such a node follows the attested blocks and resyncs
  (runbook `chain-halt.md`).
- The schedule-halt test in `bft_node_tests.rs` used to model an old binary
  by a schedule entry only that member held, which gave it a state root of
  its own. The first draft of this ADR halted it at the first checkpoint, so
  the test now gives every member the same schedule and runs the old member
  with `ChainConfig::running_up_to`, a seam that can only lower the version a
  node runs below `SUPPORTED_PROTOCOL_VERSION`. The trigger that forced the
  change is gone; the fixture stays because it models an old binary
  faithfully.
- Evidence of two near-full vertices exceeds the 5 MiB gossip bound on a BFT
  frame; it travels in compact form (decision 4). An earlier draft of this ADR
  said compact evidence needed a re-genesis change to the vertex digest. That
  was wrong: a vote signs the slot (epoch, round, author) and the vertex
  digest, not the vertex itself (CON-21), so nothing about the digest has to
  change.
- Spreading narrows the gap; it does not close it. Evidence reaches only nodes
  connected to a halted node or to one that relays it, and a captured quorum
  that shows each side only to a disjoint part of the network can keep two
  partitions running until the evidence crosses. The tripwire turns a silent
  fork into a halt wherever the two sides meet; it does not stop a fork among
  nodes that never hear of the other side.
- `Fetched::equivocations` and `Synced::equivocations` are removed: a
  conflicting copy is no longer counted, it halts.
- If the replay's halt flag cannot be written, the fetch still fails and says
  so, but a running engine has no flag to adopt and keeps following; the
  certificate that conflicts still trips it when it arrives by gossip.
- Not covered here, and still open: two quorum checkpoints for one
  `(epoch, height)` naming different blocks. A node's collector never forms
  a second checkpoint at a height it already checkpointed (a conflicting
  attestation there is caught as an equivocation, ADR-038, and never
  counted), and checkpoints are not gossiped as frames, so there is no
  second checkpoint to pair with. Building it means keeping recent quorum
  checkpoints and a pair encoding for kind 2. Attestation equivocation is
  not yet slashable. Both belong to the attestation-evidence work.
- A later emergency halt can reuse the flag (`HaltReason` gains a variant);
  the import refusal and RPC report come with it for free. Not built here.
- Each evidence frame is verified twice (gossip check and halt path). Valid
  evidence halts the receiver at the first, so the cost falls on forged
  frames: a forged pair costs a receiver up to two quorums of signature
  checks before it is refused. A dedup cache or per-peer rate limit is
  follow-up work.
- Two conflicting certificates that both wait in the engine's parent buffer
  are not compared; the later one is dropped. A re-broadcast of it still
  trips the node. The binary's own schedule-halt check in `main.rs` still
  calls the schedule directly; only the library's three checks share
  `Chain::check_upgrade_halt`.

## Tests

`crates/node/tests/bft_follower_tests.rs`:
`conflicting_quorum_tripwire_a_valid_conflicting_copy_halts_the_sync_and_the_restart`,
`conflicting_quorum_tripwire_a_live_second_certificate_halts_and_the_evidence_spreads`,
`conflicting_quorum_tripwire_forged_evidence_halts_nobody`,
`conflicting_quorum_tripwire_compact_evidence_halts_a_peer_and_forged_compact_evidence_does_not`,
`conflicting_quorum_tripwire_a_halted_node_gossips_its_evidence_again_on_a_fixed_interval`,
`conflicting_quorum_tripwire_a_live_rescue_that_finds_a_conflict_halts_the_running_follower`;
and for what must not halt (amendment below):
`conflicting_quorum_tripwire_a_lone_checkpoint_of_another_block_halts_nobody`,
`conflicting_quorum_tripwire_a_checkpoint_of_another_block_does_not_halt_the_builder`,
`conflicting_quorum_tripwire_a_checkpoint_of_another_block_does_not_halt_the_follower`;
unit tests in `consensus/halt.rs` and `consensus/bft/tripwire.rs`
(`a_lone_checkpoint_is_not_evidence_and_its_kind_is_refused`).

## Amendment 2026-12-07: one checkpoint is not a trigger

The first draft had a third trigger: a quorum checkpoint naming another block
than the node's own at that height, held above the tip and judged when the
node built or imported the height. Review removed it. The tripwire's premise
is that only a committee that signed both sides can produce its evidence; a
single checkpoint against a local block does not meet it, because a node
with a determinism bug or a damaged data directory produces the same picture
under an honest committee. Halting that node until an operator clears a flag
punishes the node that is wrong for being wrong, and turns every open
determinism split into an operator incident. The rule now: the halt fires
only on two quorum-valid artifacts for one slot with different content.
Removed with the trigger: evidence kind 2 (now refused at decode and
reserved for a checkpoint pair), the held checkpoints and their 128-entry
bound, the 65,536-block judging depth, and the three tests that pinned the
old behaviour, replaced by three that pin the opposite.
