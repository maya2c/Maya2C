# ADR-033: The remote signer in the node — protection keyed to the DAG, signatures unchanged

**Status:** Accepted
**Date:** 2026-09-29
**Amends:** ADR-022 (remote signer backends), ADR-027 (DAG-BFT in the node)

## Context

ADR-022 built `crates/signer`, a separate process that holds the validator
key, refuses anything slashable, and talks to the node over a mutually
authenticated post-quantum channel. ADR-027 wired DAG-BFT into the node, and
it signs with a local key file. The signer has never been called. The launch
gates listed that as the one open software item.

Reading both sides before wiring them together (2026-09-29) found that the
signer's protection model does not fit the engine:

1. **One message per round is wrong for votes.** `SlashingDb::approve` keys
   records by `(kind, round)`, allows one message per key, and refuses a
   different one as a conflict. In DAG-BFT a validator votes for *every*
   author's vertex in a round, so it signs up to *n* different vote messages
   per round. The second honest vote of a round would be refused, and
   consensus would stall.
2. **A watermark is wrong for votes.** `approve` also refuses any round at or
   below the highest round signed. DAG votes do not arrive in round order: a
   vertex from a slow author can be voted on after later rounds have been
   signed. That, too, refuses honest work.
3. **The signed bytes differ.** The signer signs
   `"maya2c consensus signing v1" ‖ kind ‖ round ‖ payload`; the node signs,
   and every validator verifies, `VOTE_DOMAIN ‖ digest`
   (`consensus/bft/auth.rs`). A signature from the signer as built would fail
   every other node's verification.
4. **The engine does not say what it is signing.**
   `Authenticator::sign(&Digest)` carries no kind, round or author, so a
   signer could not apply any protection rule even if it had the right one.

Wiring the pieces together as they are would therefore have produced a
validator that halts at its second vote. Standing Order 9 says to report a
finding like this rather than work around it, and this ADR is that report,
together with the decision.

## Decision

**The signatures on the wire do not change.** A validator signs exactly the
bytes it signs today (`VOTE_DOMAIN ‖ digest`), whether with a local key or
through the remote signer. No consensus rule, spec vector or verification
path changes, and a network can mix local-key and remote-signer validators.

**The engine tells the authenticator what it is signing.** `Authenticator::sign`
takes a `SignContext { kind, round, author }` next to the digest:

- **`Proposal`:** this validator's own vertex; `author` is itself.
- **`Vote`:** a vote for `author`'s vertex in `round`.

This is information for protection only. It is not signed, and the local-key
authenticator ignores it.

**The signer's protection follows the DAG's actual slashing rule.** The one
slashable act in DAG-BFT is signing two different digests for the same
`(round, author)` slot: equivocating as an author, or voting for two
conflicting vertices of one author in one round. Records are therefore keyed
by `(round, author)`, over the digest:

- Signing the same digest for a slot again is an idempotent retry and is
  allowed.
- Signing a different digest for a slot already signed is refused, whether
  the kind is proposal or vote. A proposal and the author's own vote are the
  same signature (`crates/dag-bft/src/auth.rs`), so they share one slot.
- There is no watermark for votes. For proposals, the watermark stays
  (never propose at or below a round already proposed), because an honest
  validator's own rounds only ever increase.
- The record is durable (fsync) before the signature is released, as before.
- **The history is bounded.** A security review of the first draft of this
  change found that records grew without limit, so an authenticated but
  misbehaving node could fill the signer's disk. The signer now keeps the
  1,000 rounds below the highest round signed and refuses every request
  below that floor. That is safe: the engine never signs more than
  `GC_DEPTH` (50) rounds behind its last commit. It also refuses rounds more
  than 1,000 past the highest, and author ids of 1,024 or more. The file is
  compacted (temporary file, fsync, rename) once it holds more than twice
  the live records.

**The signer signs the node's bytes.** Its request becomes
`{ kind, round, author, digest }`, and it signs `VOTE_DOMAIN ‖ digest`, the
same message the node verifies. The signer's own `"maya2c consensus signing
v1"` framing goes. Domain separation from every other signature in the
system is kept by `VOTE_DOMAIN` itself, which is already unique to consensus
votes.

**The node calls it synchronously, with a deadline.** The engine is sans-IO
and `sign` is synchronous. The remote authenticator holds one open channel,
sends the request and waits up to a configured deadline (default 2 s, well
under the anchor timeout). On any failure (a refusal, a timeout or a broken
channel) it returns an empty signature. The engine already treats an empty
signature as "this validator did not vote", which costs liveness at worst,
never safety. It reconnects on the next call.

## Consequences

- An operator can move a validator's key off the validator host
  (`--remote-signer <addr> --signer-pubkey <hex>`) without any other
  validator noticing.
- A signer refusal is now a safety guarantee that is independent of the
  node's own safety log. Two protections, either of which alone prevents the
  slashable act.
- One round-trip is added per signature. On a LAN it is small next to a
  1-second anchor timeout; over a WAN it must be measured before anyone
  relies on it.
- The signer's interchange format gains the `author` field. Nothing has
  used the old format outside tests, so there is no migration.
- Still not externally reviewed: neither the channel (ADR-022) nor this
  protection rule. Both are on the audit list.

## Status of this ADR's implementation

Tracked in the progress log and in `features.toml` (`remote-signer`). The tests
that pin it:

- a validator whose key lives only in a signer process takes part in
  consensus;
- the signer refuses a conflicting vote for one `(round, author)` and
  accepts every other author's vote in the same round;
- the signatures the signer produces verify under the node's unchanged
  `MlDsaAuthenticator::verify`.

## Amendment 2026-11-24: the slot is signed (audit CT-05, option B1)

Eric 2026-11-24 chose option B1 of the CT-05 brief (PR #685).

**Finding.** The signer decided *whether* to sign from the `round` and
`author` the node put in the request, but signed only `domain ‖ digest`. The
digest commits the vertex's real round and author, and the signer cannot see
inside it. A compromised node could label a second vertex for an already
signed slot with another round and get it signed: two valid signatures for
one real slot, the equivocation the signer exists to prevent. Attestations
had the same shape (one block per height, height only in the request).

**Decision.** Every consensus signature covers its slot:
`domain ‖ round (u64 LE) ‖ author (u32 LE) ‖ digest`, built by one function,
`maya_dag_bft::slot_message` (spec CON-21). For vertices and votes the domain
is `VOTE_DOMAIN`, the round and author are the voted vertex's, and the digest
is the node's chain-bound digest. For attestations the domain is
`ATTEST_DOMAIN`, the round is the height and the author is the attester's
committee index (ADR-038's attestation bytes change accordingly). Every
verifier rebuilds the bytes from the vertex or attestation it holds;
`Authenticator::verify` takes the vertex's round and author for this.

**The guarantee.** What the signer's protection record approves is exactly
what the signature commits to. A node that lies about the slot obtains a
signature for the slot it named, which verifies for no vertex or block at the
slot it hid. A compromised node therefore cannot make a remote-signer
validator equivocate. Requests stay 32 bytes of digest plus the slot; the
signer needs no batch payload and does no extra hashing per request (option A
would have sent the full vertex each time).

**Not signed:** the kind. It needs no binding: a proposal's signature is its
author's vote, and the protection record is keyed by slot whatever the kind.

**An attestation's protected slot is its height alone** (review of #693). The
committee index is signed, but it is not a stable name for the validator: it
changes between epochs, and the epoch is only inside the digest. Keyed by
`(height, index)`, the record would have approved `(h, idx_e, B1)` and
`(h, idx_e+1, B2)`, two blocks at one height, each valid under its epoch's
committee. The attestation database therefore keys by height and refuses a
second digest at a height under any index (`crates/signer/src/protection.rs`
`slot`; test `an_attestation_at_a_signed_height_is_refused_under_another_committee_index`).
Votes keep `(round, author)`, because one validator votes for every author's
vertex in a round. The guarantee: a remote-signer validator attests at most one
block per height, whatever indices and epochs a compromised node names.

**Compatibility.** A consensus wire change, landed with the genesis format.
Local keys and remote signers sign the same new bytes, so mixed networks keep
working. The testnet re-genesises (runbook `docs/runbooks/regenesis-checklist.md`).
Pinned by `crates/signer/tests/slot_label_tests.rs`, the
`a_signature_fills_only_the_slot_it_was_made_for` unit test in
`crates/node/src/consensus/bft/auth.rs`, `remote_signer_tests` (round and
author negatives), the layout vector in `crates/dag-bft/src/auth.rs`, and the
end-to-end vectors `the_vote_signed_bytes_vector` (`crates/node/src/consensus/bft/auth.rs`)
and `the_attestation_signed_bytes_vector` (`crates/node/src/consensus/bft/attest.rs`).

**The author is four bytes** (format-room window, 2026-11-30). A
`ValidatorId` is a `u16`, but the certificate and digest encodings name
validators at four bytes (ADR-155, #696), so the signed author is
`u32::from(author)` too: a committee wider than `u16` then changes no signed
byte. The attestation *frame* keeps its two-byte index; only the signed bytes
widen. Whether the frame and CON-05 evidence go to four bytes is #696's
format-room item, not this amendment's.

## Amendment 2026-11-30: the epoch is signed (review of #693, option (a))

Eric 2026-11-30 chose option (a), "sign the epoch", for the CRITICAL finding
of #693's second review.

**Finding.** DAG rounds restart at 0 every staking epoch, and the epoch was
inside the digest, not the slot. The signer kept one set of `(round, author)`
records for the validator's life, with a floor and a watermark. After the
first epoch switch a remote signer refused round 1 as below its floor (or as
a conflict with the previous epoch's round 1), so every remote-signer
validator stopped signing; holding more than a third of stake, they would
halt the chain.

**Decision.** The signed bytes are
`domain ‖ epoch (u64 LE) ‖ round (u64 LE) ‖ author (u32 LE) ‖ digest`
(`maya_dag_bft::slot_message`, spec CON-21), for vertices, votes and
attestations. `SignContext`, the signer's `Request` and
`Authenticator::verify` carry the epoch; every verifier takes it from the
vertex (or the envelope, for a vote, which names none). The signer keys its
vertex and vote records by `(epoch, round, author)`, with the round floor,
the `MAX_AHEAD` bound and the proposal watermark per epoch.

**The epoch window.** The signer's current epoch is the highest it has
signed in. It keeps that epoch and the previous one (`KEEP_PAST_EPOCHS = 1`:
the last votes of an epoch can be in flight when the next one's engine
starts) and refuses every older epoch, so a forgotten slot is never signed
again. It refuses an epoch more than `MAX_EPOCHS_AHEAD = 2` past the current
one, so one request cannot move it far ahead; 2 rather than 1 lets a
validator that sat out one epoch rejoin unaided. A new epoch's first round is
not bounded, as a fresh database's is not, so a node that returns mid-epoch
resumes there.

**Catch-up after a longer absence is an operator step.** No rule the signer
can apply on a node's word tells a real jump from a compromised node's, so
past the bound the signer refuses, and the operator, with the signer
stopped, runs `maya2c-signer open-epoch --protection DB --epoch E`. It only
moves forward, so it can never make a filled slot signable again. A
validator absent that long has been jailed at an epoch boundary (ADR-040)
and needs its operator to rejoin anyway.

**What a compromised node can still do.** Walk the signer forward one bound
per request, retiring the real epoch: the validator stops signing until the
chain reaches that epoch or the operator acts. That is a liveness loss for
that validator, which a compromised node could already cause by not
forwarding requests; it is never a double signature, because every slot of a
retained epoch stays recorded and every older epoch is refused. Attestations
are unchanged: one slot per height across epochs (heights never restart), so
they have no epoch window; the epoch is signed and recorded.

**Compatibility.** Every vote and attestation signature changes bytes again,
with the genesis format. The protection file's records now carry their epoch
and the interchange format is `5-maya2c-3`; a file without epochs is refused
at startup rather than guessed into an epoch, so signers start a new file
with the re-genesis (runbook row). Pinned by `crates/signer/tests/epoch_tests.rs`
(the next epoch signs from round 1; a conflict in one `(epoch, round,
author)` is refused; an epoch too far ahead is refused; a signature over one
epoch does not verify under another; catch-up; a walked-forward signer cannot
reopen a slot), `a_remote_signer_keeps_signing_across_an_epoch_switch` in
`remote_signer_tests`, the layout vector in `crates/dag-bft/src/auth.rs`, and
the CON-21 vectors in `spec/tests/consensus.json` (spec-ref, node
conformance and the TypeScript verifier).
