# ADR-038: Attested checkpoints, so a validator can rejoin

**Status:** Accepted (2026-10-04), implemented; evidence below. Mainnet launch gate 8
(`docs/mainnet-v1-plan.md`).
**Date:** 2026-10-04

## Context

The 2026-10-04 four-validator dry run (`maya-mainnet` and `maya-rehearsal-1`
geneses minted by `bins/genesis-ceremony`, four `maya2c-node` processes)
showed that a DAG-BFT validator offline for longer than about half a minute
never rejoins:

- A validator 5 s down rejoined. One 90 s down stayed at its last height for
  good while the other three went on (300+ blocks later, still stranded).
- The engine keeps `GC_DEPTH` = 50 rounds of certificates in memory and
  answers `Fetch` only from there (ADR-027, "no trustless historical sync").
- Serving older certificates from `certs.log` over gossip was tried. Peers
  found and sent them (every one verified as the certificate asked for), but
  the replies did not arrive: gossip floods every reply to every node,
  de-duplicates identical retries, and a healthy validator serving the
  lagging one dropped 442 frames to its own event channel in two minutes
  (#48 makes such losses visible).
- Bootstrapping the validator from a peer's state snapshot does not help: a
  snapshot is served at least `--prune-depth` blocks deep (100 in the test),
  about 250 rounds, which is already outside every peer's 50-round window.

On this chain a block is a function of certificates, and a node never imports
a block it did not derive — so a node that missed the certificates can never
derive the blocks. With four validators, one unplanned outage costs the
network its fault tolerance and a second halts it. That cannot carry three
months of uptime.

## Decision

**Validators attest to blocks; a quorum-attested block is a checkpoint any
node may import up to.**

- After a validator builds and inserts block `B` at height `h`, it signs
  `"maya2c block attestation v1" ‖ epoch ‖ h ‖ validator (u32 LE) ‖ digest(chain_tag ‖ epoch ‖ h ‖ id(B))`
  (the height and attester signed in the clear since the ADR-033 amendment
  2026-11-24, CT-05, and the epoch since the amendment of 2026-11-30;
  spec CON-21) with its
  DAG-BFT validator key (ML-DSA-65; the remote signer too) and gossips the
  attestation. Every validator builds the same `B`, so the signatures agree.
- `2f + 1` attestations from the epoch's committee make `B` a **checkpoint**.
  Nodes keep the newest few checkpoints with their signatures, not one set
  per block: blocks are hash-chained, so a checkpoint vouches for every
  ancestor.
- A node behind the engine's window asks a peer for the newest checkpoint,
  verifies its quorum against the committee in its own state, then fetches
  the missing blocks by height (the existing `get_block_by_height`), checks
  they hash-chain to the checkpoint, and **re-executes** each one through
  `Chain::insert_block`, which refuses a block whose declared state root its
  own execution does not reproduce (invariant 24). The peer is trusted for
  nothing: the quorum says which chain, re-execution says the state.
- Once within the engine's window of the tip, the validator resumes the
  engine at the checkpoint's seal and fetches the last rounds from peers'
  memory, which already works (the 5 s case).

## Alternatives rejected

- **A much larger `GC_DEPTH`.** Certificates carry their payloads; hours of
  rounds in memory is gigabytes per node, and the gossip transport for the
  fetches still fails as measured.
- **Certificate fetch over a request-response protocol.** Sound, and still
  worth having, but replaying hundreds of rounds of the DAG is slower and
  more code than importing blocks under a quorum.
- **Trusted snapshot only.** Measured not to work (above), and it makes one
  peer's word the state.

## Consequences

- New wire message, a small store for recent checkpoints, an RPC to fetch the
  newest, and a catch-up path in the node. Consensus-adjacent: spec text,
  conformance vectors for the attestation bytes, and the rust-reviewer,
  security-reviewer and blockchain-security-auditor passes.
- Light clients and the explorer gain a finality proof for the tip.
- An attestation is not a vote in the protocol: equivocating on one (two
  different block ids at one height) is evidence of a broken node, kept for
  the staking module like vertex equivocations.

## Test plan

- Engine-free unit tests: attestation bytes (vectors), quorum counting,
  duplicate and foreign-signer refusal, hash-chain check.
- `bft_node_tests`: four validators, hold one back 300 rounds, release it;
  it reaches the others' tip and builds the same next block.
- The dry-run rehearsal with real binaries, repeated: 90 s outage rejoins.

## Evidence (2026-10-04)

Implemented as: `consensus::bft::attest` (attestations, checkpoints,
collector), the remote signer's `Attestation` kind with its own protection
database, attestations gossiped under frame byte `0xA7`,
`consensus::bft::catchup` (fetch, verify, re-execute), the driver's
attested-follower mode and its rule for building again, `get_checkpoint`
and `get_bft_status` RPCs, and `maya2c-node --catch-up-from <URL>`.

One refinement over the decision above: a node resuming after a catch-up
puts its DAG horizon at the resume round itself, not `GC_DEPTH` below it,
because fetching ~50 rounds of parents over gossip lost replies under load.
And a follower builds again once its anchor is more than `GC_DEPTH` past the
resume round and its tip holds the previous anchor's block: with only three
of four validators up, two attesters cannot form a checkpoint to import.

- `bft_node_tests::a_validator_down_far_past_the_engine_window_rejoins_through_a_checkpoint`
  (held out 60 blocks, rejoins, keeps pace, agrees, proposes in current rounds).
- `bft_node_tests::every_member_holds_a_quorum_attested_checkpoint_on_its_own_chain`,
  `remote_signer_tests::a_remote_attestation_verifies_and_a_second_block_at_its_height_is_refused`,
  signer and `attest` unit tests.
- Real binaries, four local validators (`maya-rehearsal-1`): Dave stopped for
  more than 90 s, restarted with `--catch-up-from`, imported its gap, engine at
  round 432 against the network's 433, then built again from the anchor at
  round 408. Carol was then stopped: Alice, Bob and Dave went from height 186
  to 215 in 40 s, and all three hold block `4de4e92045f4593e` at height 213.
- Workspace: 3,082 tests passed, 0 failed.

Open: crossing a committee change during an outage (a checkpoint signed by a
different committee is refused, clearly), and an RPC source chosen
automatically instead of given by the operator.

## Crossing an epoch boundary (2026-10-05)

Found by `cargo xtask attacknet` (the long-outage attack). A validator that
was down across an epoch boundary could never rejoin. The network's newest
checkpoint was signed by the new committee, but the returning node trusts
only its own epoch's committee, so every checkpoint failed its quorum check.
Two more gaps sat behind that one:

- **Late attestations were discarded.** On a switch the driver dropped its
  collector and ignored attestations for the old epoch. So the epoch's last
  blocks, the boundary block among them, never got a checkpoint from the
  committee that ordered them.
- **A follower stayed in the old epoch.** A follower imports the boundary
  block rather than building it, so the epoch switch, which happened only
  on a built block, never fired.

As built:

1. The driver keeps the ended epoch's committee and collector (`Closing`)
   after the switch. Late attestations of that epoch complete its final
   checkpoint.
2. Each node publishes a `CheckpointBook`: the newest checkpoint of each of
   the last `KEPT_EPOCHS` (8) epochs. `get_checkpoint` takes an optional
   epoch, and the public gateways forward it. A validator down for longer
   than 8 epochs restores from a snapshot instead.
3. `catchup::fetch` asks for its own epoch's final checkpoint when the
   network is past that epoch. Importing up to it applies the boundary
   block, which writes the next committee into state. Startup catch-up
   repeats this until nothing is imported, one epoch at a time. Every
   checkpoint is still checked only against a committee that the node's own
   re-executed state names.
4. A follower switches epochs on the tick when its state has moved past the
   driver's epoch, then keeps following.

In the same run: startup catch-up no longer makes a node a follower when it
missed nothing. After an f+1 crash, three restarted followers had waited for
checkpoints that only they could complete.

Evidence: `cargo xtask attacknet`, all six attacks pass. Validator 6 was down
45 s across the boundary at height 60. It imported 33 blocks, logged
"followed attested blocks into epoch 1", and rejoined at height 66. There
was no fork through height 67. The run is in `reports/attacknet/`.

## Followers and the checkpoint quorum (2026-10-05)

**The stall.** A soak of `cargo xtask attacknet` (3 runs × 3 rounds)
reproduced a permanent one.
- Two validators restarted one block behind and became followers.
- Followers vote, so the chain resumed. But a follower cannot attest a
  block it has not imported.
- With 2 followers in a 5-seat committee (f = 1), only 3 builders
  attested, short of the n − f = 4 a checkpoint needs.
- No checkpoint formed, so the followers never imported anything. The
  network ran on to height 194 while they sat at 78.

**Considered, and rejected by the owner.** Lowering the checkpoint
threshold to f + 1 fixed the stall, and the soak passed 9/9 rounds. But the
security review showed what it costs:
- A catching-up node would trust any f + 1 signers: more than 1/3 of the
  stake instead of more than 2/3.
- One divergent honest builder plus the Byzantine members could certify a
  wrong block.

Decision (Eric, 2026-10-05): keep n − f, and fix the cause instead.

**The cause.** Those validators did not need to follow at all.
- Their engines could re-derive the one missing block from DAG
  certificates still inside the engine's window, as any ordinary restart
  does.
- Startup catch-up now makes a node follow only when its engine cannot
  derive the gap. That means one of these holds:
  - the peer's tip anchor is more than half the GC window (25 rounds) past
    ours;
  - the peer is in another epoch;
  - our tip is not an ancestor of the peer's.
- Otherwise the node resumes building, and so attests, which keeps the
  quorum of attesters intact.

**Rescue, with a grace period.** If a resumed builder's engine still fails
to rejoin, it is rescued.
- The follow loop always runs with `--catch-up-from`.
- A builder whose tip is more than one anchor past what its engine
  committed, continuously for 5 s, turns follower.
- The grace period keeps a merely slower builder from flipping on a race
  with the follow loop.

**Still open (gate 10).** More than f validators that each genuinely need to
follow, because each was down for longer than the window, still cannot
rejoin from checkpoints alone. The recovery for that today is a snapshot
restore (`--bootstrap-from` on an empty data directory).

## Amendment 2026-10-18: followers advance without new checkpoints

The incident of 2026-10-18 (and `bft_follower_tests`) showed that more than
`f` followers halt the chain at the next epoch boundary: no checkpoint can
form with fewer than `n - f` builders, and a follower cannot cross an epoch
without importing the boundary block. Gate 10 was left open for this case.

ADR-052 (Accepted, Eric, 2026-10-18) changes the follower's path: it
re-derives blocks from certificates whose `n - f` committee signatures it
verifies itself, instead of importing blocks up to a checkpoint. The
checkpoint rule above stays for catch-up of a node that is far behind. It
is not weakened, and no follower attests what it has not derived. The
mechanism is not implemented yet; until it is, gate 10 stays open.

**Also open, in KNOWN_ISSUES.** Observers follow by polling a peer's RPC,
never over p2p. Twelve followers on one IP exhaust the public bootstrap
endpoint's 10-per-second limit.

## Late double signs and own-attestation persistence (2026-12-06)

**Context.** Two holes made attestation equivocation unaccountable. The
collector dropped every attestation at or below its newest checkpoint before
the equivocation check, and forgot the first attestation of each slot once a
checkpoint passed it; so the double sign that matters most, a second block at
a checkpointed height (what fools a catching-up node), was never reported. And
a validator with a local key kept no record of what it attested: a crash that
lost the newest block from the chain store let it rebuild a different block at
an attested height and sign that too. The remote signer's protection database
covered only remote keys.

**Decision.** The collector keeps the first attestation (block and signature)
of each slot for 64 heights below the newest checkpoint, through checkpoints,
and runs the equivocation check before it drops a late attestation; a late one
is verified and remembered, never counted, and one older than the window is
dropped unverified as before. What it forgets is measured from the lowest of
the incoming attestation's height, the local tip and the newest checkpoint,
never from the incoming height alone: that height is the signer's choice, and
one valid attestation 64 heights ahead would otherwise erase every first half
below the tip, so the second half of a double sign would be taken for a first.
Nothing is held more than 128 heights below the local tip, first attestations
and partial sets alike, so a stalled checkpoint cannot make memory grow; an
attestation below that line is dropped unverified, since nothing held could
pair with it. Partial sets never outlive the first attestations of their
slots, or a member could sign a new block at an old height each time the first
one was forgotten and have it counted. The one exception is the checkpointed
height itself: the newest checkpoint's own signatures are consulted, so a
signer of the checkpoint who signs a second block at its height is reported
however far the checkpoint has stalled.

Each epoch's log directory gains `attest.log`: the height and block of every
own attestation, fsync'd before the signature is made. An append that fails is
cut back to the last whole record before the error returns, so a later record
never lands out of step; if the cut fails too, the store refuses every later
attestation until a restart cuts the tail at open. The epoch directory and its
parent are fsync'd at open on POSIX systems, so a newly created log survives a
crash with its records (Windows has no directory fsync through `std`; NTFS
journals the entry). After a restart the driver attests nothing at or below
the highest logged height but that same block. Node-local, like the rest of
collection: no validity rule, no encoding, no state root changes.

**Consequences.** A late attestation inside the window now costs one ML-DSA
verification where it cost none. Replays of the block already held for a slot
are still dropped first, so a validly signed frame is usually verified once
per member per height. Three cases cost more: a forged frame costs one
verification each, as an on-time forged frame always has; a replayed second
block of an equivocation is verified and reported each time it arrives (also
true before this change); and with the checkpoint stalled more than 128 below
the tip, a non-signer's late attestation at the checkpointed height is pruned
by the next fresh one, so each replay of it after a prune is verified again.
Gossip's own frame check verifies every attestation frame in any case, so
none of these is a new amplification. The collector holds at most one
first attestation per member per height from 128 below the tip to 64 above it,
193 heights, and each partial-set signature is a second copy of one of those:
at most `2 x 193 x committee` signatures, 2 x 193 x 100 x 4,627 bytes, about
179 MB at the 100-seat maximum with the checkpoint stalled and every member
attesting 64 heights ahead (computed, not measured; less while checkpoints
keep up, since partial sets at or below a checkpoint are dropped). That figure
is per collector: after an epoch switch the closing epoch's collector keeps
its own first attestations and partial sets until the next switch, so the
node's worst case is about twice it, some 357 MB, for that span.

The epoch-directory fsync is fail-closed: on a POSIX filesystem that refuses
a directory fsync (some FUSE and network mounts return EINVAL), the safety
store does not open, so neither does the BFT driver. A safety log whose name
cannot be made durable is the hazard this change exists to close, so the node
refuses rather than run without it; such a node needs its data directory on a
local filesystem.

A refusal after a crash costs a checkpoint, never safety; so does a failed
append, and an uncuttable one costs every checkpoint until a restart.

**What this does not close.** It narrows the nothing-at-stake gap; it does not
close it. Detection is windowed: a second block signed more than 64 heights
below the newest checkpoint, or more than 128 below the local tip at any height
but the checkpointed one, is dropped unverified and leaves no evidence. A
coalition of a third that withholds attestations can stall the checkpoint and
age heights out of that window; only the checkpointed height stays covered,
and only for the members whose signatures the checkpoint holds. A member that
was not among them can sign two blocks at a checkpoint stalled more than 128
below the tip: its first is held below the cap, pruned by the next fresh
attestation, and its second is then taken for a first.
And the evidence is detected, not kept: the pair is reported in the driver's
notices and then dropped. Persisting it and turning it into a slashing
transaction waits on the attestation-evidence kind being activated, so a
double sign is not yet slashable.
