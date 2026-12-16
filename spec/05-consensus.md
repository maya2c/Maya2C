# 5. Consensus — v0.1.0

The node runs one of two engines, chosen by its genesis: **DAG-BFT**
(Narwhal certification, Bullshark commit, `crates/node/src/consensus/bft/`)
when the genesis names a `bft` committee, and Nakamoto **proof of work**
otherwise. Under DAG-BFT a block is derived from certificates and no work is
verified, so CON-5, CON-6 and CON-7 apply to proof-of-work chains only,
CON-9 to DAG-BFT chains only, and CON-1 to CON-4 and CON-8 to both.

Node: `crates/node/src/core/block.rs`, `crates/node/src/consensus/`.

- **CON-1** A header is 145 bytes: `prev_hash[32] ‖ state_root[32] ‖ timestamp_u64 ‖ nonce_u64 ‖ difficulty_target[32] ‖ tx_root[32] ‖ version_u8`. *(positive only: defines a value)*
- **CON-2** A block's id is BLAKE3 in derive-key mode with context `"custom-l1-node header id v1"` over the 145 header bytes. *(positive only: defines a value)*
- **CON-3** `tx_root` is ROOT-3's tree over leaves `blake3_derive_key("custom-l1-node tx leaf v1", txid)`; a block whose header disagrees is invalid.
- **CON-4** A block's declared `state_root` must equal the root its execution produces (invariant 24); otherwise it is invalid and nothing is written.
- **CON-5** The declared difficulty target must equal the retarget rule's output for that height (every 100 blocks, 15 s target spacing; the 15 s is the PoW retarget spacing only, inert under DAG-BFT per CON-9, which makes about one block a second), the window measured between the median times (CON-11's median) of its last and first blocks, not between two single timestamps; otherwise invalid.
- **CON-6** The proof-of-work hash for the block's height must meet its target; otherwise invalid.
- **CON-7** The active chain is the one with the greatest cumulative work, a target's work being `2^256 ÷ (target + 1)`. *(positive only: a choice between valid branches, never a refusal)*
- **CON-8** A block at or below the prune horizon is refused.
- **CON-9** Under DAG-BFT a block's `difficulty_target` equals its parent's, so every block carries the genesis target; otherwise invalid. A DAG-BFT genesis must declare `difficulty_bits` and `pow_limit_bits` of 0 (the unlimited target). There is no retarget and no activation pin: the target certifies nothing here, and a retarget on one-second blocks drove cumulative work to 2^256 − 1 within about 12,500 blocks, which stopped the chain (ADR-035).
- **CON-10** A header's `version` is 0; any other value is invalid, and a header of another length is not a header (ADR-063).
- **CON-11** On a chain whose target is retargeted (CON-5), a block's timestamp is later than the median of the timestamps of its parent and up to ten earlier ancestors (the upper middle when fewer than eleven exist); otherwise invalid. A DAG-BFT chain (CON-9) does not apply this rule: it has no retarget to steer, and its blocks can come faster than once a second (ADR-063).
- **CON-12** A block's wire size is `145 + 8 + Σ(8 + len)` bytes, where `len` is each transaction's encoding, and it is at most `MAX_BLOCK_BYTES` = 5 MiB (5,242,880) (ADR-072, provisional). A block over the cap is invalid, whoever built it. A builder admits transactions first-fit, in order: one that would take the block over the cap is passed over and the ones after it are still considered; a transaction that does not execute costs no room, and a contract transaction is tried or passed over by the contract-work budget of GAS-9 (spec/10-vm-gas.md), which is part of this cut. The admitted indices are a function of the order, the cap, the state the block builds on and GAS-9 alone, so every node makes the same cut. *(provisional value: pending measurement on the launch host)*
- **CON-13** *(positive only: CON-13 selects payloads and never refuses one; a refusal is CON-12's `BlockTooLarge`)* A DAG-BFT builder decodes a committed sub-DAG's batch payloads within `DECODE_BUDGET` = 3/2 × `MAX_BLOCK_BYTES` (7,864,320), shared fairly among authors by deficit round-robin. The decoded order is then cut by CON-12 and GAS-9.
  - Each author's queue is its payloads in commit order. Authors are taken in ascending `ValidatorId` (the committee index in each vertex).
  - Every turn adds `Q = max(1, DECODE_BUDGET / n)` to each author still waiting, where `n` is the committee size. The divisor is the committee size, not the number of active authors, so an honest author's first-turn credit does not depend on how many authors are active.
  - An author admits payloads from the front of its queue while the next one fits both its deficit and the budget left. A payload identical to one already admitted is skipped without a charge or a decode.
  - An author finishes when its queue is empty, or when its next payload is larger than the budget left. Its admitted set is therefore a prefix of its queue: nothing is passed over.
  - A finished author's unused deficit is dropped. The budget left keeps going to the others.
  - Admitted payloads are emitted in commit order, so execution order is the commit order restricted to the admitted set.
  - The bytes charged are raw payload bytes, per author. Payloads not admitted are not in the block and stay with their proposers.
  - Decode work per block is at most `DECODE_BUDGET`. Removing repeats compares raw bytes and decodes nothing (ADR-072).
- **CON-14** An upgrade-schedule entry that names a version is admitted whatever feature bits it carries, subject to the lead, the horizon, strictly increasing versions and heights, and the suite rules (ADR-082). A sunset-only entry that carries any feature bit is refused. On a value-bearing chain (its genesis chain id contains `mainnet`, case and surrounding spaces ignored) an entry carrying any feature bit outside the compiled allow-list `MAINNET_ALLOWED` (named bit by bit, never derived from the bits a binary defines or implements; today `RWA_STRICT` only, with DVP, STATELESS, HTLC_LATTICE, IOT, THREAT_INTEL, WORK_CLAIM and ZKML excluded) is refused at the proposal and at execution, so it is never written and never reaches CON-15. The list applied is the one in force at the height of the block running the check (the proposal's block, or the executing block), not at the entry's activation. A binary that widens the list applies the wider list only from the activation height of the version entry that introduced it (ADR-082 amendment 2026-12-05; negative cases `work_claim_is_refused_at_scheduling_on_a_value_bearing_chain_not_at_activation`, `a_value_bearing_chain_refuses_every_bit_outside_the_allow_list_at_the_proposal` and `execution_re_checks_the_allow_list_and_expires_a_passed_entry_it_refuses`). *(external vectors: crates/node/tests/upgrade_schedule_tests.rs)*
  The entry's feature set is 128 bits (`features_u128`), and it names the BLAKE3 hash of the release that implements it (`binary_hash[32]`, all zeros for none). It names the digest of the rules it runs (`rules_digest[32]`, hook X12): `rules_digest = BLAKE3("maya2c rules digest v1" ‖ constants_digest[32] ‖ spec_bundle_digest[32])`, plain BLAKE3 over the 22 ASCII bytes of the domain string followed by the two 32-byte digests, where `constants_digest` covers the consensus constants table and `spec_bundle_digest` covers the `spec/` bundle, both as defined by `cargo xtask rules-digest` (build map L1.8, not yet landed). Until it lands a node carries, commits and requires the value but does not derive it or check it against the rules it executes. A version entry whose rules digest is all zeros is refused, at genesis, at the proposal, at execution and in a stored record. It carries the root and leaf count of its conformance-vector log (`vectors_root[32]`, `vectors_len_u64`, hook X13): both zero, or both non-zero, and refused otherwise; from the activation of feature bit 53 (`ERRATA_ADMISSION`, spec/11 R4) a later binary refuses a root that does not extend the previous one, which this binary does not judge. It carries `shadow_blocks_u64`, which must be zero: no binary defines a shadow run, an entry carrying one is refused at the proposal and at genesis, and a binary that finds one in state treats the entry as unsupported (CON-15). A binary that defines it admits a non-zero value only from the activation height of the version that introduced it. A sunset-only entry must name no release, no rules digest and no vector log. A proposal carries `version_u32 ‖ activation_u64 ‖ features_u128 ‖ binary_hash[32] ‖ rules_digest[32] ‖ vectors_root[32] ‖ vectors_len_u64 ‖ shadow_blocks_u64 ‖ sunsets`; the stored `up:v` record is `layout_u8 = 1 ‖ version_u32 ‖ activation_u64 ‖ features_u128 ‖ binary_hash[32] ‖ rules_digest[32] ‖ vectors_root[32] ‖ vectors_len_u64 ‖ shadow_blocks_u64` (141 bytes, every integer little-endian), and a record of another layout or length, including the 61-byte record of the first cut, is refused. The genesis id folds `features_u128 ‖ binary_hash ‖ rules_digest ‖ vectors_root ‖ vectors_len_u64 ‖ shadow_blocks_u64` of every genesis entry (ADR-155 and its amendment 2026-12-06, G21, NEW-3). The rules lineage is defined, not stored: `L_0` is the genesis id and `L_n = BLAKE3-derive-key("maya2c rules lineage v1", L_{n-1} ‖ rules_digest_n ‖ activation_height_n as u64 LE)` over the version entries in height order (activation heights strictly increase, so the order has no ties), so a reader holding the records recomputes it and no stored copy can disagree with them. The byte after `up:` dispatches the record kind: `v` and `s` are read, `e` and `x` are reserved (spec/11 R7), and any other byte makes the schedule reader fail with a decode error, never a read as another kind (REG-5).
- **CON-15** A node refuses every block at or past the activation height of the first schedule entry it does not support, with `UpgradeRequired`, and accepts the block one height before it. An entry is supported only when its version is at most the node's supported version and it carries no feature bit the node does not implement (an undefined bit, zkML while it has no verifier, or the work-claim bit `0x10` while `WORK_CLAIM_ADR_ACCEPTED` is false, ADR-044 amendment 2026-11-15; negative case `work_claim_halts_this_binary_at_activation_until_its_adr_is_accepted`), and it asks for no shadow run (`shadow_blocks` zero, CON-14). *(external vectors: crates/node/tests/upgrade_schedule_tests.rs)*
- **CON-17** A passed governance change to a block-validity parameter (`ParameterKey::is_validity_rule`: tags 2 to 8, 17 and 18, the DEX fill and order ceilings, the oracle and shielded per-block caps, the VM memory, module and default-gas bounds, and the per-transaction and per-block contract gas caps of ADR-142) is not in force at its proposal's execution height `E`. It is held in `g:pending:<tag>` and is in force from height `E + MIN_UPGRADE_LEAD_BLOCKS` (2,592,000): the end-of-block pass of height `E + MIN_UPGRADE_LEAD_BLOCKS − 1` writes it into `g:params`, so the committed table at that tip is the one the activation block is judged by. At most one change waits per key; a later passed change to the same key replaces it. Tags 1, 9 and 10 (protocol fee, proposal deposit, default suite) are in force from `E + 1` as before. A change whose value is outside its key's range at `E` expires the proposal and the block is valid; a waiting value outside the range at promotion is deleted and never applied. `g:params` is written at execution only when a key in force from `E + 1` changed, and at promotion only when a value was promoted (ADR-082 amendment 2026-11-15). *(external vectors: crates/node/tests/governance_tests.rs)*
- **CON-18** A DAG-BFT vertex's digest, the value every proposal signature, vote and parent link refers to, is `blake3("maya2c/dag-bft/vertex/v3" ‖ epoch_u64 ‖ round_u64 ‖ author_u32 ‖ timestamp_ms_u64 ‖ parents_root ‖ batch_root)`, where `parents_root = blake3_derive_key("maya2c dag-bft vertex parents v1", n_u64 ‖ parent*n)` and `batch_root = blake3_derive_key("maya2c dag-bft vertex batch v1", m_u64 ‖ blake3(tx)*m)`, all integers little-endian. Equivocation evidence (`ReportEquivocation`) is the staking action `0x05 ‖ kind_u8 ‖ len_u64 ‖ header ‖ len_u64 ‖ header` with evidence kind 0, each header a signed vertex header `0x01 ‖ epoch ‖ round ‖ author_u32 ‖ timestamp_ms ‖ parents_root ‖ batch_root ‖ sig_len_u64 ‖ sig`, so a report is the same size whatever the two vertices carried: double-signing stays provable on chain at any block size (ADR-155, NEW-1). `sig_len` is at most the largest signature of any validator suite (CRY-7), 4,627 bytes with ML-DSA-87, so one header is at most 101 + 4,627 = 4,728 bytes; the bound moves with the validator suite list, never with the block size. A header is refused at decode when its version byte is not 1, when its author is `0xFFFFFFFF` or wider than this build's index (CON-19), when `sig_len` is over the bound, or when any byte follows the signature. The evidence kind byte names what the evidence proves: 0 is consensus equivocation, the only kind decoded; 1 (an invalid state transition, in a certified block) and 2 (a bonded account signing two contradictory statements) are reserved, and an action of kind 1, kind 2 or any other kind is refused at decode, whatever follows the kind byte, until a binary that activates that kind and defines its body (ADR-155 amendment 2026-12-01, X15); the activations are the reserved feature bits 55 (kind 1) and 56 (kind 2) of the registry, spec/11 R4 and R9. An action without the kind byte, the layout before it, is not read as kind 0.
- **CON-19** A certificate record is `0x01 ‖ vertex ‖ k_u64 ‖ (voter_u32 ‖ sig_len_u64 ‖ sig)*k`, with `vertex = epoch ‖ round ‖ author_u32 ‖ timestamp_ms ‖ n_u64 ‖ parent*n ‖ m_u64 ‖ (len_u64 ‖ tx)*m`. The first byte is the record's format version; a record of any other version is refused, never read as version 1. Every validator id on the DAG-BFT wire (frame sender and addressee, vertex author, voter, and the attester in a block attestation frame `0xA7 ‖ epoch_u64 ‖ height_u64 ‖ block_id ‖ validator_u32 ‖ sig`, the frame attestation equivocation evidence will store once #686 lands) is four bytes; this build's committee index is 16 bits, so an id above 65,535 is refused at decode, and a wider committee later changes no encoding (ADR-155, C2, NEW-7). The value `0xFFFFFFFF` is reserved: in a frame's sender it means "no sender" (an observer) and in its addressee "every validator"; it is never a validator id, so a vertex author or voter of `0xFFFFFFFF` is refused at any committee width. `0x0000FFFF` is the ordinary id 65,535 as a vertex author or voter. In a frame's sender and addressee this build refuses `0x0000FFFF`: 65,535 is its in-memory broadcast value, so reading it as an id would give one frame two encodings; no committee of this build has a member at that index. The gossip frame version is 2.
- **CON-21** A validator signature fills one slot and commits to it: the signed bytes are `domain ‖ epoch (u64 LE) ‖ round (u64 LE) ‖ author (u32 LE) ‖ digest`; the author is four bytes although validator ids are `u16` today, so a wider committee changes no signed byte. The epoch is the staking epoch whose committee signs: DAG rounds restart at 0 in every epoch, so `(round, author)` alone names a different slot in each epoch (review of #693, decided 2026-11-30). For a vertex or a vote the domain is `"maya2c/dag-bft/vote/v1"`, the epoch, round and author are the voted vertex's own, and the digest is `BLAKE3-derive-key("maya2c dag-bft vote chain v1", chain_tag ‖ vertex_digest)`. For a block attestation the domain is `"maya2c block attestation v1"`, the epoch is the attesting committee's, the round is the height, the author is the attester's committee index, and the digest is the attestation digest `BLAKE3-derive-key("maya2c block attestation digest v1", chain_tag ‖ epoch (u64 LE) ‖ height (u64 LE) ‖ block_id)` (ADR-038). A signature over the same digest at another epoch, round or author does not verify, so equivocation evidence and certificates are judged at the slot their vertex names (ADR-033 amendments 2026-11-24 and 2026-11-30, CT-05). A signer's protection record refuses a second digest for a filled `(epoch, round, author)` slot, keeps the current and the previous epoch, refuses an older epoch, and refuses one more than 2 epochs past the highest it has signed in (an operator opens a later one after a longer absence); for attestations the slot is the height alone, across epochs: a second attestation digest at one height is refused under any committee index or epoch. Language-neutral vectors: `vote_signed_bytes` and `attestation_signed_bytes` in `consensus.json`, from `crates/spec-ref/src/signing.rs`, replayed against the node (`crates/node/tests/consensus_conformance.rs`) and by `spec/verifier-ts`. The node's own end-to-end vectors are `the_vote_signed_bytes_vector` (crates/node/src/consensus/bft/auth.rs) and `the_attestation_signed_bytes_vector` (crates/node/src/consensus/bft/attest.rs); the layout vector is in crates/dag-bft/src/auth.rs and the signer's behaviour in crates/signer/tests/slot_label_tests.rs and crates/signer/tests/epoch_tests.rs.

- **CON-26** A proposal whose voting has closed is Queued only if its turnout (for + against + abstain weight) is at least `MIN_QUORUM_WEIGHT` = 100,000 coins (10^29 base units), in addition to the relative quorum (`MIN_QUORUM_BPS` of eligible weight) and the approval floor; otherwise it is Rejected in the end-of-block pass of the first height past its close. The floor is compiled into `crates/governance/src/limits.rs` and no parameter names it (ADR-180). *(external vectors: crates/node/tests/governance_tests.rs)*
- **CON-27** A proposal changing `DefaultSignatureSuite` (tag 10) is refused when made, and expires when it would execute, unless the value names a suite whose signatures need two independent signature families to forge; today that is `0x30` alone. The value the table holds before any vote (`0x11`) is not subject to this rule, and a `ScheduleUpgrade` sunset of `0x30` is not governed by it (ADR-180). *(external vectors: crates/node/tests/governance_tests.rs)*
- **CON-28** A protocol-version entry of the upgrade schedule carries exactly the last scheduled version plus one: version 2 on a schedule with no version entry, and `v + 1` after version `v`. Any other version, including `u32::MAX` and a version at or below the last, is refused when the entry is written: by genesis validation for the genesis entries, and by schedule admission for a governance `ScheduleUpgrade`, both when the proposal is made and when it executes. A refused execution expires the proposal and the block is valid. Before this rule a version only had to grow, so one entry at `u32::MAX` closed the schedule for good, and one far above every binary halted every node with no release able to follow it (ADR-082 amendment 2026-12-07). Sunset-only entries carry no version and are not governed by it.
- **CON-29** A schedule entry's activation height, and each sunset height it names, is at most `MAX_SCHEDULE_HORIZON_BLOCKS` = 31,536,000 blocks after the earliest height the entry can be written at, and its activation is at least its lead after the latest such height. For a write at one height (the council, a proposal's execution) both are that height; for a governance proposal they are its `executable_from` (horizon) and its `expires_after` (lead, WIN-1); for genesis the write height is 0 and no lead applies. A version's activation also lies after the last version's activation. An entry outside these bounds is refused, as in CON-28. With CON-28, any single admitted entry leaves the next version admissible one block later at an activation no more than one horizon away.

## Vectors and gaps

CON-1 to CON-3 are in `spec/tests/headers.json`, CON-4 in
`state_transitions.json` (a declared root that matches and one that does
not) and CON-5 to CON-8, CON-10, CON-11, CON-12, CON-14's record, CON-18, CON-19 and CON-21 in `consensus.json`. CON-6's vectors pin the
comparison of a hash with a target; the proof-of-work hash itself
(`argonblake-pow`) has no language-neutral vector. CON-14's admission rules
and CON-15 are pinned by the node's own tests (`upgrade_schedule_tests.rs`,
positive and negative cases), not by language-neutral vectors: the schedule
lives in typed governance payloads, which `crates/spec-ref` does not model.
CON-14's stored `up:v` record and the rules lineage are in `consensus.json`
(`upgrade_version_record`, `rules_lineage`: every field set, the records the
rules refuse, and the lineage over two entries in either order), replayed by
`crates/node/tests/consensus_conformance.rs` and `spec/verifier-ts`; the
reserved `up:` kinds by `crates/node/tests/upgrade_record_tests.rs`.

CON-17 has no language-neutral vector: it is a rule over the governance
layer's records, pinned by `crates/node/tests/governance_tests.rs` (the
activation boundary, a replacement at `E + MIN_UPGRADE_LEAD_BLOCKS - 1`, a
mixed proposal, a dropped out-of-range value, and the record being under the
state root). CON-26 and CON-27 are the same kind of rule and are pinned there
too (`governance_turnout_floor_*` at one base unit below the floor, at the
floor, and summed across voters; `governance_default_suite_*` for every
single-family suite and the hybrid).

CON-28 and CON-29 have language-neutral vectors (`schedule_entry` in
`consensus.json`, from `crates/spec-ref/src/consensus.rs`): a version entry,
the schedule it joins and its write window, each case on a boundary (the next
version, a skip, `u32::MAX`, the horizon and one past it, the lead and one
short of it, a proposal window whose horizon counts from its first height).
The node replays them through its own admission in
`crates/node/tests/consensus_conformance.rs`; the governance and genesis paths
are pinned in `upgrade_schedule_tests.rs` and `upgrade_rehearsal.rs`.

What a committed DAG-BFT sub-DAG holds is a function of the committed anchor
sequence alone (ADR-150). When anchor `A` is committed after anchor `P` (the
previous committed anchor, round 0 before any), its sub-DAG is every
certificate in `A`'s causal history not ordered before and of round at least
`P.round − GC_DEPTH` (`GC_DEPTH` = 50, saturating at 0), sorted by
`(round, author)` and ending with `A`. The cutoff never depends on how many
anchors a node committed in one step or on what its local DAG still holds.
Before ADR-150 it was the node's own collection horizon, so two honest nodes
that batched commits differently derived different blocks for one anchor.
Pinned by `crates/dag-bft/tests/commit_determinism.rs`. A node that resumed
after round `S` through an attested catch-up (ADR-038) holds no DAG history
below `S`, so for it this holds only once `P.round − GC_DEPTH > S`: until then
it imports attested blocks and builds none, and it builds the anchor after `P`
only when its tip is `P`'s block (ADR-150 item 1). No rule ID and no
language-neutral vector: the commit rule has no reference model in
`crates/spec-ref` (gap, below).

DAG construction, the commit rule, finality and fork choice under DAG-BFT
are specified only by the node's code and `crates/dag-bft`, and have no rule
IDs yet.

Attestation collection is node-local, not a validity rule: a node counts one
attestation per `(epoch, height, validator)`, refuses one of another epoch than
its collector's and one that does not verify against the epoch's committee, and
ignores a repeat naming the block already
counted without verifying it again (ADR-147). An attestation at or below the
newest checkpoint is never counted, but within 64 heights of it it is still
verified and checked against the first attestation held for its slot, so a
second block at a checkpointed height is reported as equivocation; older
than that it is dropped unverified. The first attestations held are pruned
against the lowest of the incoming height, the local tip and the newest
checkpoint, never the incoming height alone. Nothing (first attestations or
partial sets) is kept more than 128 heights below the local tip, and an
attestation below that is dropped unverified, except at the newest
checkpoint's height, where the checkpoint's own signatures are the first half
a second block from one of its signers pairs with. Detection is windowed and the pair is reported, not
kept. A validator writes each height and block it attests to `attest.log` and
fsyncs it before signing; a failed append is cut back to the last whole
record. After a restart it attests nothing at or below the highest height
logged except that same block again. No rule IDs, no vectors. Node:
`crates/node/src/consensus/bft/attest.rs`, `store.rs`, `driver.rs`.

Catch-up by certificate replay (ADR-052) is specified by its ADR and the node,
with no rule IDs and no conformance vectors yet. Its wire rule: `get_certificates`
serves at most 256 records per page and about 8 MiB; a client refuses a larger
page, a page that makes no progress, and any certificate without a quorum
(`n − f` by the engine's rule) of valid signatures over its digest from the
epoch's committee. A page must end where its records end, and a finished epoch
is complete only if the replayed history contains its attested end (the epoch's
final checkpoint, a quorum-signed block id at a height). A peer's `done` is not
evidence of completeness. A valid certificate for a slot the node already
logged, certifying another vertex, halts the node (below). Vectors: NOT YET (gap). Node: `crates/node/src/consensus/bft/certsync.rs`.

The conflicting-quorum tripwire (ADR-184) is node policy, not a validity rule:
no block or state root depends on it, and it has no rule ID. A node halts, by a
flag that persists across restarts and that only an operator clears, when it
holds two certificates for one `(epoch, round, author)` slot with different
vertex digests, each with a quorum of valid signatures from the epoch's
committee. Only two quorum-valid artifacts for one slot with different
content trigger it: a single quorum checkpoint naming another block than the
node's own at its height is not a trigger (that node diverged and resyncs from
the attested blocks; it does not halt). A halt found by a
certificate replay that runs beside a live engine stops that engine at once,
not at the next restart. A halted node proposes, votes,
attests, builds and imports nothing, and serves reads. The evidence is gossiped
as a frame whose first byte is `0xA9`: kind 1 is two length-prefixed (u32 LE)
certificates in the certificate-log encoding, kind 2 is reserved (a pair of
quorum checkpoints for one `(epoch, height)`, not built) and refused at
decode, kind 3 is the compact form
of kind 1 (epoch u64, round u64, author u32, then per side the 32-byte vertex
digest, a u16 vote count and per vote its u32 voter index and u16
length-prefixed signature, all LE), after a version byte of 1. Every validator
id in the frame is four bytes and follows CON-19: `0xFFFFFFFF` and any id above
this build's 16-bit index are refused at decode. A vote signs only the slot
(epoch, round, author) and the digest (CON-21), so
kind 3 verifies exactly as kind 1 does; a node gossips kind 3 when kind 1
exceeds the 5 MiB frame bound. A receiver verifies the evidence against the
committee of its epoch and halts on a certificate or vote pair that verifies,
whatever its own history. A halted node gossips its
evidence again every 60 s of its ticks. Vectors: NOT YET (gap). Node:
`crates/node/src/consensus/bft/tripwire.rs`, `crates/node/src/consensus/halt.rs`.
