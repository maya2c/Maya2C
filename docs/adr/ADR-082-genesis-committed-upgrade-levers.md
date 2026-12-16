# ADR-082: On-chain upgrade schedule with compiled leads

**Status:** Accepted, 2026-11-07 (Eric's decision, after the security review of the genesis-only design). Pre-genesis for the launch entries; the schedule itself is writable on chain after launch.
**Date:** 2026-11-07
**Amended:** 2026-11-15 (validity parameters through the schedule; 1 block/s constants).
**Related:** [ADR-037](ADR-037-mainnet-shielded-off.md), [ADR-013](ADR-013-suite-envelope-activation.md), [ADR-007](ADR-007-signature-suites.md), [ADR-050](ADR-050-owner-control-plane.md), invariants 12, 13, 17, 25, 34; `crates/node/src/upgrade.rs`, `crates/node/src/state/upgrades.rs`, `crates/governance/src/limits.rs`

## Context

Four levers were permanent at genesis and not committed: dark-feature
activation heights were compiled constants, `protocol_upgrades` was hashed
into nothing, the suite policy had no deprecation schedule, and `pow_limit_bits`
sat outside the id.

The first fix committed the launch schedule into the genesis id. A security
review then showed the flaw: an entry added after launch changes the genesis id,
so every node built from the old genesis refuses the chain (`GenesisMismatch`),
the chain tag changes, and every signature becomes invalid. A suite sunset
committed that way cannot be used after launch at all.

## Decision

**The schedule is committed state, written by governance or the security
council, under the compiled leads.** Genesis may carry launch entries
(`protocol_upgrades`, `suite_deprecations`, and the PoW floor fold); the genesis
id covers them and genesis seeds them into state, so a later entry never touches
the id. `maya-mainnet` carries none: `genesis-check` enforces an empty
`protocol_upgrades` for it.

### What the state holds

Records under the new prefix `up:` (`state::upgrades`), a committed layer
`StateLayer::UpgradeSchedule` (tag 17), so the state root covers it (invariant 25):

- `up:v` + version (big-endian `u32`) → a version entry: rules epoch,
  activation height, and the `FeatureSet` it switches on;
- `up:s` + suite byte → a sunset: announcement height, sunset height, emergency flag.

`EffectiveSchedule` is read from those records. It is the one source for the
block context (`Chain::context_at`), the halt check (on import and at start-up),
the suite policy, the mempool, and the RPC.

### Rules every entry obeys

- **Versions** strictly increase in height among versions only
  (`UpgradeSchedule::new`), and **sunsets** strictly increase in announcement
  height among sunsets only. A sunset never fixes the height a version must
  follow, or the reverse (H1).
- **Next version.** A version entry carries exactly the last scheduled
  version plus one, 2 on an empty schedule (amendment 2026-12-07, CON-28).
- **Horizon.** An activation or a sunset height may not pass the write height
  plus `MAX_SCHEDULE_HORIZON_BLOCKS` (about one year at one block per second),
  so one far entry cannot set a floor for every later one (H1). A proposal's
  horizon counts from its first execution height (amendment 2026-12-07, CON-29).
- **Lead.** An entry is admitted only if its activation is at least the
  compiled lead after the height it is written at:
  `MIN_UPGRADE_LEAD_BLOCKS` (30 days at one block per second) for governance,
  `COUNCIL_SUNSET_LEAD_BLOCKS` for the council, derived as
  `vault::MAX_DELAY_BLOCKS + agility::MIN_MIGRATION_WINDOW` (H3). Governance
  checks at proposal time against the proposal's last possible execution height
  (`expires_after`), so every height the proposal can execute at keeps the full
  lead. It checks again at execution from the executing height.
- **Suites.** A sunset may not name the suite the network does not permit, nor
  the governance default suite at the moment of the write (H2). A default
  governance sets may not name a suite a schedule entry already retires, and a
  proposal whose own changes would break these rules expires instead of
  stalling the chain (H2).
- **zkML** cannot be scheduled until `zkml::verdict` is a real verifier (M3).
  The refusal is in `UpgradeSchedule::new`, so admission and genesis both apply it.
- **Feature bits** must be defined (`FeatureSet::is_known`).
- **Nothing is cancelled or moved.** A record is written once. There is no
  removal path.
- **No funds, no minting.** An entry switches a dark feature on or retires a
  suite. It writes no balance.

### Writers

**Governance: `ScheduleUpgrade`.** A `ProposalSubmission` may carry an
`upgrade`: `{ version, activation_height, features, sunsets }`. It travels as a
trailing section, so a parameter-only proposal keeps its shape. The proposal
passes or fails by the ordinary vote and timelock (invariants 12 and 13). On
execution the entry is admitted and staged in the same block. An entry that
has lost its lead is not applied and the proposal expires. Refusing the block
would stop the chain over a vote that passed.

**Security council: `SunsetSuites`.** A new `CouncilKind` (tag 2) carrying only
`announced_at` and suite sunsets. It has no version and no features, so the
council can retire a suite and schedule nothing else. Its own 2-of-3 approvals
(ADR-050) and nonce apply unchanged. It has **no emergency window** (H3), and
its lead is `COUNCIL_SUNSET_LEAD_BLOCKS`, about 41.6 days at one block per
second (1,000,000 + 2,592,000 = 3,592,000 blocks).

**Why the council lead is what it is (H3).** A vault delay is at most
`vault::MAX_DELAY_BLOCKS` (1,000,000 blocks, about 11.6 days). A council sunset
announced just before a withdrawal could freeze the funds past the sunset height
unless the lead covers the delay. The migration window is the time users have to
move to another suite. The lead is the sum, derived from the constants. The
reviewer's figure of about 18.6 days assumed a 7-day migration window. The code's
`MIN_MIGRATION_WINDOW` is 2,592,000 blocks (30 days at 1 block/s), decided before
genesis (DECISIONS.md, 2026-12-05), which replaces the 2-day window recorded on
2026-11-08.

**Amendment 2026-12-05 (windows for 1-second blocks, Eric).** These are new
value decisions at the canonical 1 block/s, not a unit fix: the earlier figures
were already stated at 1 block/s, so the numbers themselves changed. The floors
are now
`MIN_VOTING_BLOCKS` 7,200 (2 hours, was 480), `MIN_TIMELOCK_BLOCKS` 14,400
(4 hours, was 960), `MIN_MIGRATION_WINDOW` 2,592,000 (30 days, was 172,800) and
`MIN_EMERGENCY_WINDOW` 259,200 (3 days, was 17,280), so
`COUNCIL_SUNSET_LEAD_BLOCKS` is 3,592,000 blocks (about 41.6 days). The lead is
derived, so it moves with the window. The voting and timelock ceilings moved
x15 with them, so they keep the wall-clock time their 15 s sizes meant:
`MAX_VOTING_BLOCKS` 1,500,000 (was 100,000) and `MAX_TIMELOCK_BLOCKS` 3,000,000
(was 200,000). `EXECUTION_GRACE_BLOCKS` stays 100,000: the end-of-block pass
executes or expires a queued proposal at exactly `executable_from`, so the
grace is never waited in, but a `ScheduleUpgrade` lead is measured from
`executable_from + EXECUTION_GRACE_BLOCKS`, so raising it would only lengthen
every governance upgrade. A governance upgrade therefore takes at least
2,713,600 blocks from its proposal (about 31.4 days; 7,200 + 14,400 + 100,000 +
2,592,000), and an emergency suite sunset through governance at least 2,972,800
(about 34.4 days, the emergency window counted from the activation that
announces it). A chain already running when these constants change must restart
from a new genesis: stored sunsets are re-validated against the new floors on
every read. Pinned by
`the_council_sunset_lead_is_the_vault_delay_plus_the_thirty_day_window` and
`the_shortest_governance_upgrade_from_proposal_is_pinned`
(`crates/node/tests/upgrade_schedule_tests.rs`).

**No exit-only mode.** An exit a broken suite can still sign would let an attacker
exit a victim's funds too. Users migrate by transferring to an address under
another suite.

### Feature gates and the halt

A feature is on from the earliest entry at or below `SUPPORTED_PROTOCOL_VERSION`
that switches it on (`UpgradeSchedule::features`). An entry above it does not
enable anything here, and its height is the halt: a block at or past it is refused
with `UpgradeRequired`, so an old binary stops rather than validating under rules it
lacks. `SUPPORTED_PROTOCOL_VERSION` is 2, the first epoch with the gates.

### What an old validator does at the halt (DAG-BFT)

The launch binary is the one that will be old at the first upgrade, so this
behaviour is fixed for good. Once its chain's next height is the halt height H,
the BFT driver (`consensus/bft/driver.rs`, `halt_reached`) stops feeding its
engine. It proposes no vertex, casts no vote and signs no attestation for any
height at or above H. It logs one line, `upgrade required before height H:
protocol version V activates there and this binary supports up to version S;
stopped proposing, voting and attesting`. After that, each tick and frame
returns at once with nothing to send.

The check runs before an engine output is persisted or sent. Whatever the
engine signed in memory in that step never leaves the process. DAG frames
already persisted in the step that built block H-1 are withdrawn too, while
their records stay in the safety log. An upgraded restart therefore never signs
those slots a second way. To its peers, the halted validator looks like a
crashed one. It leaves no equivocation evidence and no slashable message.

Votes that it cast before H-1 was built can certify vertices that upgraded
nodes later order into block H. A vote certifies that a vertex is available. It
says nothing about whether block H is valid, and upgraded nodes build block H
under their own rules. Pinned by `crates/node/tests/bft_node_tests.rs`
(`a_validator_without_the_scheduled_version_goes_silent_at_its_height_and_the_rest_carry_on`).

**Operator consequence.** Operators MUST upgrade before H. A halted validator
counts as a crashed one. With at most f such validators, the rest keep
finalizing. If more than f do not upgrade, finality stops at H for every node
until enough of them upgrade. The chain stalls and does not fork (pinned by
`more_than_f_validators_without_the_scheduled_version_stall_the_chain_without_a_fork`).
No test yet covers a validator that is upgraded after the halt and restarts
from its safety log, so how it rejoins is NOT VERIFIED.

Not changed here: a node restarted on the old binary with its tip already at
H-1 still refuses to start (`main.rs`, the start-up `check_halt`). It does not
come up and serve RPC for the history below H.

### Rules epoch separate from features (HIGH-1)

The version is the rules epoch and only increases. Each entry carries the
`FeatureSet` it switches on, so any dark feature can join any later version.
A feature does not have to wait for the one numbered after it. `version_at`
still reports the epoch in force.

### Suite policy

The consensus policy is `verification_policy(&SuiteSunsets)`, built from the
effective sunset records. `check_admissible` refuses a sunset suite at its
sunset height and accepts it one block earlier. The mempool, the stateless
verifier and threat evidence read the same records.

### Light clients (M2: a documented limitation, not a fix)

A light client has no state. `LightClient::verify_block` takes the suite
schedule from its caller and verifies with `verify_block_under`. A light client
therefore does not learn about on-chain sunsets itself: it trusts its caller for
them, and a stale schedule would accept a frame the chain has since refused.
The fix the review proposed, a witness that carries a state proof of the `up:`
records checked against the trusted root, is not built. The gap is recorded in
`BACKLOG.md`. Until then, a light client that follows a chain with a sunset must
be given the schedule from a source it trusts as much as its tip.

The public `state::verify_block` remains for the stateless tests. Its doc says
it judges under no schedule. Production verification uses `verify_block_under`.

### Header version byte

`HEADER_VERSION` (`core/block.rs`) is a flag-day tag, not negotiation. Decode is
strict (`core/block.rs:265-270`). A header whose version byte this binary does
not speak is refused. Changing it means every node upgrades before the first
block that carries the new tag, and the upgrade schedule does not govern it.

### Amendment 2026-11-15: block-validity parameters wait for the lead; 15 s-era constants at 1 block/s

Eric 2026-11-14 MCQ ("all format fixes"). Two changes, one reason: a rule that
decides which blocks are valid should never change faster than operators,
builders and wallets can follow, and a constant written as "a day" should be a
day at the rate the chain actually runs (docs/block-time.md).

**(a) Validity parameters through the schedule.** Before this, a passed change
to any `ParameterKey` was written into `g:params` at execution, so a per-block
ceiling could move one block after a timelock nobody outside governance was
watching. Now `ParameterKey::is_validity_rule` (an exhaustive match with no
wildcard: tags 2-8, 17 and 18, the DEX fill and order ceilings, the oracle and
shielded per-block caps, the three VM bounds and ADR-142's two gas caps) splits
the keys:

- a validity rule is written to `g:pending:<tag>` (under the governance layer, so
  under the state root and the undo journal, invariant 25) with activation
  height = execution height + `VALIDITY_RULE_LEAD_BLOCKS`;
- `VALIDITY_RULE_LEAD_BLOCKS` is `MIN_UPGRADE_LEAD_BLOCKS` (30 days), compiled
  (invariant 12), so no proposal shortens it, and a validity change carried
  beside a `ScheduleUpgrade` is in force no later than that entry's earliest
  activation;
- `StateDB::activate_parameters` runs at the end of every block after
  `settle_governance` and promotes each entry whose activation height is at
  most the next height, so the committed table a builder or mempool reads at
  the tip is the one the activation block is judged by (a builder never fills
  a block under a ceiling the importer has already moved). It re-checks the
  range at promotion; a value a later release no longer accepts is dropped,
  not applied and not a block error. It reads the nine validity tags by
  point lookup, not by a prefix scan, so its cost per block is fixed;
- the settle pass now also runs `ParameterChange::validate` before executing
  a proposal (it ran only `check_parameter` before), so a value a release
  tightened out of range while the vote was in flight expires the proposal
  instead of failing every candidate block at the execution height, which
  matches the promotion pass;
- at most one change waits per key: a later passed change to the same key
  replaces the one still waiting (the later decision is the current one, and
  the record stays bounded by the key count);
- the protocol fee, the proposal deposit and the default signature suite are
  not validity rules (a price, a deposit, a wallet default; invariant 31 keeps
  the default out of verification) and still apply at execution.

The proposal wire format is unchanged (invariant 31 is not touched): the lead
is fixed, not named by the proposer. Pinned by
`crates/node/tests/governance_tests.rs`
`a_block_validity_parameter_takes_effect_only_at_its_scheduled_height` (spec
CON-17), `a_later_passed_change_to_a_waiting_validity_rule_replaces_it`,
`a_replacement_executed_the_block_before_activation_keeps_the_old_value_out`,
`a_mixed_proposal_applies_its_price_at_once_and_waits_for_its_ceiling`,
`a_waiting_change_is_under_the_state_root_and_one_out_of_range_is_dropped`,
`a_passed_change_out_of_range_at_execution_expires_instead_of_halting`,
`a_proposal_of_only_validity_rules_leaves_the_table_unwritten_until_promotion` and `crates/governance/src/params.rs`
`only_the_rules_a_block_is_judged_by_wait_for_the_lead`. A new key added by a
later PR does not compile until it is classified. Open PR #549 (ADR-142) adds
tags 17 and 18 (`VmMaxTxGas`, `VmMaxBlockGas`): both are per-transaction and
per-block caps, so both are validity rules and take the lead. Whichever of the
two PRs merges second extends the test's tag list and the "tags 2-8" wording
here, in spec CON-17, `docs/governance.md`, `features.toml` and
`docs/architecture-vision.md`; classifying them as immediate just to compile
would let a gas cap move one block after a timelock. Done in #549, which
carries this amendment's PR (#575): tags 17 and 18 are validity rules, pinned
for the block cap by `a_passed_block_gas_cap_binds_only_after_the_validity_rule_lead`
(ADR-142 amendment 4).

Two limits, recorded rather than changed:

- **Visibility.** The waiting value is on chain under `g:pending:<tag>` from
  execution and readable by any state reader. No RPC lists it yet (the
  parameter RPC reads `g:params` only); a read-only view is a BACKLOG item
  after the freeze. Builders are unaffected: promotion lands at the tip they
  build on.
- **The vote lock stays at execution.** `lock_required_until` returns the
  execution height `E`, so a voter can unlock up to `MIN_UPGRADE_LEAD_BLOCKS`
  before the validity change it voted for binds. `ScheduleUpgrade` proposals
  already behave this way, and this amendment mirrors that path: the lock
  guards the decision against vote-then-sell, and the lead is notice to
  everyone else. Extending the lock by the lead would be a separate behaviour
  change with its own test.

**(b) Constants sized for 15 s (or 2 s) blocks, rescaled to 1 block/s.** The
remaining items of docs/block-time.md section 4 (items 1, 2 and 4 are in PR #500, open):

| Constant | Was | Now | Duration at 1 block/s |
|---|---|---|---|
| `governance::work::WORK_HALF_LIFE_BLOCKS` | 5,760 | 86,400 | one day |
| `crypto::dag::EPOCH_LENGTH` (and `DAG_ACTIVATION_HEIGHT`, defined from it) | 30,000 | 450,000 | 5.2 days |
| `smart_account::policy::BLOCKS_PER_DAY` (ADR-086 F7) | 43,200 | 86,400 | one day |
| `network::pq::ROTATION_INTERVAL_BLOCKS` (transport, not consensus) | 1,000 | 15,000 | 4.2 hours; `ROTATION_FALLBACK` stays 15,000 s |

Dependents checked: the mining epoch (`epoch_blocks` = 3,600) hashes against
the DAG epoch of its first block, and 450,000 is a whole 125 mining epochs;
committee rotation and staking read `epoch_blocks` from genesis, not the DAG
epoch; mining rewards read `halving_epochs`; the DAG vector file's
`mainnet_params.epoch_length` echoes the constant (the seeds and the hashes
are computed at the testing parameters and do not move). `TARGET_BLOCK_TIME`
keeps its value and is documented as the PoW retarget spacing only.

Not rescaled, on purpose: `state_pruner::PRUNE_DEPTH` was defined as
`EPOCH_LENGTH` and is now its own constant, kept at 30,000 (8.3 hours at one
block a second). It is node-local policy, not consensus, and DAG-BFT finality
means no honest reorg reaches it. Following the epoch to 450,000 would have
raised a default pruned node's worst case to about 2.1 TiB of bodies at the
5 MiB block cap (from about 146 GiB), and, because the default bootstrap and
snapshot-serve depths in `bins/maya2c-node/src/pruning.rs` are `PRUNE_DEPTH`,
no default snapshot would exist for the chain's first 5.2 days. The
`get_balance_at_height` RPC bound `MAX_BALANCE_REWIND` was also `PRUNE_DEPTH`;
it is now its own 30,000 too, so a public call walks at most 30,000 heights.
Both are pinned by unit tests that also assert they differ from `EPOCH_LENGTH`.

`MAX_LINKED_GAP` (`consensus/bft/catchup.rs`, 50,000 blocks, sized as 8.7 days
at 15 s) is a further 15 s-era constant docs/block-time.md did not list. It is
kept: at one block a second it is 13.9 hours, it is node-local (not
consensus), `MAX_LINKED_GAP_BYTES` (512 MiB) is the binding bound for
non-empty blocks, and a node offline longer restores with `--bootstrap-from`.
Its comment and docs/block-time.md now give the real duration.

Further dependents:

- **Not a rolling upgrade.** `dag_epoch()` (`state/mining_exec.rs`) divides a
  mining epoch's start by `EPOCH_LENGTH`, so from height 30,000 old and new
  binaries hash a mining share against different DAG caches. This binary
  needs the planned re-genesis and must not be rolled onto a running testnet.
- **Work-claim weight.** Decay is `credit >> elapsed / WORK_HALF_LIFE_BLOCKS`,
  so steady-state work credit, and its share of `eligible = locked + work`,
  grows with the half-life in blocks: about 15x here. Claims are refused at
  launch (`WorkClaimInactive`); whoever activates them must re-check the
  work-to-stake weight ratio at the new half-life first.
- **Duration tests are literal pins** (`86_400`, `450_000`, `15_000`). Once
  PR #500's `CANONICAL_ROUND_INTERVAL_MS` lands they should be derived from
  it, so a change to the canonical rate turns them red.

### Amendment 2026-12-07: one version at a time, and the horizon at every admission

**Problem.** Two gaps in the rules above, both reachable by one passed vote:

- A version only had to grow. One entry at `u32::MAX` left no version to
  schedule after it, so the schedule was closed for good. One entry far above
  every binary (say 1,000) halted every node at its activation, and the next
  release could only implement it by skipping every number in between.
- Governance checked the horizon at proposal time from `expires_after`, the
  last height the proposal could execute at, but the end-of-block pass executes
  at `executable_from`, and execution re-checks the horizon from there. An
  activation between the two horizons passed the proposal check, won its vote,
  and then expired at execution. Genesis entries were checked for neither rule.

**Decision.**

- **CON-28.** A version entry carries exactly the last scheduled version plus
  one: 2 on an empty schedule. `UpgradeSchedule::next_version` names it, and
  `EffectiveSchedule::admit` refuses any other, so both the proposal check and
  the execution re-check apply it (a refused execution expires the proposal, as
  before). Genesis applies it through `UpgradeSchedule::check_versions_contiguous`.
- **CON-29.** `EffectiveSchedule::admit_between(request, earliest, latest, ..)`
  measures the horizon from `earliest` and the lead from `latest`. Governance
  passes `executable_from` and `expires_after`; a write at one height (the
  council, an execution) passes that height twice through `admit`. Genesis
  entries are writes at height 0: no activation, announcement or sunset past
  `MAX_SCHEDULE_HORIZON_BLOCKS` (`EffectiveSchedule::check_genesis`).
- **Not in `UpgradeSchedule::new`.** `new` also reads committed state on every
  block. Putting the next-version rule there would make a binary refuse to
  read a schedule an older binary had admitted, which stops the chain rather
  than following it. The rule binds at admission, where the state is written.

**What this does and does not close.** After any single admitted entry, the
next version is admissible one block later at an activation at most one
horizon away (pinned by `after_any_single_admitted_entry_an_honest_next_entry_is_still_admissible`).
An entry dated at the horizon still holds every later version for up to that
long, about a year at one block per second; a shorter horizon, and a cancel or
postpone path for a pending entry, are owner decisions not taken here (invariant
34 forbids removal today). The research feature bits remain schedulable by
`is_known`; a compiled allow-list for them is proposed separately (#570).

Spec: CON-28 and CON-29 in `spec/05-consensus.md`, vectors `schedule_entry` in
`spec/tests/consensus.json` from `crates/spec-ref`, replayed by
`crates/node/tests/consensus_conformance.rs`.

## Consequences

- **A schedule can be changed after launch**, which is the point. The genesis
  id does not change when governance or the council writes an entry.
- **Launch genesis ids change once** for proof-of-work genesis, because
  `pow_limit_bits` is folded in. The tree pins no PoW id. A pinned BFT id with
  empty levers is recorded in `genesis_tests.rs` (see below).
- **Leads are long.** A governance upgrade takes at least 30 days from
  execution to activation. A council sunset takes about 41.6 days (H3). A chain cannot be tested
  across those heights, so the on-chain halt is checked at the state level and
  the chain-level halt on genesis-seeded entries.
- **Mempool admission** and the stateless verifier use the effective schedule
  when the caller supplies it. The one-shot light-client path takes it from its
  caller (above).
- **Account migration for a sunset suite is not built.** It is a later
  activation (`BACKLOG.md`).

## Rejected alternatives

- **Genesis-only schedule** (the first draft). Rejected: the genesis id changes
  for any later entry, so the chain cannot follow it.
- **A protocol-wide config knob** for the lead. Rejected: a per-node setting would
  let two honest nodes disagree about when an entry takes effect. The leads are
  compiled into `limits.rs` like the other governance bounds (invariant 12).
- **One version per feature** (the rules epoch and the feature share a number).
  Rejected: it forces every dark feature to wait for the one before it.

## Amendment 2026-11-24: every governable key binds something (G4)

Eric 2026-11-24. Four parameter keys could be voted on and were read by nothing:
`ShieldedMaxPerBlock` (tag 5), `VmMaxMemoryPages` (6), `VmMaxModuleBytes` (7) and
`VmDefaultGasLimit` (8). A vote on one of them would have passed, executed, and changed no
rule.

- **Wired:** `ShieldedMaxPerBlock`. A block's joinsplit cap is the smaller of the key and
  the compiled `MAX_SHIELDED_PER_BLOCK` (16, also the key's ceiling), so a vote can lower the
  cap and never raise it past what a release was measured for. The default is 16, so no
  behaviour changes until a vote.
- **Not offered to a vote:** the three VM keys. `ParameterKey::is_governable` is false for
  them and `ParameterKey::check` refuses them as `UnknownParameter`, at proposal and again
  at execution. Their tags stay reserved (never reused) and their table values stay, so no
  state root moves. Their wiring belongs to the VM lane (ADR-142), whose `VmMaxTxGas` and
  `VmMaxBlockGas` do what `VmDefaultGasLimit` was meant to; re-offering one is a release
  that reads it.

The guarantee: **a decision governance can take is a decision the chain carries out.**
STK-20. Tests: `a_key_the_node_does_not_read_is_refused_and_the_rest_are_offered`
(`crates/governance/src/params.rs`); the Kani harnesses
`a_parameter_is_accepted_exactly_within_its_range` and `every_default_is_reachable_by_proposal`
(`crates/governance/src/proofs.rs`) now state the refusal. Not covered by a test: the
shielded cap below 16, since a joinsplit needs a STARK proof per transaction; the read is
the same `parameter_u64` path the DEX and oracle caps use.

## Amendment 2026-12-01: the format-freeze height (CON-22)

Owner decision 2026-11-30 #1 launches the value-bearing chain in a *launch phase*.
History is permanent from block zero. Until a published height, a format can still be
fixed by a coordinated restart, and the genesis says so in the open. The height is one
more genesis lever, so it sits beside the upgrade schedule and the suite sunsets:

- `GenesisConfig.format_freeze_height: u64`. Zero, the default, is no launch phase:
  every rule written "from freeze" binds from genesis. That is what every chain ran
  before the field existed, so no existing genesis changes behaviour.
- Non-zero, it is folded into the genesis id after every other commitment
  (`"maya2c genesis format freeze height v1"`, `F` little-endian). Zero is not hashed,
  so every earlier id, the pinned `PINNED_BFT_EMPTY_LEVERS_ID` included, stays as it
  was. The unconditional id the genesis document lane plans can absorb it later.
- A value-bearing genesis (chain id containing `mainnet`) must name a non-zero height.
  The node refuses one without it, and so do `genesis-ceremony`
  (`--format-freeze-height`) and `xtask genesis-check`.
- It is carried to `ChainConfig::format_freeze_height`, set by
  `GenesisConfig::chain_config`, so a later in-run rule reads the committed value. One
  place, for the same reason the shielded activation is there. (No in-run rule reads it
  yet; see the amendment of 2026-12-06.)
- `genesis/launch_phase.rs` holds the height-parameterised checks. The first consumer is
  STK-25 (ADR-070 amendment 2026-12-01). Later "from freeze" rules (decisions 8, 9, 17
  and 29) read the same value.

Not decided here: an upper bound on the height. (Superseded by the amendment of
2026-12-06 below, which bounds it.)

Tests: `crates/node/tests/genesis_tests.rs`
(`the_format_freeze_height_is_bound_into_the_genesis_id_only_when_named`,
`the_chain_config_carries_the_format_freeze_height`,
`a_value_bearing_genesis_without_a_format_freeze_height_is_refused`).

## Amendment 2026-12-06: a ceiling on the format-freeze height, and what reads it

Review of #704 found two gaps in the amendment above.

**No ceiling.** A value-bearing genesis could name `F = u64::MAX`, pass every launch
gate, and keep STK-25's one-operator exception for ever. Now a value-bearing genesis
with `F > MAX_FORMAT_FREEZE_HEIGHT` is refused by the node (`GenesisConfig::validate`
through `launch_phase::check_format_freeze_height`), by `genesis-ceremony`
(`--format-freeze-height`, the same function) and by `xtask genesis-check` (a literal
copy, pinned against the node's value by a compile-time assertion in
`launch_phase.rs`). The ceiling is `MAX_SCHEDULE_HORIZON_BLOCKS` = 31,536,000, about one
year at one block per second: the furthest any genesis-committed lever may already be
scheduled ahead (H1 above). A launch phase is the window in which a format can still be
repaired by a coordinated restart, and none should outlast the reach of the levers that
would replace it. It is a ceiling, not the launch value: the genesis names the real
height. Whether the owner wants a lower ceiling is open; lowering it is a one-constant
change before genesis. Other chain ids are not bounded.

**Nothing reads `F` in-run.** The amendment above said rules read it from
`ChainConfig`. True only of genesis validation: the operator floor is judged at height 0
and no rule consults `F` while the chain runs. CON-22, STK-25 and the code docs now say
so, and that a client must not refuse a block for crossing `F`, so a second client built
from the spec cannot split from this node there. The in-run behaviour at `F` is NOT
BUILT and is the open half of owner decision 3 (ADR-070 amendment 2026-12-06).

Tests: `crates/node/src/genesis/launch_phase.rs`
(`a_value_bearing_freeze_height_is_named_and_at_most_the_schedule_horizon`),
`crates/node/tests/genesis_tests.rs`
(`a_value_bearing_format_freeze_height_above_the_schedule_horizon_is_refused`),
`genesis-ceremony` (`a_one_operator_launch_names_its_operator_and_its_freeze_height`,
extended) and `xtask` (`a_format_freeze_height_above_the_schedule_horizon_fails`).
