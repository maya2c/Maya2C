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
- **Two families always outlive the schedule** (amendment 2026-11-24, G13).
  Whatever the genesis and every later writer schedule, at least one permitted
  lattice suite (`0x1_`) and one permitted hash-based suite (`0x2_`) carry no
  sunset at all. An entry that would retire the last of either is refused in
  `SuitePolicy::with_deprecation`, the one function genesis, governance and
  the council all pass through. It is counted against the schedule as it will
  stand after every window closes, not at the write height. A hybrid (`0x3_`)
  counts toward neither: it needs both halves to verify, so it is no refuge
  from a break of either. The guarantee: a public break of one hardness
  assumption always leaves a live signature family to migrate to, without a
  hard fork.
  *Revised the same day (review of #691):* the floor must not stand in the way
  of the event it exists for. Once a family is publicly broken, governance
  moves the default to the other family and an **emergency** sunset retires
  the broken one entirely, ML-DSA-87 included; ordinary sunsets alone still
  never retire a whole family, and nothing ever retires both. The test is on
  the set of entries (a family may go only if one of its entries is an
  emergency), not on their order, because admission sees entries in vote order
  and a replaying node in key order. `crypto::suites::verification_policy`
  no longer pins ML-DSA-87 as its placeholder default when the schedule
  retires it; the genesis default stays unsunsettable at genesis
  (`GenesisConfig::suite_sunsets`) and the governance default in `admit`.
  The guarantee: a break of either family is answered at emergency speed with
  no new binary, and a captured governance still cannot retire both.
- **The default is an allow-list** (amendment 2026-11-24, G23). The governance
  crate range-checks `DefaultSignatureSuite` to `0x10..=0x30` (it has no
  dependencies, invariant 12); the node accepts only a registered, permitted
  suite of at least `MIN_DEFAULT_PQ_SECURITY_BITS` (192, NIST category 3), via
  `SuitePolicy::may_be_default`. On mainnet that is ML-DSA-65, ML-DSA-87 and
  SLH-DSA-SHAKE-256f. A category-1 suite (SLH-DSA-SHA2-128s, the hybrid) still
  signs; it can never be what every new account is created under. A suite
  registered later joins the list by its registry row alone.
- **The hybrid is the default and holds the hash-based floor** (amendment
  2026-12-06, owner decision 2 of 2026-11-30; spec CRY-8 and CRY-9, renumbered
  from #691's CRY-5 and CRY-6 because CRY-5 belongs to the VRF encodings).
  - *Default.* The compiled default is `0x30` (ML-DSA-65 and
    SLH-DSA-SHA2-128s, both must verify) in `crates/governance/src/params.rs`
    and in `SuitePolicy::genesis`. It was `0x11`, ML-DSA-87. Every new account
    therefore starts under two signature families, and a break of one alone
    forges nothing. The allow-list becomes `{0x10, 0x11, 0x21, 0x30}`: a
    one-family suite still needs 192 claimed bits, and a hybrid is admitted at
    its recorded 128 because a forger must break both halves. ADR-180 already
    limits a *vote* to a two-family suite, so with this change the default can
    be voted only to `0x30`, the value it already holds.
  - *Floor.* The lattice floor still needs a pure ML-DSA suite (`0x10` or
    `0x11`): compact signatures (3,309 or 4,627 bytes against the hybrid's
    11,165) and the only suite a hardware wallet signs today. The hash-based
    floor is any suite containing SLH-DSA, the hybrid included: after a
    lattice break a live hybrid still demands a valid SLH-DSA signature, so it
    is somewhere to move to. The emergency exception keeps its meaning: it
    opens a family only for an emergency sunset of one of that family's own
    pure suites, so an emergency exit from the hybrid is not taken as evidence
    that SLH-DSA fell.
  - *Hardware wallets.* The Ledger app signs `0x10` and cannot sign `0x30` as
    built. Lattice-only stays an opt-in for it; the floor keeps `0x10` live, so
    those accounts stay valid. This is a wallet default, not a consensus rule:
    consensus never reads the default when it verifies.
  - *Consequence.* The genesis id does not move: the parameter table is
    written to state only when a vote changes it, and the genesis schedule is
    empty. Which suite a genesis may deprecate does change: `0x30` is now the
    one it may not, and `0x11` is an ordinary suite. With `0x30` the default,
    no vote can move the default (ADR-180) and no schedule may sunset it, so
    `0x30` cannot be retired on chain without a release that registers another
    two-family suite. It needs no such exit for a break of one family, since
    either half alone still holds.
- **The default is a family floor, pinned** (amendment 2026-12-07, ADR-180's
  open item; spec CRY-9 and CON-27). Supersedes the G23 allow-list above and
  the 2026-12-06 allow-list `{0x10, 0x11, 0x21, 0x30}`.
  - *Pin.* `DefaultSignatureSuite` is bounded to `min = max = 0x30`, its
    compiled default, and `ParameterKey::is_pinned` makes the governance crate
    refuse every proposal naming tag 10, `0x30` included. An executed no-op is
    refused too, because it would write `0x30` into the parameter table, and a
    stored copy would outlive the release that later moves the floor.
  - *Family floor.* The node reads the default only if it is a permitted suite
    with at least two signature families (`crypto::suites::suite_for_default`,
    `MIN_GOVERNED_DEFAULT_FAMILIES`). A one-family suite is refused whatever its
    strength: the 192-bit rule (`MIN_DEFAULT_PQ_SECURITY_BITS`,
    `SuitePolicy::may_be_default`) is removed, since it admitted single-family
    defaults (`0x10`, `0x11`, `0x21`) that a captured vote could have used as a
    downgrade. `SuitePolicy::with_default` is back to "any permitted suite": it
    describes what a network permits, and the chain's own rule is the node's.
  - *Never sunset.* `verification_policy` again judges under the genesis
    policy with the compiled default, so `SuiteSunsets::new` refuses any entry
    for `0x30`, ordinary or emergency, at genesis and on every later path; the
    governance default (always `0x30`) is refused in `admit` as before. The
    2026-11-24 placeholder that let a schedule retire the compiled default is
    gone, and so is the separate check in `GenesisConfig::suite_sunsets` that
    duplicated it.
  - *A break.* The 2026-11-24 revision expected governance to move the default
    to the surviving family after a break. With the default on the hybrid that
    move is not needed: a break of ML-DSA leaves SLH-DSA demanded by every
    `0x30` signature, and the reverse. An emergency still retires the broken
    family's pure suites (`0x10`/`0x11` or `0x20`/`0x21`). Only a break of both
    families at once needs the default moved, and that is a release.
  - *Moving the floor.* A later two-family suite (a new suite byte; `0x31` stays
    reserved) becomes the default by a release that changes the pin with an
    activation height, never by a vote or the council.
  - *Not done.* Tag 10 is not made a validity-rule key: with every change
    refused there is nothing for the `VALIDITY_RULE_LEAD_BLOCKS` lead to delay,
    and a validity key costs a per-block point read in `activate_parameters`.
    The genesis id does not move: the parameter table is still unwritten at
    genesis, and the compiled default was already `0x30`.
- **zkML** never switches on until `zkml::verdict` is a real verifier (M3).
  Since the 2026-11-12 amendment it is not refused: the bit is outside
  `FeatureSet::IMPLEMENTED`, so an entry carrying it is unsupported and halts
  this binary at its height. A genesis that names it is still refused at boot.
- **Feature bits** a binary does not define make the entry unsupported, not
  invalid (amendment, 2026-11-12).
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

### Amendment (2026-11-12): unknown feature bits halt, they do not refuse

The first version refused any entry with a bit outside `FeatureSet::KNOWN`, at
admission and when decoding a stored record. Every later upgrade adds bits, so
the genesis binary would refuse the governance block that schedules them: old
nodes reject that block at proposal or let the proposal expire at execution
while new nodes write the entry. That is a stall or a fork at the vote, months
before the activation.

Now validity does not depend on the binary, and support does. An entry is
**supported** by a binary only if its version is at most
`SUPPORTED_PROTOCOL_VERSION` *and* every bit is in `FeatureSet::IMPLEMENTED`
(`ProtocolUpgrade::is_supported_by`). `IMPLEMENTED` is `KNOWN` less zkML, which
has no verifier (M3). An entry with any other bit is admitted under every other
rule (lead, horizon, ordering, sunsets), written, and decoded.
`first_unsupported` returns it, so `check_halt` refuses its activation height
with `UpgradeRequired` (the message names the bits) and the node stops there, as
for an unsupported version. Before that height nothing changes for the old
node, and the entry switches none of its features on in that binary.
`FeatureSet::is_known` stays the rule for which features a binary defines;
`IMPLEMENTED` for which it executes.

zkML moved from a refusal in `UpgradeSchedule::new` to "not implemented" for the
same reason. A refusal there made validity depend on the binary: a later binary
with a verifier would admit a zkML entry that this one refuses, a fork at the
vote. Now every binary admits it, and each one without a verifier halts at its
height, so unverified proofs still never run. A genesis is written for one
binary, so `GenesisConfig::upgrade_schedule` still refuses a bit outside
`IMPLEMENTED` at boot.

Governance gains no power: it could already schedule a version this binary does
not implement, which halts it at the same height. A sunset-only entry still
cannot switch any feature on, known or unknown, so the council's lever is
unchanged. Parameter tags (`ParameterKey::from_tag`) and suite bytes in a sunset
stay strict: a later binary may accept a new tag or suite only once its own
version has activated, by which height an older binary has already halted at
that version's entry. Accepting either earlier would stop older nodes at the
block carrying the proposal; that rule binds every future binary.

### What an old validator does at the halt (DAG-BFT)

The launch binary is the one that will be old at the first upgrade, so this
behaviour is fixed for good. Once its chain's next height is the halt height H,
the BFT driver (`consensus/bft/driver.rs`, `halt_reached`) stops feeding its
engine. It proposes no vertex, casts no vote and signs no attestation for any
height at or above H. It logs one line, `upgrade required before height H:
<reason>; stopped proposing, voting and attesting`, where `<reason>` is one of
(`crates/node/src/error.rs`, `upgrade_reason`):

- `protocol version V activates there and this binary supports up to version S`
  (the version alone is newer than this binary);
- `protocol version V activates there with feature bits 0xB this binary does
  not implement` (a supported version carrying a bit outside
  `FeatureSet::IMPLEMENTED`: an undefined bit, or zkML);
- `protocol version V activates there with feature bits 0xB; this binary
  supports up to version S and does not implement those bits` (both).

Alert on the prefix `upgrade required before height`, which every form shares.
After that, each tick and frame returns at once with nothing to send.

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
