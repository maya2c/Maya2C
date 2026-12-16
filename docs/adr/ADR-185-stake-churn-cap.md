# ADR-185: a compiled churn cap and an activation delay for committee stake

- Status: Accepted **as a partial mitigation** (2026-12-06, Claude under Eric's
  authorisation of the pre-genesis security fixes). It slows the cheap-stake takeover and
  does not close it; see "What this does not close". The rate it fixes at genesis is an
  owner security decision, still open (DECISIONS.md, 2026-12-06). Needs the two human
  reviews consensus changes ask for. **Amended 2026-12-16** to the review's design (see the
  last section): a bootstrap committee with a genesis opening time, a rate in certified time,
  a minimum stake age and a per-seat cap. The 72-hour notice and certified-time windows are
  the recommended defaults of the open staking-window decision, pending owner confirmation.
- Scope: consensus (staking operations, the epoch boundary, the staking record, the
  genesis staking rules), pre-genesis. Stacks on the re-freeze staking branch (PR #704)
  and takes effect at the re-genesis.

## Context

Registration is permissionless (`Staking::register`, `crates/staking/src/ops.rs`), and
until this change new stake counted from the next epoch boundary (`end_epoch`,
`crates/staking/src/epoch.rs`). The launch committee is seven bonds of 1,000. Nothing
limited how fast stake entered the committee, so a party that bonded a little over twice
the committee's stake in one epoch held two thirds of its weight one boundary later. With
two thirds it can finalise what it likes and refuse every upgrade, including the one that
would add a limit. The 20% operator cap (ADR-040 amendment, STK-16) does not help: it
bounds each operator address, and a buyer can use as many addresses as it likes.

The same problem runs the other way. If honest stake can leave in one epoch, a party that
already holds a large minority gains the majority without buying anything.

## Decision

1. **Activation delay.** Stake bonded in epoch `e` (a registration, a top-up or a
   delegation) waits in the queue `entering` with ready epoch
   `e + activation_delay_epochs`. Until it enters it is bonded, held and slashable, but it
   does not rank and does not vote. `activation_delay_epochs` is a staking rule, written in
   `bft.staking.rules` and hashed into the genesis id with the other six (STK-18). A
   value-bearing genesis must set it to at least `unbonding_epochs`, so stake bought for an
   attack is locked at least as long as stake leaving after one. The launch value is 7, one
   unbonding period. Devnets run 0.
2. **Entry cap.** At each boundary, after the epoch number advances and before the next
   committee is chosen, ready stake enters oldest first until `committee_stake ÷ 8` (the
   ending committee's voting stake, rounded down, at least one unit) is spent. The entry
   at the limit enters in part and keeps its place. Stake of a validator that cannot sit
   now (jailed, tombstoned) is passed over and keeps its place.
3. **Leave cap, separately.** A withdrawal (`Unbond`, `Undelegate`) of stake that has
   entered costs what it removes from the committee: nothing for a validator outside the
   committee, the validator's whole voting stake when it takes the self bond below the
   minimum, otherwise the amount. It starts at once when no earlier withdrawal waits and
   this epoch's withdrawals stay within `committee_stake ÷ 8`. Otherwise it waits in the
   queue `leaving` with its funds still bonded, seated and slashable, and the boundary
   admits waiting withdrawals oldest first while the cap has room, before the epoch
   number advances, so the release epoch is `epoch + unbonding_epochs` as for one that
   started in that epoch. Stake that never entered leaves first, at once, at no cost.
4. **The divisor is compiled.** `CHURN_DIVISOR = 8` is a constant, not a parameter: whoever
   already holds the committee could vote a parameter up, but cannot make every operator
   install a new binary.
5. **Integers only.** Every quantity is a 256-bit `Amount` with checked or saturating
   arithmetic. Both queues are ordered `Vec`s, so their order is the same on every node.
   No float, no hash-map order, no clock.
6. **The record.** The staking record gains version 5: version 4's layout with the exits
   section always present, then the churn section (delay, `entering`, `leaving`, `left`).
   It is written only while one of them is non-default, so a record without churn state
   keeps its version-3 or -4 bytes.

## What the cap buys, measured

`crates/staking/tests/stake_churn.rs`, seven honest bonds of 1,000, an attacker
registering 100 validators of 1,000 in one epoch (fourteen times the committee):

- before this change, the attacker held two thirds after **1** boundary;
- with the cap and no delay, after **10** boundaries. The cap is a fraction of a committee
  the attacker is joining, so it compounds: `(9/8)^k ≥ 3` first at `k = 10`;
- with the launch delay of 7 epochs, after **16** (nothing enters before the seventh
  boundary). Epochs are measured in blocks, so in wall time this is as short as the
  epochs are. The cap buys time to see the queue and react; it does not make
  a takeover impossible for a party with enough stake, and no staking rule can.

The flood is never refused, only paced: all of it enters eventually.

## What this does not close (review, 2026-12-06)

The pre-genesis assurance review of the takeover finding came after the first version of
this ADR and rated this design, the minimal fix, as not closing it. The figures above
confirm the review rather than answer it:

- **The window is hours, the remedy is a month.** The launch epoch is 3,600 blocks
  (`DEFAULT_EPOCH_BLOCKS`, `bins/genesis-ceremony/src/committee.rs`), one hour at one block
  per second. Sixteen boundaries is about **16 hours**, and the activation delay of one
  unbonding period is about **7 hours**. The countermeasure this ADR relied on, "see the
  queue and react", is a new binary, and a scheduled upgrade needs
  `MIN_UPGRADE_LEAD_BLOCKS` = 2,592,000 blocks (**30 days**,
  `crates/governance/src/limits.rs`). A party that bonds a little over twice the committee
  still holds two thirds within a day and can then refuse that upgrade. The stake it needs
  is unchanged by the cap.
- **Every delay is a block count.** Nothing bounds the block rate from below in wall time,
  so a committee that produces blocks faster shortens every window here in proportion.
- **Honest counter-stake does not help.** The queue is FIFO, so stake bonded in response to
  a visible flood enters after the whole flood.
- **The cap does not bind at launch.** With seven bonds of 1,000 the binding limit is how
  fast an attacker can acquire coins, not `committee_stake ÷ 8`.
- **The cap compounds.** 1/8 of a committee the attacker is joining grows with the
  attacker's share; 2/3 follows in about ten epochs of entry whatever the starting size.

The review's recommended design, which this change does not implement:

1. **A bootstrap committee with an opening height written in the genesis document.**
   `Register`, and delegation to validators outside the genesis set, are refused before
   that height, and `cargo xtask genesis-check` refuses a value-bearing genesis without it.
2. **After the opening height, entry and exit caps sized in days**, on the order of 0.1% of
   committee weight per epoch rather than 12.5%, so that the window to reach two thirds is
   longer than the upgrade lead.
3. **A minimum stake age** before stake counts, measured in days.
4. **A per-seat weight cap that splitting cannot evade**, unlike the per-operator-address
   cap of ADR-040.

The queue machinery here (ordered queues, a budget, the activation delay, the version-5
record) carries a smaller rate and a longer delay unchanged: closing the gap is a change
of `CHURN_DIVISOR`, the launch delay, and a genesis opening height, not a redesign. That
follow-up is the remaining pre-genesis work on this finding, and it stays open until it
lands. Because the divisor is compiled and the delay is hashed into the genesis id, the
rate that ships at genesis is an owner security decision, not an engineering default.

## Consequences

- **Penalties are not capped.** A jail, a slash or a tombstone takes effect at once,
  because a cap on penalties would protect the offender. A party that can knock honest
  validators offline can therefore still remove their weight faster than the leave cap
  allows; the committee floor (ADR-070) is the bound there.
- **One indivisible exit may exceed the leave cap.** A validator leaves whole or not at
  all, and in a seven-seat committee one seat is 1/7, above 1/8. A strict cap would trap
  every launch validator for ever, so the first withdrawal of an epoch always fits, and an
  oversized one leaves alone in its epoch. The leave rate is therefore at most one
  validator or 1/8 of the stake per epoch, whichever is larger. This is a finding against
  the brief's "at most 1/8 leaving", reported rather than worked around.
- **Stake returning from jail is not capped again.** It entered once. Stake bonded while
  its validator is jailed waits until the validator may sit.
- **The committee floor counts only validators that have entered.** A newly registered
  validator is not a replacement for a whole-bond exit at the floor (CON-07) until its
  stake votes.
- **Waiting stake still earns** when its validator is seated: rewards are paid on stake,
  not weight (as for the operator cap). Waiting withdrawals earn until admitted.
- **A withdrawal can wait.** An operator who unbonds above the cap stays seated and must
  keep its node up until admitted, or be jailed for downtime like any other member.
- **State roots move** for every chain with staking that bonds or withdraws after this
  change: the record carries the queues. Running testnets re-genesis with the re-freeze.
- **Queue items stay within their position and their validator** (amendment 2026-12-06,
  from review). The record decoder refuses an item naming an unknown validator, and the
  node decodes the record on every block, so a reachable state with such an item halts the
  chain. The first version reached one: a slash rounded each entry down separately, so two
  entries of one delegation kept a unit more than the delegation; a full withdrawal left
  that unit queued; and only `activate`'s budgeted walk dropped items of removed
  validators, which a congested or not-yet-ready queue never reaches. Now a slash clamps
  each position's entries (excess newest first) and waiting withdrawals to the position,
  and the boundary drops every item of a removed validator straight after the removal,
  outside the walk. Pinned by `crates/staking/tests/churn_queue_integrity.rs` (the trace,
  and random operation sequences checked against every rule the decoder enforces) and
  `crates/node/tests/stake_churn_record_tests.rs` (the same, through the record bytes).
- **Bootstrap.** While the committee's voting stake is zero the cap does not bind (there
  is nothing to take over, and a cap of zero would keep a chain without genesis bonds
  empty for ever). Genesis bonds are the committee at once.

## Alternatives

- **A genesis bootstrap committee with a written opening height.** The first version of
  this ADR set it aside because it replaces one cliff (anyone, now) with another (anyone,
  at the opening height). That objection holds only if the opening is abrupt; with the
  queues of this ADR at a rate sized in days behind it, the opening is paced too. The
  assurance review recommends it, and it is the follow-up named above, not a rejected
  alternative.
- **A cap per validator or per operator.** Bypassed by registering more of them.
- **A cap as a governance parameter.** Raisable by whoever holds the committee: the cap is
  for the case where that is the attacker.

## Amendment 2026-12-16: a bootstrap committee, a rate in certified time, a minimum stake age, a seat cap

The review's recommended design (items 1 to 4 under "What this does not close") replaces the
1/8-per-epoch cap. The queue machinery above is kept; what it is measured against changes.

1. **Bootstrap committee.** A genesis may name `bft.staking.opening_time`, Unix seconds of
   certified time, folded into the genesis id. While the staking clock is below it, `Register`
   is refused (`StakeError::NotOpen`): the genesis validators are the only committee. Their
   own top-ups, delegations to them and withdrawals still work, under the cap below. Mining is
   unaffected. A value-bearing genesis must name an opening time at least 72 hours after its
   own timestamp; the node refuses it on load and `cargo xtask genesis-check` refuses the file.
   `genesis-ceremony` writes the earliest allowed value unless `--staking-opening-time` says
   otherwise, and states it on the commitment sheet. A genesis without one (a devnet) has no
   bootstrap phase and no cap. Where the opening time or the minimum stake age is non-zero,
   the clock starts at the genesis timestamp: left at zero, stake bonded in block 1 got a
   ready time `min_stake_age_secs` after 1970 and voted at the first boundary (review of
   #745).
2. **The rate is certified time, not epochs.** The budget is
   `committee_stake × min(clock − epoch_start, 86,400) ÷ (833 × 3,600)`, at least one unit:
   1/833 (about 0.12%) of the committee per hour. The clock is the block header's timestamp,
   the median of the sub-DAG's certified vertex times, so it is consensus data; a faster block
   rate or shorter epochs no longer shorten anything. A stall, or a clock pushed forward,
   counts at most one day. Compounding on a committee the entrant is joining, an entrant
   starting from nothing needs about 338 hours (14 days) to hold a third and about 916 hours
   (38 days) to hold two thirds, longer than the 30-day upgrade lead, so the upgrade that
   answers a visible flood can bind first. These are shares of stake among distinct accounts,
   not of vote weight, and they do not hold for weight in a one-operator launch: once five
   operators are bonded the operator cap (`crates/node/src/state/weight_cap.rs`) holds the
   launch operator to 20% of the weight, so entrants under four or more new operator addresses
   can pass a third of the weight long before they hold a third of the stake.
   `CHURN_DIVISOR = 833`, `CHURN_PERIOD_SECS = 3,600`
   and `MAX_CHURN_ELAPSED_SECS = 86,400` are compiled for the reason item 4 of the decision
   gives.
3. **Minimum stake age.** `activation_delay_epochs` becomes `min_stake_age_secs`, a written
   staking rule: new stake counts once the clock reaches its bond time plus the age, rounded
   up to a whole hour (the rounding keeps the queue bounded by positions times the age in
   hours; without it a position could add an entry per block). A value-bearing genesis sets
   at least 72 hours. 72 hours is the notice floor for any change of control: nobody can bond
   in the first hours after an announcement and vote before the rest of the network has seen it.
4. **Per-seat cap.** The 20% water-filling of the operator cap runs a second time with each
   seat as its own group. Where the operator cap holds, every seat is already within it; the
   seat pass binds where the operator cap cannot, five or more seats under fewer than five
   operators, which is the one-operator launch. A seat cannot be split off for free the way a
   payout address can: each is a bonded validator that entered under the cap. Halt runbook:
   with the 20% per-seat cap in force, at least 4 seats must be online for the chain to
   finalise, since three seats hold at most 60%, short of the two thirds finality needs.

Pinned by `crates/staking/tests/stake_churn.rs` (seven honest seats, a flood of fourteen
times their stake at the opening, hourly boundaries), which asserts that a third takes at least
336 hours and at most 345, and two thirds more than 720 and at most 925; the 72-hour age moves both by 71 hours (the first hour's share
enters at hour 72 instead of hour 1). A thousand boundaries with no certified time between them
seat nothing.

The staking record keeps version 5 with the churn section now carrying `min_stake_age_secs`,
`opening_time`, `clock` and `epoch_start` before the queues. The clock moves every block, so
every staking chain writes version 5 after its first block; state roots move, as the
re-genesis already requires.

What it does not do: the clock is only as good as the header timestamp's rule (a median of
certified vertex times, with no lower bound on the gap between blocks); `MIN_CONTROL_NOTICE_SECS`
is a floor a genesis may exceed, not a value it must take; and before the opening the
bootstrap committee's operator holds the whole vote, as the launch discloses (STK-25). The
operator cap and the committee-floor exit rules of ADR-070 and ADR-040 run unchanged before and
after the opening; below five operators the operator cap was already inert, so before the
opening only the seat cap and the floor apply to the bootstrap committee.

Spec: STK-16 (seat pass), STK-18 (`min_stake_age_secs`), STK-21 and STK-22 (budget and record),
STK-26 (clock and opening time).
