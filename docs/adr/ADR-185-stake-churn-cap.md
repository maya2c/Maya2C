# ADR-185: a compiled churn cap and an activation delay for committee stake

- Status: Accepted (2026-12-06, Claude under Eric's authorisation of the pre-genesis
  security fixes). Needs the two human reviews consensus changes ask for.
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
- **Bootstrap.** While the committee's voting stake is zero the cap does not bind (there
  is nothing to take over, and a cap of zero would keep a chain without genesis bonds
  empty for ever). Genesis bonds are the committee at once.

## Alternatives

- **A genesis bootstrap committee with a written exit height.** Simpler to state, but it
  replaces one cliff (anyone, now) with another (anyone, at the exit height), and it puts a
  date in the genesis that someone must defend later. Kept as the fallback if this change
  cannot be reviewed in time.
- **A cap per validator or per operator.** Bypassed by registering more of them.
- **A cap as a governance parameter.** Raisable by whoever holds the committee: the cap is
  for the case where that is the attacker.
