# ADR-190: Safety windows sized for one-second blocks

- **Status:** accepted, 2026-12-06. Lands before genesis with the re-freeze.
  Implemented in part: the breaker window is in force; the mainnet staking
  windows are constants with no caller until the genesis staking-rules change
  wires them and adds a fail-closed check (launch blocker,
  `docs/block-time.md` §5).
- **Decision owner:** Eric, 2026-12-06 (pre-genesis safety fixes authorised).
- **Related:** ADR-028 (staking), ADR-082 (upgrade levers), invariant 28 (the guard), `docs/block-time.md` §5. Stacks on the governance-window rescale (`MIN_VOTING_BLOCKS` and the rest).

## Context

Blocks arrive about once a second (`docs/block-time.md`), but several windows
were sized in blocks for the old 15-second proof-of-work target, or were never
sized for mainnet at all:

- `BREAKER_BLOCKS = 100` in `crates/node/src/state/invariant_guard/limits.rs`
  was documented as "roughly twenty-five minutes". At one block per second it
  is 100 seconds: a module halted by an anomaly was open again before anyone
  could read the alert, let alone gather a council quorum for a pause.
- The staking unbonding and jail windows come from `Params::DEVNET`, whose own
  comment says "not mainnet values". At the default 3,600-block epoch the
  unbonding window is 7 hours and the jail 2 hours. Evidence of an
  equivocation is admissible only for `unbonding_epochs + 1` epochs
  (`crates/node/src/consensus/bft/evidence.rs`, `staking_exec.rs` drops older
  committee records), so a coalition could equivocate, unbond, and leave with
  its bond before a human had noticed, collected both signed vertices and got
  an evidence transaction included.

## Decision

Every window is stated in wall time first and converted at one block per
second, with the arithmetic in the comment and a test that pins the result.

| Window | Value | Arithmetic | Scope |
|---|---|---|---|
| `BREAKER_BLOCKS` | 3,600 blocks | 60 × 60 s ÷ 1 s | compiled, every network |
| `MAINNET_UNBONDING_BLOCKS` | 1,814,400 blocks | 21 × 86,400 | mainnet staking rules |
| `MAINNET_JAIL_BLOCKS` | 86,400 blocks | 1 × 86,400 | mainnet staking rules |

**Why one hour for the breaker.** It has to outlast the human loop that
follows an alert: an operator reads it, and a council quorum signs a
`CouncilKind::Pause` if the anomaly is real. Twenty-five minutes (the old
intent) is tight for several people on different devices; an hour is not. The
cost of a false positive is one module read-only for an hour. Transfers are
never gated (invariant 28).

**What the longer window costs.** The griefing cost per trip is unchanged while
the effect is 36 times longer. Two anomalies trip the breaker: a `Dex` pool
whose value per share falls (`POOL_VALUE_TOLERANCE_BPS = 0`), and a shielded
pool that loses more than `SHIELDED_DRAIN_BPS` of its balance in one block.
The shielded drain floor (`SHIELDED_DRAIN_FLOOR = 1_000_000` base units) does
not bound who can trip the second: it was sized before the coin's scale was
fixed, and at `COIN_DECIMALS = 24` it is 10^-18 of a coin. Anyone holding more
than the pool's balance can shield in one block and unshield in the next, and
so keep the shielded module halted for two fee-paying transactions every 3,600
blocks, where before it took two every 100. Two things limit this today: a
genesis that names no `shielded_activation_height` keeps the pool off
(`SHIELDED_NEVER = u64::MAX`), and a `Dex` trip needs a real fall in a pool's
value per share. **The floor must be rescaled to the 24-decimal coin before
any genesis activates the shielded pool.**

**Why 21 days of unbonding.** The window is the evidence window. It must cover
detection, collection and inclusion across a weekend and a holiday, with
margin for a validator operator who is themselves the victim of a key theft.
Cosmos chains settled on 21 days for the same reason; 14 days was the low end
considered. Longer locks up honest exits for longer, which is the price.

**Why one day of jail.** Two hours is shorter than an operator's incident
response, so a validator that was down for a real reason re-entered the
committee, and missed its slots again, before it was fixed.

**Epochs, not blocks, in the record.** Staking counts both windows in epochs,
and the epoch length is a genesis choice (`bft.staking.epoch_blocks`).
`Params::with_mainnet_windows(epoch_blocks)` converts with a ceiling, so the
window is never shorter than its duration: 504 and 24 epochs at the default
3,600-block epoch. `Params::DEVNET` keeps 7 and 2 epochs, because test
networks with 20- or 60-block epochs must still see an unbond finish.

## Consequences

- The breaker change is live on every network from the next build. A module
  that trips stays halted for 3,600 blocks instead of 100. Spec rule WIN-4
  (`spec/03-state.md`) states it, and `exploit_replays.rs` now derives its
  heights from the constant.
- The staking windows reach a chain only through its genesis. On this branch
  the genesis has no field for them: `StakingGenesis::params()` still fills
  unbonding and jail from `Params::DEVNET`. The genesis staking-rules work
  (`bft.staking.rules`, hashed into the genesis id) must take
  `Params::DEVNET.with_mainnet_windows(epoch_blocks)` for a value-bearing
  chain, and `xtask genesis-check`'s launch rules (`unbonding_epochs: 504`,
  `jail_epochs: 24` at 3,600-block epochs) must match. Matching is not
  enough: genesis-check, and node start on a value-bearing chain id, must
  refuse windows shorter than `MAINNET_UNBONDING_BLOCKS` and
  `MAINNET_JAIL_BLOCKS`, so a genesis that forgets them fails closed. Until
  then a mainnet genesis would still launch with 7-hour unbonding, and the
  staking half of this decision is a launch blocker, not a fix.
- `xtask genesis-check`'s launch-window rule restates `UNBONDING_EPOCHS = 7`
  and a 15-second block. Once mainnet genesis names 504 epochs it should read
  the value from the genesis rather than the restated devnet constant.
- The node's rejoin guard measures its time trigger as
  `unbonding_epochs × epoch_blocks × block interval`, with the 15-second target
  as the interval for a node that has only the genesis. At 504 epochs that
  allowance is far longer than 21 days. It errs towards accepting a stale tip
  without a trusted block; the block-height trigger is unchanged.
- A validator keeps `unbonding_epochs + 1` committee records; 505 at mainnet
  values, each at most `max_validators` × 32 bytes.

## Amendment 2026-12-15: the breaker split, and a pause stops its module's clock

Two flaws in how a pause interacts with the rest of the chain, both cheapest
to fix before genesis because the module tags and the breaker record are
state-root bytes.

**Mining shared the governance breaker.** `ClaimWork`, `MiningShare`,
`LockStake` and `UnlockStake` mapped to `Module::Governance`, so a pause of the
vote also stopped miners' pay and trapped locked coin. Two new modules take
them: `Mining` (tag 13: shares and work claims) and `Locks` (tag 14: lock and
unlock). `Governance` (tag 4) keeps `Propose`, `CastVote` and
`CancelProposal`. Block production and the epoch's committee reward were never
gated and still are not. Spec rule WIN-5.

**A pause stopped defenders but not clocks.** `settle_governance` had no pause
check, so a proposal could close, queue and execute on votes cast before a
pause while the votes and cancels that might have stopped it were refused.
A channel dispute window kept running while the victim's penalty claim was
refused. Now a pause extends the deadlines in its own module by its length
(spec rule WIN-6):

- **Governance.** At the end of each block the module is halted, every
  unsettled proposal's `voting_closes`, `executable_from` and `expires_after`
  move one block later, and nothing closes, executes or expires. Stored
  heights stay chain heights; the voting pass already visits every proposal
  each block, so the shift costs one write per open proposal per halted block.
- **Channels.** A dispute deadline is kept on the channels clock
  (`StateDB::module_clock`): the height less every block, the current one
  included, on which the module is halted. It equals the height until the
  module is first halted, so existing records and vectors are unchanged.

So the clock survives an overwrite, the breaker record gains `paused_before`
(the halted blocks of every earlier window), 18 to 26 bytes. Every write goes
through `StateDB::write_breaker`, which folds the replaced window in: a re-trip
while halted and an early council resume both keep the blocks already halted.

Considered and left alone, each because the module's defender is never gated:
HTLC claims and refunds and vault cancels (no module), staking and evidence
(no module). A `Mining` pause stops share credit for its length, which is what
pausing mining means; epochs keep the chain's height. Sealed reveal heights,
vault delays and DEX order expiries are unchanged; whether a `Sealed` pause
needs the same rule is open.

Known limit: a voter's lock must reach `executable_from` when the vote is cast.
A later pause moves `executable_from`, and the lock is not moved with it, so
such a voter can unlock before the extended execution height. The vote stays
counted. The register's stronger alternative (a proposal whose window
overlapped a pause re-runs) is not adopted here.

Tests: `invariant_guard::tests::mining_and_stake_locks_are_off_the_governance_breaker`,
`breaker::tests::the_module_clock_stops_for_every_halted_block_across_overwrites`,
`governance_tests::a_governance_pause_extends_the_vote_the_timelock_and_the_grace_by_its_length`,
`governance_tests::a_governance_pause_halts_neither_mining_nor_stake_locks`,
`settlement_tests::a_channels_pause_extends_the_dispute_window_by_its_length`,
`council_pause_tests::a_governance_pause_leaves_stake_locks_open`.
