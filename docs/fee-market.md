# Fee market

A demand-responsive base fee, a stated split of where each fee goes, and a
supply bound that a future emission bug would hit rather than slip past. It is
built, tested, and **switched on nowhere**: every network runs
`FeeConfig::DISABLED`, whose activation height is `u64::MAX`, and nothing in
`crates/node/src/` calls the crate. `crates/node/tests/fee_market_tests.rs` checks both.

## What the brief assumed, and what is true

| Brief | This chain | What was built |
|---|---|---|
| base fee follows "block target gas saturation" | there is no block gas; fuel meters contract calls only, as a halting bound | the base fee follows serialized **bytes**, the resource a hybrid signature actually consumes |
| 100% of the tip to "the PoUW miner/validator" | no coinbase, no validators; PoUW is a dark research branch | a one-per-block `FeeClaim` naming a beneficiary — the shape `WorkClaim` already has — so the header does not change |
| burned "from total supply" | a burn credits the unspendable fee sink: `total` is conserved and `circulating` falls | `Supply::after_burn` moves `circulating` only, and the tests assert exactly that |
| a hard maximum supply | nothing mints, so a cap is vacuous today | `MAX_SUPPLY` exists anyway, so the bound is in place before emission ever is |

## The rules

**Base fee.** EIP-1559's control law over block bytes: at target it holds; at
twice the target it rises by exactly one eighth; empty, it falls by one eighth.
A rise is at least one unit, or a fee small enough to round every increase to
zero would stay put under full blocks forever. It never falls below its floor.

**Charge.** A transaction pays `base_fee × its serialized size + tip`, where the
tip is the smaller of what the sender offered and what `max_fee` leaves over. A
`max_fee` that does not cover the base fee makes the block invalid — unlike a
losing trade (invariant 7), this is knowable from the parent when the block is
built, so including it is the producer's error, not a surprise.

**Split.** On the live chain the whole base fee burns. The node sets `treasury_bps: 0`
(`crates/node/src/genesis.rs`) and calls no treasury split, so the 20% treasury share
in `crates/fee-market/src/execute.rs` is not wired. Owner decision 2026-11-02: that 20%
stays burned until a treasury exists (spec FEE-1, spec 4 v0.2.0, #692). On the node the tip stays in
the fee collector and becomes the staking reward pool at the epoch boundary
(`take_fee_pool`). In the library's own `apply_block_fees`, which the node does not call,
the tip goes to the block's claimant and a block with no claim burns it. Where the split is wired, the treasury share rounds **down** and
the remainder burns, so no unit is ever created or lost.

**Supply.** `MAX_SUPPLY` is `Amount::MAX`, 2²⁵⁶ − 1 base units, the width of a balance
(`crates/fee-market/src/supply.rs`). One coin is 10²⁴ base units (`maya_amount::ONE_COIN`).
The schedule for the four halving eras totals 19,687,500 coins, at most that is paid (ADR-068); the tail then pays forever. There is no
protocol cap. `MAX_SUPPLY` is the width of a balance, so changing it is a hard fork once a
value-bearing chain checks it.

**No neural gain.** A second rule that scaled the step by a gain from an
integer network sat here at activation `u64::MAX` until 2026-11-14. It moved
to `crates/neural-fee`, which the node does not link (ADR-029 amendment), so
the linear step is the only base-fee rule in the binary — see
[neural-gas.md](neural-gas.md).

## The bounds no configuration may escape

`crates/fee-market/src/limits.rs`, compiled in and reachable by no transaction, the way
`crates/governance/src/limits.rs` works: a change rate no faster than 1/8 and no slower
than 1/1024 per block, a non-zero fee floor, a block-size target between 64 KiB
(below which one signed transfer is over target on its own) and 16 MiB, and a
treasury share of at most half. `FeeConfig::validate` checks every one, and
`apply_block_fees` refuses an out-of-bounds configuration.

## What activation requires

- Wire `apply_block_fees` into the state transition, with the fee claim beside
  `claim_work` — a consensus change with its own review.
- Move the governable parameters into `governance::ParameterKey`. They are not
  there now because that table is enumerated at genesis and adding keys changes
  every existing chain's genesis state root. From then on they are read from
  state, never from these constants (invariant 17).
- Decide `MAX_SUPPLY` against a real genesis allocation.
- Wallets set `max_fee` and `max_tip` instead of the flat fee-sink output they
  use today.

## Verifying

```powershell
cargo test -p maya-fee-market              # the rules
cargo test --test fee_market_tests         # real transaction sizes, inertness
cargo kani -p maya-fee-market              # no unit created or lost; floor and step
```
