# The native DEX

Two venues, one asset layer, and a batch auction in place of a mempool race.

- `crates/dex/` — the engine. Dependency-free, `no_std`, model-checkable.
- `crates/node/src/state/asset.rs` — assets other than the native coin.
- `crates/node/src/state/dex.rs` — how a pool and an order are stored.
- `crates/node/src/state/dex_exec.rs` — what happens when a trading transaction executes.
- `crates/node/src/core/dex_payload.rs` — the wire forms.

---

## Why the engine is its own crate

The same argument that produced `ledger-math`, applied to the other half of the
code where a rounding error mints value. Kani compiles a crate *together with
its whole dependency graph*, so a crate that reaches RocksDB's C++ or the
`ark-*` stack cannot be model-checked at all. `maya-dex` has no dependencies and
never will.

The visible cost is that nothing in it hashes. Pair identifiers, order
identifiers, and share-asset identifiers arrive as opaque 32-byte values, and
deriving them is `custom-l1-node`'s job. That is the price of the boundary and
it is worth paying.

---

## The asset layer

`Account` holds one balance, every existing transfer moves it, and the state
root is computed over those records. The native coin therefore keeps the home it
already has: `NATIVE_ASSET` is all zeros and every access routes back to
`Account::balance`. Everything else lives under `d:bal:<asset><address>`.

A chain that has never registered an asset has exactly the state root it always
had. The trading layer folds into the root only when there is something in it —
the same rule the channel and shielded layers follow.

**Supply is fixed at registration.** There is no mint operation and no authority
field. A mint authority is an account that can dilute every holder, and
introducing one is a governance decision rather than a data-model one.

**Liquidity shares are assets.** A pool's shares are an ordinary asset with a
derived identifier, so they transfer through the ordinary path and can
themselves be pooled. The alternative — a per-pool table of provider balances —
is the same data structure written twice.

---

## Venue one: the constant-product pool

`x · y ≥ k`, with fees retained in the reserves.

There is no fee accumulator and no claim transaction. A swap's LP fee stays
inside the pool, `k` grows, and every outstanding share redeems for slightly
more than it did before. An accumulator would be a second representation of a
number the reserves already carry, kept in step by hand, drifting by a unit
every time a division was inexact.

The consequence worth knowing: a provider's share count never changes, so "how
much have I earned" is `shares · reserves / supply` now, minus what it was at
deposit — and nothing on chain records the second term. That is a wallet's job.

The protocol's cut, when there is one, comes off the *input* before the curve
sees it rather than being skimmed from the reserves afterwards. Skimming
afterwards lowers `k`, and then "did this swap decrease `k`" stops being a usable
invariant, because the honest answer becomes "yes, by exactly the amount we
intended".

`PROTOCOL_FEE_BPS` is **zero**. The plumbing exists end to end; nothing takes a
cut, because there is no governance process that could have decided to.

### Rounding

One rule: when a division is inexact, the remainder goes to the pool. A trader
receiving output gets a floor; a trader supplying input pays a ceiling. The
alternative is not fairer, it is a leak a bot can drain in a loop.

### The locked minimum

`MINIMUM_LIQUIDITY` shares are minted to nobody on the first deposit. Without
it, the first depositor can mint one share, donate directly into the reserves,
and make one share worth more than a later depositor's whole contribution —
which then rounds to zero shares and is absorbed.

The lock does not eliminate the rounding loss; it bounds it. A depositor can
still lose up to one share's worth, and the lock is what caps how expensive a
share can be made. The attack stops paying because the attacker recovers only
their fraction of what the victim lost, having spent the whole donation to
arrange it. `crates/dex/tests/amm_tests.rs` checks exactly that.

---

## Venue two: the order book

Price-time priority, cleared at the **maker's** price — the order that arrived
first, identified by the lower sequence number. That single rule is what makes
queue position worth having.

The ordering *is* the storage key. An order files under
`d:ord:<pair><side><price><sequence>` with price and sequence big-endian.
RocksDB iterates lexicographically, so a prefix scan yields one side of one book
already in priority order: no sort step, and no opportunity for two nodes to
disagree about the queue because neither of them chose it. Bids store the
complement of their price so both sides are best-first ascending.

Only the protocol's rate applies to a book trade, and only to the taker. The LP
rate pays providers for the use of pooled capital, and a book trade uses none —
the counterparty is another trader.

The rate is the governed `DexProtocolFeeBps`, read from the parameter table at
the end of the block, for book fills as for batched swaps (invariant 17). A pool
whose own LP rate plus the governed rate is over the fee ceiling cannot carry
it for a swap: that block refunds the pool's batch, a route through it is a
no-op, and the block itself is valid (invariant 7). The book is unaffected,
because it is priced on the protocol rate alone and still matches. ADR-144.

### Dust

A trade can round to a zero quote: one base unit at a price below one quote unit
per base unit. The matcher does not trade it. It cancels the side the trade would
consume whole, returns it in `MatchOutcome::dust` for the node to refund, and
carries on, so one such order at the front of a side cannot freeze the pair.
Placement refuses an order whose whole value is already zero quote. Decision and
reasoning: [ADR-064](adr/ADR-064-dex-dust-orders.md).

### Escrow

A resting order holds its own assets: a bid escrows quote (rounded **up**, so it
can always cover every fill it can produce), an ask escrows the base it is
selling. The remaining escrow is carried on the record rather than recomputed,
because recomputing means reproducing the placement's rounding exactly and being
right both times. A bid that executes at a maker's better price gets the
difference back when it leaves the book.

---

## MEV: what is done and what is not

### The attack

Executed one at a time in the order a miner chooses, swaps against a curve are
trivially extractable: buy in front of a victim, sell behind them, and the
victim's own price impact pays for the round trip. It needs nothing but the
ability to decide where in a block a transaction goes.

Slippage bounds do not fix this. A bound caps the loss; it does not remove the
incentive, and a bound tight enough to remove it fails constantly on ordinary
volatility.

### What happens instead

**Every swap on a pool in one block settles at one price.** Position within the
block stops being a variable. An attacker who front-runs is in the same batch as
their victim and gets the price they engineered; the sandwich costs them the fee
and returns nothing.

The price is found by netting. Buyers and sellers in the same batch cross
against each other, and only the imbalance reaches the curve; the curve's
execution price on that imbalance becomes everyone's price. A perfectly balanced
batch clears at spot and pays no fee at all — coincidence of wants is free,
because the pool lent no capital.

`crates/dex/tests/batch_tests.rs` runs the same three trades twice: once as a sequence,
where the sandwich is asserted to *actually pay*, and once as a batch, where it
is asserted not to. A test that only checked the batch would prove nothing.

### What is not solved

- **A miner spanning consecutive blocks.** Batching is per block. A miner who
  mines two in a row can trade in the first and unwind in the third. Defeating
  that needs commit–reveal, which costs a block of latency on every trade. Not
  implemented.
- **Censorship.** A miner who drops a transaction rather than reordering it is
  unaffected by any of this.

Routes are not a gap: every leg of every route clears in its pool's one batch,
beside the plain swaps there — see below.

### A full batch stays open to a better bid

A pair's batch holds 256 plain swaps. When it is full, a new swap that paid
more than the cheapest one staged (fee to the collector, then the reverse of
its identifier) takes that one's place, and the evicted swap's input goes
straight back. A swap that paid less is a no-op: nothing taken, nonce spent. No
sender holds more than 16 of a pair's batch, so filling a pair takes sixteen
funded accounts, each paying for every slot it holds, and a plaintext trader
who pays more still gets in. A sealed reveal is weighed by what its `Seal`
transaction paid the collector, recorded with the envelope: it cannot rebid,
but it chose its bid when it was sealed. ADR-154.

---

## Two failure classes

A transaction can be **wrong**: it names a pool that does not exist, its route's
legs do not join up, its symbol has a control character in it. That is an
`Err`, and since a failing transaction fails its whole block, it is also a claim
that no honest miner would have included it.

A transaction can also merely **lose**: its bound was missed because somebody
traded first, its arbitrage was taken by someone faster. That is a **no-op** —
the nonce advances, nothing moves. It must never be an error, because two
traders racing one opportunity is the ordinary case, and if the loser took the
block down with them, every block carrying a competitive trade would be invalid.

This is the single most load-bearing decision in the subsystem. `dex_tests.rs`
tests it directly for both swaps and routes.

Deposits and withdrawals are the exception: they execute in place, so their
bounds *are* errors. There is no later settlement stage at which they could be
dropped, and the alternative is taking the assets anyway.

---

## Routes, and what "flash swap" does and does not mean

`TxKind::SwapRoute` is an atomic multi-hop swap. Every leg settles or none
does: a route that misses its final bound, or crosses a pool that cannot price
it, is refunded whole: routes join the block's clearing one at a time in fee
order, each only if the whole set still settles, so the block clears exactly
the routes that joined and a refunded route cannot have moved a pool another
route settled against. Its failed pass does spend the block's route work
budget, the one way a refunded route can affect others (below). A
route visits each pool at most once; a revisiting route is refused, because a
pool clears once per block and the second visit could never execute.

That is the arbitrage instrument, and it is what `dex_tests.rs` exercises as the
flash-arbitrage case: two pools at different fee rates seeded at different
ratios, closed in one transaction or not at all.

**It is not an uncollateralised flash loan.** The sender supplies `amount_in`
from their own balance. Lending the first leg against a repayment check requires
re-entry into the borrower's code, which means the contract host ABI in
`crates/vm/src/host.rs`. That is a larger change than this one and is not pretended at.

### Nobody can trade in front of a route

Routes are staged like swaps — input into escrow, nothing priced — and settle
in the end-of-block clearing (`maya_dex::clearing`). Every pool clears exactly
once per block, and a pool's one batch holds its plain swaps and one leg of
every route that crosses it, all at one price. There is no "in front of": a
sandwich needs two executions on one pool with the victim between them, and a
pool has one. `crates/node/tests/dex_fairness_tests.rs` replays the attack with
a route and with a plain swap as the back leg, and asserts no riskless profit
and one price for front-runner and victim.

A route's later leg needs its earlier leg's output, so pools clear in a
topological order of the routes' paths, smallest pair identifier first among
the ready ones — a property of the set of intents, never of the block's order,
so the state root does not depend on where a route sat. Two routes that need
opposite orders cannot both be served while each pool clears once. Routes join
heaviest first (the fee paid, then the smaller identifier; a sealed reveal
by its `Seal` fee), and one that would close a cycle with routes already in is a
no-op that keeps its input. A refunded route moves no pool and fixes no
order. Within the work budget (Bounds, `MAX_ROUTE_CLEARING_WORK`), only a
route ahead of it that settles can keep a route out: a cheaper route, or one
that fails, cannot, and a ground identifier wins only a tie between equal
fees. The exception is the budget itself: a failed pass still spends it, so
heavier routes, doomed ones included, can use it up on a cascading pool and
refund every lighter route, even one on unrelated pools
(`clearing_tests.rs`
`doomed_routes_over_a_cascading_pool_spend_at_most_the_route_budget`). Doing
so means outbidding each route shut out. Opposite flows through a hub pair
(`X->N->Y` beside `Y->N->X`) conflict this way, and the losing route is not
deferred: it is refunded and consumed, its nonce spent and its fee kept, so a
wallet must re-sign and resubmit it, or split the trade into two plain swaps.
In one block at most one direction of each hub-routed pair settles (ADR-154
section 1; kept for launch by Eric, 2026-11-30).
A block carries at most 64 routes and one sender at most 4; a
full set evicts its cheapest route for a better-paying one, as for swaps.
ADR-154.

---

## What is deliberately not built

**Routing between the two venues.** A swap reaches the pool; a limit order rests
in the book; the block-end pass crosses the book against itself. Taking book
liquidity up to the pool's marginal price and the remainder from the curve is a
real feature and is *not* implemented, because a half-built router that silently
picks the worse venue is worse than no router.

**Expiry reaping on untouched books.** An expired order is skipped by the matcher
and reaped when its pair is next traded. A book nobody touches keeps its expired
orders' escrow locked. The owner can always cancel; a sweeper is not worth an
unbounded per-block scan.

**A fee market.** There is none on this chain, so the cost of resting an order is
one transaction plus its escrow. Escrow is the real deterrent, but it does not
bound the *count*, which is what every node pays for in storage. Hence
`MAX_ORDERS_PER_BOOK`.

---

## Bounds

| Constant | Value | What it stops | Measured cost at the bound |
|---|---|---|---|
| `MAX_BATCH_INTENTS` | 256 plain swaps per pair; 16 per sender | The clearing loop is quadratic in the worst case | 4.1 µs normally and 30.6 µs when every intent misses its bound at once (one round), recorded earlier; a real cascade, one intent dropped per round: **566 µs** (33,152 work units) under load, see below |
| `MAX_BLOCK_ROUTES` | 64 per block; 4 per sender | Each route can cost one recomputation of every route-carrying pool | 64 doomed routes over a cascading pool: **3.45 ms** under load, stopped by `MAX_ROUTE_CLEARING_WORK` |
| `MAX_CLEARING_INTENTS` | 320 (256 + one leg per route) | One pool's batch, routes included | Full cascade at 320: **818 µs** (51,680 work units) under load |
| `MAX_ROUTE_CLEARING_WORK` | 2^17 work units per block, across every route pass | A pool's quadratic clearing re-run once per route attempt | 3.45 ms when the whole budget goes on the cheap kind of round; NOT MEASURED for a budget spent entirely on fully priced rounds (see below) |
| `MAX_FILLS_PER_BLOCK` | 1024 | One deep book crossed by one order is work every node redoes | ~0.75 µs per fill, so **~0.8 ms** for a full block |
| `MAX_ORDERS_PER_BOOK` | 4096 | Storage and book reconstruction cost | 117 µs to rebuild 1024 orders |
| `MAX_ROUTE_LEGS` | 4 | Pools loaded per transaction, and the search space a miner could grind | 22.6 ns per curve evaluation |
| `MAX_TOTAL_FEE_BPS` | 500 | How badly a pool creator can misconfigure one | — |

Figures from `cargo bench --bench dex_matching`. They are validation costs, not
miner costs: every node redoes a block's matching pass and its batch clearing.

The one worth reading twice is the adversarial batch. The removal loop is
quadratic and the worst case is reachable on purpose. The case recorded as
`clear_full_cascade` (30.6 µs) is not that worst case: every bound there fails
in the first round, so all 256 intents go at once. A real cascade drops one
intent per round, and two benches build one:

- `batch/edge_cascade_*`: a pool at the lowest spot `ensure_priced` accepts
  (1,000 quote against 10^27 base), and sellers only. Every round prices to
  zero and drops one seller: 256 rounds, 33,152 work units, at 256; 51,680 at
  320. Each round stops before the payout loop, so a unit is cheap.
- `batch/alternating_cascade_*`: sellers and buyers alternating in drop order,
  each bound one unit above its payout at its round, so every round runs the
  payout loop over every survivor. At 256 the construction held for part of
  the batch (13,650 units, 197 intents cleared) and cost **6.78 ms**; at 320 it
  did not cascade (641 units). A tighter construction is NOT MEASURED.

A work unit is one intent priced in one round (`maya_dex::batch::round_cost`).
Before routes joined the batch each pool cleared once per block, so this was
paid at most once per pair. Each route attempt re-clears every pool the routes
cross, so `clear_block` now carries a budget, `MAX_ROUTE_CLEARING_WORK` =
2^17 units for all its route passes together (about four full 256-intent
cascades). When it runs out, the attempt that hit it and every lighter route
are refunded; pools no route touches still clear once, outside it.
`block/edge_flood_64_routes` (256 cascading swaps and 64 doomed routes through
that pool) spent the whole budget, 131,072 units, in **3.45 ms**, and no route
joined; without the budget it would re-run the cascade 64 times.
`block/alternating_flood_64_routes` (the alternating batch, same 64 routes)
did not cascade once the route legs joined it: 33,088 units, about two fully
priced rounds per pass, in **37.0 ms** (17.7 ms in the first run, at the same
work). A fully priced unit costs far more than an edge one, which is why the
budget's worst case is the fully priced kind.

These figures are from two runs on an Intel Core Ultra 9 275HX, 31 GB, Windows
11 Pro Insider Preview build 29712, nightly-2026-07-15, at the merge of #584
into #699 plus this change (2026-11-29/30): the `batch/*` figures from `cargo
bench -p custom-l1-node --bench dex_matching -- "batch|block" --warm-up-time 1
--measurement-time 3`, the `block/*` figures from the same command filtered to
`block`, after the budget was set to 2^17. Three other cargo builds were running on the machine: the same
run measured `batch/clear_256` at 134 µs against the 4.1 µs recorded before,
so every absolute figure here is inflated by load, and the ratios between them
are the part to rely on. A budget spent entirely on fully priced rounds would
cost about 2^17 times the per-intent cost of `clear_256`; that product is
arithmetic, not a measurement.

The budget stays at 2^17 for launch (Eric, 2026-11-30). The worst case, a
budget spent entirely on fully priced rounds, is measured on an unloaded
machine before the format-freeze height, and the bound is lowered if it
exceeds the block's time budget. Until then that figure is MISSING.

---

## Reorgs

Every trading record's prior value goes in the undo journal. Without it a reorg
leaves a pool holding the abandoned chain's reserves — which is not a detectable
corruption, because the reserves are still two plausible numbers and the pool
goes on quoting prices from them.

A pool created by a reverted block is deleted rather than restored as an empty
record, for the same reason an account that did not exist is deleted rather than
restored as a zero: a spurious record changes the state root.

---

## Concurrency, honestly

Block execution is single-threaded and deterministic: every mutation lands in
one overlay, flushed as one write batch. There is no concurrent state mutation
to race.

What is concurrent is everything in front of it. Transactions arrive on many
tasks at once into a shared `Mempool`, and come back out in hash-map order — so
two nodes assembling a block from the same set will not agree on a sequence. The
property that matters is therefore **confluence**: one set of transactions, one
state root, whatever the ordering. `crates/node/tests/dex_concurrency_tests.rs` checks that,
and separately checks that no position in a block pays a trader better than any
other — which is the executable form of the batch's whole claim.
