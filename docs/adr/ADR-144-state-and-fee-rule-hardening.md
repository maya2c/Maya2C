# ADR-144: State and fee rule hardening for the re-freeze (bundle 3)

**Status:** Accepted, 2026-11-17. Eric pre-approved this item into re-freeze
bundle 3 on 2026-11-17 (DECISIONS.md, same date). Lands through PR #584.
Amended 2026-12-07 with §4 and §5, Eric's genesis decisions 24(c) and 25
(2026-11-30).
**Date:** 2026-11-17
**Related:** [ADR-029](ADR-029-fee-market-live.md) (base fee),
[ADR-044](ADR-044-mining-rewards-lane.md) (fee-free mining shares),
[ADR-082](ADR-082-genesis-committed-upgrade-levers.md) (upgrade schedule),
[docs/dex.md](../dex.md), invariants 7, 8, 12, 17 and 25.

## Context

A security review of the state layer found four places where a rule as
written in the docs and the rule as executed differ. Two of them are now
carried by other re-freeze PRs, so this ADR records the two that stay here and
where the others went.

## Decision

### 1. A fee-free mining share carries nothing (spec FEE-8)

ADR-044 exempts a mining share from the base fee because it moves nothing: a
new miner holds no coin. The executor and the mempool tested only that the
share had no outputs. A share's inputs are carried in its encoding too, so a
share with inputs is not the zero-value share the exemption describes.

From this change a share is base-fee exempt only when it has **no inputs and
no outputs**. One predicate, `state::fee_exec::is_free_share`, is used by the
executor (`charge_fee`) and by the mempool (admission, sender accounting), so
the two cannot drift. Any other share pays the base fee on its size like any
other transaction (FEE-5). When the chain charges fees, a share with an
input and no output cannot pay, so the block that carries it is invalid
(`FeeTooLow`) and the mempool refuses it before relaying. A chain with mining
always charges fees (genesis refuses `bft.mining` without `bft.fees`), so a
fee-less chain carries no payable share at all.

In the mempool every share, free or not, runs the share rules (nonce, epoch,
budget, spent set and the proof of work) before its signature, and every
pooled share is pruned by the share rules; a share that is not free also runs
the general state checks (fee, balance, empty sender). Before the #584 review
only a free share was share-checked, so a share with a fee-collector output
and junk work was admitted, re-proposed every round and never executed.

The exemption looks at inputs and outputs only. A fee-free share can still
carry an authorization (`multisig`, up to `MAX_SIGNERS` = 16 keys and
approvals of any mainnet-allowed suite, SLH-DSA-SHAKE-256f's 49,856-byte
signatures included, or a `suite_auth` signature), so its auth bytes are bounded by
`MAX_SIGNERS`, the block byte cap (invariant 33) and the per-block share cap
(`max_shares_per_block`), not by the base fee. Eric decided this on
2026-11-30 (decision 24): cap a free share's encoded size at the largest
single-signature frame as a consensus rule, with a mempool refusal now as the
stopgap. The stopgap is §4 below; the consensus cap lands with the mining
rebuild (#695).

The base fee itself, its floor and its price are unchanged: this narrows who
is exempt and moves no economic parameter.

### 2. A governed DEX rate a pool cannot carry never fails a block

`DexProtocolFeeBps` is governed (invariant 17) and is applied at execution to
each pool's own LP rate. When the sum passes the fee ceiling, the pool cannot
carry the governed rate. Before this change that case returned an error from
the end-of-block batch settlement, which would make every block that touched
the pool invalid: one pool's fee schedule could stop the chain. Invariant 7
already says a batch the pool cannot price is a no-op, never an error.

- **Batched swaps:** the batch is refunded, every intent's input goes back to
  its trader, and the pool does not move. The same refund path the
  drained-pool case already used.
- **Order book:** fills now take the governed protocol rate, as
  `docs/dex.md` ("Only the protocol's rate applies to a book trade, and only
  to the taker") already states; the code read the stored record, whose
  protocol rate is always zero. The book is priced on the protocol rate
  alone (`FeeSchedule::new(0, protocol_bps)`), because the LP rate never
  applies to a book trade: a pool whose LP rate plus the governed rate is past
  the ceiling still matches its book and charges the governed rate. The book
  rests only if the protocol rate alone is past the ceiling, which the
  governed bound (at most 200 bps against a 500 bps ceiling) rules out; in
  that case the block's expiry reaping for that book is deferred too, as it
  already is when the block's fill budget is spent.
- **Routes:** a leg through a pool that cannot carry the governed rate makes
  the route a no-op, like a leg the curve cannot price: nothing is written and
  the block is valid. Before this change it was a transaction error, so a
  route in the mempool turned invalid as soon as governance raised the rate.
- Only the fee-ceiling rejection maps to "cannot carry". A storage or decode
  error reading the parameter still fails the block: a node-local read failure
  must not change what a block does.

The governed default is 0 bps, so nothing changes at genesis.

### 3. Confidential-AI single-use guards (RESEARCH crate, not consensus)

`maya-confidential-ai` `Participant` refuses a second share set and a second
masked input per instance. The guard is per instance, not per round: fresh
entropy per round remains a caller requirement and is now stated on
`Participant::new`. Nothing in consensus calls this crate.

### 4. The mempool refuses an oversize fee-free share (decision 24(c), amendment 2026-12-07)

A fee-free share's authorization is not bounded by the fee (§1). A v8 share
from a 16-of-16 SLH-DSA-SHAKE-256f policy carries about 800 KB of approvals,
that is 16 × 49,856 bytes from the registry's lengths, not a measurement.
Every peer relays it and every validator verifies it, and its sender pays
nothing.

Share admission (`Mempool::validate_share`) now refuses a free share whose
encoding is larger than `fee_exec::max_free_share_bytes()`, before it reads
state or checks a signature. The bound is the largest single-signature frame
a share can be: the encoded size of an empty share under one key and one
signature (wire version 7), maximised over every suite in the registry. It is
computed by encoding that template, so a change to the frame layout or the
registry moves the bound with it. Today the largest is SLH-DSA-SHAKE-256f.
The hybrid (v6) frame carries the hybrid suite's key and signature with less
framing than its v7 form, so it is inside the bound. A v8 share counts by its
bytes like any other frame: a small policy fits, and two SLH-DSA-SHAKE-256f
approvals already do not.

This is admission only. A block that carries an oversize free share is still
valid under this binary; the consensus cap (decision 24(b)) is a block
validity rule with its own spec rule, and it lands with #695, which reworks
the share payload. A share that pays its fee is not bounded here: it pays for
its bytes like any other transaction.

### 5. `RecordEligibility` is dark until it carries a proof (decision 25, amendment 2026-12-07)

`RecordEligibility` carries no disclosure proof, so the `r:elg:` record it
wrote was the sender's own claim that it cleared an asset's rule. Swaps that
read the record are off (`DVP_ACTIVATION_HEIGHT = u64::MAX`), but that was not
enough: a record written before swaps activate would still be read after,
and with `eligibility_blocks = u64::MAX` its expiry saturates, so it would
never lapse.

From this change a `RecordEligibility` in a block below
`RWA_ELIGIBILITY_ACTIVATION_HEIGHT` fails its transaction, so the block is
invalid (`NodeError::RwaEligibilityInactive`) and no record is written. The
mempool refuses it at admission for the same reason. It is refused rather than
made a no-op, as a work claim is: a no-op would still advance the nonce and
spend the fee on a transaction that can never do anything.

The height is a compiled constant, `u64::MAX`, in `state/rwa_exec.rs`, and
`BlockContext::with_features` does not set it. The upgrade schedule can only
switch on code a binary already has, and what this waits for is new code: a
payload that carries the proof and an executor that checks it against the
chain's roots. That change writes the height. Spec: RWA-1 in
`spec/02-transactions.md`.

### Moved to other PRs

- **Settlement range recheck** (a queued value out of range at execution
  expires the proposal instead of failing the block): carried by #575, with its
  own test `a_passed_change_out_of_range_at_execution_expires_instead_of_halting`.
  Dropped here to avoid a duplicate.
- **Work-claim schedules:** #570 (with #506) makes an entry naming an
  unimplemented feature bit, work claims included, valid but unsupported, so a
  binary halts at its activation instead of refusing it at construction. A
  construction-time refusal here would contradict that design (it makes the
  validity of the block that writes the entry depend on the binary). Dropped
  here.

## Invariant analysis

- **9:** the eligibility gate (§5) is a block height, never a timestamp.

- **7** strengthened: the governed-rate case now refunds a batch and makes a
  route a no-op rather than erroring, and never pauses a book at a governed
  rate inside its bounds.
- **8, 25:** refunds and fills write through the overlay with existing
  prefixes (`credit_asset`, order records); no new prefix, so the undo journal
  and the state root cover them as before.
- **12, 17:** the governed rate is read from the parameter table at
  execution, now for book fills as well as swaps.
- **24, 28:** no new apply path; refunds conserve supply, so the conservation
  guard is unaffected.
- No float, no `HashMap` iteration order, no wall-clock read, no `unsafe`.

## Consequences

- Consensus change: a block that a previous binary accepted (a fee-free share
  with an input) is refused by this one, and a block that a previous binary
  refused (a batch on a pool that cannot carry the governed rate) is accepted.
  Both land before genesis in the re-freeze, so no live chain is affected.
  §5 adds a third: a block carrying a `RecordEligibility` is refused at every
  height. It lands before genesis with the rest. §4 changes no block's
  validity.
- Spec: FEE-8 in `spec/04-fees.md`, reference `maya_spec_ref::fees::share_fee_exempt`,
  vectors in `spec/tests/fees.json`, replayed by `crates/node/tests/conformance.rs`
  and `spec/verifier-ts/verify.ts`: `share_exempt` cases replay the node's
  predicate, and `share_fee` cases (with refused ones) replay the node's
  `fee_exec::required_fee`, the requirement `charge_fee` enforces. The
  block-invalid path through `charge_fee` itself is pinned by
  `crates/node/tests/mining_rewards_tests.rs`. The DEX rule has no spec
  section yet (`docs/dex.md` is its description, `spec/02-transactions.md`
  lists the gap) and is pinned by `crates/node/tests/dex_tests.rs`.

## Alternatives considered

- **Refuse a share with inputs outright** instead of charging the base fee.
  Equivalent in effect today (a share with no outputs cannot pay), but a new
  validity rule rather than a narrower exemption; the narrower exemption keeps
  one fee rule for every transaction kind.
- **Clamp the governed DEX rate** to what each pool can carry. Rejected: it
  would charge a rate governance did not choose, and the clamp would itself be
  an economic rule.
