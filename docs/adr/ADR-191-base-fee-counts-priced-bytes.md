# ADR-191: The base-fee step counts only the bytes the base fee priced

- **Status:** accepted, 2026-12-06. Lands before genesis with the re-freeze.
- **Decision owner:** Eric, 2026-12-06 (pre-genesis fix list).
- **Related:** ADR-029 (fee market live), ADR-044 (fee-free mining shares), ADR-076 (rise clamp), spec FEE-3 and FEE-5.

## Context

The base fee steps once per block toward a byte target (FEE-3). The block size
it reads was the sum of the serialized length of every transaction that went
through `charge_fee` (`crates/node/src/state/fee_exec.rs`), including a mining
share with no outputs, which owes no base fee (ADR-044: a new miner holds no
coin).

That combination lets bytes nobody paid for set the price everybody else pays.
A producer, or any miner whose shares a producer includes, could fill a block
past target with fee-free shares and raise the base fee by up to one
denominator's share (12.5% at `change_denominator = 8`) per block, at no cost to
itself, for as long as it kept doing it. Paying senders would be priced out of
blocks they were not competing for. The register entry is
`fee-free-bytes-bloat-and-base-fee`.

Three remedies were on the table: charge shares after some free allowance,
cap a share's encoded size, or stop counting the bytes the fee did not price.

## Decision

**The block size the base-fee step reads is the sum of `size_bytes` over the
transactions the base fee priced, every byte of each. A fee-free share adds
nothing to it.**

- A paying transaction (including a share that pays) counts its whole
  serialized length, exactly as before.
- A share with no outputs still owes 0 and is still paid its reward; only the
  step stops seeing it.
- `FeeRecord::next` and the step rule itself are unchanged. Only its input
  changes, in one place: `StateDB::charge_fee`.

Not counting is chosen over charging because ADR-044's reason for the
exemption stands (a new miner cannot pay), and over a size cap because a cap
alone still lets free bytes under the cap move the price. The two are not
exclusive: a cap on a free share's size remains open (below).

## Consequences

- Consensus change: a block containing a fee-free share produces a different
  `k:fee` record, and so a different state root, from a node without this
  change. It lands before genesis, so no chain has to fork over it.
- Spec 04-fees v0.3.0, FEE-5 states the rule. Pinned on the node by
  `mining_rewards_tests::fee_free_bytes_bloat_and_base_fee_a_free_share_does_not_move_the_base_fee`
  (fails before the change: the free share raised the fee) and
  `fee_market_live_tests::every_priced_byte_counts_toward_the_base_fee_step`.
  `spec/tests/fees.json` has no vector for it: the reference steps a given
  size and has no notion of which transactions make it up.
- Free shares still take block space the step does not see. That space is
  bounded by the per-block share cap (ADR-044) and the block byte cap
  (invariant 33), not by price. A share's encoded size (its multisig or suite
  authorization) is not capped by this ADR; whether a fee-free share needs a
  size bound is still an open pre-genesis question.
- The mempool's fee-per-byte ordering is unaffected: it never read the step's
  byte count.
