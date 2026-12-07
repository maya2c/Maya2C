# 4. Fee market — v0.4.0

**Live wherever genesis configures fees** (`bft.fees`, ADR-029): the node
keeps the record `k:fee` from block 1 and runs FEE-1..FEE-8 on every block.
A genesis without `bft.fees` has no record and charges nothing. Reference:
`crates/spec-ref/src/fees.rs`. Node: `crates/node/src/state/fee_exec.rs` and
`state/fees.rs`, which take the step rule from `crates/fee-market`.
(`FeeConfig::DISABLED` in `crates/fee-market` configures that crate's own
standalone executor, which the node does not run.)

The node's split is FEE-1 with `bps = 0` on every network: the whole base fee
burns and nothing goes to a treasury (FEE-7). This is a guarantee, not a
default somebody forgot: no key holder, council or vote can redirect fees,
because no record field or parameter names a treasury share. Adding one is a
scheduled protocol upgrade with its own ADR, never a runtime switch.

- **FEE-1** A base fee paid is split `treasury = ⌊base × min(bps, 10000) / 10000⌋`, `burned = base − treasury`. Nothing is created or lost. The node runs it with `bps = 0` (FEE-7), so `burned = base`; the tip is not part of the split (FEE-7 says where it goes). *(positive only: defines a value)* Proven for all inputs by Z3 and Lean (`formal/`).
- **FEE-2** A zero target or zero change denominator leaves the base fee at `max(parent, floor)`. *(positive only: defines a value)*
- **FEE-3** Over target the fee rises by `min(max(1, ⌊parent × gap / target / denom⌋), max(1, ⌊parent / denom⌋))` (one denominator's share per block, ADR-076); under target it falls by `⌊parent × gap / target / denom⌋`, saturating at 0; at target it is unchanged. *(positive only: defines a value)*
- **FEE-4** The next base fee is never below the configured floor. *(positive only: defines a value)*
- **FEE-5** A transaction pays its fee as signed outputs to `FEE_COLLECTOR`; there is no fee field. One whose collector outputs total less than `base_fee × size_bytes`, where `size_bytes` is its serialized length, makes its block invalid (`FeeTooLow`). A mining share with no inputs and no outputs owes 0 (FEE-8, ADR-044), and its bytes do not count toward the step (FEE-3): the block size the step reads is the sum of `size_bytes` over the transactions the base fee priced, every byte of each (ADR-191); `crates/node/tests/mining_rewards_tests.rs` pins the share half. *(external vectors: crates/node/tests/fee_market_live_tests.rs)*
- **FEE-6** A rise ends at `max(MAX_BASE_FEE_PER_BYTE, parent)`: no block raises the base fee above the compiled-in ceiling, and a fee already above it holds. The ceiling is a placeholder pending the economics decision in ADR-076. *(positive only: defines a value)*
- **FEE-7** At the end of each block the node moves exactly the base fees its transactions owed, `Σ base_fee × size_bytes`, from `FEE_COLLECTOR` to `FEE_SINK` (burned: total supply is conserved, circulating supply falls). What a transaction paid the collector above its base fee is its tip; tips stay in the collector until the staking epoch ends, when the whole collector is the epoch's reward pool, shared by the staking rules (ADR-028), not given to the block's producer. A collector holding less than the block's burn makes the block invalid (`InvariantViolation`). *(external vectors: crates/node/tests/fee_market_live_tests.rs)*
- **FEE-8** A mining share (`TxKind::MiningShare`, ADR-044) is exempt from the base fee only when it carries no inputs and no outputs. When the chain charges fees, a share that carries either owes the base fee on its size like any other transaction, and a block carrying one whose fee-collector outputs fall short is invalid (`FeeTooLow`); the mempool refuses it. The exemption does not look at the authorization: a share's `multisig` or `suite_auth` bytes are bounded by `MAX_SIGNERS`, the block byte cap and the per-block share cap, not by the fee. Node: `crates/node/src/state/fee_exec.rs` `is_free_share` and `required_fee`, shared by the executor and the mempool. Vectors replay the predicate and the requirement (`required_fee`) against the node; their accept/refuse half compares the vector's own `offered` with that requirement and is not replayed through `charge_fee`. The block-invalid path through `charge_fee` is pinned by `crates/node/tests/mining_rewards_tests.rs` for a share that offers nothing.

## Gaps

- FEE-5 and FEE-7 have no vector in `spec/tests/`; `fee_market_live_tests::an_unpaid_transfer_is_refused_and_a_paid_one_burns_its_base_fee` checks both on the node (refused unpaid, exact burn, tip kept for the epoch).
- v0.4.0 adds FEE-8 (ADR-044, ADR-144 §4): a share is fee-free only with no inputs and no outputs, and the exemption ignores the authorization. v0.3.0 stated the exemption inside FEE-5 as "a mining share that moves nothing". Its vectors are the `share_exempt` and `share_fee` cases of `spec/tests/fees.json`, replayed by the node and by `spec/verifier-ts`.
- v0.3.0 (ADR-191): before it, a fee-free share's bytes counted toward the step, so free bytes raised the price paying transactions owe. Which bytes a block counts has no vector in `spec/tests/` (the reference implements the step on a given size, not the block sum); `mining_rewards_tests::fee_free_bytes_bloat_and_base_fee_a_free_share_does_not_move_the_base_fee` and `fee_market_live_tests::every_priced_byte_counts_toward_the_base_fee_step` check both halves on the node.
- v0.1.0 described `crates/fee-market`'s standalone executor (a `max_fee` field, tips to the producer) as if it were the node's rule. v0.2.0 states what the node does (Eric 2026-11-24, FEE-1).
- No neural gain rule is part of this spec. The RESEARCH model (`FeeRule::Neural`, `MODEL_V1`, now in `crates/neural-fee` with its pinned weight digest) is not linked by the node (ADR-029 amendment 2026-11-14); adopting it would be a hard fork with its own section and vectors.
