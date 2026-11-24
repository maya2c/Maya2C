# 9. Mining rewards — v0.2.0

Active only on a chain whose genesis carries `bft.mining` (ADR-044). Rewards are
transfers out of the mining reserve, never mints. Reference:
`crates/spec-ref/src/mining.rs`. Node: `crates/node/src/state/mining.rs`.

Timing (v0.2.0, ADR-044 amendment 2026-11-24): a share is credited when it is
applied and paid after its epoch closes. The committee's part of epoch `e` is
paid to the fee collector at the boundary block, the first block whose height
is `(e + 1) × epoch_blocks`; height 0 closes nothing. The same block sets the
miners' budget of `e` aside as its pot, and each miner collects its MINE-4 part
later (see Gaps for the state rules). Epoch 0 accepts no shares, so mining
opens at the first boundary (ADR-044). The reserve holds
`MAX_SUPPLY − Σ allocations`, so the cap is the reserve, not a counter.

- **MINE-1** The reward of epoch `e` is `max(⌊initial / 2^⌊e / halving_epochs⌋⌋, tail)`; after 256 halvings the halved part is 0, so a chain with `tail = 0` stops paying and one with `tail > 0` pays the tail forever (ADR-068). *(positive only: defines a value)*
- **MINE-2** Each epoch's reward splits into the miners' budget `⌊reward × min(miner_share_bps, 10000) / 10000⌋` and the committee's part, the rest; the two always sum to the reward. *(positive only: defines a value)*
- **MINE-3** The lifetime emission is the sum of MINE-1 over every epoch `0 ..= ⌊(2^64 − 1) / epoch_blocks⌋` (the last a `u64` height reaches). A schedule whose lifetime emission is at or above 2^192 is refused; with `tail > 0`, genesis refuses a reserve holding less than it.
- **MINE-4** A miner holding `mine` of a closed epoch's `total` shares is paid `⌊budget × mine / total⌋` of it, where `budget` is MINE-2's miners' part of the epoch's reward; zero when `total` is zero. The parts sum to at most the budget, and the remainder stays in the reserve. Pay depends on work, not on when in the epoch a share landed. *(positive only: defines a value)*
- **MINE-5** The next epoch's share target is `⌊target × target_shares / observed⌋`. `observed` is the epoch's share count clamped to `[max(⌊target_shares / 4⌋, 1), 4 × target_shares]`. The result is capped at the target limit (the genesis target) and is never zero. *(positive only: defines a value)*
- **MINE-6** A schedule is refused, at genesis or on decode, when `halving_epochs`, `target_shares`, `epoch_blocks` or `max_shares_per_block` is zero, when `miner_share_bps` exceeds 10000, or when `tail_epoch_reward` exceeds `initial_epoch_reward`; otherwise invalid.
- **MINE-7** When `miner_share_bps > 0`, a schedule is refused if its share at target, `⌊budget / target_shares⌋` in epoch 0, rounds to zero, or if its tail share rounds to zero while the tail is non-zero. A share that pays nothing would have miners working for free.
- **MINE-8** A record's share target is non-zero and no easier than its target limit: `0 < target ≤ target_limit`; otherwise invalid.
- **MINE-9** The header a share's proof of work commits to is the BLAKE3 derive-key hash, under context `maya2c mining share v1`, of `chain_tag ‖ epoch (u64, little-endian) ‖ anchor ‖ miner`. It binds the chain, the epoch, the epoch's anchor and the payee. *(positive only: defines a value)*
- **MINE-10** A share's proof-of-work digest is a share when it is at or below the epoch's target, both read as 256-bit big-endian integers; a digest above the target is refused.
- **MINE-11** A mining share's payload (after its tag) is `kind (u8)` followed by the MINE-13 batch (v0.2.0; v0.1.0's single `epoch ‖ nonce` is gone), and a work claim's is `kind (u8) ‖ beneficiary[32]`. Kind `0` (DAG proof of work) is the only kind defined; any other byte is refused at decode. A new kind is added only by a binary that refuses it below its own feature bit's scheduled activation, in the executor and in the mempool, and never relays it below that height (a node without the kind decodes it as malformed and penalises the relaying peer), and uses its own share-header domain and spent-share key prefix, since neither MINE-9's header nor the spent-share key commits to the kind (ADR-044 amendments 2026-11-15 and 2026-11-24).
- **MINE-12** The anchor a boundary block sets for the next epoch is that block's `prev_hash` (CON-1's first field), the id of its parent. Never the boundary header's own id: that id covers the state root the anchor is part of (issue #642). *(positive only: defines a value)*
- **MINE-13** A mining share's body after its MINE-11 kind byte is a batch, `epoch (u64, little-endian) ‖ count (u32, little-endian) ‖ count × nonce (u64, little-endian)`, with the nonces strictly ascending and nothing after them; `count = 0` is a claim. A repeated or descending nonce, or a count that does not match the bytes, is refused at decode (ADR-044 amendment 2026-11-24).

## Gaps

- Work claims are refused at every height (`WORK_CLAIM_ADR_ACCEPTED = false` in `crates/node/src/upgrade.rs`: feature bit 4 is outside `FeatureSet::IMPLEMENTED`, so a genesis naming it is refused at boot and a governance entry naming it halts the node at its activation (ADR-082 amendment, the zkML model); the mempool refuses the transaction; the executor refuses it below `WORK_CLAIM_ACTIVATION_HEIGHT = u64::MAX`). State-level, covered by `crates/node/tests/governance_tests.rs` and `upgrade_schedule_tests.rs`.
- Share admission (`apply_mining_share`: epoch 0 refused, wrong epoch, an epoch whose miner budget is zero, a batch past the block cap counted one slot per nonce, a nonce already credited, each DAG proof of work, and the batch failing whole on any one of them) is state-level. It is covered by `crates/node/tests/mining_rewards_tests.rs`, not replayed from vectors. The DAG hash itself is specified in `docs/dag-pow.md`.
- Settlement state (ADR-044 amendment 2026-11-24): a miner has at most one credit `k:mcredit:<miner>` = `(epoch, shares)`. A batch for the open epoch adds to it; if the credit is for a closed epoch, that credit is paid (MINE-4) and replaced first. The boundary writes `k:mpot:<epoch>` = `(budget, shares, miners)` when the epoch had shares, and touches no credit. A claim (MINE-11 `count = 0`) for epoch `e` is valid only when the sender's credit is for `e` and `e` is closed; it pays the credit and deletes it, and the pot is deleted with its last credit. State-level, covered by `crates/node/tests/mining_rewards_tests.rs` (`a_solo_miner_and_a_hundred_miners_are_each_paid_in_proportion_to_work` and the claim and batch tests beside it).
- Epoch boundaries (the timing paragraph above) and the reserve payout (`pay_from_reserve`: a payout never exceeds the reserve, and emission ends when it is empty) are inline in the node's apply path and have no pure function.
- Genesis funding (the reserve holds at least `initial_epoch_reward`, and at least the lifetime emission when `tail > 0`) is inline in `crates/node/src/genesis.rs`.
- Open question: an epoch with no shares. ADR-044 says its miner budget is burned and not carried; the node writes no pot and leaves it in the keyless reserve, unpaid. Both keep it out of circulation, but the spec does not yet pick one, so no rule states it.
