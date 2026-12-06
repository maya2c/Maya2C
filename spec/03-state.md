# 3. State transition — v0.3.0

The accounts-only transfer path. Reference: `crates/spec-ref/src/{stf,root}.rs`.
Node: `StateDB::stage_transaction`, `StateDB::apply_block`,
`state::merkle`.

An account is `(balance: u64, nonce: u64)`. A transfer is applied in this
order, and the first rule that fails is the result:

- **STF-1** The transaction's nonce equals the sender's current nonce; otherwise `InvalidNonce`. (The replay and double-spend guard.)
- **STF-2** The sum of the outputs, each 256-bit (ADR-046), fits in 256 bits at every step; otherwise `BalanceOverflow`.
- **STF-3** The sender's balance is at least that sum; otherwise `InsufficientBalance`.
- **STF-4** The sender is debited and its nonce advanced by one; a nonce at `u64::MAX` cannot advance and is `BalanceOverflow`.
- **STF-5** Each recipient, in output order, is credited; a balance is 256 bits (ADR-046), and a credit past `2^256 − 1` is `BalanceOverflow`.
- **STF-6** The debit is written before any credit is read, so a self-transfer nets to zero and cannot mint. *(positive only: no input is rejected by this rule)*
- **STF-7** An address with no record reads as balance 0, nonce 0; a credit creates the record.
- **STF-8** A block applies all its transactions in order, each seeing the effects of those before it, or it applies none: one failing transaction makes the block invalid and leaves state untouched.
- **STF-10** Applying one transaction is a pure function of its pre-state witness (the state records it reads), the transaction, and the block context (the chain's genesis configuration and the header of the block that carries it). No other state record, and nothing outside the chain (wall-clock time, node configuration, randomness, peers), changes whether it applies or what it writes. A record the transaction does not read does not change its outcome. This is what lets an invalid state transition be proved from a witness alone (evidence kind 1, CON-18). *(positive only: no input is rejected by this rule)*

## Shielded pool activation

- **SHL-1** A shielded join-split executes only in a block whose height is at or above the genesis's `shielded_activation_height`; below it, or when the genesis names no height at all, the join-split makes its block invalid and nothing moves. An absent field means never (`u64::MAX`, Eric 2026-11-24, P4); a named field is folded into the genesis id (ADR-037), an absent one is not. *(external vectors: crates/node/tests/genesis_tests.rs)*

## State root

- **ROOT-1** An account's leaf is `blake3(0x00 ‖ address ‖ balance_u256 ‖ nonce_u64 ‖ auth_kind_u8)`: the balance as 32 bytes little-endian (ADR-046), the nonce as 8, then the account's auth kind as one byte (ADR-155, P7). Auth kind 0 is the authorization the address commits to under the transaction versions in force (a single key of any transaction suite, or a v8 multisig policy; vault rules are a separate record), the only kind defined. The 41-byte record `balance ‖ nonce ‖ auth_kind` is the account's stored form; a record of another length, or naming any other kind, is refused, never read as kind 0. Record vectors are in `consensus.json` (`account_record`).
- **ROOT-2** An internal node is `blake3(0x01 ‖ left ‖ right)`. *(positive only: defines a value)*
- **ROOT-3** Leaves are paired left to right; an unpaired last node is promoted unchanged, not duplicated; this repeats until one node remains. With no leaves the root is 32 zero bytes. *(positive only: defines a value)*
- **ROOT-4** Leaves are ordered by ascending address. With no other state layer present, the state root is this accounts root. *(positive only: defines a value)*
- **ROOT-5** Each further layer (channels, notes, trading, governance, …) is folded in, in the order `state::proof::LAYER_ORDER` lists (the order `StateDB::state_layers` folds: channels, then the record layers in `RECORD_LAYERS` order, with stateless `sl:` before upgrade-schedule `up:`, then shielded, contracts, nullifiers; not the `StateLayer` declaration order), only once it holds a record, so a chain that never used a layer keeps the root it always had. *(positive only: defines a value)*

## Governance and migration windows

Every window here is counted in blocks and sized at one block per second, the
mainnet rate (`docs/block-time.md`); the governance windows are also counted in
certified time (GOV-1). The bounds are compiled; no transaction or proposal
moves them (invariant 12). Values decided 2026-12-05 (DECISIONS.md).

- **WIN-1** A proposal's voting period is at least `MIN_VOTING_BLOCKS` = 7,200 and at most `MAX_VOTING_BLOCKS` = 1,500,000 blocks; its timelock is at least `MIN_TIMELOCK_BLOCKS` = 14,400 and at most `MAX_TIMELOCK_BLOCKS` = 3,000,000 blocks. A proposal outside either range is refused when it is made. A passed proposal may execute for `EXECUTION_GRACE_BLOCKS` = 100,000 blocks after `executable_from` and expires unexecuted after that. A `ScheduleUpgrade` activation must be at least `MIN_UPGRADE_LEAD_BLOCKS` after `executable_from` (GOV-4), so the earliest activation is 2,613,600 blocks after the proposal height. *(external vectors: crates/governance/tests/limits_tests.rs)*
- **WIN-2** A suite deprecation's window, from announcement to sunset, is at least `MIN_MIGRATION_WINDOW` = 2,592,000 blocks, or `MIN_EMERGENCY_WINDOW` = 259,200 blocks when it is marked emergency. A shorter window is refused, at genesis and on chain. *(external vectors: crates/crypto-pq/src/agility/tests.rs)*
- **WIN-3** A security-council suite sunset lies at least `COUNCIL_SUNSET_LEAD_BLOCKS` = `vault::MAX_DELAY_BLOCKS` + `MIN_MIGRATION_WINDOW` = 1,000,000 + 2,592,000 = 3,592,000 blocks after the height it is admitted at; a nearer one is refused (invariant 34). *(external vectors: crates/node/tests/upgrade_schedule_tests.rs)*

## Governance windows and records (ADR-158)

A block's *certified time* is its header timestamp in seconds. Under DAG-BFT it is the median proposal time of the committed sub-DAG's certified vertices, never behind the parent's, and the checkpoint that attests the block signs it. A window of `n` blocks is also `n` seconds of certified time (`NOMINAL_SECONDS_PER_BLOCK` = 1), laid out from the block that opened the proposal.

- **GOV-1** A proposal's vote is over, its timelock has run and its grace has run only once **both** the height bound and the certified-time bound of that window have passed: the vote closes at the end of the first block past `voting_closes` and past `voting_closes_at`; it executes in the first block at or past `executable_from` and at or past `executable_at`; it expires only past `expires_after` and past `expires_at`. A vote is refused once the vote is over in both. A proposal whose height bound has passed while its certified time has not is filed under `g:tdue:<time u64 BE><id>` and settled by the first block whose certified time reaches that key. The end-of-block pass reads at most `MAX_SETTLED_PER_BLOCK` = 128 index keys per block: the `g:due:` keys at or below its height first, then the `g:tdue:` keys at or below its certified time, each in key order, skipping keys deleted earlier in the block; a key it does not reach stays in place and the next block reads it, so a transition can land later than the first block that allows it, never earlier. *(external vectors: crates/node/tests/governance_time_tests.rs, crates/node/src/state/governance_settle_tests.rs)*
- **GOV-2** A vote raises the voter's lock to hold until the proposal's `executable_at`; a stake unlock is refused while the block's height is below the lock's `unlock_height` or its certified time is below the lock's `hold_until`. *(external vectors: crates/node/tests/governance_time_tests.rs)*
- **GOV-3** A council suite sunset is refused unless every sunset height it names is at least `COUNCIL_SUNSET_LEAD_BLOCKS` after the block executing it; its announcement may be any later height. *(external vectors: crates/node/tests/council_pause_tests.rs)*
- **GOV-4** A governance schedule entry's activation must lie at least `MIN_UPGRADE_LEAD_BLOCKS` after the proposal's `executable_from`, at proposal and again at execution, and after the block that executes it. The block whose end-of-block pass closes the vote with a pass also requires the activation to lie at least `MIN_UPGRADE_LEAD_BLOCKS` after its own height; if it does not, the proposal expires in that block and its deposit returns. A proposer may not cancel a proposal whose voting window is over in both bounds. *(external vectors: crates/node/tests/upgrade_schedule_tests.rs, crates/node/tests/governance_time_tests.rs)*
- **GOV-5** Opening a proposal debits `PROPOSAL_STORAGE_FEE` from the proposer and credits it to the fee sink, besides the deposit; settlement and cancellation return the deposit and never the fee. *(external vectors: crates/node/tests/governance_time_tests.rs)*
- **GOV-6** A proposal that settles or is cancelled at height `h` is filed under `g:prune:<h + SETTLED_PROPOSAL_PRUNE_BLOCKS u64 BE><id>`. From the governance prune activation height (`u64::MAX` until the format-freeze height is wired) the end-of-block pass deletes, in prune-key order and at most `MAX_PRUNED_RECORDS_PER_BLOCK` records per block, every ballot of each proposal whose prune height is reached, then its record and its prune key; a proposal whose ballots exceed the budget keeps its record and key until a later block deletes the rest. *(external vectors: crates/node/src/state/governance_settle_tests.rs)*

## Gaps

- ROOT-5 is pinned by the accounts-only vectors: the node folds every layer it has and must still reproduce the reference's accounts-only root. No vector yet populates a layer.
- The end-of-block passes (sealed swaps, trading, oracle, governance,
  invariant guard) run after the transfers; with no records they are inert,
  which is what the vectors exercise. Their own rules are specified by code.
- Governance settles only proposals named by its settlement index,
  `g:due:<height u64 BE><proposal id>` (empty value, under the governance
  layer): `propose` writes keys at `voting_closes + 1` and `executable_from`,
  at most 64 per height, and the pass consumes every key at or below its
  height in proposal-identifier order (ADR-082 amendment 2026-11-13).
  `cancel_proposal` deletes both of a proposal's keys, and a proposal that
  settles at its vote close has its `executable_from` key deleted, so neither
  holds a slot of the cap. The certified-time index `g:tdue:` (GOV-1) and the
  prune index `g:prune:` (GOV-6) live under the same layer. No
  vector populates the governance layer, so the vectors are unchanged.
- The sparse accounts tree (stateless mode, dark) has no vectors.
