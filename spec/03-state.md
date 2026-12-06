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
- **ROOT-6** A genesis whose field `sparse_accounts` is `true` commits the sparse accounts tree from block zero (Eric 2026-11-24, BRIEF-4); absent means `false`, and the field spends no upgrade-schedule entry: its seeded state carries the record `sl:accounts-sparse` = `0x01`, folded as ROOT-5 folds the stateless layer, and in place of ROOT-1..ROOT-4 its accounts root is the keyed sparse Merkle tree of `maya-stateless-core` (`sparse::root` with `Blake3`; node `crates/stateless-core/src/sparse.rs`, reference `crates/spec-ref/src/sparse.rs`). Each account's key is its 32-byte address and its value the 41-byte stored record of ROOT-1, `balance_u256_le ‖ nonce_u64_le ‖ auth_kind_u8` (ADR-155); a leaf is `blake3::derive_key("maya2c stateless-core leaf v1", key ‖ value)` and an internal node `blake3::derive_key("maya2c stateless-core internal v1", left ‖ right)`. The subtree at depth `d` over a set of accounts is 32 zero bytes when the set is empty, the leaf when it holds one account (at whatever depth), and otherwise `internal(left, right)` where the accounts whose address bit `d` is 0 go left and the rest right (bit 0 is the most significant bit of byte 0); a level with one empty side is still hashed, so two addresses that first differ at bit 255 are joined by 256 internal hashes. The root is the subtree at depth 0. Its shape depends only on the set of addresses, so no account count is a ceiling on how cheaply a block's root follows the accounts it touched. A genesis without the field keeps ROOT-1..ROOT-4, and a schedule entry switching `FeatureSet::STATELESS` on (at any height, 1 included) moves it to the sparse tree only from the first block at or past that height, which writes the marker. The field is committed by the genesis block through its `state_root`. The address-ordered tree stays the reference the test suites compare against. *(external vectors: crates/node/tests/genesis_tests.rs)*

## Governance and migration windows

Every window here is counted in blocks and sized at one block per second, the
mainnet rate (`docs/block-time.md`). The bounds are compiled; no transaction or
proposal moves them (invariant 12). Values decided 2026-12-05 (DECISIONS.md).

- **WIN-1** A proposal's voting period is at least `MIN_VOTING_BLOCKS` = 7,200 and at most `MAX_VOTING_BLOCKS` = 1,500,000 blocks; its timelock is at least `MIN_TIMELOCK_BLOCKS` = 14,400 and at most `MAX_TIMELOCK_BLOCKS` = 3,000,000 blocks. A proposal outside either range is refused when it is made. A passed proposal may execute for `EXECUTION_GRACE_BLOCKS` = 100,000 blocks after `executable_from` and expires unexecuted after that. A `ScheduleUpgrade` activation must be at least `MIN_UPGRADE_LEAD_BLOCKS` after `executable_from + EXECUTION_GRACE_BLOCKS`, so the earliest activation is 2,713,600 blocks after the proposal height. *(external vectors: crates/governance/tests/limits_tests.rs)*
- **WIN-2** A suite deprecation's window, from announcement to sunset, is at least `MIN_MIGRATION_WINDOW` = 2,592,000 blocks, or `MIN_EMERGENCY_WINDOW` = 259,200 blocks when it is marked emergency. A shorter window is refused, at genesis and on chain. *(external vectors: crates/crypto-pq/src/agility/tests.rs)*
- **WIN-3** A security-council suite sunset lies at least `COUNCIL_SUNSET_LEAD_BLOCKS` = `vault::MAX_DELAY_BLOCKS` + `MIN_MIGRATION_WINDOW` = 1,000,000 + 2,592,000 = 3,592,000 blocks after the height it is admitted at; a nearer one is refused (invariant 34). *(external vectors: crates/node/tests/upgrade_schedule_tests.rs)*

## Gaps

- ROOT-5 is pinned by the accounts-only vectors: the node folds every layer it has and must still reproduce the reference's accounts-only root. No vector yet populates a layer.
- The end-of-block passes (sealed swaps, trading, oracle, governance,
  invariant guard) run after the transfers; with no records they are inert,
  which is what the vectors exercise. Their own rules are specified by code.
- ROOT-6's vectors (`sparse_roots.json`) pin the sparse accounts root alone; the `sl:accounts-sparse` marker's fold and a whole sparse genesis id are pinned only by node tests (`genesis_tests.rs`, `genesis-ceremony`'s `ceremony_output_tests`), not by the reference.
- The root is a function of state alone. An implementation may compute it
  incrementally — once the sparse accounts tree is active, the node keeps a
  local cache of its branches (ADR-062a, `state/root_cache.rs`) — but the value is the full
  function's, and `StateDB::state_root()` stays the full rebuild it is checked
  against. The cache is local-only and never part of a snapshot. The
  contracts layer is computed the same way on every chain, sparse or not: the
  node keeps each contract entry's leaf in memory between blocks
  (ADR-142 amendment 5, `state/contracts_root.rs`) and the value is still
  ROOT-2/ROOT-3 over every entry's leaf in key order, checked against the
  full fold.
