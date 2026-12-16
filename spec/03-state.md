# 3. State transition — v0.4.0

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
- **STF-11** Before every other rule, TX-1 included, a transaction whose sender is a keyless protocol address is invalid (`KeylessSender`), whatever its nonce and signatures. The addresses are the mining reserve (ASCII `maya2c/mining/reserve/v1`), the fee collector (`maya2c/fee/collector/v1`), the promise-bond reserve (`maya2c/promise/bond/v1`), each zero-padded to 32 bytes, and the fee sink (32 zero bytes). None is the address of a known key; the rule keeps them unspendable even if a key or a valid signature for one is ever found. The list is compiled; adding an address is a consensus change. Paying a keyless address is unaffected. The mempool refuses the same senders, and a stateless verifier finds a block carrying one invalid (not unverifiable) without reading its witness (ADR-157).

## Shielded pool activation

- **SHL-1** A shielded join-split executes only in a block whose height is at or above the genesis's `shielded_activation_height`; below it, or when the genesis names no height at all, the join-split makes its block invalid and nothing moves. An absent field means never (`u64::MAX`, Eric 2026-11-24, P4); a named field is folded into the genesis id (ADR-037), an absent one is not. *(external vectors: crates/node/tests/genesis_tests.rs)*

## State root

- **ROOT-1** An account's leaf is `blake3(0x00 ‖ address ‖ balance_u256 ‖ nonce_u64 ‖ auth_kind_u8)`: the balance as 32 bytes little-endian (ADR-046), the nonce as 8, then the account's auth kind as one byte (ADR-155, P7). Auth kind 0 is the authorization the address commits to under the transaction versions in force (a single key of any transaction suite, or a v8 multisig policy; vault rules are a separate record), the only kind defined. The 41-byte record `balance ‖ nonce ‖ auth_kind` is the account's stored form; a record of another length, or naming any other kind, is refused, never read as kind 0. Record vectors are in `consensus.json` (`account_record`).
- **ROOT-2** An internal node is `blake3(0x01 ‖ left ‖ right)`. *(positive only: defines a value)*
- **ROOT-3** Leaves are paired left to right; an unpaired last node is promoted unchanged, not duplicated; this repeats until one node remains. With no leaves the root is 32 zero bytes. *(positive only: defines a value)*
- **ROOT-4** Leaves are ordered by ascending address. With no other state layer present, the state root is this accounts root. *(positive only: defines a value)*
- **ROOT-5** Each further layer (channels, notes, trading, governance, …) is folded in, in the order `state::proof::LAYER_ORDER` lists (the order `StateDB::state_layers` folds: channels, then the record layers in `RECORD_LAYERS` order, with stateless `sl:` before upgrade-schedule `up:` and suite-retirement `sr:` last, then shielded, contracts, nullifiers; not the `StateLayer` declaration order), only once it holds a record, so a chain that never used a layer keeps the root it always had. *(positive only: defines a value)*

## Governance and migration windows

Every window here is counted in blocks and sized at one block per second, the
mainnet rate (`docs/block-time.md`). The bounds are compiled; no transaction or
proposal moves them (invariant 12). Values decided 2026-12-05 (DECISIONS.md).

- **WIN-1** A proposal's voting period is at least `MIN_VOTING_BLOCKS` = 7,200 and at most `MAX_VOTING_BLOCKS` = 1,500,000 blocks; its timelock is at least `MIN_TIMELOCK_BLOCKS` = 14,400 and at most `MAX_TIMELOCK_BLOCKS` = 3,000,000 blocks. A proposal outside either range is refused when it is made. A passed proposal may execute for `EXECUTION_GRACE_BLOCKS` = 100,000 blocks after `executable_from` and expires unexecuted after that. A `ScheduleUpgrade` activation must be at least `MIN_UPGRADE_LEAD_BLOCKS` after `executable_from + EXECUTION_GRACE_BLOCKS`, so the earliest activation is 2,713,600 blocks after the proposal height. *(external vectors: crates/governance/tests/limits_tests.rs)*
- **WIN-2** A suite deprecation's window, from announcement to sunset, is at least `MIN_MIGRATION_WINDOW` = 2,592,000 blocks, or `MIN_EMERGENCY_WINDOW` = 259,200 blocks when it is marked emergency. A shorter window is refused, at genesis and on chain. *(external vectors: crates/crypto-pq/src/agility/tests.rs)*
- **WIN-3** A security-council suite sunset lies at least `COUNCIL_SUNSET_LEAD_BLOCKS` = `vault::MAX_DELAY_BLOCKS` + `MIN_MIGRATION_WINDOW` = 1,000,000 + 2,592,000 = 3,592,000 blocks after the height it is admitted at; a nearer one is refused (invariant 34). *(external vectors: crates/node/tests/upgrade_schedule_tests.rs)*
- **WIN-4** An invariant-guard anomaly tripped at height `h` halts its module for `BREAKER_BLOCKS` = 3,600 blocks. The check runs after block `h`'s transactions are applied; block `h` commits, module transactions included. The record is `until = h + 3,600` (saturating). A block containing a transaction of that module's kinds is invalid with `ModuleHalted` at every height from `h + 1` to `h + 3,599`, and valid again from `h + 3,600` with nothing written to clear it. Transfers are never halted (invariant 28). *(external vectors: crates/node/tests/exploit_replays.rs)*

## Suite retirement

A suite that reaches its sunset height (WIN-2) stops signing at that height.
These rules move what its accounts hold to the keys they registered, without
a halt ([ADR-199](../docs/adr/ADR-199-zero-downtime-suite-retirement.md);
the rules of `maya_crypto_pq::agility::migration`, run over node state).
Payload tag 75, layer 27, prefix `sr:` (spec/11 R1-R3).

- **RET-1** A retirement payload is `0 suite commitment[32]` (commit a recovery key), `1 suite commitment[32]` (rotate) or `2 owner[32]` (claim). A commitment is the 32-byte address the upgraded key controls. An unknown action or suite byte is a decode error. A retirement action is never executed from a sealed envelope, and no breaker halts it. *(external vectors: crates/node/src/core/retirement_payload.rs)*
- **RET-2** Commit and rotate register `sr:a:<sender>` = `1 ‖ signer suite ‖ recovery suite ‖ commitment[32]`, where the signer suite is the transaction's suite tag (`0x30` for an untagged hybrid frame; a multisig sender is refused). The recovery suite must be `Active` at the height. A registration that already names a different key may be replaced only while the signer suite is `Active`; once it is deprecated, only the same key may be re-stated. Rotation also moves the sender's whole balance, after the fee, to the commitment address, which must differ from the sender. *(external vectors: crates/node/tests/suite_retirement_tests.rs)*
- **RET-3** After every transaction and the end-of-block passes before the invariant guard, if any scheduled suite is at sunset, the sweep reads the cursor `sr:c` and examines at most `SWEEP_BUDGET_PER_BLOCK` = 256 committed `sr:a:` keys after it, in key order. For each whose signer suite is at sunset and whose account balance is non-zero, the balance moves into `sr:v:<address>` = `1 ‖ from suite ‖ recovery suite ‖ commitment[32] ‖ balance:u256le`, added to any balance already there, and the account balance becomes zero (its nonce is kept). The cursor becomes the last examined address when 256 were examined, and is deleted otherwise. With no suite at sunset the sweep reads and writes nothing. *(external vectors: crates/node/tests/suite_retirement_tests.rs)*
- **RET-4** A claim of `owner` succeeds only if `sr:v:<owner>` exists, the transaction's sender address and signer suite equal its commitment and recovery suite, and that suite is `Active`. It deletes the entry and credits its balance to the sender. Any other claim is refused, so a key of the retired suite can never open an entry. *(external vectors: crates/node/tests/suite_retirement_tests.rs)*
- **RET-5** An account that registered nothing is never swept; it is frozen by the sunset itself (TX rules refuse a signature of a sunset suite). *(external vectors: crates/node/tests/suite_retirement_tests.rs)*
- **RET-6** `sr:v:` balances are native coin held by the protocol: the conservation guard counts their change like any other escrow (invariant 28). *(external vectors: crates/node/tests/suite_retirement_tests.rs)*

## Gaps

- ROOT-5 is pinned by the accounts-only vectors: the node folds every layer it has and must still reproduce the reference's accounts-only root. No vector yet populates a layer.
- The end-of-block passes (sealed swaps, trading, oracle, governance,
  invariant guard) run after the transfers; with no records they are inert,
  which is what the vectors exercise. Their own rules are specified by code.
- The sparse accounts tree (stateless mode, dark) has no vectors.
