# 3. State transition — v0.3.1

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

## Signed-action expiry

A signed action may carry an expiry height `valid_until: u64` inside its signed
bytes: the last block height its signer accepts. The transaction frames and the
council action gain the field in later changes (owner decisions 2026-11-30 #4
and #7); this rule is the one comparison all of them call. Reference:
`crates/spec-ref/src/stf.rs` `check_expiry`. Node: `core::expiry::check`.

- **STF-9** An action applied in a block at height `h` is checked in this order, and the first clause that fails is the result: (1) when the action's kind requires an expiry (a council action), `valid_until = 0` is `ExpiryMissing`; (2) a non-zero `valid_until < h` is `Expired`, and `valid_until = h` is still valid; (3) when the kind requires an expiry, `valid_until − h` greater than the kind's compiled horizon `max_ahead` is `ExpiryTooFar`. For a kind that does not require one (a transaction), `valid_until = 0` means no expiry. Heights only: no clock enters the rule.

Clause (3) bounds the window that *remains* at `h`, not the time since the action was signed: the rule has no input that says when signing happened. An action signed with `valid_until` far in the future is `ExpiryTooFar` until `h ≥ valid_until − max_ahead`, and is then accepted through `valid_until` (vectors `expiry-required-presigned-far-future-*`). A rule that bounds a signature's age needs a recent-block anchor (height and hash) inside the signed bytes, checked against the canonical chain by the caller; STF-9 does not provide one.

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
mainnet rate (`docs/block-time.md`). The bounds are compiled; no transaction or
proposal moves them (invariant 12). Values decided 2026-12-05 (DECISIONS.md).

- **WIN-1** A proposal's voting period is at least `MIN_VOTING_BLOCKS` = 7,200 and at most `MAX_VOTING_BLOCKS` = 1,500,000 blocks; its timelock is at least `MIN_TIMELOCK_BLOCKS` = 14,400 and at most `MAX_TIMELOCK_BLOCKS` = 3,000,000 blocks. A proposal outside either range is refused when it is made. A passed proposal may execute for `EXECUTION_GRACE_BLOCKS` = 100,000 blocks after `executable_from` and expires unexecuted after that. A `ScheduleUpgrade` activation must be at least `MIN_UPGRADE_LEAD_BLOCKS` after `executable_from + EXECUTION_GRACE_BLOCKS`, so the earliest activation is 2,713,600 blocks after the proposal height. *(external vectors: crates/governance/tests/limits_tests.rs)*
- **WIN-2** A suite deprecation's window, from announcement to sunset, is at least `MIN_MIGRATION_WINDOW` = 2,592,000 blocks, or `MIN_EMERGENCY_WINDOW` = 259,200 blocks when it is marked emergency. A shorter window is refused, at genesis and on chain. *(external vectors: crates/crypto-pq/src/agility/tests.rs)*
- **WIN-3** A security-council suite sunset lies at least `COUNCIL_SUNSET_LEAD_BLOCKS` = `vault::MAX_DELAY_BLOCKS` + `MIN_MIGRATION_WINDOW` = 1,000,000 + 2,592,000 = 3,592,000 blocks after the height it is admitted at; a nearer one is refused (invariant 34). *(external vectors: crates/node/tests/upgrade_schedule_tests.rs)*

## Security council

Present only when genesis names a council. Node: `StateDB::apply_council`,
`core::council_payload`. Constants: `crates/governance/src/limits.rs`.

These rules are node-tested only. `spec-ref` does not model the council, so
no reference-generated vector in `tests/` exercises them; the cited file is
the node's own test suite, and `spec-coverage` checks only that it exists
(see Gaps).

- **CNL-1** A council action lands only with at least `threshold` approvals from distinct members of the council in force at the block's height, each naming a council suite (`COUNCIL_SUITES`, ML-DSA-65 today; CRY-7) and signing the council domain (`maya2c/security-council/v3`), the chain tag, the BLAKE3 digest of the member set in force (`n:u64 (suite:u8 key)*n`, derive-key context `maya2c/security-council/members/v1`), the action and the record's current nonce; an approval given under any other member set does not verify. A landed action advances the nonce by one. Known answers for the digest and the signing message: `council_payload::tests::known_answer_*`. *(external vectors: crates/node/tests/council_pause_tests.rs)*
- **CNL-2** A council pause or resume naming Governance (module tag 4) is refused. *(external vectors: crates/node/tests/council_pause_tests.rs)*
- **CNL-3** A council pause of a module is refused before the end of the last council pause of that module plus `COUNCIL_RENEWAL_COOLDOWN_BLOCKS`; a council resume ends the pause at its own height, and is refused when no breaker record of the module holds at that height, so it spends no nonce and starts no cooldown. That end is the one the council record keeps for the module; an automatic breaker trip of the module does not change it. A council sunset is refused before the council's last sunset height plus the same cooldown. *(external vectors: crates/node/tests/council_pause_tests.rs)*
- **CNL-4** A council rotation names 1 to 32 distinct valid keys, each with its council suite byte, and a threshold above half of them and at most all of them, and an activation from `COUNCIL_ROTATION_LEAD_BLOCKS` to `MAX_SCHEDULE_HORIZON_BLOCKS` after the block that carries it. It carries one acceptance per new member, in member order, each with its suite byte: that member's signature over the rotation-accept domain, the chain tag and the rotation (whose keys carry their suite bytes); one that does not verify refuses the rotation. It replaces any pending rotation. From the activation height the new members and threshold are the council in force, the record's nonce advances by one at that handover, and the record's renewal cooldowns carry over unchanged. The record is version 2 (`threshold max_pause nonce n (suite key)*n`) until the council first pauses, resumes, sunsets or rotates, and version 3 (the same base, then the last sunset, the pending rotation and the pause ends) from then on; a version 3 record with all three empty does not decode. *(external vectors: crates/node/tests/council_pause_tests.rs)*
- **CNL-5** While an automatic breaker trip of a module (any invariant but the council pause) holds at the block's height, a council resume of that module is refused, and a council pause of it writes the trip's record with its end raised to the later of the trip's end and the pause's; the council record keeps the pause's own end for the cooldown. *(external vectors: crates/node/src/state/council.rs)*
- **CNL-6** An automatic breaker trip at the end of a block writes the trip's record from the block's height with its end the later of the height plus `BREAKER_BLOCKS` and the end of any breaker record of the module holding at that height, so a trip in the block that carried a council pause does not shorten the pause. *(external vectors: crates/node/src/state/invariant_guard/anomaly.rs)*

## Gaps

- CNL-1 to CNL-6 have no reference-crate vectors: `spec-ref` has no council model, and the node tests cited are the only evidence. `cargo xtask spec-coverage --strict` counts them covered because of the external-vectors label, not because conformance vectors exist (tracked in BACKLOG.md, P2). CNL-1 to CNL-4 were added in 0.2.1 and CNL-5 and CNL-6 in 0.2.2, before genesis, without a MIP; `spec/mips/` holds no MIP for any rule yet, and the process starts with the first change after genesis.
- STF-9 is pinned by `"fn": "expiry"` vectors on the comparison alone, against `core::expiry::check`. No frame carries `valid_until` yet, so no vector applies an expired transaction or council action through `StateDB::apply_block`; those come with the frames.
- STF-9 does not bound how long a required-expiry action may be held between signing and landing, only the window left when it lands (see the note under STF-9). The council action's signed format decides whether an anchor closes that.

- ROOT-5 is pinned by the accounts-only vectors: the node folds every layer it has and must still reproduce the reference's accounts-only root. No vector yet populates a layer.
- The end-of-block passes (sealed swaps, trading, oracle, governance,
  invariant guard) run after the transfers; with no records they are inert,
  which is what the vectors exercise. Their own rules are specified by code.
- The sparse accounts tree (stateless mode, dark) has no vectors.
