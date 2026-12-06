# 3. State transition — v0.2.1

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

## Security council

Present only when genesis names a council. Node: `StateDB::apply_council`,
`core::council_payload`. Constants: `crates/governance/src/limits.rs`.

These rules are node-tested only. `spec-ref` does not model the council, so
no reference-generated vector in `tests/` exercises them; the cited file is
the node's own test suite, and `spec-coverage` checks only that it exists
(see Gaps).

- **CNL-1** A council action lands only with at least `threshold` approvals from distinct members of the council in force at the block's height, each naming a council suite (`COUNCIL_SUITES`, ML-DSA-65 today; CRY-7) and signing the council domain (`maya2c/security-council/v3`), the chain tag, the BLAKE3 digest of the member set in force (`n:u64 (suite:u8 key)*n`, derive-key context `maya2c/security-council/members/v1`), the action and the record's current nonce; an approval given under any other member set does not verify. A landed action advances the nonce by one. Known answers for the digest and the signing message: `council_payload::tests::known_answer_*`. *(external vectors: crates/node/tests/council_pause_tests.rs)*
- **CNL-2** A council pause or resume naming Governance (module tag 4) is refused. *(external vectors: crates/node/tests/council_pause_tests.rs)*
- **CNL-3** A council pause of a module is refused before the end of the last council pause of that module plus `COUNCIL_RENEWAL_COOLDOWN_BLOCKS`; a council resume ends the council's pause of the module at its own height. That end is the one the council record keeps for the module; an automatic breaker trip of the module does not change it. A council sunset is refused before the council's last sunset height plus the same cooldown. *(external vectors: crates/node/tests/council_pause_tests.rs)*
- **CNL-4** A council rotation names 1 to 32 distinct valid keys, each with its council suite byte, and a threshold above half of them and at most all of them, and an activation from `COUNCIL_ROTATION_LEAD_BLOCKS` to `MAX_SCHEDULE_HORIZON_BLOCKS` after the block that carries it. It carries one acceptance per new member, in member order, each with its suite byte: that member's signature over the rotation-accept domain, the chain tag and the rotation (whose keys carry their suite bytes); one that does not verify refuses the rotation. It replaces any pending rotation. From the activation height the new members and threshold are the council in force, the record's nonce advances by one at that handover, and the record's renewal cooldowns carry over unchanged. The record is version 2 (`threshold max_pause nonce n (suite key)*n`) until the council first pauses, resumes, sunsets or rotates, and version 3 (the same base, then the last sunset, the pending rotation and the pause ends) from then on; a version 3 record with all three empty does not decode. Known answers for the acceptance message and both record versions: `council_payload::tests::known_answer_rotation_acceptance_message`, `council::tests::known_answer_record_version_2` and `_3`. *(external vectors: crates/node/tests/council_pause_tests.rs)*
- **CNL-5** A council rotation is refused when it names fewer than 3 members, a threshold below the smaller of the threshold in force and the genesis council's threshold, or a threshold more than one below the threshold in force (owner decision 2026-11-30 #18; `maya_governance::council_floor`). The genesis threshold is the record `g:council-genesis` = `1 threshold`, seeded with the council and never written again; a chain whose council has no such record cannot rotate. *(external vectors: crates/node/tests/council_pause_tests.rs)*

## Gaps

- CNL-1 to CNL-4 have no reference-crate vectors: `spec-ref` has no council model, and the node tests cited are the only evidence. `cargo xtask spec-coverage --strict` counts them covered because of the external-vectors label, not because conformance vectors exist (tracked in BACKLOG.md, P2). They were added in 0.2.1, before genesis, without a MIP; `spec/mips/` holds no MIP for any rule yet, and the process starts with the first change after genesis.
- The byte layouts CNL-1 and CNL-4 name (the member-set digest, the approval signing message, the rotation acceptance message and the version 2 and version 3 council records) are pinned by known-answer tests until `spec-ref` gains a council model: `council_payload::tests::known_answer_*` (`crates/node/src/core/council_payload.rs`) and `council::tests::known_answer_record_*` (`crates/node/src/state/council.rs`).
- CNL-3 does not yet say what a council pause or resume does to a module whose breaker record holds an automatic trip. Today either one overwrites the trip. Owner decision 2026-11-30 #19/#20 supersedes that: no council action lifts a trip in force, and a resume is refused while the height is below the trip height plus `BREAKER_BLOCKS`. The rule and its test land with PR #627 (L6.4).
- CNL-5 (the rotation floor) holds with the strict majority of CNL-4, so a council at 3-of-5 cannot rotate to 2-of-4 even where the floor alone would allow it: 2 of 4 is not a majority. The genesis council itself may still be 1-of-1 or 2-of-2; CNL-5 binds rotations only.

- ROOT-5 is pinned by the accounts-only vectors: the node folds every layer it has and must still reproduce the reference's accounts-only root. No vector yet populates a layer.
- The end-of-block passes (sealed swaps, trading, oracle, governance,
  invariant guard) run after the transfers; with no records they are inert,
  which is what the vectors exercise. Their own rules are specified by code.
- The sparse accounts tree (stateless mode, dark) has no vectors.
