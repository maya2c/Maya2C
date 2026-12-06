# 3. State transition — v0.4.1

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
- **WIN-4** An invariant-guard anomaly tripped at height `h` halts its module for `BREAKER_BLOCKS` = 3,600 blocks: a transaction of that module's kinds is refused with `ModuleHalted` at every height from `h` to `h + 3,599`, and accepted again from `h + 3,600` with nothing written to clear it. Transfers are never halted (invariant 28). *(external vectors: crates/node/tests/exploit_replays.rs)*

## Security council

Present only when genesis names a council. Node: `StateDB::apply_council`,
`core::council_payload`. Constants: `crates/governance/src/limits.rs`.
Reference: `crates/spec-ref/src/council.rs`, vectors `tests/council.json`.

The reference models part of the council: the member digest and approval
signing message (CNL-1, CNL-8), the version 4 and version 5 record bytes
without a pending rotation (CNL-4, CNL-9), and the refusal order term, then
expiry, then nonce, then approvals (CNL-9, CNL-8, CNL-1). The node replays the
layouts in `conformance.rs` and the refusal order through `apply_block` in
`council_expiry_tests.rs`; `verifier-ts` recomputes all of them. Pauses,
resumes, sunsets, rotations and the term renewal remain node-tested only
(see Gaps).

- **CNL-1** A council action lands only with at least `threshold` approvals from distinct members of the council in force at the block's height, each naming a council suite (`COUNCIL_SUITES`, ML-DSA-65 today; CRY-7) and signing the council domain (`maya2c/security-council/v4`), the chain tag, the BLAKE3 digest of the member set in force (`n:u64 (suite:u8 key)*n`, derive-key context `maya2c/security-council/members/v1`), the action, the record's current nonce and the action's `expires_at:u64` (CNL-8); an approval given under any other member set does not verify. The action's wire form is `kind nonce:u64 expires_at:u64 n:u64 (member:u8 suite:u8 sig)*n`. Domain v3 (the same message without `expires_at`) is retired and verifies nothing. A landed action advances the nonce by one. Known answers for the digest and the signing message: `council_payload::tests::known_answer_*`. *(external vectors: crates/node/tests/council_pause_tests.rs)*
- **CNL-2** A council pause or resume naming Governance (module tag 4) is refused. *(external vectors: crates/node/tests/council_pause_tests.rs)*
- **CNL-3** A council pause of a module is refused before the end of the last council pause of that module plus `COUNCIL_RENEWAL_COOLDOWN_BLOCKS`; a council resume ends the pause at its own height, and is refused when no breaker record of the module holds at that height, so it spends no nonce and starts no cooldown. That end is the one the council record keeps for the module; an automatic breaker trip of the module does not change it. A council sunset is refused before the council's last sunset height plus the same cooldown. *(external vectors: crates/node/tests/council_pause_tests.rs)*
- **CNL-4** A council rotation names 1 to 32 distinct valid keys, each with its council suite byte, and a threshold above half of them and at most all of them, and an activation from `COUNCIL_ROTATION_LEAD_BLOCKS` to `MAX_SCHEDULE_HORIZON_BLOCKS` after the block that carries it. It carries one acceptance per new member, in member order, each with its suite byte: that member's signature over the rotation-accept domain, the chain tag and the rotation (whose keys carry their suite bytes); one that does not verify refuses the rotation. It replaces any pending rotation. From the activation height the new members and threshold are the council in force, the record's nonce advances by one at that handover, and the record's renewal cooldowns carry over unchanged. The record is version 4 (`threshold max_pause:u64 nonce:u64 expires_at_height:u64 n:u64 (suite key)*n`) until the council first pauses, resumes, sunsets or rotates, and version 5 (the same base, then the last sunset, the pending rotation and the pause ends) from then on; a version 5 record with all three empty does not decode, and the retired versions 2 and 3 (the same layouts without `expires_at_height`) do not decode. A rotation carries the term over unchanged. Known answers for the acceptance message and both record versions: `council_payload::tests::known_answer_rotation_acceptance_message`, `council::tests::known_answer_record_version_4` and `_5`. *(external vectors: crates/node/tests/council_pause_tests.rs)*
- **CNL-6** While an automatic breaker trip of a module (any invariant but the council pause) holds at the block's height `h`, a council pause of it writes the trip's record with its end raised to the later of the trip's end and the pause's, and the council record keeps the pause's own end for the cooldown. A council resume of that module is refused while `h < tripped_at + BREAKER_BLOCKS` (the trip's own window), and from that height it ends what remains, which is a council pause the trip absorbed (owner decisions 2026-11-30 #19 option B and #20). *(external vectors: crates/node/src/state/council.rs)*
- **CNL-7** An automatic breaker trip at the end of a block writes the trip's record from the block's height with its end the later of the height plus `BREAKER_BLOCKS` and the end of any breaker record of the module holding at that height, so a trip in the block that carried a council pause does not shorten the pause. *(external vectors: crates/node/src/state/invariant_guard/anomaly.rs)*
- **CNL-8** Every council action carries `expires_at`, inside the signed bytes (CNL-1), and is checked by STF-9 as a kind that requires an expiry, with `max_ahead = MAX_COUNCIL_ACTION_TTL_BLOCKS` = 86,400: zero is `ExpiryMissing`, `expires_at < h` is `Expired`, and `expires_at - h > 86,400` is `ExpiryTooFar` (owner decision 2026-11-30 #7). A refused action spends no nonce. *(external vectors: crates/node/tests/council_expiry_tests.rs)*
- **CNL-9** Every council action at a height at or after the council's `expires_at_height` is refused, before its expiry, nonce or approvals are read (hook X16). A genesis council's `expires_at_height` is from `MIN_COUNCIL_TERM_BLOCKS` = 2 x `MIN_UPGRADE_LEAD_BLOCKS` = 5,184,000 to `MAX_COUNCIL_TERM_BLOCKS` = `MAX_SCHEDULE_HORIZON_BLOCKS` = 31,536,000; outside that the genesis is refused. No council action moves it. A governance proposal may carry a council term (bit 1 of the section mask after its changes, then `expires_at_height:u64`; bit 0 is the schedule entry, and any other bit does not decode); it is refused at proposal and expires at execution unless a council exists and the new end is from `MIN_COUNCIL_TERM_BLOCKS` to `MAX_COUNCIL_TERM_BLOCKS` after the height checked (`executable_from` at proposal, the executing height at execution) and not below the end in force. Executing it changes only the record's `expires_at_height`. *(external vectors: crates/node/tests/council_expiry_tests.rs)*

## Gaps

- `tests/council.json` covers the council's signed bytes, its record bytes and its refusal order (CNL-1, CNL-4, CNL-8, CNL-9). The effects of each kind (CNL-2, CNL-3, CNL-6, CNL-7, the rotation handover in CNL-4 and the renewal in CNL-9) have no reference-crate vectors; the node tests cited are the only evidence, and `cargo xtask spec-coverage --strict` counts them covered because of the external-vectors label (tracked in BACKLOG.md, P2). CNL-1 to CNL-4 were added in 0.2.1, CNL-6 and CNL-7 in 0.2.2 (numbered CNL-5 and CNL-6 there; CNL-5 is the rotation floor, PR #761), and CNL-8 and CNL-9 in 0.4.1 (0.3.1 on PR #627 before it was merged with 0.4.0), before genesis, without a MIP; `spec/mips/` holds no MIP for any rule yet, and the process starts with the first change after genesis.
- The rotation acceptance message, the sunset and rotate kinds' bytes, and a version 5 record holding a pending rotation are not in `tests/council.json`; they are pinned by known-answer tests: `council_payload::tests::known_answer_*` (`crates/node/src/core/council_payload.rs`) and `council::tests::known_answer_record_*` (`crates/node/src/state/council.rs`), computed by a separate model.
- CNL-8 bounds the window left when a council action lands, not the time since it was signed (the note under STF-9). A quorum can still sign an action for a far `expires_at` and hold it; it then lands only inside the last 86,400 blocks before that height, and only if no council action has advanced the nonce meanwhile. Closing that needs a recent-block anchor in the signed bytes, which needs the apply path to read a canonical block hash by height; neither exists yet.
- STF-9 is pinned by `"fn": "expiry"` vectors on the comparison alone, against `core::expiry::check`. No frame carries `valid_until` yet, so no vector applies an expired transaction or council action through `StateDB::apply_block`; those come with the frames.
- STF-9 does not bound how long a required-expiry action may be held between signing and landing, only the window left when it lands (see the note under STF-9). The council action's signed format (CNL-8) carries no anchor; see the CNL-8 gap above.

- ROOT-5 is pinned by the accounts-only vectors: the node folds every layer it has and must still reproduce the reference's accounts-only root. No vector yet populates a layer.
- The end-of-block passes (sealed swaps, trading, oracle, governance,
  invariant guard) run after the transfers; with no records they are inert,
  which is what the vectors exercise. Their own rules are specified by code.
- The sparse accounts tree (stateless mode, dark) has no vectors.
