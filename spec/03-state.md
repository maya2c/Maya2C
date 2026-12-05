# 3. State transition — v0.2.0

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

## Signed-action expiry

A signed action may carry an expiry height `valid_until: u64` inside its signed
bytes: the last block height its signer accepts. Every transaction frame
carries the field (TX-7) and its check calls this rule with an optional expiry;
the council action gains the field in a later change (owner decisions
2026-11-30 #4 and #7). This rule is the one comparison all of them call. Reference:
`crates/spec-ref/src/stf.rs` `check_expiry`. Node: `core::expiry::check`.

- **STF-9** An action applied in a block at height `h` is checked in this order, and the first clause that fails is the result: (1) when the action's kind requires an expiry (a council action), `valid_until = 0` is `ExpiryMissing`; (2) a non-zero `valid_until < h` is `Expired`, and `valid_until = h` is still valid; (3) when the kind requires an expiry, `valid_until − h` greater than the kind's compiled horizon `max_ahead` is `ExpiryTooFar`. For a kind that does not require one (a transaction), `valid_until = 0` means no expiry. Heights only: no clock enters the rule.

Clause (3) bounds the window that *remains* at `h`, not the time since the action was signed: the rule has no input that says when signing happened. An action signed with `valid_until` far in the future is `ExpiryTooFar` until `h ≥ valid_until − max_ahead`, and is then accepted through `valid_until` (vectors `expiry-required-presigned-far-future-*`). A rule that bounds a signature's age needs a recent-block anchor (height and hash) inside the signed bytes, checked against the canonical chain by the caller; STF-9 does not provide one.

## Shielded pool activation

- **SHL-1** A shielded join-split executes only in a block whose height is at or above the genesis's `shielded_activation_height`; below it, or when the genesis names no height at all, the join-split makes its block invalid and nothing moves. An absent field means never (`u64::MAX`, Eric 2026-11-24, P4); a named field is folded into the genesis id (ADR-037), an absent one is not. *(external vectors: crates/node/tests/genesis_tests.rs)*

## State root

- **ROOT-1** An account's leaf is `blake3(0x00 ‖ address ‖ balance_u256 ‖ nonce_u64)`: the balance as 32 bytes little-endian (ADR-046), the nonce as 8. *(positive only: defines a value)*
- **ROOT-2** An internal node is `blake3(0x01 ‖ left ‖ right)`. *(positive only: defines a value)*
- **ROOT-3** Leaves are paired left to right; an unpaired last node is promoted unchanged, not duplicated; this repeats until one node remains. With no leaves the root is 32 zero bytes. *(positive only: defines a value)*
- **ROOT-4** Leaves are ordered by ascending address. With no other state layer present, the state root is this accounts root. *(positive only: defines a value)*
- **ROOT-5** Each further layer (channels, notes, trading, governance, …) is folded in, in the order `state::proof::LAYER_ORDER` lists (the order `StateDB::state_layers` folds: channels, then the record layers in `RECORD_LAYERS` order, with stateless `sl:` before upgrade-schedule `up:`, then shielded, contracts, nullifiers; not the `StateLayer` declaration order), only once it holds a record, so a chain that never used a layer keeps the root it always had. *(positive only: defines a value)*

## Gaps

- STF-9 is pinned by `"fn": "expiry"` vectors on the comparison alone, against `core::expiry::check`. Transaction frames v5 to v8 carry `valid_until` (TX-7) and the node's transaction check calls this function; no vector yet applies an expired transaction or council action through `StateDB::apply_block`, so the apply-path cases are pinned by `crates/node/tests/signed_header_tests.rs` for transactions and come with the council frame for council actions.
- STF-9 does not bound how long a required-expiry action may be held between signing and landing, only the window left when it lands (see the note under STF-9). The council action's signed format decides whether an anchor closes that.
- ROOT-5 is pinned by the accounts-only vectors: the node folds every layer it has and must still reproduce the reference's accounts-only root. No vector yet populates a layer.
- The end-of-block passes (sealed swaps, trading, oracle, governance,
  invariant guard) run after the transfers; with no records they are inert,
  which is what the vectors exercise. Their own rules are specified by code.
- The sparse accounts tree (stateless mode, dark) has no vectors.
