# ADR-143: Signatures name their wire version and suite; headers reserve a hash id

**Status:** Accepted (2026-11-15). Eric 2026-11-14 MCQ, "all format fixes".
A transaction-validity and header-validity rule, taken before genesis.
**Date:** 2026-11-15
**Amended by ADR-155 (2026-11-24):** the header grew to 177 bytes, a 32-byte
reserved extension root after the version byte. The hash-id nibble of this ADR
is unchanged; "no header byte changes" below held for this ADR's field alone.

## Context

Two format gaps were cheap to close before genesis and expensive after it.

**What a signature commits to.** The signed message was
`domain ‖ chain_tag ‖ body`. The wire version was not in it, and for
versions 5 and 6 neither was the suite: the hybrid `0x30` was implied by the
version. Nothing replays today, and this ADR says so plainly: v5 and v6 share
a domain but differ by the payload tag (a v6 frame always carries one), and
v7 and v8 have their own domains. What was missing is the rule that makes
that hold by construction. A later version that reuses a domain — the v13
sponsored frame ADR-135 reserves is the obvious candidate — would have had to
get the separation right by layout alone. The header is defence in depth:
even the closest pair today, a hybrid key signing a v5 transfer and the same
key in a suite-`0x30` envelope (invariant 30) signing a v7 one, is already
separated by domain (`tx.v5` against `tx.suite.v3`) and by v7's body, which
puts `suite ‖ pk_len` before the key. The two cross-version tests in
`signed_header_tests.rs` are regression pins for that pair; they pass with or
without TX-6.

**What a migration off BLAKE3 would need.** `docs/CRYPTO_WATCH.md` §4 has a
rehearsed procedure (`crates/node/tests/hash_migration_rehearsal.rs`) for
re-committing state under a new hash at an epoch E, but no header said which
hash it was under. A light client could only learn E from somewhere else.

## Decision

### 1. The signed header (TX-6)

Every signed message is

```text
domain ‖ chain_tag ‖ wire_version:u8 ‖ suite:u8 ‖ body
```

| Version | Domain | Suite byte |
|---|---|---|
| 5, 6 | `custom-l1-node.tx.v5` | `0x30` |
| 7 | `custom-l1-node.tx.suite.v3` | the frame's suite |
| 8 | `custom-l1-node.tx.multisig.v3` | `0x00`: each key names its suite in the policy, which the body covers |

The version signed is the one the frame's encoder writes. For versions 5 and
6 both take it from `Transaction::wire_version`, the function `to_bytes` uses;
for 7 and 8 the module encoder and signer write the same constant
(`WIRE_VERSION_SUITE`, `WIRE_VERSION_MULTISIG`), and must, because a v7 draft is
signed before its `suite_auth` is set. `signed_header_tests.rs` pins the header
of all four. The domains moved
(`tx.v4`, `tx.suite.v2`, `tx.multisig.v2` before) so that no message under the
old layout can be read under the new one, on any genesis. The txid is
unchanged: it already hashes a kind byte and the signatures.

### 2. The header hash id (CON-16)

The header's version byte (ADR-063, offset 144) is split:
`hash_id << 4 | layout`. `HashId` is a closed `#[repr(u8)]` enum with one
value, `Blake3 = 0`; any other id is refused at decode
(`unknown header hash id`), after the layout check, so the existing CON-10
vectors keep their errors. The hash id names the hash the header's block id,
proof-of-work seed, `tx_root` and `state_root` are computed under.

### Where a hash id is, and where it is not

The places are the ones a migration has to tell apart without consulting the
schedule. Everything else is computed at a height, by execution, and a
scheduled upgrade (ADR-082) already changes what execution does at a height.

| Commitment | Selector | Why that is enough |
|---|---|---|
| block id, PoW seed, `tx_root`, `state_root` | header hash id (new) | A header is read before its height is trusted. A light client must know the hash from the header's own bytes, and the CRYPTO_WATCH bridge block at E is the first header with a new id. |
| txid | wire version (now signed) | A new id hash is a new wire version activated by the schedule, like v7 was. Because the version is signed (§1), an old frame cannot be re-read as the new one. |
| sender address | suite (now signed) | `suite_address` is per suite. A new address hash is a new suite id, which invariant 29 already makes a code change plus a scheduled activation, and the agility migration window moves funds to it. |
| address text | Bech32m version symbol (ADR-081) | Already reserved; only 0 is defined. |
| stored ids (contracts, channels, pools, orders) | none | Names, derived once during execution at a height. They keep the hash they were made under; new ones follow the schedule. |

### Rejected

- **A 146th header byte.** `HEADER_LEN` = 145 is hard-coded in the GPU miner
  (`hal/cuda-miner/src/hash.rs`), the pool miner, Stratum V2, the light
  client, CON-1 and CON-12. (`hal/ebpf-net`'s `HEADER_LEN` is its own 56-byte
  relay datagram header and parses no block header.) This weighed only this
  ADR's field; the 177-byte header of #705 / ADR-155 supersedes it. The version byte was already strict (any non-zero value
  refused), so its high nibble costs no byte and changes no accepted header.
- **A hash id byte on every transaction frame.** It would duplicate the
  version, change every frame layout, and give a frame two fields that must
  agree. The signed version does the job.
- **A wider address.** `ADDRESS_LEN` = 32 is in every output, every state key
  and every wallet; the suite already selects the derivation.

## Consequences

- Every signature changes; every txid of a real signed transaction changes
  with it (the id hashes the signatures). Re-genesis is planned, so no
  persisted signature is lost. The Ledger parity fixture is regenerated and the
  device's review parses the header (`apps/ledger-maya2c/src/review.rs`).
- No header byte changes from this ADR (ADR-155 later added the extension
  root): every header valid before is valid now, and every
  one refused before is refused now; only the error for a high nibble changed.
- A hash migration remains RESEARCH (CRYPTO_WATCH §4). This ADR reserves the
  field; it implements no second hash.

Pinned by `crates/node/tests/signed_header_tests.rs`, `spec/tests/encoding.json`
(`signing_bytes_blake3`) and `spec/tests/consensus.json` (`header-hash-id-*`).

## Amendment 2026-12-01: signed terms, `valid_until` and `flags` (TX-7)

Owner decision 2026-11-30 #4 (a signed transaction carries an expiry height)
and hook X5 (a reserved claim-window flag), both before genesis. Taken in this
ADR rather than a new one because it is the same change: what every
transaction signature commits to, decided while no signature under the
ADR-143 layout has been persisted.

**Decision.** Every frame, versions 5, 6, 7 and 8, carries
`valid_until_u64 ‖ flags_u8` right after its nonce: in the wire encoding, in
the signed body and so in the id. The signing domains stay `tx.v5`,
`tx.suite.v3` and `tx.multisig.v3`: this PR introduced them and nothing was
ever signed under the layout without the terms.

- A transaction is invalid at a height above a non-zero `valid_until`, valid
  at `height == valid_until`; `0` is no expiry. A signed action must not land
  months after its signer gave up on it, and since the field is signed a
  relayer can neither extend nor remove it.
- `flags` must be `0`. Bit 0 (`TX_FLAG_CLAIM_WINDOW`) is reserved for a claim
  window; no bit is active, so every set bit is refused. Any value decodes:
  validity is a rule of the height, so turning a bit on later is an
  activation in the binary that implements it, not a decoder change or a
  new frame.
- One check, `Transaction::check_signed_terms(height)`, runs first in
  `verify_at` (apply, mempool admission, block pre-checks) and in the
  verified-signature cache before it answers from memory: the cache key has
  no height, so a cached signature must not let an expired frame through.
  The height-free `verify` checks the flags.
- The mempool refuses an expired transaction at admission (tip + 1) and,
  on a DAG-BFT node, evicts every pooled entry past its expiry each committed
  round (`Mempool::settle_round`). The proof-of-work devnet miner settles no
  rounds, so there an expired entry holds pool room until displaced; block
  building and staging still refuse it.

**All four versions, not only the default.** The launch wallets sign v5/v6,
the default account suite is the v7 `0x30` envelope, and multisig accounts
sign v8. An expiry only some frames can carry would be a field wallets cannot
rely on, and adding it to the rest after genesis would be a new wire version
each.

**Rejected.** An expiry in a payload: transfers carry no payload, and the
v5 transfer is the frame that most needs it. A flags field without a reserved
bit: the claim window needs exactly one signed bit, and reserving it costs
nothing now.

**Consequences.** Every frame grows by 9 bytes. Every signature and txid
changes again; re-genesis is planned. The Ledger review parses and shows the
expiry and refuses a set flag, and so does the desktop wallet's confirmation
screen. The comparison is the shared expiry rule (STF-9):
`check_signed_terms` calls `core::expiry::check` with `Require::Optional`
today; the council path adopts it in a later change.

Pinned by `crates/node/tests/signed_header_tests.rs` (`a_transaction_is_valid_at_its_valid_until_and_refused_one_block_later`,
`a_set_flag_is_refused_at_every_height_and_by_the_height_free_verify`,
`valid_until_and_flags_are_signed_in_every_version`,
`a_v5_signature_with_one_expiry_does_not_authorize_a_v7_frame_with_another`,
`the_apply_path_applies_at_valid_until_and_refuses_one_block_later`,
`the_mempool_refuses_an_expired_transaction_and_evicts_one_that_expires`),
`spec/tests/encoding.json`, the `tx_terms` vectors in
`spec/tests/state_transitions.json` and the Ledger parity fixture.

**Registry (spec/11, ADR-156).** R11 lists `tx.v5`, `tx.suite.v3` and
`tx.multisig.v3` as the live transaction domains; R11a is the flag-bit table
(bit 0 reserved for the claim window, hook X5, activating with feature bit 50
`CLAIM_WINDOW`); R12's annex types 1 (`valid_until`) and 2 (claim flag) are
`never`, because the signed body carries both and an annex copy could
disagree with it; R10's `HashId` is this ADR's. `reservation_table_tests`
holds the code to all four. The registry PR (#729) merges first; this one
carries its tables and changes only those rows.
