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
