# ADR-157: Keyless protocol addresses never send

- **Status:** accepted, 2026-12-01. Lands before genesis.
- **Decision owner:** Eric, owner decision 2026-11-30 (hook X14, keyless entry).
- **Related:** ADR-029 (fee collector), ADR-044 (mining reserve), ADR-013 (hybrid signatures), spec/03 STF-11.

## Context

Four addresses hold value that protocol rules alone move:

| Address | Holds | Form |
|---|---|---|
| `MINING_RESERVE` (`state/mining.rs`) | the unissued supply | ASCII `maya2c/mining/reserve/v1`, zero-padded |
| `FEE_COLLECTOR` (`state/fees.rs`) | fees awaiting distribution | ASCII `maya2c/fee/collector/v1`, zero-padded |
| `FEE_SINK` (`state/shielded.rs`) | burned fees and slashed stake | 32 zero bytes |
| `PROMISE_BOND` (`state/keyless.rs`, new) | the promise-bond reserve, if genesis funds one | ASCII `maya2c/promise/bond/v1`, zero-padded |

A transaction's sender is derived from the keys that signed it (`Transaction::sender`): a hash of the hybrid key pair, of a suite key, or of a multisig policy. None of the four is such a hash, so nobody can sign for them today. That property follows from the address derivation. No rule stated it, and nothing would refuse a transaction from one of these addresses if a future suite, policy format or derivation ever produced it.

## Decision

**A transaction whose derived sender is a keyless protocol address is invalid, before every other rule (STF-11). The mempool refuses the same transactions.**

- The list is compiled (`state::keyless::KEYLESS`), not stored. Every node refuses the same senders from block 0, and no governance action can remove an entry. Adding an address is a consensus change with a vector.
- The check runs first in `StateDB::stage_transaction`, before the nonce read and the signature verification, and first in `Mempool::admit` and `Mempool::validate` (the preflight), so all three give one verdict. Because it precedes TX-1, a transaction from a keyless address is refused even when its signatures verify. That is the case the rule exists for.
- Moving the check earlier changes no accept set. It only fixes which error a transaction that breaks several rules reports.
- Paying a keyless address (a fee, a burn, a bond) stays valid. Protocol rules that move value out of these addresses (mining payouts, fee distribution) are not transactions, so the rule does not touch them.
- The stateless verifier (`state::stateless::verify_block_under`, which `maya-light-client` calls) is a second implementation of the transfer rules, so it applies the same list: once the body matches `tx_root` and before it reads the witness or a signature, a keyless sender makes the block `Invalid`. Without this a light client would accept a block that full nodes refuse. `maya-stateless-core::apply_transfer` stays a transfer primitive with no sender policy; the node and the light client reach it only through `verify_block_under`.
- `PROMISE_BOND` follows the existing reserves' form, an ASCII tag rather than a hash output: it reads plainly in an explorer, and it is visibly not a key's address. Whether genesis funds it, and with how much, is a separate decision. The address never sends either way.
- This departs from the build map, which proposed `blake3_derive("maya2c promise bond v1", "")` for `PROMISE_BOND`. A hash output looks like any key's address, so an explorer could not tell it from an account, and the map's own note left open how the other reserves were derived; they turned out to be ASCII tags, and one form for all four is easier to audit. The tag strings are listed in spec/11 R11 so no future domain reuses one.
- A block carrying such a transaction is an invalid block for peer scoring (`classify_import`), like a bad nonce.

## Verification

- `crates/node/tests/keyless_sender_tests.rs`: each address is refused; a key's address is not; the list is the four reserves; the spec vectors refuse exactly the node's list; the full node's entry points (`stage_transaction`, `Mempool::admit`, `Mempool::validate`) and the stateless verifier call the check before they first use the sender, and the stateless refusal is `Invalid`; paying all four is admitted and applies. `every_path_that_acts_for_a_sender_starts_at_the_check` closes the route set over every file in `crates/node/src`: `Transaction` has no sender field, payload dispatch (`apply_kind`) is called only from `stage_transaction`, `apply_kind_for` only from `apply_kind` and the sealed reveal, an envelope's sender is written only by `stage_envelope` (itself reached only from `apply_kind_for`), and the stateless transfer runs only in `verify_block_under`. A new caller of any of these fails the test until it is reviewed against STF-11.
- Vectors in `spec/tests/state_transitions.json` (`keyless-*`), produced by `crates/spec-ref` from its own copy of the list and replayed by `spec/verifier-ts/verify.ts`. The node runner (`crates/node/tests/conformance.rs`) cannot sign for a keyless sender, so for those cases it checks the node's refusal of the named address and index instead.

## What is not done

- No end-to-end test drives a keyless sender through `apply_block` or `verify_block_under`: no key exists for one. The wiring is pinned by a source check instead, and that check fails if a call is removed or moved after the first use of the sender. A new caller of `apply_kind`, `apply_kind_for`, `stage_envelope` or the stateless transfer fails the closure test; a new route that debits an account by some other function would not, and has to call `keyless::check_sender` itself.
- The promise-bond allocation, its amount and its transaction kind are not part of this decision.
