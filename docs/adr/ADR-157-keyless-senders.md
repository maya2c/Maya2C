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
- The check runs first in `StateDB::stage_transaction`, before the nonce read and the signature verification, and first in `Mempool::admit`. Because it precedes TX-1, a transaction from a keyless address is refused even when its signatures verify. That is the case the rule exists for.
- Moving the check earlier changes no accept set. It only fixes which error a transaction that breaks several rules reports.
- Paying a keyless address (a fee, a burn, a bond) stays valid. Protocol rules that move value out of these addresses (mining payouts, fee distribution) are not transactions, so the rule does not touch them.
- `PROMISE_BOND` follows the existing reserves' form, an ASCII tag rather than a hash output: it reads plainly in an explorer, and it is visibly not a key's address. Whether genesis funds it, and with how much, is a separate decision. The address never sends either way.
- A block carrying such a transaction is an invalid block for peer scoring (`classify_import`), like a bad nonce.

## Verification

- `crates/node/tests/keyless_sender_tests.rs`: each address is refused; a key's address is not; the list is the four reserves; the spec vectors refuse exactly the node's list; both entry points call the check before they first use the sender; paying all four is admitted and applies.
- Vectors in `spec/tests/state_transitions.json` (`keyless-*`), produced by `crates/spec-ref` from its own copy of the list and replayed by `spec/verifier-ts/verify.ts`. The node runner (`crates/node/tests/conformance.rs`) cannot sign for a keyless sender, so for those cases it checks the node's refusal of the named address and index instead.

## What is not done

- No end-to-end test drives a keyless sender through `apply_block`: no key exists for one. The wiring is pinned by a source check instead, and that check fails if the call is removed or moved after the first use of the sender.
- The promise-bond allocation, its amount and its transaction kind are not part of this decision.
