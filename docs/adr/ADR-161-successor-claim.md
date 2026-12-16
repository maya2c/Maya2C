# ADR-161: The successor claim, a signed ownership statement fixed before genesis

- **Status:** proposed, 2026-12-06. Lands before genesis. Spec text, vectors and tests only: no node code signs, verifies or reads a claim, and the domain stays `reserved` in spec/11 R11.
- **Decision owner:** Eric, owner decision 2026-11-30 (hook X17, accepted as mapped). The field meanings below that the hook left open are technical defaults, listed under "Defaults taken here", for his confirmation.
- **Related:** [spec/11-registry.md](../../spec/11-registry.md) R11 and R15 (SCL-1 to SCL-4), ADR-156 (the registry), ADR-036 (the chain tag, TX-5), ADR-007 (signature suites), ADR-030 (vaults), ADR-082 (suite sunsets), ADR-086 (account authority), spec/02 TX-2, spec/08 CRY-2; R13's written promise that an account proof against any finalized root stays verifiable.

## Context

Hook X17 asks that a holder's proof of ownership outlive the network. Its
part (a) is a signing domain, `maya2c.successor-claim.v1`, under which an
account's own key signs a statement naming one finalized state of this chain
and the chain that may honour it next. Parts (b) and (c), a predecessor field
in the genesis config and an `up:` successor record, are separate items (L8.6).

The registry (ADR-156) reserved the domain string. A reserved string is not
yet a format: without fixed bytes, two wallets would write claims that a
successor reads two ways, and a claim signed in the first year could not be
checked later. Fixing the bytes costs nothing at genesis, because this chain
never reads a claim; fixing them after holders have signed claims under an
unwritten format is the case to avoid.

Two risks shaped it. An account key that signs claims must not thereby sign
anything the chain acts on. And a signed claim is a powerful object in the
wrong hands: a phishing site that obtains one names the attacker's key on a
successor.

## Decision

**spec/11 R15 fixes the signed bytes, the validity check, the refusal
order and what a successor must check before it honours a claim. Vectors pin
the first three.**

- **SCL-1, the bytes.** `"maya2c.successor-claim.v1" ‖ chain_tag ‖
  finalized_height (u64 LE) ‖ state_root ‖ address ‖ successor_id ‖
  new_key_commitment`, 193 bytes, every field fixed-width, so no length
  prefix and one encoding per claim.
- **SCL-2, validity.** A claim is `(suite, public_key, bytes, signature)`.
  Checked in order and refused by name: `suite` (live in R14 and allowed on
  mainnet, so never Ed25519), `length`, `domain`, `address` (the
  suite-tagged address of the key, or for `0x30` also TX-2's untagged
  address, so that the v5/v6 hybrid accounts that exist today can claim),
  `signature` (the suite's ordinary deterministic signing, empty context).
- **SCL-3, separation.** No node decoder accepts claim bytes; the leading
  byte `0x6d` is no wire version and no payload tag, and REG-3 already
  requires the domain to be distinct from and prefix-free with every domain
  the node signs under.
- **SCL-4, honouring.** A valid claim proves control of a key. A successor
  honours it as a claim on value only (a) against one snapshot root it names
  itself, reading value there alone; (b) when, at that root, the account is
  key-only: no vault policy (`q:v:`), authorization kind 0, no account
  authority record (`ka:`), not a multisig; (c) when the claim's suite has
  no sunset at or below the snapshot height.
- **Vectors.** `spec/tests/successor_claims.json`: three accepted claims
  (suite `0x11`; suite `0x30` under its untagged address with a zero
  successor and a challenge; suite `0x30` under its tagged address with a
  successor) and sixteen refusals (each field moved under a replayed
  signature, short, long, another domain, the untagged form for a non-hybrid
  key, another key's account, Ed25519, a reserved suite byte, and four that
  fail two checks at once so that every pair of neighbouring checks in the
  order is split). SCL-4 reads this chain's state and has no vectors.
  - written and checked byte for byte by `crates/crypto-pq/tests/successor_claim_tests.rs` through the suite registry's own signing and verification;
  - layout, addresses and refusal order recomputed from the spec text by `crates/spec-ref` (`successor_claim.rs`), which does not check signatures;
  - the same, plus the `0x11` and `0x30` signatures through OpenSSL in `node:crypto`, by `spec/verifier-ts`; CI runs it on Node 26 with `MAYA_SCL_REQUIRE_PQ=1`, so a runner without ML-DSA and SLH-DSA fails rather than trusting the vectors;
  - the `0x30` signatures again through the node's own hybrid, the node's address functions, and every node decoder, in `crates/node/tests/signing_domain_tests.rs`.
- **The file.** The build map put these vectors in `spec/tests/keys.json`.
  They have their own file because `keys.json` is the key table that
  `spec-vectors` (a hub file) writes and the conformance and state-transition
  checkers read, and a claim case (a signature, a refusal name, a replayed
  signature) has a shape none of those readers parse; a separate file
  leaves the hub file and its readers untouched.

## Defaults taken here

The hook fixed the byte order and the zero successor. These were open and
are chosen as follows; each can be revisited before genesis at no cost, and
after genesis only by a new domain version:

1. **No expiry field.** The signed-action expiry (hook SP3) lists X17a as a
   consumer, but a claim exists to be checked after this chain stops, when
   no height of this chain is meaningful. Freshness, where it matters, comes
   from the challenge in item 2. The build map's L1.5 byte list, which has
   no expiry, is followed.
2. **`new_key_commitment` with a zero successor carries a verifier's
   challenge.** Without one, a proof of control shown to one verifier could
   be shown again to another.
3. **The untagged `0x30` address is accepted.** Most accounts today are v5/v6
   hybrid accounts with that address; refusing it would leave them unable to
   claim.
4. **Key-only accounts only (SCL-4 b).** A multisig address derives from
   its policy, so no key passes SCL-2's address check for one. A vault
   (ADR-030) is a policy on an ordinary key account: the key does pass
   SCL-2, and the vault's withdrawal delay exists for the day that key is
   stolen. A successor that honoured the key alone would let a thief name
   their own key there with no delay, so a vault account, and any account
   with an authority other than its key (R8 kinds 1-4, `ka:`), is refused
   under version 1. A later domain version can cover them; adding one is a
   registry row, not a fork, because this chain never reads a claim.
5. **One snapshot (SCL-4 a).** A claim may name any finalized root, which
   is what lets a holder sign one early. Value is read only at the one root
   the successor names: otherwise a holder could claim at one height, pay
   someone at the next, and both claims would show the coin.
6. **Sunset suites (SCL-4 c).** From a suite's sunset its keys are assumed
   broken (ADR-082), and a claim has no expiry, so an attacker could forge a
   claim naming any root from before the sunset. A successor refuses claims
   under a suite with a sunset at or below its snapshot height, and under a
   suite its own genesis declares broken, whatever height the claim names.
7. **Which claim wins** when one address signs several is the successor's
   rule, not this chain's.

## Consequences

- Wallets can offer claims from launch. Each must show a claim as its own
  act, naming chain, height, account and successor, and never route it
  through a generic "sign message" path (R11: a wallet signs no raw bytes).
- A successor that honours claims still has to check, outside this format,
  that `state_root` was certified final at `finalized_height`, and SCL-4
  against its own snapshot root: one snapshot for value, a key-only
  account, a suite with no sunset. The predecessor record in its genesis
  (hook X17 part b, L8.6) is where it names that snapshot. The certificate
  that names the rules it was made under is hook X12; the account proof is
  R13's written promise.
- A holder whose account is a vault or a multisig, or whose suite is sunset
  before the snapshot, has no version-1 claim; such accounts wait for a
  later domain version or move their value to a key-only account under a
  live suite before the snapshot.
- Nothing about consensus changes. The R11 row stays `reserved`; if node code
  ever signs or verifies under the domain, REG-3's test requires the row to
  become `live` in the same change.

## Prior art

The idea of a signed exit or ownership statement checked by another system
exists elsewhere: L2 escape hatches (StarkEx), Paradigm's PACTs, and snapshot
airdrops whose rules were written after the snapshot. What this ADR adds is
only the fixed byte format, recorded before genesis and asking nothing of any
other chain. No novelty claim is made.
