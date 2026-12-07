# ADR-198: Genesis canaries, a key list with no secret, fixed from block 0

- **Status:** proposed, 2026-12-07. The mechanism lands before genesis with the
  re-freeze; the bounty amounts wait on the owner's sign-off (DECISIONS.md
  2026-12-07, "decision row for Eric").
- **Decision owner:** Eric. Hook X1 was accepted on 2026-11-30 (owner decision,
  hook X1); on the amounts he asked for a concrete proposal to approve.
- **Related:** ADR-156 (genesis reservations: `ProveCanary` tag 69,
  `CANARY_SUNSET` bit 47), ADR-082 (suite deprecations), ADR-044 (no premine,
  the keyless mining reserve), spec/11 R14 (suites) and R16 (this ADR's rules,
  CAN-1 to CAN-4).
- **Needs:** a cryptography reviewer for "What a canary can and cannot detect"
  below. The argument is this ADR's, not a published result.

## Context

Hook X1 asks for a break of a signature suite to be shown by evidence rather
than agreed by a vote: published keys under each suite that nobody can sign
for, so that a signature under one is the proof. Its later half, a
`ProveCanary` transaction that schedules the broken suite's sunset, is
reserved (R1 tag 69, R4 bit 47) and not built. Its genesis half cannot wait:
a canary's age is part of its evidence (a key that resisted every forger for
N blocks says something a key published last week does not), and that age
starts at block 0 only if the list is in the genesis document.

## Decision

1. **A genesis field.** `GenesisConfig.canaries`: a list of
   `(suite, index, public_key, address)`. Absent or empty means no canaries
   and leaves every earlier genesis id as it was.
2. **Derived, not generated (CAN-1).** The key is the first `L(suite)` bytes
   of BLAKE3's extendable output in derive-key mode, context
   `maya2c canary v1`, over `u64 len(chain_id) ‖ chain_id ‖ suite ‖ u32 index`.
   The address is the suite-tagged account address of that key. No keypair
   is ever generated, so there is no secret that someone saw, kept or failed
   to erase, and anyone re-derives the list from the chain id.
3. **Eligible suites (CAN-2).** Only suites allowed to sign on mainnet:
   ML-DSA-65 (`0x10`), ML-DSA-87 (`0x11`), SLH-DSA-SHA2-128s (`0x20`),
   SLH-DSA-SHAKE-256f (`0x21`) and the hybrid (`0x30`). Ed25519 is classical
   and is excluded, and a random 32-byte string is not always a curve point.
   The reserved Fortress suite (`0x31`) is not decodable yet and is refused;
   its canary comes with the suite.
4. **A canonical list (CAN-3).** At most 16 entries, strictly ascending by
   `(suite, index)`, so a duplicate is refused and file order is the committed
   order. `genesis::canary::check` re-derives every entry when the document
   loads (`GenesisConfig::validate`), so a node refuses a tampered list before
   it computes any id.
5. **In the genesis id (CAN-4).** A non-empty list is folded in last:
   `derive_key("maya2c genesis canaries v1", base ‖ count ‖ (suite ‖ index ‖ address)*)`.
   The address binds the key, and the key binds the chain id, suite and index.
   This is one commitment line in `chain_id_commitment`; the unconditional
   genesis id (build item L8.1) will take the field into its canonical
   encoding when it replaces the conditional chain.
6. **The launch list and its funding.** `genesis-ceremony` writes index 0
   under each eligible suite for every chain, so a testnet rehearses the
   derivation. On a value-bearing chain it funds each canary address with the
   bounty as an ordinary genesis allocation; a testnet leaves them unfunded,
   because on a chain with a treasury a funded canary would move the
   treasury's declared share. `cargo xtask genesis-check` requires exactly
   the launch list on a mainnet genesis, each canary funded once with exactly
   the bounty, and still refuses any other allocation than the mining reserve.
7. **Spending is the evidence, and nothing reacts yet.** A canary address is
   an ordinary account under its suite. A forger can move its balance with a
   suite-tagged transfer, and that transfer is public. Until `ProveCanary`
   and `CANARY_SUNSET` are activated by their own ADR, consensus does nothing
   else. A canary address is therefore never on the keyless-sender list
   (hook X14): a spend from it must stay possible.

## What a canary can and cannot detect (for the cryptography reviewer)

- **Every byte string decodes.** FIPS 204 `pkDecode` reads `rho` as 32 bytes
  and `t1` as 10-bit fields with no range check that can fail. FIPS 205 reads
  `PK.seed ‖ PK.root` as two `n`-byte strings. So each canary key is a valid
  key, and verification reaches the scheme (the node's unit test
  `a_canary_key_refuses_a_signature_as_a_forgery` shows a signature refused as
  a forgery, not as a malformed key).
- **ML-DSA: almost surely no secret key exists.** A key-generation secret
  `(s1, s2)` with coefficients bounded by eta must satisfy
  `A·s1 + s2 ≈ t1·2^d` within the rounding interval. Counting, for
  ML-DSA-65: about `2^4058` choices of `s1` against a `2^-10` chance per
  coefficient over 1,536 coefficients, so the expected number of secrets is
  about `2^-11000`. A canary is therefore spent only by a forgery that needs
  no secret key (a break of the SelfTargetMSIS problem that ML-DSA's
  unforgeability rests on, or a flaw in verification), **not** by an attack
  that only recovers secret keys from public keys. This narrows what the
  map's design note claimed ("nobody knows a secret key unless the scheme is
  broken"): there is no key to know.
- **SLH-DSA: a secret may exist, findable only by inverting the tree.** A
  random `PK.root` has an `SK.seed` preimage with probability about 63%,
  reachable only by inverting the hypertree's hash; a forgery otherwise
  needs a hash preimage or second preimage inside it. Both are breaks of the
  hash assumptions SLH-DSA's security rests on.
- **The hybrid** is spent only when both halves are.
- **Alternative not taken:** a canary generated in the ceremony and its seed
  destroyed would also catch key-recovery attacks on ML-DSA, at the price of
  trusting that the seed was destroyed. A derived canary trusts nobody. Both
  can coexist under different indices if the owner wants the second kind.

## Amounts (owner decision pending)

The proposal, in DECISIONS.md 2026-12-07 with its reasoning: 1,000 coins per
canary (one validator bond), five canaries, 5,000 coins, about 0.025% of the
19,687,500 coins the four halving eras pay. Minted and disclosed like the
validator bonds, held by addresses with no key. Not taken from the mining
reserve, which genesis-check holds to exactly the schedule's lifetime
emission. The number lives in two constants, `CANARY_BOUNTY_COINS` in
`bins/genesis-ceremony` and `CANARY_BOUNTY` in `xtask/src/genesis_check.rs`;
changing it changes no consensus rule.

## Consequences

- Every genesis written before keeps its id; a genesis with canaries has a new
  one, and the mainnet genesis carries five.
- The mainnet genesis document grows by the five keys, about 6.6 KB of
  binary, 13 KB as hex.
- `spec/tests/canaries.json` pins the derivation, the refusals and the fold;
  `spec/verifier-ts` gained BLAKE3 extendable output to replay it.
- Not done here: `ProveCanary` and the sunset it triggers (build item L5.5),
  a Fortress canary, and any RPC that lists the canaries.
