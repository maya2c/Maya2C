# ADR-155: Format room: every growth path has a byte for it before genesis

**Status:** Accepted (2026-11-24). Eric 2026-11-24: "ensure the maximum
ceilings that could someday be used by other networks are already patched;
numberwise or any way, take no chance", and the 2026-11-15 rule that every
limit must be liftable without a hard fork.
**Date:** 2026-11-24

## Context

A hard fork here means one of three things: a field missing from bytes that
are signed or hashed into consensus (the vertex digest, a certificate record,
a header, a state record, a transaction), with no version byte to tell a later
layout apart; a value fixed in the genesis id with no key to move it; or a
bit or tag space that runs out. A compiled per-block constant that a new
binary moves at an activation height is a scheduled upgrade, not a hard fork.

The pre-genesis review of the ceilings found six format gaps of the first
kind. Each is cheap to close while there is no chain to stay compatible with,
and each would need every node, wallet, miner and light client to change at
once afterwards.

## Decision

Each item below is a guarantee the chain makes from its genesis block. They
ship as separate pull requests, stacked where an open PR already owns the
code; the rule IDs are in `spec/`. Items 1, 2 and 6 (auth kind, proof
version) land with #696, and item 5 with #700. Items 3 and 4 and the
transaction version 14 bullet are **pending**: #702 and #705 carry the code
and tests, and each flips its own line when it lands. Until then they are the
decision, not a guarantee of this tree.

### 1. Double-signing is provable at any block size (NEW-1, CON-18)

The vertex digest no longer streams every batch item. It is

```text
blake3("maya2c/dag-bft/vertex/v3" ‖ epoch ‖ round ‖ author_u32 ‖ timestamp_ms
       ‖ parents_root ‖ batch_root)
parents_root = blake3_derive_key("maya2c dag-bft vertex parents v1", n ‖ parent*n)
batch_root   = blake3_derive_key("maya2c dag-bft vertex batch v1",   m ‖ blake3(tx)*m)
```

A proposal signature covers the header, so equivocation evidence is two signed
headers (`1 ‖ epoch ‖ round ‖ author_u32 ‖ timestamp_ms ‖ parents_root ‖
batch_root ‖ sig`), each at most 101 bytes plus the largest validator
signature (4,728 bytes with ML-DSA-87, ADR-153), whatever the two vertices carried.
Before, evidence was two whole `Propose` frames: two full 4 MiB batches made a
report of 8,415,023 bytes, twice the 4 MiB transaction cap, so the offence could
not be filed at all (`format_room_tests`, red run). The engine also keeps
headers, not vertices, as its per-slot equivocation memory.

### 2. Certificates name their format and carry ids for any committee (C2, NEW-7, CON-19)

A certificate record starts with a version byte (1); any other is refused.
Every validator id on the DAG-BFT wire (sender, addressee, author, voter) is
four bytes, and the digest hashes the author as four bytes. The in-memory
index stays `u16` in this build, and an id above 65,535 is refused at decode,
so a committee wider than that later is a binary change that alters no
encoding and no digest. Broadcast (addressee) and no-sender (an observer's
frame) travel as `0xFFFFFFFF`, which is never a validator id at any width: a
vertex author or voter of all ones is refused, and `0x0000FFFF` is the
ordinary id 65,535 there. In a frame's sender and addressee this build
refuses 65,535: it is the in-memory broadcast value, so accepting it would give
one frame two encodings (no committee of this build reaches that index). A 16-bit sentinel written as `0x0000FFFF` would have
turned into validator 65,535's address the day the index widened, so the
sentinel is fixed in the bytes, not in the in-memory type. The gossip frame
version is 2.

Not changed here: the block attestation frame (ADR-038) still carries a
two-byte validator index. Attestations are not stored on chain yet; the
evidence format CON-05 adds for them (open PRs #680 and #686) should use four.

### 3. Block bytes and transaction count move by vote, inside compiled ceilings (B1, NEW-4)

*Pending #702 / #705.*

`BlockMaxBytes` and `BlockMaxTransactions` become `ParameterKey`s (tags 21
and 22) with the block-validity lead of ADR-082 amendment b. Their ranges end at
compiled ceilings that every transport of the same build is asserted at
compile time to carry: one 8 MiB gossip frame with a mebibyte of framing, one
24 MiB sync response (ceilings 7 MiB and 815,559 transactions, the byte ceiling
at nine bytes an entry). Import (at the tip), every apply path (the state the
block extends), selection and the DAG-BFT decode budget read the value in
force. Raising a ceiling is a release with larger or chunked frames: a
scheduled upgrade, not a format change. The two contradictions the review found are removed: the epoch
sync bound is derived from the epoch length and the ceiling instead of a
4 GiB constant a full epoch exceeds, and the contract-code decoder accepts what
the governed `vm.max_module_bytes` range allows (2 MiB), so no passed vote can
set a module size every decoder refuses.

### 4. The header has a slot for roots it does not compute yet (C12, B5, B6)

*Pending #705.*

One 32-byte extension root is reserved in the header, inside the bytes the
block id and the proof of work cover. It is all zeros, and a header with any
other value is refused, until an activation height defines it as the root of
a versioned extension record: the ADR-053 ordered-set root, the body chunk
root, the certificate root. The header is 177 bytes; it stays inside three
BLAKE3 blocks, so the GPU kernels' block count does not change, and no earlier
byte range moved (the root follows the version byte).

Chunked gossip and sync framing is not part of this set. Framing is
node-local, not consensus, and item 3 asserts that a block at the highest cap
a vote can set fits one gossip frame and one sync response, so no valid block
needs chunks; the release that raises the ceiling past one frame brings them.

### 5. Upgrades name their binary and have room for any number of features (G21, NEW-3)

The upgrade record carries the 32-byte hash of the release that implements
it, and the feature set is 128 bits wide instead of 64. Bits keep their
numbers. The stored `up:v` record starts with a layout byte (1), so a set
wider than 128 bits later is a new layout of the same record, not a new
record kind. The hash is committed (proposal, record, genesis id) so that a
release can later be checked against what was voted for; no node compares it
with its own executable, which cannot hash itself reliably. Today nothing
displays or checks it: no RPC returns schedule entries, the transaction
description of a proposal does not show it, and no release artifact is
BLAKE3-hashed, so its preimage is not yet defined. Consensus never reads the
field, so defining the preimage and showing it is a release-side change, not a
fork. A sunset-only entry names no release. 128 rather than 256: bits 0-10 and the v4 claim 40-47 are
the whole demand in sight, and the layout byte covers the rest.

**Amendment 2026-12-06: one re-cut of the record before genesis** (owner
decision 2026-11-30 #13; hooks X12 and X13; the shadow-run rider). Changing
these bytes after genesis is itself an upgrade, so every field the record
will need in sight is cut now, once, with one set of vectors:

- `rules_digest[32]`: the digest of the rules the version runs,
  `blake3("maya2c rules digest v1" ‖ constants digest ‖ spec bundle digest)`
  (spec/05 CON-14). The domain string keeps it apart from every other
  BLAKE3 value the chain commits. The two inputs are defined by the
  `cargo xtask rules-digest` tooling (build map L1.8), which has not landed,
  so this binary carries, commits and requires the value but neither
  derives it nor checks it against its own rules; binding it to the
  executed constants is L1.8, and signing it into attestations is L3.2.
  Required non-zero: a
  version that cannot say which rules it runs is refused at genesis, at the
  proposal, at execution and in a stored record, so the check sits in
  `UpgradeSchedule::new`, which all four paths pass through. The lineage
  `L_n = H(L_{n-1} ‖ digest_n ‖ activation_n)` is defined in spec/05 CON-14
  and computed by `upgrade::rules_lineage`, not stored: every input is
  already in the genesis id and the records, and a stored copy would be one
  more value that could disagree with them.
- `vectors_root[32]` and `vectors_len_u64`: the conformance-vector log the
  version is held to. Both zero or both non-zero. The rule that a root must
  extend the previous one belongs to feature bit 53 (`ERRATA_ADMISSION`) and
  lands with it before the format-freeze height; this binary carries and
  commits the pair and judges only its shape.
- `shadow_blocks_u64`: zero. As first proposed, a shadow run halts a network
  of mixed binaries, so no binary defines one. A non-zero value is refused at
  the proposal and at genesis; an entry carrying one that reaches state
  anyway is unsupported, so this binary halts at its height rather than run
  it. A binary that defines a shadow run admits a non-zero value only from
  the activation height of the version that introduced it, when every node
  still running has that version: the rule `constitution::mainnet_allowed_at`
  already follows for the allow-list.

The record is 141 bytes and keeps layout 1: no chain stores a 61-byte record,
because #700 had not merged when it was re-cut. The proposal carries the same
fields in the same order, and the genesis id folds all of them. The `up:`
kinds `e` (erratum) and `x` (successor) are reserved in spec/11 R7 only; the
reader refuses them as it refuses every unknown kind, and
`upgrade_record_tests.rs` pins that a key under either is a decode error,
never a sunset.

### 6. Accounts, transactions and proofs have their version bytes (P7, B17, P3)

- An account record is 41 bytes: balance, nonce, then an auth kind byte
  (0 = the authorization the address commits to under the transaction
  versions in force: a single key of any transaction suite, or a v8 multisig
  policy; vault rules stay in their own record. It is the only kind
  executed, and every account at genesis has it). The byte is in every
  state leaf (ROOT-1). A smart-account policy or another key scheme is a new
  kind a scheduled upgrade defines, not a new record layout. A record naming
  an unknown kind is refused.
- *(Pending #702 / #705.)* Transaction wire version 14 is reserved for a transaction carrying an
  access list, its declared read and write set (B17, pre-genesis half; the
  next number after the v4 umbrella's claims). It is refused at decode by name
  until the rule that defines its layout activates, so the number can never
  mean anything else. A field in versions 5 to 8 was the alternative: it would
  have changed every wallet, SDK and hardware-wallet encoder for a list that
  is empty until then.
- A STARK proof starts with a version byte (1). A later circuit, field or hash
  is a new version a verifier can tell apart from the bytes alone; an unknown
  one is refused before decoding.

### 7. Evidence names its kind; attestations carry four-byte ids (amendment 2026-12-01; X15, decision 6)

Owner decision 2026-11-30 (#6, hook X15), landed with #696 on top of #693.

- **Evidence kind byte (CON-18).** The staking evidence action is
  `0x05 ‖ kind ‖ body`. Kind 0 is consensus equivocation, its body the two
  length-prefixed signed headers of item 1, unchanged. Kind 1 (an invalid
  state transition in a certified block) and kind 2 (a bonded account
  signing two contradictory statements) are reserved; they, and every other
  kind, are refused at decode whatever follows, until a binary that activates
  the kind defines its body. One evidence action can then carry more than a
  double sign without a second action format. The old layout without the
  kind byte is not read as kind 0. The registry (spec/11, ADR-156) holds the
  numbers: R9 lists the kinds, and the activations are feature bits 55
  (`EVIDENCE_TRANSITION`, kind 1) and 56 (`SINGLE_VOICE`, kind 2), both
  reserved. Decoding a kind does not depend on the feature set today: no
  binary defines a body for either, so refusing them unconditionally is the
  only rule two nodes can agree on.
- **Transition purity (STF-10).** Applying one transaction is a pure function
  of its pre-state witness, the transaction and the block context, stated in
  spec/03 with a vector: a record the transaction does not read does not
  change its outcome. Kind 1 depends on it.
- **Attestation index (CON-19).** The block attestation frame carries the
  attester's committee index as `u32`, as #693 already signs it (CON-21), so
  attestation equivocation evidence is a four-byte-id format as well. The
  in-memory index stays `u16`; a wider index, all ones included, is refused
  at decode.

Not done here: no kind-1 or kind-2 body, verifier or slashing rule exists,
and the per-block trace root an invalid-transition proof would want is not
added (it hashes on the apply path and is unmeasured).

## Consequences

- Every block id, state root, genesis id and certificate encoding changes.
  This is a re-genesis change, landing with the other re-freeze format fixes;
  the running testnet re-genesises.
- Equivocation evidence is smaller (two headers instead of two frames) and its
  size no longer depends on the block cap or the committee size.
- Validators widen nothing in memory today; the four-byte ids cost two bytes
  per id on the wire.
- Each refused value (an unknown certificate version, an id over 65,535, an
  unknown auth kind, an unknown proof version, and with #705 a non-zero
  extension root) is a
  decode error, so an old binary meeting a new encoding stops instead of
  reading it as something else.

## Alternatives considered

- **Exempt evidence from the transaction cap** with its own bound tied to the
  batch cap. Rejected: the bound would have to grow with every raise of the
  block or batch cap, and a report of tens of megabytes is a cost on every node
  for a fact that fits in two headers.
- **Reserve bit 63 of the feature set as "extended set follows".** Rejected:
  two encodings of one set, where one width covers it.
- **A separate auth-kind record under its own prefix** instead of a byte in
  the account. Rejected: a second read on every signature check, and a state
  proof of an account would not prove how it authenticates.

## Invariants touched

- 24 (execution reproduces the declared root): roots change, the rule does not.
- 25 (state under the root): the auth kind is inside the account leaf.
- 34 (upgrade schedule): the upgrade record layout widens (item 5, #700).

Pending with items 3 and 4 (each later PR adds its line when it lands): 31
(version 14 reserved) and 33 (the block byte cap under a compiled ceiling).

## Verification

Red runs before each change and green runs after are in the pull requests and
`reports/sessions/2026-11-24-format-room.md`. Item 7: `format_room_tests` (evidence
kinds 0, 1, 2 and unknown; the attestation index), `evidence_action` vectors
in `consensus.json` and STF-10's `untouched-record-does-not-change-the-outcome`
in `state_transitions.json`. Vectors: CON-18, CON-19 in
`spec/tests/consensus.json` (the vertex digest, the certificate record and the
signed header with its refusals, and ROOT-1's account record with an unknown
auth kind); ROOT-1's leaf in `spec/tests/state_transitions.json`,
regenerated by `cargo run -p maya-spec-ref --bin spec-vectors`.

Item 5 (#700): `crates/node/tests/upgrade_record_tests.rs`, the
high-bit halt cases in `unknown_bit_halt_tests.rs`,
`upgrade_schedule_tests.rs` and `bft_node_tests.rs` (feature bit 127, above
what a 64-bit record could carry), and the sunset-only refusal in
`crates/node/src/state/upgrades.rs`; spec CON-14, vectors regenerated by
`cargo run -p maya-spec-ref --bin spec-vectors`. The 2026-12-06 re-cut adds
`upgrade_version_record` and `rules_lineage` cases to
`spec/tests/consensus.json` (from `crates/spec-ref/src/upgrade.rs`, replayed
by `consensus_conformance.rs` and `spec/verifier-ts`), the genesis-id and
refusal tests in `genesis_tests.rs`, and the record, refusal and reserved-kind
tests in `upgrade_record_tests.rs`.

## Prior art

Not a novelty claim; similar designs exist. Bitcoin's segregated witness
moved signatures out of the transaction id and Narwhal certifies batch
digests rather than batches; Ethereum's EIP-2930 access lists and Cosmos SDK
`Any`-typed account public keys are the patterns for items 6's first two
bullets. No dated search was run (Standing Order 10): this ADR makes no
"first" or "only" claim.
