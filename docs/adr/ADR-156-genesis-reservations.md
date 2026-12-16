# ADR-156: Genesis reservations, one registry for every number space

- **Status:** proposed, 2026-12-01. Lands before genesis with the re-freeze.
- **Decision owner:** Eric, owner decision 2026-11-30 (the genesis hooks X1-X22 are taken as hooks; features come after genesis). The renumbering in "Deviations" below was confirmed by him on 2026-12-05 (`DECISIONS.md`, 2026-12-05), and `spec/11-registry.md` records the confirmation.
- **Related:** [spec/11-registry.md](../../spec/11-registry.md), ADR-082 (upgrade levers), ADR-086, ADR-107, ADR-135 (the v4 number allocation), ADR-143 (header hash id), ADR-155 (format room); spec ROOT-5, CON-16; invariants 25 and 29.

## Context

A frame, a record or a state key draws its numbers from a handful of spaces:
transaction payload tags, state-layer tags, feature bits, wire versions,
transaction-id kinds, upgrade-record kinds, account authorization kinds,
evidence kinds, hash ids, signing domains and annex item types. Before
genesis, holding a value back costs nothing. After genesis, a value that a
decoder treats as something else costs a fork to take back.

Until now these spaces were allocated in three places that do not see each
other: the code on master, the ADRs that claim numbers for later features
(ADR-086, ADR-102 to ADR-135), and an out-of-tree claims list kept by the
agents that wrote those ADRs. The v4 umbrella (ADR-135) already had to
re-allocate after four parallel branches took the same module, layer and
governance tags.

The genesis hooks (owner decision 2026-11-30) each need a tag, a layer, a bit
or a domain string that is fixed at genesis and refused until activation.

## Decision

**One file, `spec/11-registry.md`, lists every value of every space, with a
status (`live`, `dormant`, `pending`, `claimed`, `reserved`, `released`,
`retired`, `never`, `unassigned`). A test parses the file and requires each decoder on
master to accept exactly the `live` values and refuse every other one, with
the feature-bit carve-out in item 2.**

1. The rows cover each space completely, each value once (REG-2). A gap or an
   overlap fails the test.
2. A value that is not `live` is refused by its decoder: an unknown tag, layer,
   wire version or `up:` kind is an error, never a default (REG-1, REG-5).
   Feature bits are carved out (amended 2026-12-14, with ADR-082's 2026-11-12
   amendment): a non-live bit is never executed and `FeatureSet::is_known`
   reports only live bits, but an upgrade-schedule entry naming one is admitted
   and stored (CON-14), and a binary that does not implement the bit halts at
   the entry's activation height (CON-15). Refusing the entry would fork the
   binary at the governance vote instead.
3. A PR that makes a value live changes its row in the same commit. If code
   gains a value the table does not call `live`, the test fails, which is the
   point: two branches cannot both take 54 without one of them editing this
   file.
4. Domain strings across the file are distinct, and none is a byte prefix of
   another (REG-3). The domain table is checked against the code: every
   versioned `maya…` or `custom-l1-node…` literal in the node, crypto-pq,
   signer and dag-bft sources must have a `live` row, and every `live` row must
   still be in the code. A reserved state-key prefix is not prefix-related to
   any live or claimed one (REG-4).
5. Spaces whose decoder is not on master yet (account authorization kinds,
   evidence kinds, single-voice key kinds, the header hash id) are listed now. The PR that brings
   each decoder adds its check to `reservation_table_tests.rs`. ADR-155
   (#696) brought the authorization-kind and evidence-kind decoders and added
   their checks; ADR-143 (#573) brought the hash-id decoder and the signed
   transaction flag byte (R11a) and added theirs.
6. The promise list of hook X9 is written as five planned mechanical
   admission checks, CNS-1 to CNS-5, and four written promises that no
   admission check can test. The five are a plain list, not rule lines: they
   become `- **CNS-n**` rules in the same PR as the constitution module and
   their vectors, so `cargo xtask spec-coverage --strict` (and with it the
   go/no-go gate) does not count them as gaps before then.

The hook reservations, after every existing claim:

| Space | Reserved |
|---|---|
| Payload tags | 69 `ProveCanary` (X1), 70 `RedeemKillTicket` (X4), 71 `IslandSettle` (X10), 72 `ProveBreach` (X14), 73 `VoiceBond` (X15), 74 `Rekey` (paper only) |
| State layers | 22 `Graveyard` (X22), 23 `ShadowRoot` (X2), 24 `Powers` `pw:` (X16), 25 `PromiseBond` `pb:` (X14), 26 `DelegationFlow` (X19) |
| Feature bits | 47-62, one per hook (table R4) |
| Wire version / txid kind | 15 annex frame (X20) |
| `up:` kinds | `e` erratum (X13), `x` successor (X17) |
| Auth kinds | 1 smart policy (ADR-107), 2 leased agent (X4), 3 delegated (X19), 4 island-capped (X10) |
| Evidence kinds | 1 invalid transition, 2 single voice (X15) |
| Single-voice key kinds | 0 the account's own key, 1 hash-based single-voice root (X15; paper, nothing reads the byte) |
| Hash ids | 1 SHA3-256 (X2) |
| Signing domains | successor claim (X17), kill ticket (X4), island batch (X10), beacon checkpoint (X8, X21) |
| Transaction flag bits | 0 claim window (X5) |
| Annex items | 3 `display_digest`, 4 `effects_digest`, 5 mandate reference (1 `valid_until` and 2 claim flag are `never`: TX-7 signs both in the transaction body) |

## Deviations from the first draft allocation

The first draft placed the hooks at payload tags 54-59, layers 18-22, feature bits
11-26 and wire version 9. Read against master, those collide with numbers
other ADRs already hold:

| Draft value | Held by |
|---|---|
| tag 54 | ADR-086 `Account` |
| tags 55-59 | ADR-135 token and NFT families |
| layers 18-21 | ADR-086 / ADR-135 `AccountAuthority`, `Nft`, `Names`, `Scheduled` |
| bits 18-26 | ADR-110 to ADR-119 |
| wire 9, txid kind 9 | ADR-086 account authority |

None of those claims is in code on master, so either side could move. This
ADR moves the hooks, because that touches no existing document and leaves
every published ADR's numbers valid. ADR-135's next-free line (tag 69,
layer 22, bit 47, wire after 14) is where the hooks start. Owner confirmation
is asked for before any other PR builds on these numbers.

## Consequences

- Every later PR that adds a tag, layer, bit, wire version or `up:` kind
  edits `spec/11-registry.md`. The test makes forgetting that a red build.
- Each reserved row is a promise to refuse, not a feature. For a feature bit
  the promise is never to execute it, and to halt at the activation of an
  entry that names it, not to refuse the entry. Nothing here is
  active, and nothing here changes a state root, a frame or the genesis id.
- Released numbers (bits 11-17, wire version and txid kind 11) may be
  assigned again, but only by a row in this file. ADR-108 still names bit 16
  for liquid staking; ADR-135 superseded that section and released the bit,
  so the registry follows ADR-135.
- The table is maintained by hand. A space that is not in it is not checked.

## Alternatives considered

- **Reserve in each feature's own PR.** That is how four v4 branches came to
  reuse module 13, layer 18 and governance tag 12 (ADR-135), and how the
  first draft of this allocation landed on numbers ADR-086 and ADR-135 hold.
  Rejected.
- **Keep the draft numbers and renumber the ADRs.** It would edit more than
  twenty proposed ADRs that other branches cite. Rejected unless the owner
  prefers it.
- **Generate the table from code.** The code only knows `live` values; the
  claims and reservations are the part worth writing down. Rejected.
