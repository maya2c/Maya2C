# ADR-178: The two-part annex on wire 15, held as numbers at genesis and built after it

- **Status:** proposed, 2026-12-06. Paper: no node code decodes wire 15 or any annex item. The numbers are rows in [spec/11-registry.md](../../spec/11-registry.md), refused by their decoders today (REG-1).
- **Decision owner:** Eric, owner decision 2026-11-30 (hook X20, accepted). The frame outline below is a technical default for the ADR that builds it.
- **Related:** ADR-156 (the registry), ADR-171 (hook X11, the two-part transaction leaf; PR #654), ADR-155 (wire 14, the reserved access-list frame), ADR-086 and [prior-art/clear-signing.md](../prior-art/clear-signing.md) (clear signing), ADR-030 (vault delay, invariant 32), ADR-177 (hook X19, mandate reference); invariant 33 (the block byte cap, `MAX_BLOCK_BYTES`); spec/02 (transaction frames), spec/11 R5, R6 and R12.

## Context

Hook X20 gives a transaction two extra parts:

- a **consensus annex**: typed items that consensus may read, such as a
  `valid_until` height or a digest of what the wallet displayed, which are
  never erased;
- an **erasable annex**: bytes a user attaches (a note, a reference) that
  the signature and the transaction id commit to only through a salted
  hash, so a node can drop the bytes and still verify the block.

The point of the second part is that text someone regrets, or that harms
someone, can be removed from every node that chooses to remove it without
breaking verification of anything. It is a frame feature, so it needs a wire
version, and a wire version that a decoder might one day read differently
costs a fork to take back.

The build map placed this frame at wire 9. The registry moved it to 15,
because ADR-086 already claims 9 for account authority (ADR-156,
"Deviations"). This ADR follows the registry.

## Decision

**X20 holds these values in spec/11 and nothing else at genesis:**

| Space | Value | Registry row |
|---|---|---|
| Wire version | 15 annex frame | R5 |
| Transaction id kind | 15 annex frame | R6 |
| Feature bit | 60 `ANNEX` | R4 |
| Annex item types | 1 `valid_until`, 3 `display_digest`, 4 `effects_digest` (this hook); 2 claim flag (hook X5); 5 mandate reference (hook X19, ADR-177) | R12 |

`Transaction::from_bytes` refuses wire 15 today and
`crates/node/tests/reservation_table_tests.rs` holds it to the table. The
txid kind is hashed, never decoded, and follows its wire row.

### Outline for the ADR that builds it

- **Consensus annex.** A list of `(type: u8, length, value)` items in
  strictly ascending type order, each type at most once. An item whose R12
  row is not `live` is refused; an item type is made live by its own
  feature bit, not by bit 60 alone. The list is inside the signed bytes and
  inside `body_id` (ADR-171).
- **Erasable annex.** `salt ‖ user bytes`, with a 32-byte salt from the
  wallet's random source. The signed bytes and `body_id` carry only
  `C = H(domain ‖ salt ‖ user bytes)`, under a domain the building PR adds to
  R11. The salt travels **inside** the erasable part, so once the part is
  dropped nobody can confirm a guess of its content against `C`.
- **The erasable bytes are not in the block's wire form.** A block carries
  each transaction's `C` and the part's declared length, both inside the
  signed bytes; the erasable bytes themselves travel beside the block as a
  sidecar keyed by `(txid, C)`. A block therefore has one wire form, whether
  a node holds its sidecars, never received them or has dropped them, so
  two nodes cannot see one block at two sizes.
- **No consensus rule reads the erasable bytes.** Not their content, not
  whether a node holds them. Consensus reads only the signed declared
  length. A block whose sidecars are all absent verifies, executes and
  produces the same state root.
- **The byte cap counts the declared length.** Invariant 33 today refuses a
  block whose wire form is over `MAX_BLOCK_BYTES`. The building ADR amends
  it so that the counted size is the wire form plus the sum of the declared
  erasable lengths, and extends `block_bytes_tests.rs` to pin that. Without
  the amendment a proposer could fill blocks with sidecar bytes the cap
  never sees; with it, the cap bounds what a full node may be asked to fetch
  exactly as before.
- **Fees.** Attaching bytes is not free. The base fee prices the signed
  declared length, never the bytes, so a node without the sidecar computes
  the same fee.
- **A sidecar either matches or is refused.** A node, mempool or relay
  refuses a sidecar whose length is not the declared length or whose hash
  under the salt is not `C`, and never forwards it. That is a relay rule,
  not a block-validity rule: the block is valid without its sidecar, and no
  node has to download a byte beyond the declared length to know that.
- **`display_digest`** is the hash of what the signing wallet showed, plus a
  renderer id (0 = none). Consensus never reads it. A guardian device may
  compare it with its own rendering and cancel through the vault delay
  (invariant 32), which is the one slow-down path this chain has. No
  renderer id is assigned at genesis; each renderer is pinned by its own ADR
  with vectors.
- **`effects_digest`** is the hash of the change set the signer expected.
  spec/03 defines no change-set encoding today; the building ADR defines one
  there, with vectors, before the item type leaves `reserved`. Matching it exactly fails when
  other transactions touch the same state, so it is a check a wallet or a
  guardian applies, not one consensus applies.

## Activation path

1. The building PR writes the frame in spec/02 with vectors (including a
   block that verifies with every erasable part stripped), amends invariant
   33 to count declared erasable lengths, updates the spec-ref decoder and
   the TS verifier, and flips wire 15 and the item
   types it defines from `reserved` to `dormant`.
2. A release whose compiled mainnet allow-list includes bit 60, then an
   ADR-082 scheduled upgrade, flips the rows to `live`.

## Tests

At genesis: the SP2 rows. `reservation_table_tests.rs` checks that
`Transaction::from_bytes` refuses wire 15 and that bit 60 is unknown to
`FeatureSet`.

When built: `a_block_with_every_erasable_part_stripped_verifies_to_the_same_root`,
`changing_one_erasable_byte_without_c_is_a_mismatch_and_the_txid_is_unchanged`,
`changing_c_changes_the_txid`,
`a_sidecar_longer_or_shorter_than_its_declared_length_is_refused_by_relays`,
`the_block_byte_cap_counts_declared_erasable_lengths`,
`an_annex_item_out_of_order_or_repeated_is_refused`,
`an_item_type_without_its_feature_bit_is_refused`,
`no_consensus_path_reads_the_erasable_part` (a mutation test that feeds
random erasable bytes and expects identical execution).

## Consequences

- Nothing changes at genesis: wire 15 is refused as every unassigned
  version is.
- Erasure is something a node *may* do; it does not reach copies others
  already hold. Wording: "erasable", never "private" or "deleted from the
  internet".
- Erasure can also remove evidence someone relied on. The consensus annex
  exists so that anything a rule or a counterparty must rely on goes there,
  where it is never erased.
- With ADR-171, a pruned node can keep `body_id`, `witness_id` and `C` and
  drop signatures and erasable bytes, and still prove every transaction's
  place in its block.

## Alternatives considered

- **Keep the salt on chain.** Anyone could then confirm a guessed content
  against the commitment after erasure. Rejected.
- **Fields in wire 5 to 8 instead of a new frame.** Every wallet, SDK and
  hardware-wallet encoder would change for parts that stay empty until
  activation; the same reasoning ADR-155 gave for wire 14. The expiry those
  frames need (decision 4) is added to them directly (TX-7, PR #573).
- **Validators re-render the display text and refuse a mismatch.** Rendering
  rules drift between implementations, so a renderer bug in one client would
  become a consensus split. Only the unread digest is kept.
- **Erasable bytes inside the block's wire form.** Then a node that kept
  them and a node that dropped them see one block at two sizes, and a block
  near the invariant-33 cap is valid for one and refused by the other.
  Rejected in favour of the sidecar.
