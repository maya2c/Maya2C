# ADR-179: Graveyard and coded archive, held as numbers at genesis and built after it

- **Status:** proposed, 2026-12-06. Paper: no node code writes, reads or folds anything below. The numbers are rows in [spec/11-registry.md](../../spec/11-registry.md), refused by their decoders today (REG-1).
- **Decision owner:** Eric, owner decision 2026-11-30 (hook X22, accepted) and his wording of the written promise on records (spec/11 R13). The outline below is a technical default for the ADR that builds it.
- **Related:** ADR-156 (the registry), ADR-158 (governance pruning, GOV-6; PR #500), ADR-082 (scheduled upgrades), [prior-art/foundation-archive.md](../prior-art/foundation-archive.md); spec/03 ROOT-5, spec/11 R2, R4 and R13; `crates/history-compactor/src/mmr.rs`, `crates/da/src/square.rs`; invariants 25 and 27.

## Context

spec/11 R13 holds a written promise: "No record leaves the state except
under a rule published at genesis, or into the permanent graveyard." The
first half covers removals the genesis rules already define. ADR-158's
pruning of settled governance records (GOV-6, open PR #500) is one if #500
lands before genesis; otherwise its pruning goes through the graveyard like
any later removal. The second half is for
every removal a later upgrade introduces: it must leave a permanent marker
under the state root, so anyone can later prove what was removed, when and
under which rule.

Hook X22 adds a second idea that serves the same promise from the history
side: block history coded into fragments, with a per-epoch root committed by
consensus, so that the past can be rebuilt from any sufficient set of
fragments held by many small participants rather than from a few full
archives.

Neither needs anything in a genesis record. A state layer folds into the
root only when it holds records (ROOT-5), so a reserved layer moves no root,
historical or future, until something writes it.

## Decision

**X22 holds these values in spec/11 and nothing else at genesis:**

| Space | Value | Registry row |
|---|---|---|
| State layer | 22 `Graveyard`, domain `maya graveyard state root v1` | R2 |
| Feature bit | 62 `GRAVEYARD` | R4 |

`StateLayer::from_tag` refuses 22 today, and
`crates/node/tests/reservation_table_tests.rs` holds it and the domain to the
table. The layer's key prefix is not chosen here; the PR that makes it live
takes one through R3, checked against REG-4.

### Outline for the ADR that builds the graveyard

- **One leaf per removal.** `(key hash, record hash, removal height, reason
  code)`, appended to a Merkle Mountain Range built on
  `crates/history-compactor/src/mmr.rs`. The layer commits the range's root
  and length. Leaves are only appended; nothing removes a leaf, so the
  graveyard itself never needs a graveyard.
- **Reason codes** are a registry table added with the layer, one row per
  rule that may remove records, each naming the rule id that permits it.
- **Fold position.** The layer is appended after every layer present at its
  activation, so no existing position moves. Its place in `LAYER_ORDER` is
  then permanent.
- **Only removals defined after genesis go through it.** A rule published at
  genesis removes records without a leaf, as R13 allows; GOV-6 is such a
  rule only if PR #500 lands before genesis, and otherwise writes leaves. A later
  upgrade that removes records must write leaves; the building ADR adds the
  admission check that refuses an upgrade which removes records without
  doing so, if the constitution module (hook X9) can see that from the entry,
  and says so in writing if it cannot.

### Outline for the coded archive

- **A per-epoch shard root.** At the end of epoch `e`, consensus commits the
  root of the coded fragments of epoch `e - 2`'s blocks. The lag keeps
  coding off the block-production path: no block waits for encoding.
- **Coding parameters are compiled constants** (data shards, total shards,
  shard size), included in the constants table that the rules digest covers
  (hooks X7 and X12), using the existing Reed-Solomon square in
  `crates/da` (`Square::repair`). Parameters are permanent for every epoch
  coded under them, so they need vectors that a second host reproduces.
- **Epochs before activation** are either coded and committed in one
  catch-up record at activation, or left to the existing archives; the
  building ADR decides, with the cost measured.
- **Cost is MISSING.** Encoding time per epoch and the extra storage have
  not been measured; the building PR measures them before any parameter is
  fixed.

## Activation path

1. The building PR writes spec rules and vectors (the leaf encoding, the
   range root, the reason-code table, the shard root and coding vectors),
   and flips layer 22 from `reserved` to `dormant`.
2. A release whose compiled mainnet allow-list includes bit 62, then an
   ADR-082 scheduled upgrade, flips the rows to `live`.

## Tests

At genesis: the SP2 rows. `reservation_table_tests.rs` checks that
`StateLayer::from_tag(22)` is refused, that bit 62 is unknown to
`FeatureSet`, and that the domain is distinct and prefix-free (REG-3).

When built: `an_empty_graveyard_leaves_every_root_unchanged`,
`a_removal_under_a_post_genesis_rule_writes_exactly_one_leaf`,
`a_leaf_proves_key_record_height_and_reason`,
`no_path_removes_a_graveyard_leaf`,
`the_shard_root_of_epoch_e_minus_2_is_committed_at_the_end_of_epoch_e`,
`any_k_of_n_shards_rebuild_the_epoch_and_match_the_committed_root`.

## Consequences

- Nothing changes at genesis.
- The promise in R13 becomes checkable for post-genesis removals once the
  layer is live: a removed record either has a leaf or its removal rule was
  in the genesis rules.
- The graveyard is an internal consistency mechanism; it is not described
  publicly as a differentiator.
- The coded archive adds hashing and storage per epoch; until it is measured
  the parameters are not chosen.

## Alternatives considered

- **Forbid every removal.** State only grows, and decision 17's pruning
  (ADR-158) would be impossible. Rejected by the owner's R13 wording.
- **Record removals only in block history.** True, but proving it needs the
  whole history; a leaf under the current root proves it from one path.
  Rejected.
- **Commit the shard root of the current epoch.** Consensus would wait on
  encoding at every epoch boundary. Rejected in favour of the two-epoch lag.
