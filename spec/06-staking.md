# 6. Staking and slashing — v0.0.0

Staking, bonding, delegation and slashing are in this tree
(`crates/staking`, `crates/node/src/state/staking.rs`,
`crates/node/src/state/staking_exec.rs`; `features.toml` id
`staking-and-slashing`; ADR-028). This section has no rule IDs yet: the
staking records and epoch rules get them when a MIP specifies them, and are
pinned meanwhile by `crates/node/tests/bft_staking_tests.rs`.

One staking input is already specified: equivocation evidence
(`ReportEquivocation`) is two signed vertex headers, laid out and bounded by
[CON-18](05-consensus.md) (ADR-155). The econ simulator (`econ/`) models
validator economics for parameter choice; it is not a consensus rule.

Two per-block bounds hold from genesis (ADR-062 amendment 2026-11-13). A
block carries at most `MAX_STAKING_TX_PER_BLOCK` = 16 staking transactions,
slashing evidence not counted; the seventeenth is refused, never the block.
A staking transaction that would grow the encoded staking record above
`MAX_STAKING_RECORD_BYTES` = 1 MiB is refused; one that shrinks it, and
evidence, are not. Both are pinned by
`crates/node/src/state/scan_bounds_tests.rs` until a MIP gives them rule IDs.
