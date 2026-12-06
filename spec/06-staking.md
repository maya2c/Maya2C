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
