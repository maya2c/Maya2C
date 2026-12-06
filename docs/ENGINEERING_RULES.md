# Engineering rules

The rules every change to this repository follows. Code comments, ADRs,
scripts and workflows cite them by section and number ("Standing Order 4",
"Production Standing Orders", "Execution Directive 2", "proof discipline 5"),
so the numbers are stable: a rule that is retired keeps its number, and a
number is never reused. Each rule is stated with its *current* enforcement,
because a rule written as achieved is a rule nobody implements.

The protocol invariants are a separate list: [invariants.md](invariants.md).
Build commands and measured build figures: [build.md](build.md).

## Standing Orders

1. **Never claim a test passed, a benchmark number, or "zero warnings" unless
   the real command output is in the report.** This has already gone wrong
   here: an inventory said "zero clippy warnings" because it counted summary
   lines instead of reading the run. There was one.
2. **Numbers in a requirement are targets.** 1M TPS, 10x faster, sub-10 ms:
   measure and report the real figure. Never tune a benchmark toward a number
   fixed in advance, and never hard-code one.
   `crates/node/benches/algo_comparison.rs` states in its own output what it
   could not measure rather than leaving a silent gap.
3. **SIM and RESEARCH declare themselves.** A simulator says so in its logs,
   its docs and its CLI output. No simulator reaches a production path without
   an explicit feature flag, and no RESEARCH subsystem reaches consensus
   without an activation height somebody wrote down.
4. **Consensus-critical code has no floats, no `HashMap` iteration order, no
   wall-clock time, and no `unsafe` without a `// SAFETY:` comment and a test.**
   Invariants 9, 20, 24 and 28 are the specific cases; this is the general
   rule.
5. **Secrets are typed, zeroized, and never logged.** `zeroize` is already a
   dependency of every crate holding key material. A `Vec<u8>` that went
   through a serializer has already been copied.
6. **Nothing that costs money, touches a live server, or publishes a package
   runs without explicit approval first** — `terraform apply`, the deploy
   scripts, `cargo publish`, `npm publish`. The approval is written
   `APPROVED: <step name>`.
7. **Work in small steps.** After each: `cargo check`, run the affected tests,
   and commit with a message that says *why*. Never leave the tree
   unbuildable at the end of a step.
8. **Every major design choice gets an ADR** in [adr/](adr/), written when the
   decision is made, not afterwards.
9. **A finding that contradicts a requirement is reported, not worked
   around.** If a requested change rests on a premise the code does not bear
   out, the finding is the deliverable.
10. **No superlative novelty claims** — "first" or "only" before a product
    noun, or any of the other phrases `xtask/src/claims_check.rs` lists — in
    any document, UI or announcement, unless `docs/prior-art/<feature>.md`
    records a dated search showing who else does something similar and
    exactly how Maya2C differs. Enforced: `cargo xtask claims-check` in CI.

## Production Standing Orders

With how each is enforced today:

- The mainnet binary is built with `--features production` —
  `cargo xtask release-check`.
- Every performance number carries git commit, hardware, OS, kernel and the
  exact command. `scripts/bench_run.sh` records them; `reports/12-baseline.md`
  is the manual record.
- "TPS" means signature-verified, executed, state-committed, finalized
  transactions per second with the mix stated. Every finalized-TPS figure so
  far was measured on one machine, localhost, with the mix stated in each
  report ([reports/bench/](../reports/bench/)). That is not a network figure,
  and no multi-machine run exists.
- Consensus-critical changes need a spec update, conformance vectors
  (`cargo xtask spec-coverage`), an ADR if behaviour changes, and two human
  reviewers (a note; not enforced).
- No new core dependency without a `cargo vet` entry. `cargo vet` runs in
  report-only mode (job `vet` in `security-audit.yml`, `continue-on-error`);
  `cargo deny` is the only blocking supply-chain gate.
- CI fails on a >5% regression of tracked benchmarks — `cargo xtask
  bench-gate`. Not enforced today: with no dedicated benchmark runner,
  `nightly.yml` runs it with `--report-only`.
- Secrets never enter the repo or logs; anything that costs money or touches
  real servers needs `APPROVED: <step name>` (Standing Order 6).

## Tiers, classes and the reality ledger

[`features.toml`](../features.toml) is the machine-readable answer to "does
this work"; `cargo xtask coverage` prints it and **fails** when an entry claims
`working` or `verified` without naming a test that exists. Schema and
rationale: [ADR-004](adr/ADR-004-reality-ledger.md).

**Tier** — what a build compiles: `core` (crypto, state, consensus, VM, RPC,
p2p), `extended` (services, clients, SDKs, off-chain provers), `frontier`
(hardware and simulators).

> **A tier gates binaries and services, never a crate the node links for
> consensus.** `dex`, `rwa`, `identity`, `iot-anchor` and `threat-intel` write
> records under the state root (invariant 25), so gating one behind a cargo
> feature makes two honest nodes compute different state roots. A subsystem is
> turned off with an activation height of `u64::MAX`, which every node compiles
> identically. [ADR-002](adr/ADR-002-feature-tiers.md).

**Class** — `REAL` (reachable and used), `SIM` (a model, never on a
production path, and it says so), `RESEARCH` (in the tree, tested, called by
nothing in consensus). **Status** — `planned` / `stub` / `working` /
`verified`.

## Critical invariants

The live invariants are in [invariants.md](invariants.md), numbered 1–34;
20–23 are retired and keep their numbers. Code comments and ADRs cite the
numbers, and **a number is never reused**. Read the relevant ones before
changing `ledger-math`, `dex`, `governance`, `fee-market`, `threat-intel`,
`crypto-pq`, the suite registry, the transaction wire format, an apply path,
a state prefix, the block store, pruning, the invariant guard, vault accounts,
the block byte cap or the upgrade schedule; that file names which invariant
covers which.

An invariant earns a number only once a test pins the behaviour. A rule nobody
checks is a comment, and it belongs beside the code it describes.

## Execution Directives

Expanded in [architecture-vision.md](architecture-vision.md) §7.

1. **Zeroize cryptographic memory.** New secret types get `ZeroizeOnDrop`,
   not a manual `drop`, and stay in typed wrappers from generation to use
   (Standing Order 5).
2. **Deterministic execution, WASM and state.** Enforced mechanically:
   `apply_block_journaled` refuses a `state_root` execution does not reproduce
   (invariant 24); no float enters a consensus rule (Standing Order 4).
3. **No dynamic heap allocation in critical consensus loops.** A target, not
   today: the apply path allocates (RocksDB owned buffers, the journal's
   `Vec`). Do not add an allocation to an inner loop that lacked one; measure
   first.
4. **No `unsafe` in core execution paths.** Holds today for
   `crates/node/src/state/`, `crates/node/src/chain.rs`, `ledger-math`, `dex`,
   `governance`, `fee-market`, `vrf`. Exempt by construction: `cuda-miner`,
   `sdk-ffi`, `wgpu-miner`, `hal/ebpf-net` (list and reasons:
   architecture-vision §7). An `unsafe` block anywhere else needs a
   hardware-attestation justification in a comment, and a reviewer.

## Build hazards

Full detail, with every measured figure: [build.md](build.md). Four things
that will otherwise cost a day each:

- **Run one cargo scope at a time.** Interleaving `-p` and `--workspace`
  builds, or `cargo xtask` with either, wedges `target/` with
  `required to be available in rlib format`. It is not a profile bug.
- **`jobs = 4` in `.cargo/config.toml` is load-bearing.** Wider builds exhaust
  the development machine's commit charge and fail as `os error 1455` while
  rustc maps the node rlib, which surfaces as `can't find crate` across the
  workspace.
- **Disk is the standing hazard.** A full disk reports as `os error 112`.
  Run `cargo xtask disk` *before* a long build.
- **Profiles are not tuning** — [ADR-003](adr/ADR-003-build-profiles.md). The
  `[profile.dev.package.*]` overrides that name workspace members are the only
  thing optimising them, and invariant 2 depends on one of them.

## Code conventions

- Files stay modular: 200–400 lines typical, 800 max. Test, generated and
  vendored files may exceed the ceiling. Libraries use typed `thiserror`
  errors.
- **Comments say why, not what.** Manifests and modules explain the reasoning
  behind a boundary, a version pin or a parameter set. That prose is the
  documentation; do not strip it when editing near it.
- `clippy::pedantic` is `warn`, not `deny`. The count is ratcheted against
  `lint-debt.txt`: `scripts/lint_debt.sh --check` fails if it rises, and
  `nightly.yml` runs it. It may fall freely. If a change legitimately raises
  it, run `--update` and say why in the commit message.

## Workflow Rules

1. Keep files modular (see Code conventions).
2. Consensus, crypto and ledger changes get a Rust review and a security
   review before commit.
3. A new subsystem lands in [architecture-vision.md](architecture-vision.md)
   with a status tag *before* it lands in `Cargo.toml`, gets a
   `features.toml` entry in the same change, and earns a numbered invariant
   only once a test pins the behaviour.
4. A new external dependency goes in `[workspace.dependencies]` if any other
   member already uses it — [ADR-005](adr/ADR-005-dependency-unification.md).

## Proof discipline

1. **Done** means: code, tests that fail when the feature is broken, real
   command output in `reports/`, `features.toml` updated, docs updated, and
   committed. Anything less is "in progress".
2. **Self-audit.** Before any done claim, re-run its checks and paste the
   output. Clean rebuilds (`cargo xtask sweep --clean`) are for sweeps; a
   single claim uses a fresh run of its affected checks. A check that cannot
   run is written "NOT VERIFIED: <reason>". Never infer a result.
3. **Red team.** For every finished feature, try to break it — input,
   ordering, failure, attacker. Add the best attempt as a test and record what
   was tried.
4. **Verification sweep**, weekly: `cargo xtask sweep --clean` runs every gate
   and writes `reports/sweeps/`. Downgrade any feature whose status no longer
   holds. Downgrades are good news: the system is honest.
5. **No invented numbers.** No estimated benchmarks, no "approximately", no
   number carried over from a requirement as if measured. A missing number is
   written MISSING.

## When to stop and ask

These go to the maintainer before any code:

- A decision changes the protocol's security or economics.
- Work would exceed the launch scope ([ADR-016](adr/ADR-016-launch-scope.md)).
- Two requirements conflict, or a requirement conflicts with a measurement.
- Anything that costs money, touches a live server, publishes a package or
  announces anything (`APPROVED: <step name>`).
- A security flaw in an approved design — say so immediately and plainly.
- A target is not achievable as written — say so, with the measurement, and
  propose the achievable version.
