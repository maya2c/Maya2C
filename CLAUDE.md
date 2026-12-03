# Maya2C

Post-quantum L1 blockchain node in Rust (edition 2024, `rust-version = 1.88`,
`nightly-2026-07-15`). A virtual workspace of 87 members plus eleven crates
deliberately outside it; the node is `crates/node` — [ADR-001](docs/adr/ADR-001-workspace-layout.md).

## Identity and Mission

Maya2C is scoped as an **autonomous, post-quantum Layer-1 monolithic
ecosystem**: one chain that owns its cryptography, its execution, its transport,
and the hardware it attests, rather than a settlement layer delegating each of
those elsewhere. The stated target spans software, hardware, space
communications, bio-computing, and quantum physics.

What exists is not the target, and the difference is written down in three
places that must agree:

| Question | Read |
|---|---|
| What does this tree contain, and does it work? | `features.toml` — 164 register entries + 147 subsystems, gated by `cargo xtask coverage` |
| Why is each subsystem the way it is? | [docs/architecture-vision.md](docs/architecture-vision.md) — the authority for status |
| What is the build order? | [docs/trajectory.md](docs/trajectory.md) (a *plan*) and [PROGRESS.md](PROGRESS.md) (what is done) |

## Standing Orders

These apply to every task in this repository, without being restated.

1. **Never claim a test passed, a benchmark number, or "zero warnings" unless
   the real command output is in the report.** This has already gone wrong
   here: an inventory said "zero clippy warnings" because it counted summary
   lines instead of reading the run. There was one.
2. **Numbers in a brief are targets.** 1M TPS, 10× faster, sub-10 ms: measure
   and report the real figure. Never tune a benchmark toward a number fixed in
   advance, and never hard-code one. `crates/node/benches/algo_comparison.rs` states in its
   own output what it could not measure rather than leaving a silent gap.
3. **SIM and RESEARCH declare themselves.** A simulator says so in its logs,
   its docs and its CLI output. No simulator reaches a production path without
   an explicit feature flag, and no RESEARCH subsystem reaches consensus
   without an activation height somebody wrote down.
4. **Consensus-critical code has no floats, no `HashMap` iteration order, no
   wall-clock time, and no `unsafe` without a `// SAFETY:` comment and a test.**
   Invariants 9, 20, 24 and 28 are the specific cases; this is the general rule.
5. **Secrets are typed, zeroized, and never logged.** `zeroize` is already a
   dependency of every crate holding key material. A `Vec<u8>` that went
   through a serializer has already been copied.
6. **Nothing that costs money, touches a live server, or publishes a package
   runs without being asked first** — `terraform apply`, the deploy scripts,
   `cargo publish`, `npm publish`.
7. **Work in small steps.** After each: `cargo check`, run the affected tests,
   commit with a message that says *why*, tick `PROGRESS.md`. If context runs
   low, stop cleanly and write down where to resume.
8. **Every major design choice gets an ADR** in [docs/adr/](docs/adr/) — written
   when the decision is made, not afterwards.
9. **A finding that contradicts the brief is reported, not worked around.**
   Three of the four duplications the foundation brief asked to merge did not
   exist; saying so was the deliverable.
10. **No "first", "only" or "unprecedented"** in any document, UI or
   announcement unless `docs/prior-art/<feature>.md` records a dated search
   showing who else does something similar and exactly how Maya2C differs.
   Enforced: `cargo xtask claims-check` in CI.

## Production Standing Orders

From Master Prompt 11, with how each is enforced *today*:

- The mainnet binary is built with `--features production` — `cargo xtask release-check`.
- Every performance number carries git commit, hardware, OS, kernel and the
  exact command. **No `cargo xtask bench` exists yet**; `reports/12-baseline.md`
  is the manual record.
- "TPS" means signature-verified, executed, state-committed, finalized
  transactions per second with the mix stated. Finalized TPS has been measured
  in several runs, all on one machine, localhost, with the mix stated in each report
  ([reports/bench/](reports/bench/)). That is not a network figure, and no
  multi-machine run exists. The node has had DAG-BFT finality since ADR-027
  (`bins/maya2c-node/src/bft.rs`, `crates/node/tests/bft_node_tests.rs`).
- Consensus-critical changes need a spec update, conformance vectors
  (`cargo xtask spec-coverage`), an ADR if behaviour changes, and two human
  reviewers (a note; not enforced).
- No new core dependency without a `cargo vet` entry — **`cargo vet` is set up
  in report-only mode**: `supply-chain/` with public imports (Mozilla, Google,
  Bytecode Alliance, ZcashFoundation), 1,068 registry crates still exempted
  (2026-10-19), job `vet` in `security-audit.yml` with `continue-on-error`.
  `cargo deny` is the only blocking supply-chain gate.
- CI fails on a >5% regression of tracked benchmarks — `cargo xtask bench-gate`,
  gated on a `BENCH_RUNNER` that does not exist, so it never runs.
- Secrets never enter the repo, logs or chat; anything that costs money or
  touches real servers needs `APPROVED: <step name>`.

## Token Discipline (read first)

This repo is large: build artifacts reached 336.5 GiB before the last
`cargo clean`, and nested workspaces (`apps/*-gui/src-tauri`, `fuzz/`) keep
their own untracked `target/` directories that a root `cargo clean` never
touches. Unbounded
reads and unfiltered command output are the dominant cost here, not model
reasoning. The rules below are mechanical, not stylistic.

**Reading code — escalate, never start at the top:**

1. `skel <file>` — declaration-only skeleton with line numbers (~90% fewer
   tokens than the file; measured 19,819 -> 1,857 chars on `chain.rs`).
2. `ctx <symbol> [path]` — `file:line` of a definition, no bodies.
3. `serena` symbol tools (`find_symbol`, `get_symbols_overview`,
   `find_referencing_symbols`) for cross-file work.
4. `Read` with `offset`/`limit` for the range that steps 1-3 identified. Use
   `Read` rather than `peek`/`sed -n` through a shell: it costs the same, and it
   is what `Edit` checks for before it will change a file.
5. A whole-file read only when the file *is* the task and is under ~200 lines.

Never re-read a file already in context. Never read a file back to confirm a
write that returned success.

**Read the region before you edit it.** Session history showed 1,377
`Edit`/`Write` calls against 188 `Read`s: most reading went through the shell,
and 548 of the writes were whole files. So:

- `Write` is for **new** files only. To change an existing file, `Read` the
  range and then `Edit` it.
- A scripted rewrite (`python`, `sed -i`) is only for *mechanical* changes
  that the compiler checks afterwards, such as adding a struct field at every
  site `cargo check` reports. Take the list of target sites from the tool's own
  output, never from a guess, and run the check straight afterwards.
- Before editing a function you have not seen this session, read all of it,
  not just the lines you are changing. An edit that makes sense in isolation
  can break an invariant stated three lines above it.

Never `Get-ChildItem -Recurse` from the repo root. An unfiltered `cargo`
invocation is a defect. Search, editing and output wrappers: global `CLAUDE.md`.

## Workspace Map

Directory-by-directory guide and file-placement rules: [docs/REPO-MAP.md](docs/REPO-MAP.md), [docs/HYGIENE.md](docs/HYGIENE.md).

87 members plus eleven tracked crates deliberately outside the workspace
(different architecture, or a dependency graph kept away from the node's).
Seven of the eleven cannot be built for the host, so "the workspace builds" is
a claim about 87 of 98 crates. The list and the reasons:
[docs/workspace-map.md](docs/workspace-map.md); membership: `cargo metadata --no-deps`.

## Tiers, classes and the reality ledger

`features.toml` is the machine-readable answer to "does this work": 164 register entries and 147 subsystems;
`cargo xtask coverage` prints them and **fails** when one claims `working` or
`verified` without naming a test that exists. Schema and rationale:
[ADR-004](docs/adr/ADR-004-reality-ledger.md).

**Tier** — what a build compiles. `core` (crypto, state, consensus, VM, RPC,
p2p), `extended` (services, clients, SDKs, off-chain provers), `frontier`
(hardware, space, bio, and their simulators).

> **A tier gates binaries and services, never a crate the node links for
> consensus.** `dex`, `rwa`, `identity`, `iot-anchor` and `threat-intel` write
> records under the state root (invariant 25), so gating one behind a cargo
> feature makes two honest nodes compute different state roots. A subsystem is
> turned off with an activation height of `u64::MAX`, which every node compiles
> identically. [ADR-002](docs/adr/ADR-002-feature-tiers.md).

**Class** — `REAL` (reachable and used), `SIM` (a model, never on a production
path, and it says so), `RESEARCH` (in the tree, tested, called by nothing in
consensus).

**Status** — `planned` / `stub` / `working` / `verified`.


## Roadmap Status

SHIPPED / RESEARCH (tested, nothing in consensus calls it, usually activation
height `u64::MAX`; promoting one is a written decision) / PLANNED (no code).
Detail: [docs/architecture-vision.md](docs/architecture-vision.md); ordering:
[docs/trajectory.md](docs/trajectory.md); briefs:
[docs/master-prompts/README.md](docs/master-prompts/README.md).

Four PLANNED items collide with recorded invariants and must be reconciled
*before* code: the bytecode hot-patcher (13), relativistic clock sync and
satellite/light-cone consensus (9), TEE attestation (no numbered invariant yet; invariant 11 is the oracle rule).

## Critical Invariants

Thirty live invariants, in [docs/invariants.md](docs/invariants.md). They are
numbered 1–34; 20–23 are retired and keep their numbers. The numbers are cited
from code comments and ADRs, and **a number is never reused**.

Read them before changing: `ledger-math`, `dex`, `governance`, `fee-market` or
`threat-intel` (dependency-freedom for Kani — 1, 6, 12); `crypto-pq` (2, 29);
`fips204` features (4); the suite registry or the hybrid (29, 30); the
transaction wire format or `Transaction::verify` (31); the dev profile overrides (5); DEX or oracle write
paths (7, 8, 9, 17); governance (12, 13); `custody-mpc` (18, 19); zkML
(20–23); `Chain::insert_block` or any apply path (24); any new state prefix
(25); the block store (26); pruning (27); the invariant guard (28); vault
accounts (32); the block byte cap (33: `crates/node/src/core/block.rs`
`first_fit` and the import refusal, `MAX_BLOCK_BYTES` from
`crates/fee-market/src/limits.rs`; pinned by `crates/node/tests/block_bytes_tests.rs`);
the upgrade schedule and council sunset (34: `crates/node/src/state/upgrades.rs`,
`crates/governance/src/limits.rs` for the compiled leads, `crates/node/src/state/council.rs`;
pinned by `crates/node/tests/upgrade_schedule_tests.rs` and `council_pause_tests.rs`;
ADR-082).

An invariant earns a number only once a test pins the behaviour. A rule nobody
checks is a comment, and it belongs beside the code it describes.

## Execution Directives

Four standing rules, each stated with its *current* enforcement — a directive
written as achieved is a directive nobody will implement. Expanded in
[docs/architecture-vision.md](docs/architecture-vision.md) §7.

1. **Zeroize cryptographic memory.** `zeroize` is a dependency of every crate
   holding key material; new secret types get `ZeroizeOnDrop`, not a manual
   `drop`, and stay in typed wrappers from generation to use (Standing Order 5).
2. **Deterministic execution, WASM and state.** Enforced mechanically:
   `apply_block_journaled` refuses a `state_root` execution does not reproduce
   (invariant 24); no float enters a consensus rule (invariant 20).
3. **No dynamic heap allocation in critical consensus loops.** A target, not
   today: the apply path allocates (RocksDB owned buffers, the journal's `Vec`).
   Do not add an allocation to an inner loop that lacked one; measure first.
4. **No `unsafe` in core execution paths.** Holds today for `crates/node/src/state/`,
   `crates/node/src/chain.rs`, `ledger-math`, `dex`, `governance`, `fee-market`, `vrf`.
   Exempt by construction: `cuda-miner`, `sdk-ffi`, `wgpu-miner`,
   `hal/ebpf-net` (list and reasons: architecture-vision §7). An `unsafe` block
   anywhere else needs a hardware-attestation justification in a comment, and a
   reviewer.

## Build & Test

Never run unfiltered cargo output — use `qb` / `qt` / `ql`, or pipe through
`condense`. **Full detail, with every measured figure: [docs/build.md](docs/build.md).**

```powershell
cargo xtask disk                     # artifact size vs the 30 GiB ceiling
cargo xtask coverage --verify-targets # the ledger, and that its tests are real targets
cargo deny check                     # advisories, bans, licences, sources
bash scripts/lint_debt.sh --check    # the clippy::pedantic ratchet
cargo xtask proof-ratchet --check    # proofs, vectors, replays, fuzz targets never fall (ADR-078 O3)
bash scripts/doc_coverage.sh --check # doc coverage, 90% floor
```

Four things that will otherwise cost a day each:

- **Run one cargo scope at a time.** Interleaving `-p` and `--workspace`
  builds, or `cargo xtask` with either, wedges `target/` with
  `required to be available in rlib format`. It is not a profile bug.
- **`jobs = 4` in `.cargo/config.toml` is load-bearing.** Wider builds exhaust
  this machine's commit charge and fail as `os error 1455` while rustc mmaps
  the node rlib — which surfaces as `can't find crate` across the workspace.
- **Disk is the standing hazard.** This volume has been filled to zero bytes
  twice, and a full disk reports as `os error 112`. Run `cargo xtask disk`
  *before* a long build.
- **Profiles are not tuning** — [ADR-003](docs/adr/ADR-003-build-profiles.md).
  The `[profile.dev.package.*]` overrides that name workspace members are the
  only thing optimising them, and invariant 2 depends on one of them.

## Code Conventions

- Size, naming, immutability, error-handling and no-magic-number rules: the
  global `00-core.md`. Test, generated and vendored files may exceed the file
  ceiling. Libraries use typed `thiserror` errors.
- **Comments say why, not what.** This repository's manifests and modules
  explain the reasoning behind a boundary, a version pin or a parameter set.
  That prose is the documentation — do not strip it when editing near it.
- `clippy::pedantic` is `warn`, not `deny`, and 1,143 remain at the last ratchet.
  The count is ratcheted: `scripts/lint_debt.sh --check` fails if it rises,
  and `nightly.yml` runs it. It may fall freely. If a change legitimately
  raises it, run `--update` and say why in the commit message.

## Workflow Rules

MCP servers, the ECC harness surface, `.ignore` rules, brand assets and cache
locations are in [docs/environment.md](docs/environment.md) — none of it about
the chain, all of it about the cost of working on it.

1. Keep files modular — 200-400 lines typical, 800 max.
2. Consensus, crypto, and ledger changes get a `rust-reviewer` +
   `security-reviewer` pass before commit.
5. A new subsystem lands in [docs/architecture-vision.md](docs/architecture-vision.md)
   with a status tag *before* it lands in `Cargo.toml`, gets a `features.toml`
   entry in the same change, and earns a numbered invariant only once a test
   pins the behaviour. Skipping the first step is how a tree acquires a crate
   nobody can explain; skipping the last is how this file acquires a claim
   nobody can check.
6. A new external dependency goes in `[workspace.dependencies]` if any other
   member already uses it — [ADR-005](docs/adr/ADR-005-dependency-unification.md).

## Operating Protocol

Adopted 2026-09-28. Mission and milestones: [docs/MISSION.md](docs/MISSION.md),
[docs/EMPIRE.md](docs/EMPIRE.md). It adds to the Standing Orders above; where
they overlap, the stricter rule wins.

### Session protocol (every session)

**Start of session**, before anything else:
1. Read [STATE.md](STATE.md), [PROGRESS.md](PROGRESS.md) and the newest file in `reports/`.
2. Run `cargo xtask status`: last sweep's build and test results, open
   gaps, current milestone, top three next tasks. It builds nothing;
   `--live` adds a `cargo check`.
3. Say in one short paragraph where the project stands, what this session
   will do, and why that is the highest-value work.
4. If the plan differs from STATE.md's "Do next", say why.

**During:** small steps — change → `cargo check` → tests → commit with a
clear message → tick PROGRESS.md. Never leave the tree unbuildable at the
end of a step. Work bigger than the session goes into
[BACKLOG.md](BACKLOG.md), not into a start.

**Parallel sessions:** one git worktree per session (`git worktree add`),
never two sessions in one checkout, and message the other session before
a long build (RISKS.md R11).

**End of session**, non-negotiable, even when context is running out:
update STATE.md; append decisions to [DECISIONS.md](DECISIONS.md) (a big one
gets an ADR); write `reports/sessions/<date>-<topic>.md` with real command
output; commit; then the three-line handover at the top of STATE.md (done /
unfinished / exactly what to do first). If context is nearly exhausted,
stop early and do this properly.

### Choosing what to do next

Never work on a lower band while a higher one has open items:

| Band | What |
|---|---|
| P0 | Build broken, a previously passing test fails, or CI red |
| P1 | A P0 row in `reports/11-gap-register.md` that is real work (reviewed guards are listed in DECISIONS.md) |
| P2 | Making a claimed-working feature verified: tests, evidence, reports |
| P3 | The current milestone's remaining work (EMPIRE.md) |
| P4 | Adoption-critical: accounts, safe contracts, developer platform, wallet and explorer UX (MP 22, 23, 24, 29) |
| P5 | Differentiators: PQ weight, interop, privacy, quantum harbor (MP 13, 25, 27, 28) |
| P6 | Deferred and frontier modules — untouched until their milestone |

Tie-breakers, in order: unblocks the most other work; reduces the biggest
risk; what a developer or user would notice first.

**Forbidden without Eric's explicit instruction:** starting a new frontier
or research module; rewriting a working subsystem for elegance; adding a
dependency to a core crate; expanding scope beyond
[ADR-016](docs/adr/ADR-016-launch-scope.md).

### Proof discipline

1. **Done** means: code + tests that fail when the feature is broken + real
   command output in `reports/` + `features.toml` updated + docs updated +
   committed. Anything less is "in progress".
2. **Self-audit.** Before any DONE WHEN claim, re-run its checks and paste
   the output. Clean rebuilds (`cargo xtask sweep --clean`) are for sweeps;
   a single claim uses a fresh run of its affected checks (DECISIONS.md,
   2026-09-28). A check that cannot run is written "NOT VERIFIED: <reason>".
   Never infer a result.
3. **Red team.** For every finished feature, try to break it — input,
   ordering, failure, attacker. Add the best attempt as a test and record
   what was tried.
4. **Verification sweep** every 10 sessions (or weekly):
   `cargo xtask sweep --clean` runs every gate and writes
   `reports/sweeps/`. Downgrade any feature whose status no longer holds.
   Downgrades are good news: the system is honest.
5. **No invented numbers.** No estimated benchmarks, no "approximately",
   no number carried over from a prompt as if measured. A missing number is
   written MISSING.

### Reporting to Eric

Every 5 sessions, and on request: `reports/executive/<date>.md` — use the
`executive-report` skill. No hype; no percentage not computed from evidence.

### When to stop and ask Eric

- A decision changes the protocol's security or economics.
- Work would exceed ADR-016.
- Two prompts conflict, or a prompt conflicts with a measurement.
- Anything that costs money, touches a live server, publishes a package or
  announces anything (`APPROVED: <step name>`).
- A security flaw in a design Eric approved — say so immediately and
  plainly.
- A target in a prompt is not achievable as written — say so, with the
  measurement, and propose the achievable version.

[RISKS.md](RISKS.md) is reviewed every 10 sessions.

## Coordination with auto-agent (API audit running in parallel)
Another AI agent ("auto-agent") is auditing and fixing this project at the same time.
- Before editing ANY file, read `_audit/COORDINATION.md`.
- Do not edit files listed under "Active Claims" by [auto-agent].
- Before editing, add your claim: `- [claude-code] path/to/file (time)`. Remove it when finished.
- Avoid files modified in the last 20 minutes unless you modified them yourself.
- Never run git commit, reset, checkout, stash, clean, rebase or push without asking Eric.
- Do not edit or delete anything inside `_audit/`, except your own claim lines in COORDINATION.md.
- Audit findings and fix plans are in `_audit/` - read them to avoid duplicate work.
