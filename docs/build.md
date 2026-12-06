# Building and testing Maya2C

Everything in this file is measured on the development machine and dated.
`CLAUDE.md` carries the short version and links here.

Moved out of `CLAUDE.md` on 2026-09-20 to keep that file inside the 300-line
budget the foundation brief set for it.

Never run unfiltered cargo output — use `qb` / `qt` / `ql`, or pipe through
`condense`.

```powershell
cargo xtask disk                                # artifact size vs the 30 GiB ceiling
cargo xtask coverage                            # the reality ledger, and whether claims are backed
qb                                              # cargo build --workspace
qt                                              # cargo nextest run --workspace
ql                                              # cargo clippy --all-targets
cargo llvm-cov --workspace --summary-only       # 80% floor
bash scripts/doc_coverage.sh --check            # doc coverage (90% floor) + no broken doc links
cargo deny check                                # deny.toml is committed
cargo audit
cargo fuzz list                                 # fuzz/ targets (nightly; decoders + SV2 frames)
cargo machete                                   # unused-dependency *candidates* — heuristic, verify each
```

`cargo machete` flags `maya-sdk-ffi -> maya-crypto-pq`, a dependency that
exists for invariant 2 rather than for any `use`. Check every hit against the
invariants before removing it.

## Toolchain: the dated nightly, nothing else

`rust-toolchain.toml` pins one dated nightly (`channel = "nightly-2026-07-15"`
at the time of writing; the file is the authority and says why it is nightly).
Owner directive, 2026-11-29: **nightly only, never download stable**
(DECISIONS.md). That holds for every place that installs a compiler:

- CI jobs install the pin with `dtolnay/rust-toolchain` and `toolchain:` set
  to the same channel. `cargo xtask toolchain-check`, in the always-run
  `reality ledger` job, fails if any workflow, action, Dockerfile, compose or
  devcontainer file, script, `build.rs`, Makefile, `package.json`,
  `.cargo/config.toml`, site install step or nested toolchain file selects
  anything else: stable, a version number, another nightly, a `rust` image, a
  distribution's `cargo`/`rustc` package, rustup-init without
  `--default-toolchain`, a `$variable` or `${{ }}` expression whose value the
  file does not state, or a GitHub action nobody has read for the Rust it
  installs (`REVIEWED_ACTIONS` in `xtask/src/toolchain_check.rs`; the
  cargo-deny jobs use `scripts/install_cargo_deny.sh`, not
  `EmbarkStudios/cargo-deny-action`, whose image is `FROM rust:1.85`). It
  joins `\` continuations and folded YAML before reading a command. It does
  not read Markdown, so a guide's install block is checked by review.
- The production Dockerfiles start from a digest-pinned Alpine, verify
  `rustup-init` by SHA-256, run it with `--default-toolchain none`, and then
  `rustup toolchain install` with no argument, which installs exactly what
  `rust-toolchain.toml` names. `docker-toolchain.yml` builds that stage and
  the next, which copies the workspace and runs `cargo metadata --locked`.
- Installing rustup by hand: `--default-toolchain none` (`sh -s -- -y
  --default-toolchain none`, or winget with `--override "-y
  --default-toolchain none"`), then `rustup toolchain install` in the clone.
  Without it rustup-init installs stable.
- The cargo-deny pin in `scripts/install_cargo_deny.sh` is not bumped by
  Dependabot. `scripts/check_cargo_deny_pin.sh` (security-audit, scheduled)
  fails once a newer release has been out 30 days.
- `rust-version = "1.88"` in `Cargo.toml` is a declaration. Nothing compiles
  with 1.88. Clippy's `incompatible_msrv` lint, on by default in the `clippy`
  job, reads it and flags standard-library APIs stabilised after 1.88. It
  does not catch newer language syntax or a dependency's own MSRV.
- To move the pin: edit `rust-toolchain.toml` and
  `hal/ebpf-net/programs/rust-toolchain.toml`, then every `toolchain:` and
  `RUSTUP_TOOLCHAIN` value `toolchain-check` lists, in the same change.

A GitHub-hosted runner image ships its own preinstalled stable toolchain.
That one comes with the image and is not downloaded by any job, and nothing
here can remove it. Inside the checkout, `rust-toolchain.toml` overrides it.

**Disk is the standing hazard.** This volume has been filled to exactly zero
bytes twice, and a full disk reports as `os error 112` or rustc `0xc0000409` —
never as "out of space". Run `cargo xtask disk` *before* starting a long build,
not after it fails. Measured 2026-09-20: 336.5 GiB across all artifact
directories before `cargo clean`, 20.6 GiB immediately after, and 50.2 GiB
once everything had been rebuilt and tested. The root `target/` is 29.6 GiB
of that, down from 316.0 GiB. `fuzz/target` (10.2 GiB) and
`apps/wallet-gui/src-tauri/target` (8.7 GiB) survive a root clean; they are
separate workspaces with their own profiles, and they are why the *sum* is
still over the 30 GiB ceiling while the root is under it.

**Profiles are load-bearing, not tuning** — [ADR-003](adr/ADR-003-build-profiles.md).
`[profile.dev] debug = "line-tables-only"` and
`[profile.dev.package."*"] opt-level = 3, debug = false` are what keep the tree
inside the ceiling and the node binary under MSVC `link.exe`'s PDB module cap
(`LNK1140`, past which `cargo nextest run --workspace` cannot even build). The
per-package overrides that name *workspace members* are not redundant with the
`"*"` override — `"*"` does not match members, and invariant 2 depends on
`maya-crypto-pq` being the optimized crate. Do not "clean them up".

Measured on this machine, 2026-09-20, from a clean tree:

| Command | Cold |
|---|---|
| `cargo clean` | 1m 28s, 188,085 files, 317.4 GiB |
| `cargo check --workspace --all-targets` | 4m 34s, 0 errors, 0 warnings |
| `cargo clippy --workspace --all-targets` | 1,700 diagnostics, all `pedantic` or `unwrap_used` |
| `cargo build --workspace --all-targets` | 4m 54s |
| `cargo nextest run --workspace` | 2,515 tests across 169 binaries, **2,515 passed**, 6 skipped, 480.4s (at `jobs = 4`) |
| root `target/` afterwards | **29.6 GiB**, from 316.0 GiB |

`cargo clippy --workspace --lib --bins -- -D clippy::unwrap_used` reports
**zero**: all 457 `unwrap()` warnings are in `#[cfg(test)]` code. That is the
CI gate.

**A cold rebuild is about five minutes, not 52.** The 52-minute figure in this
file predated the profile change and is corrected.

**Build parallelism is still bounded, and this file was briefly wrong about
it.** One run of `cargo nextest run --workspace` at cargo's default 24 jobs
succeeded, and that was written up here as "`CARGO_BUILD_JOBS=1` is no longer
needed". Every later run at 24 jobs failed. The failure is not `LNK1102` any
more — with `line-tables-only` the linker is fine — it is rustc:

```
error[E0786]: found invalid metadata files for crate `custom_l1_node`
  = note: failed to mmap file 'target\debug\deps\libcustom_l1_node-*.rlib':
          The paging file is too small for this operation to complete. (os error 1455)
```

`os error 1455` is Windows commit-charge exhaustion. Measured on this machine:
31.4 GB RAM, a 22 GB pagefile, **commit limit 53.6 GB with 12.9 GB free**. Two
dozen `rustc` processes compiling wasmtime, arkworks and halo2 at
`opt-level = 3`, each mmapping a large rlib, go past it. What it looks like
from the outside is `can't find crate` and `required to be available in rlib
format` cascading across the workspace — which reads as a cargo, profile or
linker bug and is none of them.

The bound lives in `.cargo/config.toml` and `CARGO_BUILD_JOBS` overrides it.

**Run one cargo scope at a time.** Interleaving `cargo build -p <crate>`, or
`cargo xtask …` (which is `cargo run -p xtask`), with a
`cargo build --workspace` wedges the target directory:

```
error: crate `wasmtime_internal_cranelift` required to be available in rlib format, but was not found in this form
error[E0463]: can't find crate for `custom_l1_node`
```

Under resolver 2/3 the unified feature set for a shared dependency differs
between a `-p` scope and a `--workspace` scope, so the two builds produce
different units into the same directory and each invalidates what the other
needs. It reads as a profile or a linker bug and is neither.
`CARGO_BUILD_PIPELINING=false` does not help. The remedy is to let one scope
finish before starting another; `cargo clean` if it is already wedged. See
`reports/02-layout.md` §1.

## Production build

```bash
cargo build --release -p maya2c-node --no-default-features --features production
```

`--no-default-features` is required, not optional. `maya2c-node`'s default
feature forwards `custom-l1-node/default`, which is `["hqc"]` (the HQC
transport KEM, `network::pq::dual`). `hqc` enables `maya-crypto-pq/hqc`, which
enables `maya-build-guard/research`, and the build guard makes `production`
together with `research` a compile error. So `--features production` alone
fails at the guard. `cargo xtask release-check`, `scripts/repro_build.sh` and
the ceremony rehearsal (`xtask/src/ceremony_rehearsal.rs`) all pass
`--no-default-features`.

## rustflags: the curve25519-dalek backend (RUSTSEC-2026-0620)

`.cargo/config.toml` passes `--cfg curve25519_dalek_backend="serial"` to every
build, through a `[target.'cfg(all())']` table. curve25519-dalek's AVX-512
IFMA backend computes some scalar multiplications wrongly
(dalek-cryptography/curve25519-dalek#934). 4.1.3, which maya-vrf, maya-mev,
maya-custody-mpc, the node, snow and ed25519-dalek 2 use, selects that backend
at run time when it is built on nightly, as this tree always is, and the CPU
has avx512ifma and avx512vl. Validators on different CPUs could then disagree
on a VRF output. 5.x (libp2p, via ed25519-dalek 3) is on the fixed 5.1.0 and
pinned to serial as well. `serial` is the portable 64-bit field arithmetic; it
returns the same results as any correct backend. Its speed against the AVX2
backend has not been measured here.

**Who replaces the flag.** Cargo takes the *first* of these that is set and
ignores the rest: `CARGO_ENCODED_RUSTFLAGS`, `RUSTFLAGS`, the matching
`[target]` rustflags (all matching tables joined), `[build] rustflags`. So
anything that sets `RUSTFLAGS` or `CARGO_ENCODED_RUSTFLAGS` must repeat the
cfg. cargo-fuzz and OSS-Fuzz always set `RUSTFLAGS`, `cargo kani` sets
`CARGO_ENCODED_RUSTFLAGS`, and a hand-typed `RUSTFLAGS="-C target-cpu=native"`
is the same case:

```bash
RUSTFLAGS='--cfg curve25519_dalek_backend="serial" -C target-cpu=native' cargo build ...
```

The paths in this repository that set `RUSTFLAGS` themselves and carry the cfg
are the fuzz steps in `nightly.yml` and `security-audit.yml`,
`infra/oss-fuzz/build.sh`, `infra/docker/Dockerfile`,
`infra/docker/Dockerfile.pool` and `cargo xtask pgo`. `scripts/repro_build.sh`
uses `--config target.<triple>.rustflags`, which is joined with the table
above, so it needs no copy. Kani builds only crates that do not link
curve25519-dalek, and `scripts/ledger_speculos.sh` sets `RUSTFLAGS` for the
Ledger device app, whose lockfile has no curve25519-dalek. rustdoc never receives rustflags, so `cargo doc` and
doctests are exempt from the guard below and generate no code anyway.

**What happens if it is dropped.** maya-vrf, maya-mev and maya-custody-mpc
`compile_error!` when the cfg is missing, and their shared build script
(`crates/build-guard/dalek_backend_build.rs`) fails unless
`CARGO_CFG_CURVE25519_DALEK_BACKEND` is exactly `serial`. The second check
exists because dalek's own build script honours the override only when it is
the only value: `serial` plus any other value falls back to `simd`. The node
links maya-vrf, so it cannot be built without the flag either. Every
workspace member, fuzz target and app workspace that resolves curve25519-dalek
4.1.3 does so through one of the three (`cargo tree -i curve25519-dalek@4.1.3
-e normal`, 2026-11-30); snow's own dependency on it is not enabled anywhere. `crates/vrf/tests/dalek_backend_tests.rs` asserts the cfg and
replays upstream's regression points.

## Reproducible release builds (ADR-054)

The Linux node in a release is built by `scripts/repro_build.sh <target>`, which maps the checkout and `CARGO_HOME` to fixed paths. To check a release yourself on Ubuntu 24.04 with the toolchain from `rust-toolchain.toml` and `clang mold` installed:

```bash
git checkout node-vX.Y.Z
bash scripts/repro_build.sh x86_64-unknown-linux-gnu   # prints the SHA-256
grep maya2c-node SHA256SUMS                             # from the release page
```

The release archive hashes the `.tar.gz`, so compare against the binary inside it (`sha256sum maya2c-node`). `reproducible-build.yml` proves two builds agree on every lockfile or toolchain change and weekly. Windows and macOS binaries are not reproducible yet.

## Heavy runs on GitHub-hosted runners

Long benchmarks, fuzz campaigns, attack runs and the sweep run on standard
GitHub-hosted runners (public repository: no per-minute charge) so they no
longer hold the development PC. Each job uploads its raw output as an
artifact; none commits anything. A figure or report copied into `reports/`
is a person's commit, made after reading the run.

| Was run on the PC | Workflow | When | Notes |
|---|---|---|---|
| `cargo bench` apply_pipeline + speedup, `bench-gate` | `nightly.yml` `bench-gate` | nightly | `--report-only` until a dedicated `BENCH_RUNNER` exists |
| Every other `[[bench]]` (criterion and counting-allocator benches) | `benchmarks.yml` `criterion` | weekly, dispatch | one runner per bench |
| `cargo xtask bench-tps`, `bench-finality` | `benchmarks.yml` `localnet` | weekly, dispatch | `--profile perf`; four validators on one VM |
| `state_root_scaling` example | `benchmarks.yml` `state-root` | weekly, dispatch | |
| `scripts/dudect.sh` | `benchmarks.yml` `dudect` | weekly, dispatch | shared host raises the noise floor |
| Long fuzzing | `fuzz-campaign.yml` | Sat 300 min, Tue/Thu 120 min, dispatch | every `fuzz/` target on its own runner, fork mode; corpus uploaded |
| `cargo xtask attacknet` (five variants) | `attacknet.yml` | Sat 1 round, Wed 3 rounds, dispatch | one runner per variant |
| `cargo xtask sweep --clean` | `sweep.yml` | weekly, dispatch | Linux, dev profile without debug info |
| Heavy Kani harnesses | `kani-heavy.yml` (already there) | nightly | raw log now uploaded |
| Reproducible build | `reproducible-build.yml` (already there) | weekly, on change | |

Every benchmark goes through `scripts/bench_run.sh`, which writes the commit,
CPU model, `nproc`, RAM, disk, OS, kernel, toolchain and exact command above
the raw output and in the job summary. On a GitHub-hosted runner it marks the
figure as coming from a shared runner, not a dedicated bench machine: those
figures are not a regression comparison, and none is a network figure.

### CI never mines

GitHub's Acceptable Use Policies forbid cryptomining on GitHub-hosted
runners. No workflow starts a miner: nothing runs `maya2c-gpu-miner`,
`--mine`, `cargo xtask proving`, `mining-localnet` or `ceremony-rehearsal`,
each of which drives a miner. CI only builds and unit-tests the miner crates
(`nightly.yml` `cargo check -p maya-wgpu-miner`, `security-audit.yml`
`dag_parity`, `release-binaries.yml` hash-pin check), none of which produces
a block.

`cargo xtask proving`, `mining-localnet` and `ceremony-rehearsal` stay on
hardware the project owns. A day-long proving run needs such a machine anyway
(a hosted job stops at 6 h and `proving` has no resume). Before adding a
workflow, check that it does not reach one of those commands:

```bash
grep -rnE -- '--mine|gpu-miner|xtask (proving|mining-localnet|ceremony-rehearsal)' .github/workflows/
```

The only matches allowed are a `cargo check`/`cargo test` of a miner crate
and the release job that bundles and hash-checks the miner binary.
