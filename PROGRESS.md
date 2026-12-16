# Progress

What is done, what is next, and where to resume. Ticked only when the command
that proves it has been run and its output recorded — see Standing Order 1 in
`CLAUDE.md`.

Two plans run in parallel and they are not the same thing:

- **Master Prompts 1–10** below: the build phases. Prompt 1 is the workspace
  foundation; 2–10 are subsystem work.
- **`docs/trajectory.md`**: a 160-prompt ordering in twelve domains, completed
  through ~48. That file is the *plan*. `features.toml` and
  `docs/architecture-vision.md` are what the tree actually contains.

---

## Master Prompt 1 — Workspace foundation

Status: **Phase A and B complete; Phase C complete except the ports.**
Report: `reports/00-inventory.md`, `reports/01-foundation.md`.

### Phase 0 — audit

- [x] Inventory every crate, binary, test, bench and script — `reports/00-inventory.md`
- [x] Measure `target/` — 316 GiB at `223fe56`, 336.5 GiB across all artifact directories
- [x] Record compile status from real output — 45/45 members compile
- [x] Duplication audit — three of the four claimed duplications do not exist; no `attic/` created
- [x] Delete 13 untracked `rustc-ice-*.txt` crash dumps

### Phase A — governance layer, at current paths

- [x] `rust-toolchain.toml` — `nightly-2026-07-15`, components `rustfmt clippy rust-src llvm-tools miri`, three cross targets
- [x] `.cargo/config.toml` — `cargo xtask` alias; clang + mold on Linux, verified under WSL; Windows keeps `link.exe` with the reason written down
- [x] `[workspace.package]` — version, edition, rust-version, publish
- [x] `[workspace.dependencies]` — 40 entries, 450 declarations migrated, three version splits closed, three left split with reasons — ADR-005
- [x] `[workspace.lints]` — `unsafe_op_in_unsafe_fn = deny`, `clippy::pedantic = warn`, `clippy::unwrap_used = warn` (denied in CI on lib/bins), wired into all 45 members
- [x] Profiles — `dev`, `dev.package."*"`, `release`, `dist`, `ci`, `fuzz` — ADR-003
- [x] `cargo clean` and cold rebuild, measured — `reports/01-foundation.md`
- [x] Full test suite green: 2,468 tests across 167 binaries, 0 failed, 6 skipped
- [x] `cargo fmt --all` (157 diffs / 55 files) and `rustfmt.toml`
- [x] `.gitattributes` — the generated-weights drift check could not pass before it
- [x] `resolver = "3"` stated; `default-members` is the core tier
- [x] `xtask` — `cargo xtask disk` (30 GiB ceiling), `cargo xtask coverage`
- [x] `features.toml` — 90 entries; 43 verified, 30 working, 17 planned — ADR-004
- [x] `docs/adr/` — ADR-001 … ADR-005
- [x] `PROGRESS.md`
- [x] `CLAUDE.md` revision with the Standing Orders
- [x] `.github/workflows/ci.yml` and `nightly.yml`
- [ ] CI observed green on a real push (needs a push; nothing local can prove it)
- [ ] Bring the *sum* of artifact directories under 30 GiB. The root `target/`
      is 29.6 GiB and under it; `fuzz/`, `apps/wallet-gui/src-tauri/` and
      `apps/ledger-maya2c/` are separate workspaces holding 19.5 GiB with their own
      profiles — ADR-003

### Phase B — physical layout — **done 2026-09-20** (commit `8d0ff94e`; ADR-001 Outcome)

One mechanical commit, nothing else in it. ADR-001 has the reasoning.

- [x] `git mv` into `crates/ bins/ apps/ hal/ sdks/ formal/ infra/` (`8d0ff94e`: 935 files changed; directories present on master)
- [x] Rewrite every `path =` dependency (ADR-001 Outcome: 75 path dependencies rewritten)
- [ ] Rewrite paths in `CLAUDE.md`, `.ignore`, `.claude/settings.json`, the workflows, `scripts/`, `infra/docker/Dockerfile*`, `infra/docker/docker-compose.yml`, `infra/k8s/`, `infra/deploy/`, `infra/terraform/` — not re-checked in this pass
- [ ] Acceptance: `cargo metadata` package set identical before and after — NOT VERIFIED (ADR-001 Outcome reports 46 packages at the time; not re-run)
- [ ] Acceptance: grep for every old path string across non-`target` files returns nothing — NOT VERIFIED
- [ ] Second cold rebuild (budget ~1 hour) — NOT VERIFIED

### Phase C — deterministic simulation harness — **complete, except the ports**

`sim/` (`maya-sim`). Dependency-free. Reasoning: ADR-006.

- [x] ADR-006: `madsim` vs `turmoil` vs hand-rolled, evaluated and decided
- [x] Seeded PRNG (SplitMix64, integer parts-per-million probabilities)
- [x] Virtual clock — integer nanoseconds, moves only when the scheduler moves it
- [x] Network model: latency bounds, loss, reordering, partitions that heal
- [x] Disk model: slow, corrupt, torn, lost-on-crash and full writes
- [x] Event queue with insertion-order tie-breaking, a deadline and an event budget
- [x] Every failure prints its seed, and replaying the seed reproduces the run
- [x] Per-model RNG streams, so adding a draw in one does not invalidate every seed
- [x] `crates/node/tests/chaos_simulator.rs` ported onto it — its private
      SplitMix64 is gone, `maya_sim::SimRng` is the one definition of the seed,
      13/13 still pass
- [x] `crates/node/tests/latency_sim_tests.rs` examined: it has **no
      randomness** and drives real libp2p nodes over in-memory transports, so
      there is no seed to unify and modelling it would replace a test of the
      real transport with a test of a model. Left alone deliberately
- [ ] Revisit `madsim` when a test needs the node's *real* tokio scheduling to be deterministic — ADR-006

### Known follow-ups opened by this phase

- [ ] `chacha20poly1305` 0.10 / 0.11 split — ADR-005
- [ ] `ed25519-dalek` 2.2 vs libp2p's 3.0 — must close before `THREAT_INTEL_ACTIVATION_HEIGHT` moves — ADR-005
- [x] `clippy::needless_range_loop` in `bins/neural-gas-trainer/src/network.rs:110` — fixed, weights verified unchanged
- [ ] 1,707 `clippy::pedantic` diagnostics (489 cast lints, 308 `doc_markdown`, 118 more casts). `warn`, not denied — ADR-003. Ratcheted by `scripts/lint_debt.sh`, so it cannot grow unnoticed
- [ ] 73 `clippy::expect_used` in `--lib --bins`. Not gated; `unwrap_used` is
- [ ] `proc-macro-error2 v2.0.1` future-incompatibility (transitive, via a proc-macro dependency)
- [ ] `wasm-pack` is not installed, so the packaged `.wasm` and its size and
      signing figures are still unmeasured — `docs/sdk.md`
- [ ] Raise the machine's commit limit, or lower `[profile.dev.package."*"]`
      to `opt-level = 2`, so `jobs` need not be pinned to 4 —
      `reports/02-layout.md` §1

---

## Master Prompts 2–10 — subsystem work

Not started as *phases*; much of the material exists already, built out of
order. `features.toml` is the authority for what each one would be extending
rather than starting.

| # | Phase | Already in the tree |
|---|---|---|
| 2 | Cryptography | ML-KEM-768, ML-DSA-65, SLH-DSA, HQC, VRF, MPC custody — all SHIPPED; Groth16 replaced by Plonky3 STARKs (ADR-008) |
| 3 | State engine | tx root, state root, undo journal, invariant guard, pruning — SHIPPED. Stateless verification RESEARCH |
| 4 | DAG consensus | Ethash-style DAG PoW SHIPPED. Narwhal/Tusk batches and elastic shards RESEARCH |
| 5 | WASM VM | Cranelift JIT, fuel metering, module cache — SHIPPED |
| 6 | DeFi / RWA | `dex` and `governance` SHIPPED. `rwa`, `identity`, `iso20022` RESEARCH |
| 7 | Multi-transport networking | libp2p + PQ Noise, peer guard SHIPPED. `ebpf-net`, `radio-transport` RESEARCH. Satellite, laser, CCSDS, subsea, neutrino PLANNED |
| 8 | Security tooling | fuzz targets, Kani, supply-chain gates, exploit replays SHIPPED. `offsec-sandbox`, `threat-intel` RESEARCH |
| 9 | Clients | Tauri wallet, Leptos explorer and dashboard, API gateway, SDKs, faucet — SHIPPED |
| 10 | Deployment | `infra/docker/Dockerfile`, `infra/docker/docker-compose.yml`, `infra/k8s/`, `infra/terraform/`, `infra/deploy/` exist and are **not** covered by `features.toml` or by any test |

### Master Prompt 2 — cryptography — **in progress**

Plan approved 2026-09-21. Brief-vs-tree findings (F1–F8) and decisions
D1–D4 are recorded in ADR-007 .. ADR-010; the new work extends existing
crates rather than duplicating them (D1).

- [x] P0 — ADR-007 (suites), ADR-008 (Plonky3), ADR-009 (KEMs), ADR-010 (entropy); vision rows; `features.toml` entries
- [x] P1 — suite registry `0x01/0x10/0x11/0x20/0x21/0x30` in `crypto-pq::suite`
- [x] P2 — NIST ACVP vectors vendored (`crates/crypto-pq/tests/vectors/acvp/`), ML-DSA/SLH-DSA/ML-KEM KATs pass
- [x] P1b — suite envelope + crypto-agility engine (policy, audit, migration, 1,000,000-account sim: 500 window blocks, 41 sweep blocks, no failed transfer)
- [x] P3 — ML-KEM-1024, HQC-128/256 (draft) + reference KATs, DualKem, X-Wing + draft vectors
- [x] P4 — secret hygiene (compile-time `!Display`/`!Copy`/`ZeroizeOnDrop` checks, `secrecy` master seed, `subtle` compares, `confidential-ai` Shamir share fixed), dudect harness with positive and null controls — **HQC decaps leaks (|t| 26.9)**, ADR-009 addendum
- [x] P5 — `hal/entropy`: SP 800-90B health tests (Table 2 cutoffs), CAVP-validated HMAC-DRBG (480/480), OS + RDSEED + four SIM models + Casimir RESEARCH stub, tamper line, `entropy-dump` + `scripts/entropy_battery.sh`
- [x] P6 — node: wire v7 suite-tagged transactions dark behind `SUITE_ENVELOPE_ACTIVATION_HEIGHT = u64::MAX`; `ParameterKey::DefaultSignatureSuite` (tag 10, default ML-DSA-87) checked by the node at proposal and execution; `fips204` ↔ `ml-dsa` parity for suite `0x30`; invariants 29–31; rust-reviewer + security-reviewer findings fixed (HQC now behind an off-by-default feature)
- [x] P7a — `crates/zk-stark` (Plonky3, hiding FRI + Keccak): range / Merkle / key gadgets and a mint·transfer·unshield pool, consistent-lie negatives rejected by the verifier in release; zkML (halo2/KZG/BN254) removed, invariants 20–23 retired
- [x] P7b — node shielded pool on `zk-stark` (2-in-2-out joinsplit AIR, ~383 KB proof, 113/99 bits), credentials and sanctions as STARKs; `zk-privacy` and arkworks deleted; `tests/pqc_zk_tests.rs` gates `cargo tree` + `Cargo.lock`; mainnet block re-keyed to `CIRCUIT_IS_AUDITED = false`; docgen paths fixed
- [x] P8 — custody (ADR-011): `crypto-pq::multisig` m-of-n policies + node wire v8 multisig accounts (dark on the v7 gate; txid excludes approvals); custody TLS hop X25519MLKEM768-only; 3-of-5 over PQ TLS through a crash, a corrupted share, three failures, and a classical-only peer; `threshold-lattice` RESEARCH interface refusing until a scheme is chosen
- [x] P9 — HTLC (ADR-012): `Lock`/`Unlock` over SHA3-256, BLAKE3, SHA-256 hash locks (REAL, live at height 0) and Module-LWE locks (RESEARCH, dark); watcher `SwapSecret`; `htlc_lattice_tests.rs` hash-lock swap, refund at T, forged preimages, in the node's production context
- [x] P10 — `archive::seal`: forward-secure SLH-DSA-SHAKE-256f epoch keys (one-way seed chain, certified transitions, erasure by move), 100-epoch test + epoch-50 compromise test, `docs/resealing.md` (seal, content-hash and key-compromise procedures)
- [x] P11 — Ledger app signs suite-0x10 v7 transfers: low-memory ML-DSA-65 (= fips204 + NIST ACVP, ~23 KiB peak stack on Cortex-M vs >140 KiB), GET_PUBLIC_KEY / DISPLAY_ADDRESS / SIGN_TRANSACTION / GET_PAGE with review, node-written parity fixture; Speculos 8/8 on Nano S Plus and Nano X (`scripts/ledger_speculos.sh`); Stax/Flex build
- [x] P12 — `crates/node/benches/crypto.rs`: 6 suites × keygen/sign/verify, 7 KEMs × generate/encapsulate/decapsulate, 4 hashes, size tables; CSV + Markdown exported from criterion's own estimates (43 rows, `reports/crypto-bench.{csv,md}`); `reports/02-crypto.md` reads them beside the ACVP, dudect, entropy, STARK, custody, HTLC, archive and Ledger results
- [x] P13 — envelope + multisig live from genesis (ADR-013): consensus, stateless and evidence paths call `verify_at` under a constant `verification_policy()` (genesis schedule, mainnet rules, no state read); mempool reads `DefaultSignatureSuite`, judges at tip+1, and refuses empty/unaffordable senders before any signature (security-review DoS finding); `suite_envelope_live_tests.rs` moves value with a v7 transfer and a 3-of-5 spend through `apply_block`, refuses a tampered frame, a stale nonce, two approvals and an Ed25519-laced policy; invariant 31 restated; `lint_debt.sh` now fails on `error: could not compile`
- [x] P14 — dudect: harness allocation artefact fixed; `scripts/dudect.sh` (cargo bench cannot run dudect-bencher); clean re-run of every row — HQC decaps still leaks, |t| 47.5 at n = 176k (tau 0.11), first figure 26.9 was partly the artefact; ADR-009 addendum 2
- [x] P15 — custody: `pq_auth` channel-bound ML-DSA-87 peer authentication over the TLS exporter (role-signed, fixed-length reads, key checked before verification); directory keyed by the PQ identity; 3-of-5 ceremony signs through a valid-certificate impostor and a crash; relayed proof and unexpected key refused
- [x] P16 — threshold lattice (ADR-014): Threshold Raccoon-128 (EUROCRYPT 2024) ported from the authors' reference masksign/ec24-thrc@8ef114a, bit-exact on its 3-of-5 KATs (`scripts/traccoon_vectors.py`); dealerless keygen (own construction, not peer-reviewed); 3-of-5 with two offline, crash, lying signer, bad dealer, sid reuse all tested; reference's modulus misses the paper's Lemma 3.2 (quantified, harmless); output is a Raccoon signature, off-chain only
- [x] P17 — kHeavyHash reference: port of rusty-kaspa @01b532e (generated by `cargo xtask kheavyhash`, stable on re-run), checked against Kaspa's `heavy_hash` and matrix-generation KATs and against cSHAKE256 from NIST SP 800-185 (NIST sample #3 pinned, pycryptodome-confirmed); 522 ns/nonce in `benches/crypto.rs`, which asserts the KAT before timing; bench CSV now RFC 4180-quoted; `MAYA_CRYPTO_REPORT=export`

---

## Master Prompts 1–30 (`docs/master-prompts/`) — merged to `master` 2026-09-28

A different numbering from the sections above: the thirty briefs in
`docs/master-prompts/`, executed in order. Per-prompt DONE WHEN verdicts are in
[docs/master-prompts/README.md](docs/master-prompts/README.md); each prompt's
evidence is `reports/NN-*.md`. Ticked = its report exists with real output,
not that every DONE WHEN criterion is met.

- [x] MP01–MP10 — foundation through launch pipeline (`reports/01`…`10`)
- [x] MP11 reality audit, gap register, release check · MP12 execution baseline and bottlenecks · MP13 PQ weight, ADR-021 · MP14 horizontal scale
- [x] MP15 spec + conformance + upgrade halt · MP16 remote signer, dos-guard · MP17 deposit watcher, integration docs · MP18 treasury, economics
- [x] MP19 SLOs, runbooks, restart rehearsal · MP20 audit packets, `go-no-go` (NO-GO) · MP21 weakness map, beat bars, prior art
- [x] MP22 clear signing · MP23 contract safety · MP24 MCP server · MP25 interop primitives · MP26 lanes · MP27 viewing keys · MP28 quantum harbor
- [x] MP29 design system, screenshot diffs, explorer plain language (`reports/29-interface.md`)
- [x] MP30 reference apps, migration kits, eco-metrics, claims-check, public-proof drafts (`reports/30-adoption.md`)
- [x] ADR-026: decide the contract `caller` host function — Accepted 2026-09-27, live from genesis
- [ ] Human-only DONE WHEN items: usability studies (MP22, MP29), developer study (MP24), beginner course test (MP30), external audits (MP20), a public testnet (MP19, MP30)
- [ ] Every `APPROVED: <step>` item: grants, hackathon, benchmark report, beat-bar table, announcement — none given, nothing published
- [ ] `docs/site/.gitignore` names `crates/node/src/content/...` (a pre-move path), so the generated Starlight pages are tracked; fix the path and untrack them in one commit

---

## Operating system (2026-09-28)

Rules in CLAUDE.md, "Operating Protocol"; state in [STATE.md](STATE.md).

- [x] CI on `master` fixed: SAFETY comments visible to `check-unsafe.sh`, rustfmt (`06202e1`)
- [x] `cargo xtask status` — prints the last sweep, gaps, ledger, milestone, next tasks; MISSING where evidence is absent
- [x] `cargo xtask sweep [--clean]` — every gate in order, recorded in `reports/sweeps/`
- [x] STATE.md, DECISIONS.md, BACKLOG.md, RISKS.md, docs/MISSION.md, docs/EMPIRE.md, docs/ECOSYSTEM.md, docs/prior-art/p2p-chat.md
- [x] Operating Protocol appended to CLAUDE.md
- [x] First clean sweep recorded in `reports/00-operating-baseline.md`
- [x] First executive report, `reports/executive/2026-09-28.md`
- [x] CI observed green on `master` after the fix (rustfmt, unsafe accounting, clippy, ledger, spec, deny at `71c926a`; nextest (core) still running at handover)
- [x] Lint ratchet's false pass fixed: under WSL bash clippy never ran and it reported 0; `lint_debt.sh` now requires `Finished`, and the sweep resolves Git bash. Real count 1,140 = baseline
- [x] doc-coverage gate was red (broken `FEE_SINK` link; nightly-only gate); fixed, 99% (9,692 / 9,719)


### Mainnet mining lane + Maya2C Hub (ADR-044/045, branch `feat/mainnet-mining-rewards`)

- [x] `get_mining_work` RPC; miner `--mine` with JSON events; Hub desktop app (2026-10-11)
- [x] Local mining devnet end to end; budget-overshoot, nonce-gap, retarget and earnings bugs fixed (2026-10-12, `reports/sessions/2026-10-12-mining-devnet-e2e.md`)
- [x] Windows installers via `cargo xtask hub-bundle`; Android debug APK runs on an emulator (2026-10-12)
- [x] Linux bundles (WSL): deb, rpm, AppImage (2026-10-12)
- [x] api-gateway serves `get_mining_work` (not yet deployed)
- [x] GPU dataset hashing in the miner; RTX 5070 parity + 4-validator run (2026-10-12)
- [x] Multi-validator mining devnet (`cargo xtask mining-localnet`, 2026-10-12)
- [ ] Hub window driven against a mining devnet
- [ ] Testnet activation path for mining (re-genesis or activation height)
- [x] Genesis tool fills `MINING_RESERVE` and `bft.mining` (2026-10-12)
- [ ] Measure the block rate to set `halving_epochs`; mainnet-dataset GPU rate
- [ ] Release signing (Windows code-signing, Android keystore — Eric's keys)
- [ ] macOS/iOS builds (after Eric's MacBook)
## Omega brief (2026-10-28, `docs/master-prompts/omega.md`)

- [x] Brief saved with a status map and its conflicts with recorded decisions
- [x] A1: DAG-BFT adversarial schedule checker, three engine mutations caught (`crates/dag-bft/tests/adversarial_schedules.rs`, 2026-10-28)
- [ ] A2: machine-checked DAG-BFT safety model (TLA+/Quint)
- [ ] B: crypto migration end-to-end to verified
- [ ] C: smart accounts v1 (after mainnet)
- [ ] D: recursive STARK chain proof (after mainnet)

---

## Mainnet v1 gates (`docs/mainnet-v1-plan.md`)

- [x] Gate 3, 7 days without a halt: 661,357 s, blocks 0 → 393,812, `halts []`; testnet
      stopped on purpose 2026-10-28 07:36 UTC — `reports/sessions/2026-10-28-testnet-stopped.md`
- [x] No second public soak (Eric, 2026-10-28: "we validate for 7 days and we continue, no repeat"); the frozen mining build is proven on local multi-validator networks instead
- [ ] Self-run pre-audit, 2026-10-29: 10 findings, S-001 to S-010 in `docs/audit/FINDINGS.md`. S-001, S-002, S-003 and S-006 are fixed on `fix/preaudit-staking`; S-005 is a doc correction. S-004 fixed in #236; S-007/S-008 documented as mainnet runbook parameters. Self-run, not an audit. S-003 byte bound still open.
- [x] Self-run attacknet, 7 validators, commit f6ffa5d2: crash f / f+1, stolen key, garbage, RPC flood, long outage, beyond-retention snapshot rejoin (643 ms); no fork through height 602 — `reports/attacknet/2026-10-28-1.md`. Self-run, not independent.
- [x] Mainnet build merged 2026-10-29: forever mining ADR-068 (#221), ML-DSA-87 validator keys (#222), 24 decimals (#230), chain-tagged votes (#236); freeze candidate on master
- [x] Consensus frozen 2026-10-30 at `8987a6be`: round-2 self-run pre-audit S-012..S-034 fixed or documented, confirming attacknet PASS 8/8 (`reports/attacknet/2026-10-30-1.md`)
- [x] Hardening wave 2026-10-31..11-01 (signer chain, fee freeze, block volume, decode bound, vault, DEX zero price): #265-#296; apply 414 ms worst case at the 7.5 MiB decode budget (`reports/bench/2026-11-01-apply-per-mib.md`)
- [ ] Re-frozen at `ec8d0be1` (2026-11-01); the 5-day run has no result in `reports/proving/` (NOT VERIFIED). Later 24 h proving at `6fcfc65e` passed: "PASS: 24 h, no fork, height 73178, 0 halt(s)" (`reports/proving/run-6fcfc65e.log`, exit 0, 2026-11-10). Freeze sha is `bb4e0940` (STATE.md, 2026-11-09); the only 24 h proving log in `reports/proving/` is at `6fcfc65e`, so no proving run at `bb4e0940` is recorded (NOT VERIFIED). Latest `[re-freeze]` commit on master: `2090300c` (#520, merged 2026-11-14)
- [x] Stale-node rejoin only through a trusted block (B49, #324); sealed join-script validator keys with a generated passphrase (B51, #325); site build fixed (#328); owner decisions on fee ceiling, supply wording, council pause and fee treasury recorded (DECISIONS 2026-11-02, docs only)
- [x] Mainnet genesis ceremony dry run 2026-11-08 with throwaway keys and the decided values (`cargo xtask ceremony-rehearsal`): genesis-check PASS, 7 validators finalize; `get_supply` bonded-stake gap fixed in #398 (merged as `bb4e0940`, STATE.md); open: `maya-mainnet` address prefix unregistered (ADR-081) — `reports/sessions/2026-11-08-ceremony-dry-run.md`
- [ ] Freeze candidate `9913c144` (2026-11-02) is superseded by `bb4e0940` (see above); mainnet bootnode peer id still `SET-AT-GENESIS` (`deploy/genesis/mainnet/bootnode.env:6`)

- [x] Merged to master 2026-11-01..11-02, reconciled 2026-11-03: RPC client-IP fix (#316); consensus pre-audit fixes (#317); wallet sign hardening (#318); MIP-0002 Omega docs (#320); mainnet readiness assessment (#323); proving genesis shielded pool off, genesis-check refuses it (#326); personal details removed from public docs (#327); offsec-sandbox header version per ADR-063 (#329); Kani exact-out harness and redemption paths (#332); owner decisions recorded and code-vs-doc drift fixed (#333); join-scripts test a local devnet (#334); swap default min_out (#337); CI site/deploy fixes (#328, #330, #339). Dependency bumps #335, #338 not tracked here. Launch-checklist status: `docs/launch-checklist.md`
- [x] Merged by 2026-11-03 (checked on GitHub): #319, #321, #322, #331, #336, #340, #341, #343, #344, #346, #347. Open: #348 (z3 → Kani, draft until the harnesses verify)
- [x] Merged 2026-11-07/08: #370, #372-#382 (`gh pr list --state merged`); #383 (consensus frame budget under load) still open
- [x] Zero premine decided 2026-11-07 (`--supply 0`, ADR-044): genesis-check enforces the no-premine rule in `xtask/src/genesis_check.rs`
- [x] Upgrade schedule on chain under compiled leads (ADR-082, invariant 34; `crates/node/tests/upgrade_schedule_tests.rs`)
- [x] `maya-mainnet` registered for Bech32m, HRP `maya` (ADR-081; `crates/address` guard test un-ignored)
- [x] Fuzz (8 decoders, 462,261,905 execs, 0 crashes): `reports/fuzz/2026-11-08-consensus-decoders.md`; post-#383 bench at b6b5f536, every transfer finalized: 413.3/s, 390.2/s, 245.0/s (`reports/bench/tps-179419*.md`)
- [x] Merged 2026-11-08/09: #383-#397
- [x] Weighted attacknet x10 at b6b5f536: PASS, no fork through 3482 (`reports/attacknet/2026-11-09-1.md`)
- [x] Freeze gates at 8e764b6f (2026-11-09): coverage --verify-targets, spec-coverage, claims-check, release-check, cargo deny, nextest 4016/4016 passed (14 skipped)
- [x] Wallet-v2 P0+P1 (ADR-086, wallet-only): Bech32m confirm screens with clear-sign review, 256-bit drain check, encrypted address book, poisoning defenses, payment request v2 (branch feat/wallet-v2-clear-sign)
- [x] RUSTSEC-2026-0620 (2026-11-30): curve25519-dalek pinned to its serial backend by `.cargo/config.toml`, fail-closed `compile_error!` in maya-vrf/mev/custody-mpc, 5.0.0 → 5.1.0 in every lockfile; `crates/vrf/tests/dalek_backend_tests.rs` (DECISIONS.md 2026-11-30, docs/build.md)
- [x] Key derivation written down (2026-12-05, ADR-159, PR #735): spec/08 CRY-10..12, `spec/tests/keys.json` §`derivation` regenerated by `crates/node/tests/conformance.rs`, recomputed by `crates/spec-ref` and the TS verifier. Wallet mnemonic accounts only.
- [x] Split custody written down (2026-12-05, ADR-159 addendum, hook X18): spec/08 CRY-13, a 0x30 key's lattice and hash halves from two holders' chain keys, signed apart and joined. `spec/tests/split_keys.json` written by `crates/crypto-pq/tests/split_hybrid_tests.rs`, recomputed by `crates/spec-ref`, half-signatures verified by the TS verifier with node:crypto (CI spec job on Node 26). No consensus change; no wallet two-party signing flow yet.
- [ ] Genesis keys from a kept seed (L8.3) and the passphrase-normalisation decision (BACKLOG KD1, KD2); split-custody branch L1.4 separate

## How to resume

1. `cargo xtask coverage` — the ledger, and whether every claim is still backed.
2. `cargo xtask disk` — artifact size against the 30 GiB ceiling, before starting a build.
3. `reports/01-foundation.md` — the last measured build and test numbers.
4. The first unticked box above.
