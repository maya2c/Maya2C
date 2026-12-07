# Backlog

Work found during a session that is bigger than the session. Each item
names its priority band (CLAUDE.md, Operating Protocol, "Choosing what to
do next") and where it came from. Take from the top of the highest open
band; move an item to PROGRESS.md when it starts.

## P1 — genesis blockers from the ADR-142 review (PR #549, 2026-11-14)

Open after PR #549 and blocking genesis. The first is an economics decision
for Eric; the other two are engineering.

- **G1 — a failing contract call is free and censors every call after it.**
  A failing plaintext call is never included (STF-8): no fee, no nonce bump,
  and the DAG-BFT driver keeps it pooled, so it is proposed again every block.
  Since ADR-142 amendment 3 failed work has its own builder count, so one
  call naming the cap no longer leaves the calls after it out
  (`a_failing_call_at_the_cap_does_not_crowd_out_a_call_that_applies`). The
  builder still stops trying contract work once applied and failed work reach
  `2 × vm.max_block_gas + 1,536,000`: two failing calls at the cap, from two
  funded senders, get there, every block, for nothing
  (`failed_work_past_the_builder_budget_stops_contract_trials`). PR #549 also
  limits selection to one failing trial per sender per block and counts calls
  refused below their upfront price. Any finite budget leaves this lever,
  because a call is only known to fail once it has run. **Fix: include a
  failed contract call with its fee and a nonce bump (STF-8 change, Eric's
  decision);** a pool eviction of transactions that failed in a committed
  block helps but does not close it (the sender re-signs).
- **G4 — the stack-overflow boundary belongs to each binary (re-freeze review R-6). Option (b) built 2026-11-24 (PR on `sec/vm-state-staking-mining-1124`, ADR-142 amendment 8, spec GAS-10): closed when it merges; left open until then.**
  Where deep recursion overflows the 512 KiB guest stack depends on the
  validator's binary, not only on its ISA. Measured with one recursion shape
  on one CPU (ADR-142 amendment 6): the deepest completing depth is 10,915 in
  an x86_64-pc-windows-msvc release build and 10,919 in an
  x86_64-unknown-linux-gnu release build (10,901 and 10,909 in dev). A
  contract call recursing to depth 10,916–10,919 applies on the Linux node and
  fails on the Windows one: different state roots, and under DAG-BFT
  different derived blocks (GAS-9). Any sender who can pay a fee can send it.
  Not measured: aarch64 (CI's `vm-gas-aarch64` now prints its depth), and the
  shipped `maya2c-node` binaries themselves (the figures are the maya-vm test
  binary in each profile). No vector can pin a boundary; a 5,000-deep vector
  pins gas short of every one seen.
  Done in PR #549: Cranelift's ISA flags are no longer inferred from the host
  CPU (`maya_vm::config` names the build's target), so one binary on two CPUs
  compiles a contract alike. What holds only if operated so: **every validator
  runs the same published release binary, one target triple.** "x86-64 only"
  is not enough: Windows and Linux x86-64 are two binaries.
  `release-binaries.yml` publishes five node binaries (x86-64 and aarch64
  Linux, x86-64 Windows, two macOS), and a Windows PC validator beside Linux
  hosts is the mixed case measured above. Nothing enforces one binary today.
  Options:
  (a) operate one binary: every genesis validator runs the
  x86_64-unknown-linux-gnu release binary (a Windows PC under WSL2 or a VM),
  written into the genesis runbook, with the other targets published as
  non-validator builds until (b) lands;
  (b) a deterministic call-depth bound: instrument each function's entry and
  exits with a counter charged a per-function stack cost, limited far enough
  below the native stack that no binary reaches its own limit first, so a call
  that is too deep fails identically everywhere. Prior art: parity's
  `wasm-instrument` stack limiter (formerly `pwasm-utils` `stack_height`),
  which Substrate's contracts pallet applied to every module for this reason.
  Needs a module rewriter in the VM (a new dependency, which is Eric's call,
  or one hand-written beside the hand-written shape scan in `shape.rs`),
  vectors, and re-measured compile prices; a hard fork if it lands after
  genesis;
  (c) consensus execution on the fixed-frame Pulley tier `crates/vm/src/tier.rs`
  already builds: one bytecode for every host, about an order of magnitude
  slower (`reports/05-vm.md`), so every ADR-142 price is re-calibrated, and
  Pulley's fuel already differs from Cranelift's on Windows (the FINDING in
  `crates/vm/tests/tier_differential_tests.rs`, re-seen 2026-11-22), which
  must be understood first.
- **G1b — producer time at the gas ceiling.** The two-cap builder budget puts
  a producer's worst case at about 978 ms of priced work at the 300 M
  `VM_GAS_CEILING` (816 ms at the 250 M default), at 1 ns/unit. Lower the
  ceiling, or keep it and accept the margin: a governance-bound decision,
  Eric's.
- **G2 — the contracts layer of the state root is folded over all contract
  state every block** (ROOT-5, `state/commitments.rs` `merged_contracts`). No
  gas price bounds it: measured 533 ms at 400,000 entries (dev), reachable in
  about ten blocks of cheap writes. Fix: make the layer incremental as
  ADR-062a did for accounts (PR #540), or a hard ceiling on contract state.
- **G3 — end-of-block bisection re-runs contract work** up to ~9 selections
  and 32 builds per anchor (`consensus/bft/builder.rs`, ~12 G gas, ~12 s).
  Fix: cache staged results per prefix, or charge each probe's contract work
  against a per-anchor budget.
- Not blockers, recorded with them: envelopes do not state their inner
  call's `gas_limit`, so reveals share `sealed_gas_budget` in envelope-key
  order and a seal is accepted without a gas check (state it in the outer
  envelope and reserve it at admission); a contract's cold price is
  recomputed by a scan at every cold call (store it at deployment); and the
  timing tests are `#[ignore]`d, so only the shape bounds guard compile time
  in CI.

## P1 — frozen-node findings (CATALOG §M research, 2026-11-10)

Both are in the frozen node binary (bb4e0940), so they are recorded, not fixed.
**Decision for Eric: re-freeze vs fix outside the node.**

- **F1 — `get_supply` counts the keyless mining reserve as circulating.**
  `crates/node/src/rpc/market.rs:48` `NON_CIRCULATING` lists only `FEE_SINK`;
  `MINING_RESERVE` (`crates/node/src/state/mining.rs:41`, no key derives it) is
  funded at genesis with `--mining-reserve 122753829695359067419575633036805965021648`
  base units (`deploy/genesis/mainnet/README.md:46`). `get_supply`,
  `/api/v1/supply` and aggregator endpoints would report it as circulating on
  day one. Not consensus. Smaller, same file: the sums use `saturating_add`
  (`market.rs:95,97,108`), so an overflow would understate silently. Outside-node
  option: correct the figure in the explorer/status/aggregator layer and in
  J `supply-recompute`.
- **F2 — wallet description of `Propose` ignores the upgrade (blind signing).**
  `crates/node/src/core/describe.rs:336-344` describes `TxKind::Propose` by
  parameter count only and never reads `ProposalSubmission.upgrade`
  (`crates/node/src/core/governance_payload.rs:156`); an upgrade-only proposal
  reads "Propose changing 0 parameters…". The no-wildcard match does not catch a
  new field inside an existing variant. Outside-node option: render the upgrade
  section in the wallet/CLI from the decoded payload until `describe.rs` can change.

## P5 — ADR-082 follow-ups (genesis upgrade levers, 2026-11-07)

- **Suite account migration.** `crates/crypto-pq/src/agility/migration.rs` is
  not wired to consensus. A sunset suite's accounts keep their keys until a
  migration activation exists. Build it as a later upgrade-schedule version,
  not now.
- **Light-client schedule source.** `LightClient::verify_block` takes the suite
  schedule from its caller. Verify it against a state proof of the `up:` records
  so a light client does not trust its caller for it (ADR-082).
- **Pending validity parameters over RPC** (PR #575 review, after the freeze).
  A passed change to a validity key waits 30 days in `g:pending:<tag>`, but
  the parameter RPC reads only `g:params`, so off-chain parties see it only by
  reading raw state. Add a read-only view: pending value plus activation height
  per validity key (seven point reads). No consensus impact.
- **End-to-end activation test for a DEX ceiling** (PR #575 review). The
  CON-17 tests check the timing through the parameter table. Add one block-level
  test that lowers `DexMaxOrdersPerBook` and places order N+1 at activation − 1
  (accepted) and at activation (refused), so the `stage_block` order (readers
  before `settle_governance` and `activate_parameters`) is pinned by a test,
  not by a comment.
- **Derive the duration pins from the round interval** once PR #500's
  `CANONICAL_ROUND_INTERVAL_MS` is on master: the DAG epoch, work half-life,
  policy day and rotation tests should compute their expected block counts
  from it (e.g. 86,400,000 ms / (2 × 500)), so a block-rate change turns them red.

## P5 — 256-bit headroom (DECISIONS 2026-11-01, after launch, at an activation height)

- **Reward-per-share accumulator** for mining and staking payouts: one 256-bit running total
  at 1e24 precision makes each payout one subtraction, with no per-miner loop and no
  rounding dust.
- **TWAP accumulators** in the DEX: cumulative price x time in U256 never wraps, which
  gives a manipulation-resistant price feed built into the chain.
- **Packed state words:** balance (about 104 bits) + nonce + flags in one 256-bit leaf,
  for fewer reads and smaller proofs (ADR-062 territory).

## P2 — pool entries that fail on their payload (review of #653, 2026-11-22, MEDIUM)

- **Bound re-proposal of payload-failing entries (CT-01 residual).** #653
  prunes stale, gapped and unaffordable entries after each BFT round.
  `Mempool::still_executable` checks only state rules, so an entry that
  passes them but always fails `stage_transaction` on its payload stays
  pooled and is ordered, staged and dropped fee-free every round, up to
  `MAX_PER_SENDER` per account (pre-existing; not a consensus result).
  A plain per-entry strike counter is not safe: `Step.dropped`
  (`release_unincluded`, `consensus/bft/driver.rs`) also holds entries the
  builder left out for block room (ADR-072 first-fit), so under sustained
  load it would evict valid transactions. Needed first: the builder reports
  which own entries failed staging and which were left out for room; then
  evict an entry after a small named number of staging failures while its
  sender's committed nonce did not move, with a red-then-green test (a
  `CancelOrder` of an unknown id). Touches the BFT driver output, so it is a
  node change: post-genesis or the next re-freeze.

## P2 — found in the 2026-11-01 hardening wave (post-freeze)

- **Pay the lint ratchet back from 844 to 790 or below (after genesis).** It rose by 54 between
  10-28 and 11-09 while nightly was red: compile errors in clippy kept `--check` from counting.
  It was raised on 11-09 rather than edited during the freeze, because the largest share is
  pedantic cast lints in `crates/vm/src/runtime.rs` (frozen consensus code). Top kinds:
  truncating casts (~100), doc backticks (49), sign-loss casts (24), f64 precision (36).

- **OS-native wallet confirm dialog.** #287 makes `Wallet::sign` spend one confirm, but a
  compromised webview can still call confirm and then sign without rendering anything. A
  native dialog outside the webview closes that.
- **Large-state apply bench.** The apply figures come from a fresh database; cold RocksDB
  reads on a multi-GB state are MISSING (`reports/bench/2026-11-01-apply-per-mib.md`).
- **Committed sub-DAG hashing** is still linear in committed bytes after the CON-13 decode
  bound (#278).
- **macOS Hub sidecar hash check** on the first tagged release that ships macOS.
- **Kani `exact_out_never_undercharges`** stalls the nightly (ledger B40).
- **Owner-only validator key file on Windows** (`[re-freeze]`, node path).
  `bins/maya2c-node/src/validator_key.rs` `create_new` sets `0o600` on Unix
  only; on Windows the file inherits its directory's ACL. Apply the same
  owner-only `icacls` step as `bins/l1-wallet/src/keystore.rs`, with a test.
  Found in review of #652 (2026-11-22).
- **RWA eligibility proof.** Gated (Eric, decision 25): `RecordEligibility` is refused below
  `RWA_ELIGIBILITY_ACTIVATION_HEIGHT = u64::MAX` (ADR-144 §5, spec RWA-1), so no record is
  written before the payload carries a disclosure proof. Remaining work: the proof itself,
  carried in the payload and checked against the chain's roots; that change sets the height.
- **Fee-free share authorization size.** Eric decided (decision 24): (c) the mempool
  refuses a free share larger than the largest single-signature frame (done, ADR-144 §4);
  (b) the same cap as a block validity rule, still to land with #695 (`state/mining_exec.rs`).
  The bound counts a 1-of-1 v8 policy frame of every suite as well as the v7 frame
  (review of #699), so a consensus cap built on it admits a single-key policy miner.
- **DEX rules with independent vectors, before the format-freeze height.** DEX-1..DEX-4
  (spec/02, ADR-154) are pinned only by the node's and `maya-dex`'s tests. DEX-2's work
  budget cuts off routes at an exact round count that depends on the shrink loop's drop
  order, tie-breaks and `round_cost`, none written in the spec. Specify the shrink loop
  in spec/02, implement `clear_block` in `crates/spec-ref`, emit vectors (a budget
  cut-off case included) and replay them in `spec/verifier-ts`. Found in review of #699
  (2026-12-07).

## P1 — mainnet launch gates (docs/mainnet-v1-plan.md)

- [x] ADR-068 step 2: 24 decimals (feat/decimals-24) (wallet DECIMALS, SDKs, explorer, governance COIN, pool, genesis amounts). Residue closed on feat/adr068-24-decimals: one source `maya_amount::COIN_DECIMALS` / `ONE_COIN`, wallet UI text from it, `spec/tests/units.json` pin; see reports/sessions/2026-10-31-24-decimals.md.
- [x] ADR-068 step 2: 24 decimals (feat/decimals-24) (wallet DECIMALS, SDKs, explorer, governance COIN, pool, genesis amounts).
- [x] ADR-068 step 4: audit consensus amount × amount products for 512-bit or checked math. Re-audited 2026-10-31 (reports/sessions/2026-10-31-amount-product-audit.md): one defect fixed (vault fee headroom let 4x required escape the limit, F1; consensus-visible, note for mainnet genesis); the 2026-10-28 "clean" entry missed it.
- [x] spec: MINE-* rules + vectors (spec/09-mining.md; node conformance test not yet run) for the mining schedule incl. the tail (ADR-044 shipped without spec).
- [x] ADR-068 step 4 (clean, DECISIONS 10-28): audit consensus amount × amount products for 512-bit or checked math.
- [x] spec: MINE-* rules + vectors (spec/09-mining.md; node conformance test run 2026-10-31, see reports/sessions/2026-10-31-mine-spec.md) for the mining schedule incl. the tail (ADR-044 shipped without spec).

- **Gate 8: historical catch-up for a restarted validator.** The engine
  answers `Fetch` only from memory (`GC_DEPTH` = 50 rounds), so a validator
  down longer than about 30 s is stranded for good. Serve fetches below the
  horizon from `certs.log` was built and measured: peers sent the right
  certificates but gossip lost the replies, and healthy validators dropped
  frames under the load. Snapshot bootstrap lands outside the window too.
  Plan: ADR-038 (quorum-attested checkpoints, import blocks up to one with
  re-execution). Source: four-validator dry run, 2026-10-04.
- **Gate 10: more than f validators that each need to follow.** Each was
  down past the engine window. Followers vote but cannot attest, so the
  builders alone never reach the n − f checkpoint quorum, and the followers
  never import. Eric kept n − f (2026-10-05), so the fix cannot lower it.
  Candidate: blocks commit to the ordered frontier, letting a follower
  derive from its own tip. Design in ADR-041 (proposed); needs Eric's
  approval, since it changes the block format. Today's recovery is a
  snapshot restore.
- **Major dependency bumps, migrated by hand**: hmac 0.13, rand_chacha 0.10
  (crypto, so reviewed), and Plonky3 p3-* 0.8 (zk-stark). Dependabot skips
  majors (dependabot.yml). Closed PRs #91–#94 show the build breaks.
- **Gate 9: compact consensus logs within an epoch** for a chain without
  staking (epoch 0 for ever). `safety.log` keeps only rounds the engine could
  still sign; `certs.log` only rounds at or above the horizon. Rewrite then
  atomic rename. Source: same.

- **Wallets pin the genesis of each known network** and show the network
  name and a short fingerprint before signing; the Ledger app names known
  geneses. Today a malicious node can make a wallet sign for another chain
  (ADR-036, "Open before mainnet"). Source: security review, 2026-10-03.
- **Key the kept block preview on wire hashes, not txids**
  (`crates/node/src/state/preview.rs`), so a multisig body re-encoded with
  other approvals cannot reuse a preview. Predates ADR-036. Source: same.
- [x] (`docs/runbooks/genesis-ceremony.md` step 7a, line 47) **Ceremony runbook checks the mainnet genesis id differs from every
  published testnet id** (gate 5). Source: same.
- [x] (`bins/htlc-watcher/src/rpc.rs:23`, `bins/pool-service/src/node.rs:44`) **htlc-watcher and pool-service fetch the genesis per transaction**;
  cache it once per connection, as the faucet does. Source: rust review,
  2026-10-03.

## P2 — make claimed-working features verified

- **Joining nodes dial private addresses learned from the DHT.** A helper's
  node behind only the wss bootnode tried 172.25.x, 192.168.64.x and 10.1.x
  (WSL, the stagenet containers, attacknet on the seed's PC), all refused, and
  logged each as `outgoing connection failure #n`. Filter non-routable
  Kademlia addresses unless the node itself is on that network, or stop the
  seed advertising them. Harmless, but it reads as broken. (maya2c-c9's
  real-PC join, 2026-10-13: testnet.3 bootstrap to ready in ~13 min.)
- [x] (`crates/node/src/consensus/bft/catchup.rs:466` counts `Duplicate` as `already_held`) **Catch-up calls an already-held block "malformed".** v4's log (2026-10-13)
  has 1,975 lines `catch-up: malformed wire encoding: a block did not extend
  the tip: Duplicate {..}` while it follows attested blocks. `InsertOutcome::
  Duplicate` should be skipped quietly; logging it as malformed hides real
  decode errors in noise. Reported by maya2c-c9.
- [x] (`.config/nextest.toml` override, 2026-11-01) **HTLC two-devnet swap times out under full parallel load** (1,058 s in a
  workspace nextest run; 18 s alone). Mark it heavy / serial in nextest.
- **Chat envelopes are twice the size they need to be.** `Envelope::encode`
  (ciborium) writes ciphertext `Vec<u8>` as a CBOR integer array, about two
  bytes per byte: a 120 KiB sticker seals to 247,427 B. `serde_bytes` on the
  ciphertext fields would halve every message and double the sticker limit,
  but it changes the chat wire format for the relay and every client: do it
  with a version byte, while users are few.
- [ ] **Chat client session table is unbounded** (PR #638 review, 2026-11-21).
  Each stranger handshake costs the sender one postage stamp, so a public
  bot's memory grows with an attacker's hash rate. A fixed cap that refuses
  when full (audit commit 1456ac17) would lock new contacts out for good, so
  it was not taken. Wanted: LRU eviction by last activity, the evicted peer
  re-handshaking on its next message, and a test that 4,096+N strangers
  still let a known contact through.
- [ ] **Chat size-aware postage** (ADR-149, not decided there). Price, or
  shorten the retention of, large envelopes so holding a relay full for long
  costs more; a wire and client change, within the 24-bit mint cap.
- **Chat: re-handshake after a session eviction (APP-13 follow-up).** Past
  `MAX_SESSIONS` (4,096) a session is evicted silently; a `Chat` from that
  peer then fails with `NoSession` and the peer's outbox resends under the
  dead session until expiry. Record evicted peers in a small bounded set,
  surface them (or a distinct error) to the CLI and GUI, and re-open with a
  fetched prekey bundle. Today recovery is manual.

- **Measure line coverage of the core crates** with `cargo llvm-cov`
  (installed, 0.8.7; never run). M1 criterion 8. Source: EMPIRE.md.
- [x] (`crates/{fee-market,dag-bft,vm}/tests/property_tests.rs`, proptest) **Property tests for fees, consensus and VM.** State has a seeded
  property test (`crates/node/tests/supply_property_tests.rs`); a search
  found none for `fee-market`, `dag-bft` or `vm`. First confirm by reading
  their test suites, then add seeded property tests. M1 criterion 5.
- [x] (`xtask/src/gap_register.rs:19,58`, `reviewed-guard:` marker; the tool is Rust in `xtask/`, command `gap-register`) **Gap-register allowlist.** `cargo xtask gap-register` counts reviewed
  guards as P0 (DECISIONS.md, 2026-09-28). Add a reviewed-guard marker so
  the count means open work. Port to Rust (`cargo xtask gaps`) at the same
  time: new tooling here is Rust.
- **Re-check that every number in reports 12, 13, 14, 26** carries commit,
  hardware, OS and command (Production Standing Orders). M2.
- [x] (PROGRESS.md "Phase B" header now "done 2026-09-20", commit `8d0ff94e`; no `claude/task-0g86kl` text left in PROGRESS.md) **PROGRESS.md is stale in places**: "Phase B — physical layout — not
  started" although the tree already has `crates/ bins/ apps/ hal/`; the
  section header still names branch `claude/task-0g86kl`, which was merged
  and deleted. Reconcile against git history.

- **`xtask sweep` should record a dirty tree.** Record part done (`xtask/src/sweep.rs:89-94`, `worktree_state` at `:290-317`); open: `status` printing the count is NOT VERIFIED. The record names only
  `git rev-parse HEAD`; the 2026-09-28 re-run ran with uncommitted fixes on
  top. Add `git status --porcelain` count to `Sweep`, and have `status`
  print it.
- [x] (ci.yml `doc-links`, 2026-11-01) **doc-coverage takes about 35 minutes** (2,094 s on 2026-09-28) and runs
  only nightly; a broken intra-doc link blocked it unseen. Add
  `-D rustdoc::broken-intra-doc-links` to a fast per-PR `cargo doc` job.

## P3 — current milestone (M1)

- Decide MP06's scope for M1 (EMPIRE.md, Q1) — Eric.
- `cargo xtask bench` with commit/hardware/OS/command stamped into every
  result (CLAUDE.md says it does not exist).

## P4 — adoption-critical

- [ ] **Eric 2026-10-28, starts once everything is at zero errors** (CI green, suites passing, mainnet stack merged): the biggest GUI/UI upgrade, with fully deployable, signed applications on every platform: wallet, chat, hub/miner, explorer, site. Windows, Linux, Android now; macOS/iOS after the MacBook. Never flagged by OS, antivirus or stores.

- MP23: move the safe-contract resource rules from opt-in imports onto the
  consensus import surface (needs an ADR and invariant work).
- MP24: guest traps mapped to source lines (needs a backtrace out of the
  consensus execution path without changing results).
- MP22/MP29/MP24 usability and developer studies — need participants (Eric).
- [ ] **Ship gate for any swap UI or SDK helper (B38, 2026-11-01):** `min_out`
  comes from an exact-in quote at current reserves with a default 1% slippage
  cap, and a near-zero `min_out` is refused unless the caller asks for it
  explicitly. Why: a split flood clears every intent at one crushed uniform
  price, and `min_out = 1` accepts it
  (`a_split_flood_fills_an_honest_seller_at_the_same_batch_price`); a real
  bound gets the seller refunded whole
  (`an_honest_seller_with_a_real_bound_is_refunded_not_crushed`), both in
  `crates/node/tests/dex_tests.rs` (#308). No user path sends a swap at
  launch: `compose_swap` has no GUI or Tauri caller.

## P5 — differentiators

- [ ] **Omega design (Eric 2026-11-02)**: [MIP-0002](docs/mip/MIP-0002-omega-durable-advantage.md), decisions O1–O4 approved in [ADR-078](docs/adr/ADR-078-omega-durable-advantage.md). Ω1 test ratchet can start now (CI only); Ω2–Ω5 after mainnet (moat indicators, controller framework, vote-activated upgrades, seeded evolution in `econ`).

- [ ] **Sentinel Recovery Network (Eric 2026-11-02)**: threat levels, per-cell quarantine, forward-only governed recovery. Design: [MIP-0001](docs/mip/MIP-0001-sentinel-recovery-network.md), ADR-077 Accepted (Eric approved D1–D7, 2026-11-02). Roadmap R1–R7 after mainnet, starting with the cell model and settlement gateway (R1).

Eric 2026-10-29: build all of these after mainnet (each needs a dated `docs/prior-art/` search before any "first" claim, and an ADR):
- [ ] **Decentralization-aware rewards**: per-epoch Nakamoto coefficient / Gini from `staking/concentration.rs`; rewards tilt toward small validators and miners when control concentrates.
- [ ] **Cryptographic sunset schedule**: a suite deprecation announces a height, a migration window, wallet warnings and an automatic move to the successor suite (`crypto-pq/agility`, invariant 29).
- [ ] **Post-quantum time-locked messages and payments**: unreadable and unspendable until a future height, ML-KEM sealed (sealed mempool / threshold encryption). Prior art: drand tlock (not PQ, not native).
- [ ] **AI-work mining**: miners earn for verified AI inference via the ADR-044 WorkClaim kind. Prior art: Bittensor, Gensyn.
- [ ] **Offline payments**: PQ-signed transfers carried by Bluetooth, LoRa or satellite and settled when a relay is online (chat DTN design).
- [ ] **Quantum Harbor safe-deposit**: BTC/ETH holders commit a PQ proof of ownership now, claimable if their keys are broken later (`quantum-harbor`).
- [ ] **Duress keys** (Scam Shield): a registered panic key; a transfer signed with it sends a decoy amount, locks the real balance 72 h and alerts guardians.
- [ ] **Safety-window payments** (Scam Shield): opt-in protected transfers, spendable after a window, recallable with guardian-approved fraud proof; `threat-intel` flags known scam addresses.
- [ ] **On-chain AI judge**: contracts name an open model by hash; disputes resolved by deterministic integer inference every validator reproduces (builds on fee-market `MODEL_V1`).
- [ ] **Living inheritance**: owner heartbeat; missed check-ins, then a guardian veto window, then transfer to heirs.
- [ ] **Phone-mined first fees**: a zero-balance user's visible, opt-in proof of work counts as a mining share that pays its first fees (ADR-044 share lane; no hidden mining).

- MP25: zero-knowledge light client (research-sized).
- MP28: outside-asset route into PQ vaults (depends on MP25); archive task
  sealing.
- Maya Chat difference: dated searches for PQ authentication and
  chain-account identity (docs/prior-art/p2p-chat.md).

## P6 — deferred and frontier (untouched until their milestone)

- **Neural gas trainer weight drift (PR #542 review, 2026-11-23).**
  `cargo run -p maya-neural-gas-trainer -- --check` reports drift between the
  committed weight file and the simulator, and did the same at `3735252d`,
  before the model left the node. RESEARCH, not linked by the node; regenerate
  the weights or fix the simulator before anyone proposes reviving the rule.

- **Next evolution brief (Eric, 2026-10-30), after mainnet.** The full feature list is in
  [docs/master-prompts/next-evolution.md](docs/master-prompts/next-evolution.md): privacy by default,
  sharding, AI agents, identity, interop, SDKs in five languages, mobile and browser validators.
  First step: a gap table against `features.toml`. Several items already exist (DAG-BFT finality,
  PQ crypto, WASM VM, Rust SDK). Items that collide with an invariant are reported before any ADR;
  homomorphic encryption and ring signatures, for example, need a PQ variant (invariant 2).

- MP06: dealer-free MPC offline phase; per-order dark-pool proofs;
  proof-of-personhood liveness and uniqueness (needs attested hardware,
  invariant 11); Landsat second oracle sensor (requester-pays bucket).
- MP24: lazy fork state — conflicts with invariant 24; not to be built as
  specified.

- **`--min-epoch` signing floor (ADR-043 follow-up, security review 2026-10-10).**
  A validator restarted with an empty safety log is protected only by the
  operator runbook check (`docs/runbooks/chain-halt.md`). A node-level floor
  that refuses to sign below a given epoch would make it mechanical.
- **Catch-up source agreement (security review 2026-10-10).**
  `within_engine_window` trusts one peer's tip. Require two sources to agree
  before skipping follower mode, and rotate sources in `follow_loop`.
- **Snapshot RPC bandwidth (security review 2026-10-10).** Batches pass the
  per-IP limiter unmetered (`rpc/server.rs`). Meter them, and cap the
  snapshot bytes served per client.
