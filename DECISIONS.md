# Decisions

One paragraph per decision, newest last, with the reason. A decision that
changes architecture, protocol, security or economics also gets an ADR in
[docs/adr/](docs/adr/); this file links it. Earlier decisions live in
ADR-001 to ADR-030 and are not repeated here.

## 2026-09-28 — One branch: `master`

Eric asked for a single branch because visitors see the default branch and
do not switch. `master` was fast-forwarded to the completed work (173
commits, no rewrite), PR #1 merged by that push, the superseded PR #2
closed, and both extra branches deleted. Work in progress may still live on
a short-lived branch (the chat session uses `feat/utopia-chat`), merged back
to `master` when it is done.

## 2026-09-28 — CI fixes go before operating-system setup

The operating protocol's priority order puts a red CI at P0. `master` had
two failing jobs (rustfmt, unsafe accounting), so those were fixed first,
on a separate worktree, before any other work in the session.

## 2026-09-28 — `cargo xtask status` reads evidence; it does not build

CLAUDE.md's "one cargo scope at a time" rule means a status command that
ran cargo would wedge `target/` whenever another build was running, which
is when people ask for status. So `status` reads the last sweep
(`reports/sweeps/latest.json`), the gap register, `features.toml` and
STATE.md, prints each figure's date and commit, and flags a sweep taken at
an older commit. `--live` adds a `cargo check` on request.

## 2026-09-28 — Clean rebuilds for sweeps, not for every "done" claim

The operating brief asked for `cargo clean` before every DONE claim. A
cold build here costs about five minutes and invalidates any other
session's build. Decision (Eric approved the recommendation): clean
rebuilds for the verification sweeps (`cargo xtask sweep --clean`);
individual DONE claims use a fresh run of the affected checks with the
output pasted.

## 2026-09-28 — Placement of Master Prompts the ladder did not name

MP09 → M3, MP10 → M5 (genesis signing at M8), MP14 → M2, MP18 → M5, MP27
and MP28 → M4 as differentiators whose activation waits for M7. MP06 → M1,
but only its ADR-016 mainnet-core parts; the rest is P6. This last one is
a proposal awaiting Eric (EMPIRE.md, Q1).

## 2026-09-28 — The gap register's three P0 rows are guards, not gaps

`crypto-pq/src/kem_suite/dual.rs:59` panics inside a `const fn`, so a bad
id fails compilation, not a running node. `node/src/crypto/keys.rs:297,301`
are `RngCore` methods that `fips204` key generation never calls; reaching
one would be a bug worth a panic. They stay in the register, which lists
rather than judges; M0 is not blocked by them.

## 2026-09-28 — Post-quantum encryption is not Maya Chat's difference

A dated search (`docs/prior-art/p2p-chat.md`) found PQ end-to-end
encryption already shipping in Signal, iMessage and SimpleX. The brief's
candidate difference does not hold; this is reported to Eric rather than
worked around (Standing Order 9). Remaining candidates, PQ authentication
and chain-account identity, need their own searches.

## 2026-09-29 — The first testnet is one seed on Oracle Always Free

Eric chose Oracle Always Free plus a home PC over a paid VPS or the
$9,000/month AWS fleet. One installer for every host
(`infra/testnet-vm/install.sh`); `infra/oracle-free` only provisions, at a
pinned commit. The home PC joins as an observer: a second validator would
halt the chain if either machine stopped. ADR-032.

## 2026-09-29 — Guides say mining earns nothing, because it does not

The owner asked for "anyone to start mining". ADR-016 makes DAG-BFT the only
production consensus, and emission is nil (ADR-029). The mining guide states
this plainly instead of inviting people to mine; the conflict is reported to
Eric in the session report.

## 2026-09-30 — Mainnet v1 launches without private transfers

Eric chose "mainnet v1 without
private transfers" over waiting for the full audit or launching as-is. The
shielded pool stays off at genesis and turns on at a scheduled height after
an audit. Launch gates, and three lanes for three sessions, are in
docs/mainnet-v1-plan.md.

## 2026-10-03 — Chain-bound signatures finished; txid hashes each kind's own body

ADR-036 completed. Review found the partial implementation hashed the
hybrid body into every txid, so two multisig wallets paying the same outputs
at the same nonce shared an id; the txid now hashes the authorization's own
body under a kind byte. The txid stays chain-free (dedup within one chain
needs no chain). Deferred to BACKLOG P1: wallet genesis pinning, preview
keyed on wire hashes.

## 2026-10-03 — Mainnet with the pool off is a genesis parameter (ADR-037)

`shielded_activation_height`, hashed into the genesis id only when present,
rather than a compiled constant or a cargo feature: the testnet keeps the
pool and its id, mainnet sets "never", and no operator can quietly differ.
`GenesisConfig::chain_config` became the single source of validation rules
after the audit found the CLI fork tool missing the setting.

## 2026-10-03 — Wasmtime 48.0.4 rides the ADR-036 re-genesis

Three advisories in features the VM compiles out; bumped anyway because the
pin is consensus-critical and one hard fork is cheaper than two.

## 2026-10-03 — The wallet takes the site's identity; amounts stay base units

One brand across site and wallet. Amounts are grouped base units because no
symbol or decimals are ratified — inventing them is Eric's decision, not the
UI's (with gate 6 economics).

## 2026-10-03 — A watchdog restarts the testnet stack every five minutes

The public endpoints were dark ~19 h after cloudflared exited on a network
drop and the logon script died after starting the node. A scheduled task
(`Maya2C testnet watchdog`) re-runs the idempotent start script.

## 2026-10-04 — Rejoin through quorum-attested checkpoints (ADR-038)

A validator down past the engine's 50-round window never caught up:
fetching old certificates over gossip lost replies under load, and snapshot
bootstrap landed outside the window. Every validator now signs each block
it builds; 2f+1 signatures make a checkpoint, and a node that fell behind
imports up to it, verifying the quorum against the committee it already
trusts. The serving peer is trusted for nothing. Rehearsed with real
binaries (dryrun4).

## 2026-10-04 — Quorum is n − f, not 2f + 1 (ADR-039)

2f + 1 is a safe quorum only at n = 3f + 1. Staking makes every other
size reachable, and at six validators it lets two disjoint halves
certify. n − f is identical at every size that has run (1, 4, 100), so it
needs no re-genesis. Found while checking whether outside validators could
join safely.

## 2026-10-04 — Testnet validator refuses cheap registrations (ADR-039 option 3)

One seat is one vote and costs `min_self_bond` (1,000). One absent
registration halts the one-validator testnet, and nothing recovers it. Our
validator runs with `--min-register-bond`, above what the faucet can fund,
and the project funds approved operators. This is node policy, not
consensus, and it holds only while one operator proposes every block.

## 2026-10-04 — Stake-weighted committees: engine yes, node wiring is Eric's call (ADR-040)

The engine counts stake in every threshold. Equal weights reproduce
today's behaviour, so this merges safely. Feeding real stake needs an
epoch-boundary snapshot, which is a new state record: a state-root change
needing an activation height or a new genesis. Recommendation: at mainnet
genesis.

## 2026-10-04 — Astro 5 → 7 (#21) not merged overnight

It builds, but with new warnings (the 404 entry is missing, the i18n
collection is empty). A two-major framework bump on the public site wants
a rebase and a visual check, not an unattended merge.

## 2026-10-05 — Launch without outside people (ADR-042, Eric)

Eric chose all three recommended options:
- **Gate 5:** a foundation validator set, four project-run validators on four
  machines (PC + Oracle Always Free), stated publicly as foundation-operated.
- **Gate 6:** a self-run daily attacknet for four weeks plus a credit-only
  break-it programme.
- **Gate 7:** a pre-audit package, free audit programmes applied for, and
  mainnet labelled "external audit pending".

Why: every gate waiting on outside parties would have blocked launch
indefinitely. Each gap is written on the site, never relabelled away.

## 2026-10-10: Nemotron-week work kept only where evidence backs it

Eric used another model for a week while Claude was out of quota. Kept: the
lint fixes and the property tests, once corrected. Not kept:
- the lab PowerShell scripts, none of which parsed (quarantined outside the
  repo);
- `compact_epoch_logs`, an unwired rewrite of the anti-equivocation log that
  drops undecodable records.
The controller's unimplemented faults now fail instead of reporting PASS.

Why: a PASS with no fault behind it is worse than no test (Standing Order 1).

## 2026-10-10: validators serve snapshots; catch-up picks a live source (ADR-043)

The live seed, 13 epochs behind, had no way back. Validators now snapshot by
default, and `--catch-up-from` is repeatable.

Why: checkpoints alone cannot bring back a node beyond the 8-epoch retention.
Validators prune blocks, so a snapshot is the only thing that can.

## 2026-10-10: `Vm::validate` stays compile + imports

The new tests expected `validate` to reject a missing `invoke` or `memory`
export and more than 256 pages. It does not; `execute` refuses all of these,
and the tests now pin that.

Why: tightening `validate` changes which deploys are valid. That is a
consensus change, and it would need an activation height.

## 2026-10-04 (recorded 2026-10-10): gate 6 economics is fees-only at launch

Eric delegated the economics to Claude on 2026-10-04. The choice: no
emission. Validators earn tips, and the base fee is burned (ADR-029). A reward
schedule can be added only through a reviewed upgrade.

Why: with nothing minted, nothing is created that an unaudited bug could
inflate.

This was decided in conversation and never written down here, so the gate
table showed it as open until today.

## 2026-10-11 — Local multi-container staging net, explicitly not gate 4

With Oracle Cloud deferred, `infra/stagenet/` models a multi-host network on
one PC: one validator per Docker container, a private bridge giving each its
own IP, and a `tc netem` link per node (15–120 ms, up to 1% loss). This
exercises peer discovery over distinct addresses, latency and loss, and
staking re-election across epochs — none of which a single-process localnet
shows. It is **not** gate 4 and may never be described as independent: gate 4
requires separate machines and separate operators, and a shared host shares a
kernel, clock and scheduler. The README states this; results are recorded as
"staging net (N containers, one host)". Chosen because it is zero-cost, uses
the real release binary, and surfaces WAN-shaped behaviour before the Oracle
machines exist.

## 2026-10-11 — RPC rate limiter confirmed as the DoS defense, not a bug

A Kali `wrk` flood (~4,000 req/s, single IP) against a staging node's RPC
returned ~98% non-2xx. This is the per-IP token-bucket limiter
(`crates/node/src/rpc/limit.rs`, 50 req/s + burst 100, HTTP 429 at
`server.rs:768`) working as designed: ~50 req/s served, the rest rejected,
consensus unaffected. No code change — the finding is that the defense holds
under a real flood. Distributed floods get one bucket per IP, bounded by
`MAX_TRACKED` (65,536); left as-is, matching the limiter's documented design.

## 2026-10-12 — Mining shares past the epoch budget are refused; retarget on time to exhaustion

The first devnet run showed unpaid shares taking block slots and nonces. They
are now refused (consensus). Because overshoot no longer shows in `shares`,
the retarget extrapolates demand from `spent_after`, the block at which the
budget ran out. The record encoding is v2. Details are in ADR-044, "Changes from the first
devnet run". Parameter consequence: `max_shares_per_block × epoch_blocks ≥
4 × target_shares` for the full ×4 hardening.

## 2026-10-12 — The Hub on phones watches, does not mine

Phone mining yields next to no hashes for battery and heat. The phone Hub
shows the network, the universe and payouts, and runs no miner. Platform order:
Windows, Linux and Android now; macOS and iOS when Eric has a Mac.

## 2026-10-12 — Repository lockdown: suggestions in, control stays with the owner

Eric: outside contributions are suggestions; nothing reaches `master` until
Claude has inspected and explained it and Eric has said yes, and no access is
granted to anyone else. Enforced on GitHub, not by convention:
ruleset `master: owner-approved changes only` (PR required, six required
checks — reality ledger, spec conformance, rustfmt, clippy, nextest (core),
cargo-deny — no force-push or deletion; the admin may bypass only through a
PR, so even the owner's token cannot push directly); ruleset
`release tags: owner only, immutable`; fork PR workflows wait for approval
from every outside contributor; Actions limited to GitHub-owned plus seven
named owners and **SHA pinning required** (all 108 `uses:` pinned, PR #110).
Zero webhooks is deliberate: nothing needs repo events sent off-site.
Openness: Discussions, private vulnerability reporting, issue forms that
route security reports privately, CONTRIBUTING / CODE_OF_CONDUCT (PR #109).
Releases: only the newest stays published, so known-vulnerable binaries are
not left downloadable; testnet.1 and testnet.2 were deleted with their tags
(commits remain in history: 930e7411, 9917db56). CodeQL: 862 alerts triaged
one by one and dismissed with reasons (757 test fixtures, 105 false
positives, including the two zero-nonce seals — safe, fresh ML-KEM secret per
seal); the three real JS findings were fixed.

## 2026-10-12 — Foundation validator set on one PC (ADR-047)

Eric chose the "PC launch" on 2026-10-11 and confirmed on 2026-10-12 that it
should be recorded and gate 5 closed on it. ADR-047 supersedes ADR-042's
four-machine gate 5: four project-run validators on Eric's PC, the same
sentence about it everywhere it is described, and the host's own failure
modes closed first (`infra/foundation-pc/harden-host.ps1`). Investigating
it found that the watchdog task ran only in Eric's interactive session, so
after an unattended restart no validator would start until he logged in.
`-Apply` re-registers it to run at boot (S4U), and `-SelfTest` proves it runs
in session 0. Residual risks, written into the ADR: no machine independence;
the PC is on the Insider Dev channel, which cannot be left without
reinstalling; and the reboot drill waits for gate 3's soak, because a
deliberate restart would reset the soak clock.
## 2026-10-12 — Helpers join with one line; the installers restart and recover by themselves

Eric: friends want to help and are not technical, so their comfort comes
first. One pasted line per OS; a helper command for every later step; keys
never leave the machine and uninstall keeps them. The installers are tested
on real macOS, Windows and Linux runners (`join-scripts.yml`), not only here.
Joining nodes fetch 4 blocks at once (validation still in order, one by one);
a bootstrap interrupted before its snapshot is discarded and redone; Windows
restarts an exited node itself. The release lookup reads the releases feed,
because api.github.com's 60/hour limit failed the macOS run.

## 2026-10-12 — In-app updates are off until the owner holds the signing key

Whoever holds the update-signing key can push code to every installed app,
so the owner generates it, never Claude. Builds stay unsigned and the
updater stays off until the secret and `apps/updater-pubkey.txt` exist.

## 2026-10-13 — Chat stickers: files named by their hash, packs shared person to person

Eric: Telegram-level stickers are a main reason people love Telegram. A
sticker rides inside the existing end-to-end encryption as a framed message
(one file, at most 120 KB: the envelope's CBOR doubles ciphertext, so that is what fits the relay's 256 KiB in the worst case, measured) named by its
BLAKE3 hash, which the receiver re-checks; the format is read from the bytes.
No sticker server: a pack travels from the person who has it, on request,
and only packs they made or installed are ever sent. Formats: Lottie (.json,
Telegram .tgs), WebM, WebP, PNG/APNG, GIF, SVG (drawn only as <img>). The
built-in pack is original art; no third-party pack ships with the app.

## 2026-10-13 — Every amount is 256-bit (ADR-046 amendment)

Balances were widened to U256 but transaction amounts stayed u64, which at 18
decimals caps a transaction at ~18.4 coins. Eric: "Widen every amount to
256-bit" (option 1 of two; option 2 was 9 decimals). Wire-format change under
invariant 31: spec, vectors and spec-ref follow. The proved crates share one
dependency-free 256-bit type, `maya-amount` (ADR-048), rather than five copies.
Done 2026-10-13 (`feat/u256-supply`): every value path is 256-bit; the values
deliberately left at 64 bits, and why, are tabled in ADR-048.

## 2026-10-18 — Overnight run decisions

- **Validator keys sealed at rest (ADR-049).** This is a new format instead of reusing the 32-byte-seed keystore, because node keys are expanded ML-DSA-65 secrets. A production build refuses plaintext; devnets warn so the live testnet survives the upgrade.
- **No backdoor (ADR-050, proposed).** "Full control" for Eric means operator control plus the existing bounded council pause at 2-of-3. It never means a master key over anyone's funds. Claude holds no keys.
- **Level 5 ordered by cost (ADR-051, proposed):**
  - now: transport ML-KEM-1024 and an opt-in wallet suite;
  - at mainnet genesis: validator keys at ML-DSA-87;
  - not now: the default account suite.
- **Funding links are left empty** until Eric creates the accounts; inventing them would be dishonest.
- **The release SBOM uses cargo-cyclonedx** through the allowed taiki-e action, because the action allow-list does not admit anchore.

## 2026-10-18 — Ticker, council, wallet units (Eric)

- **Ticker MAYA.** Display only: amounts stay 256-bit base units, and 1 MAYA = 10^18 base units (ADR-046). Recorded in `chain/maya2c-testnet.json` and as `TICKER` in the wallet core.
- **Emergency council 2 of 3 (ADR-050 accepted):** this PC, the MacBook, and an offline backup. It pauses one module for a bounded time and never moves funds.
- **Wallet send form uses whole coins (#135 merged).** Payment requests and QR codes stay in base units.


## 2026-10-19 — "All decisions are approved, take the best recommended" (Eric)

- **Council approvals are bound to their chain (ADR-050 finding resolved).** The signed message gains the genesis tag and the domain moves to `security-council/v2`. No live chain had a council, so nothing on chain changes.
- **Council settings:**
  - `max_pause_blocks` is 6 hours of blocks, computed at the ceremony from the mainnet block time;
  - the third key is kept offline, as the sealed file plus a paper passphrase in two places.
- **ADR-055 (Quantum Harbor binding) accepted.** It is built after the launch gates, with an `AnchorAttestation` anchor, so there is no new transaction kind. `k256` goes into `quantum-harbor` only, after an audit check.
- **ADR-056 (guardian recovery) accepted.** It goes on the testnet first, behind an activation height. The default delay is 7 days, with a minimum of one epoch. Vaults stay separate.
- **The soak clock resets: the new earliest pass is 2026-10-26 21:28 KST.** Superseded the same night: the testnet moved to the Oracle VM (Eric approved 2026-10-20), and the VM chain starts at block 1, 2026-10-20 00:04:11 KST, so **the earliest pass is 2026-10-27 00:04 KST**.
  - What happened: the PC went to battery at 18:19:04 KST, and a forced suspend at 18:42 stopped every node.
  - Measured on chain: no block was produced between 18:42:40 and 21:28:31 KST (2 h 45 min 51 s, before height 129,307).
  - A 7-day soak with a 2 h 46 min stop is not a 7-day soak.
  - Fix: battery standby and hibernate are now set to "never". The PC still needs to stay on mains power; only Eric can do that.

## 2026-10-25 — Launch without an external audit (Eric)

- **Decision (Eric):** no external audit, no waiting on the four-week gates. Code and build are finished this week; real-world use is the point. "Nothing is perfect."
- **Gates waived by the owner, not passed** (`cargo xtask go-no-go` keeps printing them as FAIL; that is correct):
  - external audit, zero open critical/high;
  - attacknet of four weeks or more (a self-run attacknet of about a week is planned instead);
  - incentivized testnet meeting SLOs for four weeks;
  - external validators across providers and countries (the launch set is hosts Eric controls, four if a host is found, otherwise three);
  - genesis frozen in a signed file is **not** waived: it is Eric's step at genesis.
- **What the launch must say publicly:** pre-audit, self-run reviews only, validators run by one operator; never "audited" or "independent" (claims-check, CLAUDE.md order 10).
- **Kept regardless:** the 20% per-operator cap and 7-or-more validators (`cargo xtask genesis-check`), `--trusted-block` on bootstrap, ADR-044 block rewards, ADR-050 council, ADR-051 option 3 keys, wasmtime bump.
- **Still needs `APPROVED` from Eric:** each deploy, the re-genesis, key ceremonies, hosts that cost money, and mainnet genesis itself.

## 2026-10-26 — Audit findings: what was fixed, what waits (Claude, for Eric)

- **Fixed without a policy question:** identity revocation index wrap, vault window leak in
  block selection, storage errors in selection, preview key and multisig approvals,
  `import_headers` refusals, DEX escrow `checked_sub`, BFT vertex payload cap (#200, #201).
  All change what a node accepts or selects, so they ship with the re-genesis.
- **Held for Eric (each changes consensus bytes):** DEX zero-quote dust (H-1; recommended:
  cancel the fully-consumed dust order and refuse placements under a minimum notional),
  governance quorum denominator (H-2), timestamp steering of the retarget (ADR-063 does not
  close it), retarget window off by one.
- **Reviewed, no change:** undo-journal optional section (local storage), snapshot chunk
  decode (allocates only what its input holds), empty-committee fallback (ADR-028 design),
  base fee saturating at `u64::MAX` (a ceiling by design), `HybridSigningKey` zeroize
  (both upstream key types are `ZeroizeOnDrop`, now pinned at compile time).
- **Dismissed with reason:** 7 CodeQL "hard-coded nonce" alerts, all in test files.

## 2026-10-27 — Audit decisions (Eric, all four "recommended")

- **H-1, DEX dust:** the matcher cancels and refunds the fully-consumed order on a zero-quote
  cross and keeps matching, and placement refuses orders below a minimum notional.
  Needs spec, conformance vectors, an ADR; the ignored test
  `a_resting_dust_order_does_not_freeze_the_honest_orders_behind_it` becomes the gate.
- **H-2, governance:** `eligible` includes total work credit, so turnout cannot exceed 100%
  and the denominator matches the vote weights.
- **ADR-063 accepted:** header version byte and median-time timestamp rule, plus a clamp on
  the retarget span input. Header 144 to 145 bytes; miner kernel, `NONCE_RANGE`, every block id,
  spec and vectors change. Free before genesis.
- **ADR-062 accepted:** sparse accounts tree and per-validator/per-delegation staking, built
  behind measurement; only what the numbers justify ships.
- **Not decided:** `halving_epochs` (needs a measured block rate on a network; the localnet
  benchmark is not one). The ticker is already MAYA (2026-10-18).

## 2026-10-27 — Implementation choices made while building the four decisions (Claude)

- **ADR-063 median rule is scoped to retargeting chains.** The existing clock-drift test
  showed it pushes DAG-BFT block times ahead of the clock when blocks come faster than
  about 6 a second, and a fixed-target chain has nothing to steer. The retarget measures
  between median times, which is what stops one extreme timestamp.
- **The header version byte is appended** (145 bytes) so `NONCE_RANGE` and the GPU kernels
  do not change.
- **H-2:** the work-credit clock now advances by whole half-lives; before, any record
  credited more often than every 5,760 blocks never decayed, which a chain-wide aggregate
  would have made permanent.
- **H-1:** the placement floor is "worth at least one quote unit" (what the arithmetic needs),
  not an economic minimum.
- **Proposed, not decided:** ADR-065, which cross-chain routes reach consensus (recommendation:
  swaps first, then Bitcoin inbound at activation height `u64::MAX`).


## 2026-10-27 — Eric's second round (Claude recorded)

- **ADR-062:** build now, one PR at a time. Per-validator staking split first, with a
  `bench-tps` before/after; the sparse tree only if block-apply time at 300k accounts justifies it.
- **ADR-065 accepted:** swaps first; Bitcoin inbound written but inactive (activation height `u64::MAX`).
- **Retarget off-by-one (audit 7):** fix before re-genesis, with spec, vectors and an ADR note.
- **Next gap:** `core::describe` in the GUI wallet and the explorer (kind column).

## 2026-10-27 — Third round: live-testnet freeze, release hold, halving (Eric; Claude recorded)

- **Live testnet is not touched** until its 7-day run finishes. No re-genesis, restart, deploy,
  or tag before then. Local work (tests, agents, benches, PRs) is unrestricted.
- **After the 7 days:** update the site/status/explorer with the result as proof, then
  attacknet, self pre-audit, mainnet. No further postponement of that order.
- **node-v0.1.0-testnet.5:** tag held for the re-genesis batch.
- **Explorer/status redeploy:** only after the 7-day finish.
- **`halving_epochs` delegated to Claude; decided: 35,064.** An epoch is 3,600 blocks
  (`DEFAULT_EPOCH_BLOCKS`). Cadence is set by genesis `round_interval_ms`, not emergent;
  `reports/18-economics.md` measured 0.96–1.03 blocks/s at 500 ms rounds on a devnet, so one epoch
  is about 1 hour and 35,064 epochs is about 4 years (4 × 365.25 × 24). It is the ADR-044 shape
  (about 4 years, computed from the measured rate). This is a devnet rate: if the mainnet
  `round_interval_ms` differs, recompute before the genesis freeze. It is Bitcoin's interval
  and is not claimed to be better than any chain's.
## 2026-10-28 — Supply, capacity and the governance deposit (Claude decided, Eric delegated)

- **Supply stays 21M coins at 18 decimals (2026-10-26 stands).** Capacity is already the
  maximum (U256, 2^256 base units, the EVM width), and 18 decimals is Ethereum's divisibility
  and 10^10 times Bitcoin's. A supply at the ceiling would make each coin worthless and
  overflow on the first reward. Eric's aim, "no numberwise disadvantage, and value", is met
  by maximum capacity plus a scarce supply.
- **Governance proposal deposit: default 10 coins, bounds 1 to 100,000 coins**
  (`crates/governance/src/params.rs`). The u64-era bounds were 1e-14 coin by default and
  1e-9 at most, so spam proposals were free and governance could not change that. It is
  refunded unless the proposal is withdrawn. Eric did not follow the question and asked
  Claude to pick; he can veto it before genesis.
- **ADR-062: both halves (Claude, under Eric's "enterprise grade" delegation).** Note that
  the existing sparse tree also rebuilds O(N) per block (docs/stateless.md, "Root cost"),
  so 062a means an *incremental* sparse root, pinned by an incremental == full-rebuild
  property test.
- **Mainnet moves to about 2026-11-20** (Eric accepted). Re-genesis soak runs in parallel
  with the self-run attacknet and pre-audit, not before them.

## 2026-10-28 — Forever mining, 24 decimals, fee burn, 512-bit math (Eric approved)

Eric: "OK I approve the chart keep the ecosystem upgradable and continute". Recorded in
[ADR-068](docs/adr/ADR-068-forever-mining.md):

1. A tail reward: the halvings stop at a floor paid every epoch to the last `u64` height.
   Genesis funds the reserve with the exact lifetime emission (no mint, ever); ceiling 2^192.
   **Built** (`state/mining.rs`, `genesis.rs`). Tail size: default proposal 0.5% of 21M a
   year, set in the genesis file at the re-genesis.
2. 24 decimals instead of 18. Not built yet.
3. Fee burn: already 100% of the base fee (ADR-029); more than the approved 50%, so unchanged.
4. 512-bit intermediates for amount × amount: audit of remaining sites not done yet.

"Upgradable": parameters change by protocol upgrade at an activation height, not by a live
governance knob over emission.

## 2026-10-28 — Validator keys are ML-DSA-87 (ADR-051 option 3, built)

Eric chose "Build it now" for the re-genesis. Separate type from transaction keys, `ml-dsa`
backend (invariant 4), context `maya2c validator v1`, spec CRY-4. Council keys stay
ML-DSA-65 for now. Every validator key must be regenerated for the re-genesis.

## 2026-10-28 — ADR-062a/b move to after mainnet (Claude, under Eric's delegation)

Mainnet deadline ~2026-11-28. Measured state-root cost is 0.88 ms at 1k accounts and 6.82 ms
at 10k (`reports/bench/state-root-scaling-23a158f4.md`); a launch chain sits at the low end.
The sparse accounts tree is already an activation-height switch (`sl:accounts-sparse`,
`state/stateless.rs`), so ADR-062a (incremental sparse root) lands later as a scheduled
upgrade without a re-genesis, and ADR-062b (per-validator staking records) the same way.
Building either now would put a new state format into the freeze week for no launch-time
gain. Revisit when accounts pass ~50k or block time is threatened (measure, then decide).

## 2026-10-28 — ADR-068 step 4: 512-bit product audit, clean

`rg` over node state/consensus, dex, fee-market, governance, ledger-math, staking and amount
for every multiplication of amounts. Every amount × amount product is a 512-bit
`mul_wide`/`mul_div`/`full_mul` (dex AMM invariant and share checks, governance tally,
ledger-math splits, fee-market step, invariant-guard anomaly) or a checked/saturating op that
refuses or clamps. Bare `*` on amounts appears only on constants (`10 * COIN`) and in
`staking/concentration.rs`, whose inputs are shifted into the `u64` range before `× BPS`
(fits `u128`). No change needed.

## 2026-10-29 — Pre-audit HIGH-4, LOW-7, INFO-8 (self-run audit by maya2c-9a)

- HIGH-4 fixed: every DAG-BFT vote signs `VOTE_DOMAIN ‖ H("maya2c dag-bft vote chain v1",
  chain_tag ‖ digest)`, so a validator key reused across chains cannot have votes or
  equivocations counted on another. Remote signers sign the bound digest unchanged. Wire
  change, pre-genesis.
- LOW-7: protocol floor unchanged (1 unit); mainnet genesis sets min_base_fee ≥ 10^6 (runbook).
- INFO-8: no protocol supply cap; genesis is the cap; with the tail, total > 21M by design
  (runbook).
## 2026-10-28 — No second public soak; the next public genesis is mainnet (Eric)

Relayed through session maya2c-9a, Eric's words: "we validate for 7 days and we continue, no
repeat". Overrides ADR-044's requirement that gate 3 run again on the mining build. The
frozen build is proven on local multi-validator networks (attacknet, rejoin drills, Hub
mining E2E, self pre-audit) from 11-04 to 11-08; mainnet 11-09 → 11-14, each step with its
own APPROVED. Risk stated once: the mining lane has never run on a public, multi-machine
network before mainnet.

## 2026-10-29 — Supply, miner pay, freeze rule (Eric delegated: "you decide the best for me")

- **No 512-bit amounts, no new minting.** Eric: "I don't wanna involve 512 bits". Supply
  stays ADR-068: about 21M coins over the halving phase, then a tail paid forever from the
  keyless genesis reserve sized to the last `u64` height. Nothing is ever minted, so the end
  of the halving phase changes nothing for miners: the tail simply continues. The 2^256
  base-unit total discussed on 10-29 is not built.
- **Tail: 1% of 21M a year** (about 210,000 coins a year, double the 0.5% default), set as
  `tail_epoch_reward` in `mining.json` at the re-genesis. Why: Eric wants miners paid well
  for good; 1% is close to Ethereum's issuance and the 100% base-fee burn (ADR-029) offsets it
  as use grows. Recompute the per-epoch figure from the mainnet epoch length before signing.
- **Freeze waits for the serious self-run findings**: S-012..S-015, S-027 (round 2) and
  S-033 (committee floor, ADR-070). Medium and low rows follow as patch releases.
- **Mainnet date: decided later, when the work is done** (Eric: "first finish the work").
- **Approvals (Eric, 2026-10-29/30, answering the decision list: "you are free to decide my
  brother", "whatever cause to dominate … should be done"):** the committee floor
  (ADR-070) is accepted; `APPROVED: re-genesis`, conditional on S-012..S-015, S-027 and S-033
  being merged and a full attacknet passing on that commit; `APPROVED: slip44`, submitted
  as satoshilabs/slips#2085 (coin type 2992, MAYA); listings (CoinGecko, CoinMarketCap) at the
  mainnet launch. Not covered: `sign genesis` and `mainnet` keep their own approvals.

## 2026-10-30 — Mainnet staking floors: 1,000 coins to validate, 1 coin to delegate (Claude, under Eric's delegation)

Eric, asked for these numbers: "finish everything … keep it up"; earlier in the same session
"you are free to decide my brother" and "do what's best financially and security wise".
Decided under that delegation:

- `min_self_bond` = 1,000 coins (10^27 base units). About 0.005% of the halving phase's
  issuance, so an early miner can reach it. Dust seats would otherwise fill the 100-seat
  committee (O(n²) DAG traffic) and churn for free.
- `min_delegation` = 1 coin (10^24 base units). One coin is cheap, but bounds how fast a
  sender can grow the staking record (the 8 MiB cap, S-006).

Set at the ceremony with `--min-self-bond` / `--min-delegation` (required on `maya-mainnet`)
and enforced by `cargo xtask genesis-check` (constants in `xtask/src/genesis_check.rs`).
Eric may change either before `APPROVED: sign genesis`; that is a one-line change.

## 2026-10-31 — Correction to "ADR-068 step 4: 512-bit product audit, clean" (2026-10-28)

That entry missed a vault limit bypass. `VAULT_FEE_HEADROOM = 4` exempted up to 4× the
required fee per transaction from the vault's instant limit, never charged to the window, so
a limit-0 vault could leak 3× required per transaction to the tip pool. Now only
`fees.required(size)` is exempt; anything above counts as outflow (PR #273, replay test
`a_fee_above_the_required_fee_counts_against_a_zero_limit`, fails on the old code).
Consensus-visible (invariant 32), rides the mainnet genesis. The saturating overflow first
suspected there is unreachable (`charge_fee` refuses first; balances ≤ supply).
Rule from here: an exemption from a limit is exactly the amount that justifies it.
## 2026-11-01 — 256-bit ceiling, DEX price scale 1e24, headroom uses (Eric)

Eric: "we always stay under 256 and use maximum we can use in 256 because going 512 is a
waste of computation power"; then, on the options: "use recommended maximum potential".

- **256-bit rule:** all new code computes in checked U256 (`checked_mul` -> typed error),
  no `mul_wide` / `Wide` / 512-bit `mul_div`. Bound: supply is about 2^104 (21M x 10^24),
  so amount x amount is at most 2^209.
- **Documented exception:** the existing 512-bit intermediates listed in
  `reports/sessions/2026-10-31-amount-product-audit.md`. Sites that also multiply by a
  fixed-point scale reach about 2^288, so a blind switch to checked U256 would refuse valid
  trades and rewards. A site is converted only with a written worst-case bound, a test at
  max inputs, and its Kani proof redone. Cost, for the record: a 512-bit mul_div is tens of
  ns against 1.062 ms per transfer (`reports/12-baseline.md`), under 0.01%.
- **DEX `PRICE_SCALE` 1e9 -> 1e24, before the freeze** (consensus format). It matches
  24-decimal coins: a price at a billionth of a coin per coin used to floor to 0 or 1, and
  now resolves exactly. Spot price is at most 2^104 x 2^80 = 2^184. Pinned by
  `crates/dex/tests/price_scale_tests.rs`. Safe only because mainnet starts from a fresh
  genesis: no order or vector at the old scale survives (a 1e9 price would mean 1e15x less).
- **Cumulative work cannot saturate on mainnet:** no change needed. A DAG-BFT genesis must
  set `difficulty_bits = pow_limit_bits = 0` (`genesis.rs:685`, `genesis_tests.rs:174`),
  so each block adds work 1 (`consensus_tests.rs:300`), and total work is at most the height
  (< 2^64).
- **After launch, at activation heights (BACKLOG P5):** reward-per-share accumulator,
  256-bit TWAP accumulators, packed state words.

## 2026-11-01 — Eric approves ADR-071 option B and the ADR-044 payout wording (economics)

Eric, 2026-11-01: "I approve everything, finish them".
- ADR-076 (was ADR-071; renumbered because 071 is taken): the base-fee ceiling is option B, 0.1 MAYA per standard transfer at the cap. That value is already in `crates/fee-market/src/limits.rs`, so no code change. Status: Accepted.
- ADR-044: the text now matches the code, with no consensus change.
  - A claim earns `budget / target_shares`, capped by what is left of the epoch's budget.
  - Unpaid budget stays in `MINING_RESERVE`, with nothing burned and no carry-over.
  - `R(e)` has a tail floor, and with a tail, genesis requires the reserve to hold `lifetime_emission()`.
  - The old text said pro-rata, remainder burned, and an empty epoch burned (`state/mining.rs` `share_reward`, `epoch_reward`; `genesis.rs` `bft.mining`).
- The GitHub `release` environment now requires Eric's approval and only deploys `node-v*` tags. The `pypi` environment requires his review.
## 2026-11-01 — No state transition may leave a funded pool without a usable price (consensus, freeze)

A funded pool whose spot price is 0, or overflows 256 bits, refunds every batch on its pair for
good, and its pair id cannot be reused. This was a pre-existing DoS flagged in the #279 security
review and agreed with maya2c-2b for the freeze. One predicate covers every path that writes a pool
(`has_usable_price` in `state/dex_exec.rs`):
- pool creation, deposit and withdrawal refuse the transaction before writing anything;
- a routed swap that would leave such a pool is a no-op, like an unpriceable leg, because an earlier
  transaction in the same block can move the pool and that must not void the block;
- batch settlement refunds the batch, as for an unpriceable pool, so a block is never voided.
Overflow cannot be reached: quote <= MAX_ASSET_SUPPLY = MAX / PRICE_SCALE. A partial withdrawal
that would end at price 0 is refused; a full withdrawal (pool empty) always passes.
Replays that fail on master and pass now: `a_pool_with_no_usable_price_cannot_be_created`,
`a_route_that_would_leave_no_usable_price_does_not_execute`. Regression guard (master already
refunds it): `a_batch_that_would_leave_no_usable_price_refunds_and_keeps_the_pool`.
Two more from the same security review, fixed in the freeze:
- Batch shrink: a zero clearing price, or a clearing that leaves spot 0, now drops the largest
  base seller (fallback: smallest, so the loop always shrinks). Dropping the smallest let one flood
  refund every honest co-trader. Replay: `an_honest_swap_still_clears_beside_a_flood_that_would_leave_no_price`.
- Withdrawal refuses only when both sides round to zero. Refusing when either side did stranded an
  LP's whole position in a pool with a dust side. Replay:
  `an_lp_whose_quote_share_rounds_to_zero_can_still_withdraw_its_base`.
Residual: "usable" means spot is not 0, not "every size clears". At spot near 1, small base sells
round to 0 and are refunded until a buyer moves the price. That is a refund, not a lock.

## 2026-11-02 — The proof ratchet (ADR-078 O3)

`cargo xtask proof-ratchet --check` runs in CI beside claims-check. It fails
when any of these falls below `proof-ratchet.txt`:
- Kani harnesses;
- spec conformance vectors;
- exploit replays;
- ACVP vector files;
- fuzz targets.

Baseline at creation: 83 harnesses, 164 vectors, 11 replays, 8 ACVP files,
16 fuzz targets. Removing a counter also fails, so the ratchet cannot be
bypassed by deleting it. A count that rises is raised with `--update`, and the
commit message says why.
## 2026-11-02 — Sentinel Recovery Network proposed (MIP-0001, ADR-077)

Eric asked for a protocol-level disaster-recovery upgrade. The design is written as
MIP-0001, with ADR-077 Proposed and seven open decisions (D1–D7). Departures from
the brief, each argued in MIP-0001 §0.1:
- no rewind of finalized blocks; recovery is a forward restitution of tainted
  balances;
- AI is advisory only (invariant 20);
- quarantine is per cell, never chain-wide, except a bounded T5;
- penalties fall only on posted bonds;
- recovery stays off until the committee passes an independence floor, so it is
  off at launch (ADR-047).

The prior-art search (2026-11-02) found Sui, Berachain, Flow and BNB Chain
interventions, Cosmos `x/circuit` and Forta, so no "first" claim is made.
Nothing enters the launch binary.

Eric approved D1–D7 as recommended the same day ("I approve all you recomended"). ADR-077 is Accepted, and ADR-050 is amended for tainted balances once SRN activates. D5's exact fee share comes back to him as a number with R6.

## 2026-11-02 — Omega design proposed (MIP-0002, ADR-078)

Eric asked what Maya2C must become so that no future protocol can surpass it.
The answer, written honestly: no design can guarantee that, so MIP-0002 designs
three things instead:
- advantages a fork cannot take: track record, immunity corpus, identity graph,
  proofs and decentralization, each with a published indicator;
- an absorption pipeline for outside breakthroughs;
- provable self-steering: bounded integer controllers, evolution searched off
  chain and selected on chain.

Decisions O1–O4 are proposed:
- O1: three-speed evolution with pre-shipped, vote-activated code;
- O2: bounded controllers;
- O3: a test ratchet, which can start now;
- O4: moat indicators.

Prior art: Tezos and Polkadot already upgrade without hard forks. Maya2C's
difference is that a vote selects only the activation height, never code from
state (invariant 13).

Eric approved O1–O4 the same day. ADR-078 is Accepted. O3 (test ratchet) starts now in CI.
## 2026-11-01 — Reviewed guards are marked in code, not P0 rows

The three P0 rows judged guards on 2026-09-28 now carry a `reviewed-guard:` comment, and
`cargo xtask gap-register` lists such rows as `guard` rather than P0/P1. They stay in the
register so the call can still be disputed. Kani proof modules (`#[cfg(kani)] mod x;`) are
treated as test code: `fee-market/src/proofs.rs:129` was counted as a P0 though it is in no
binary. Register now: 0 P0, 0 P1, 31 P2, 3 reviewed guards.

## 2026-11-02 — No second long soak; test networks run one day at most

Eric: the 7-day validator soak is finished, and there will be no second 7-day
run. A proving run or temporary testnet lasts at most 24 hours. `cargo xtask
proving` now defaults to 24 h, the post-proving checklist says 24 h, and the
re-freeze's proving restart uses it.
## 2026-11-02 — B49: a stale node rejoins only through a trusted block (node policy, not consensus)

A node whose committed state is older than the unbonding window cannot tell the real chain from
a long-range forgery by its own state: the validators that signed it have unbonded and their
old keys sign at no cost. Rule (`bins/maya2c-node/src/rejoin.rs`, pure `stale()`):

- **Epoch trigger:** the newest checkpoint any answering source claims is more than
  `unbonding_epochs` epochs past the committed staking epoch. Exactly `unbonding_epochs` behind is
  not stale; one more is.
- **Time trigger:** the tip header is older than `unbonding_epochs × epoch_blocks ×
  TARGET_BLOCK_TIME` seconds. This is derivable, but `TARGET_BLOCK_TIME` (15 s) is the intended
  rate, not a measured one, so the window is an estimate. The epoch trigger does not depend on it.
- A stale node with no `--trusted-block` is refused at start-up, with the way out in the message.
- With a trusted block, the gap below it is linked to that block by hash alone (no committee),
  and the committee rule resumes above it. A batch that reaches the trusted height must carry its
  id there, or nothing is imported. Certificate replay (ADR-052) is skipped when a trusted block
  is in use, because it verifies against the committee and would ignore the anchor.

CLI: `--trusted-block` is accepted with `--bootstrap-from` or `--catch-up-from`, and refused
otherwise (an anchor nothing uses is refused, not ignored). Staleness is decided once at start-up;
the live follower (`follow_loop`) is unchanged and still uses the genesis committee as fallback
for chains without staking. Not done: chains without staking state (the guard does not apply),
and a node that goes stale while running.

### B49 review round (2026-11-02, after the security and Rust reviews of #324)

Superseded in part by the entry above:

- Start-up runs with or without `--catch-up-from` (`rejoin::anchor`). A stale node with no
  trusted block is refused in both cases.
- A trusted block at or below the local tip must be this node's block at that height
  (`check_against_tip`). A trusted block above the tip is checked as it is reached.
- A stale node must reach its trusted block in the start-up (`require_reached`). If no source
  answered, or none served a chain through it, the node does not start.
- A trusted block must be RECENT: for an `Epochs` stale reason, its epoch must be within the
  window of the claimed head (`is_recent`). Epoch of a height is `height / epoch_blocks`, since
  the staking epoch ends at each multiple of `epoch_blocks` (`staking_exec.rs`).
- The claimed epoch is UNVERIFIED. It only tightens the guard: a hostile source can force the
  requirement (fail-safe). It does not lift it: see the trust model in the re-review entry below.
- A tip later than the clock, beyond `CLOCK_SKEW_SECS` (120 s), is stale (`FutureTip`). A clock
  that cannot be read is `u64::MAX`, which makes every tip stale (`clock_now`).
- A running follower re-checks staleness each round (time trigger). Stale with nothing pending
  stops the follower, and the node exits. Certificate replay (rescue) is requested only once the
  trusted block is held.
- Linking across more than `MAX_LINKED_GAP` = 50,000 blocks is refused before any request
  (`catchup::check_gap`). The cap counts blocks; bytes are not bounded (shortcut recorded there).
- Probes use `RpcBootstrapSource::probe_checkpoint`: one attempt, `PROBE_TIMEOUT` = 10 s, no retry
  deadline. Probe failures are printed, not dropped.
- Windows (`7 x epoch_blocks x 15 s`): testnet 105 h, Oracle VM and devnet 35 min, attacknet
  1.75 h. Mainnet `epoch_blocks` is not in this repo. Operational consequences are in
  `docs/runbooks/hybrid-testnet-hardening.md` section 4.

### B49 re-review (2026-11-02): confirmation required, byte cap, recency on the max claim

Supersedes the earlier round where they conflict.

- **Staleness needs a confirming head.** A node's own clock or tip never refuses alone. The
  time trigger fires only when the tip is older than the window AND a source reports a head
  more than `unbonding_epochs x epoch_blocks` blocks past the tip. A time-old tip with no newer
  head starts with a warning. This is what lets a genesis-only node start, and lets a halted
  network keep running. A future tip is a warning (`future_ahead`), not a refusal.
- **Recency is checked against the maximum head any source reports, for every stale reason.**
  A lower claim from another source cannot loosen it while the maximum is kept.
- **Followers** probe only while the tip is old, at most every `FOLLOW_PROBE_EVERY` = 30
  rounds. A follower exits only when a source confirms a head beyond the window and no trusted
  block is pending.
- **Byte cap:** `MAX_LINKED_GAP_BYTES` = 512 MiB, checked as each response arrives
  (`catchup::fetch_linked`). Why 512 MiB: the block cap alone does not bound memory, since a
  block is up to 5 MiB (ADR-072). The cap binds first for blocks above about 10.7 KiB.
- **Real maximum offline span through a trusted block:** the 50,000-block cap (8.7 days at 15 s)
  plus one window of the head (4.4 days on 3,600-block epochs), about 13 days. The byte cap
  shortens this for large blocks. Beyond it, `--bootstrap-from`.
- **Known residual (LOW):** a P2P-only node (no `--catch-up-from`) that goes stale while running
  has no follower to stop. It keeps running. A restart applies the start-up rule.
- **Unverified claims:** a source can force the requirement (fail-safe), and it can make
  recency stricter.

### B49 round 4 (2026-11-02): eclipse bypass closed, trust model stated

The re-review found that a node whose every source returns no head, or a low one, gets no
confirmation. It then follows a forged chain on its old committee, ignoring its own clock
evidence. A node alone cannot tell "halted network or old genesis" from "eclipsed", so the
operator says which.

- **A time-old tip with no confirming head is refused at start-up, at any height**, unless the
  operator passes `--allow-unconfirmed-start`. The refusal names both honest causes and the
  attack, and points to `--trusted-block` or `--bootstrap-from`. A fresh genesis inside the
  window starts with no flag (`decide`, `rejoin.rs`).
- **A time-old tip with a `--trusted-block` and no claim** takes the hash-linked path
  (`Anchor::Stale`). The operator opted in with a block, so the hash-linked path applies even
  though no head confirms staleness. Recency cannot be checked without a head, so the operator's
  block choice carries that risk.
- **Running followers are unchanged.** A follower with no confirming head keeps following and
  warns, and it does not exit. The residual: an eclipsed follower keeps following a forged
  chain while its sources withhold the head. Only a confirmed head beyond the window stops it.
- **Recency is tightened by one epoch.** A trusted block must be at least one epoch inside the
  window of the head (`is_recent`, strict `<`). A block exactly at the edge would put the
  follower straight back into stale mid-catch-up.

**Trust model.** A running follower assumes at least one honest source. A stale restart is
safe with `--trusted-block`, or with the operator's explicit `--allow-unconfirmed-start`. An
operator should list two or more `https` sources, so that one hostile source cannot be the only
voice. Heads are unverified, and the maximum over sources decides the requirement and the
recency. A hostile source can force the requirement (fail-safe). It cannot lift it while any
honest source answers with the head.

**Byte cap, true bound.** The cap is 512 MiB, but responses already in flight when the total
passes it are still held. With `PREFETCH_WORKERS` = 4 and 32 blocks of 5 MiB per request, the
peak is about 512 MiB + 640 MiB, roughly 1.2 GiB. This is recorded in `catchup.rs` at
`MAX_LINKED_GAP_BYTES`.

### B49 final review (2026-11-02): measured block interval, own-block trusted refused

- **Block interval is measured, capped at the target.** `block_interval_secs` (`rejoin.rs`)
  takes `(tip.timestamp − timestamp of the block epoch_blocks back) / epoch_blocks` from the
  node's own headers, and uses `min(observed, TARGET_BLOCK_TIME)`, at least 1 s. With no
  history, or a non-positive delta, it uses the target. This chain's DAG-BFT blocks have been
  measured well under 15 s (`reports/bench/2026-10-25-tps-series.md`, about 2.6 s per block on a
  shared machine). A shorter window is the strict direction: it can only make the time trigger
  fire sooner. An honest late restart has `--trusted-block` or `--allow-unconfirmed-start`.
- **A `--trusted-block` at or below this node's own tip does not lift the unconfirmed
  refusal.** It would give a catch-up of nothing. Only a block above the tip gives the
  hash-linked path.
- The earlier sentence claiming that a fully hostile source set leaves only the time trigger
  is removed from `DECISIONS.md`. The trust model above replaces it.

## 2026-11-07 — Upgrade schedule on chain, under compiled leads; council fast path limited to sunsets (ADR-082)

- **Decision:** the schedule is committed state (`up:`), written by governance `ScheduleUpgrade` (30-day lead, `MIN_UPGRADE_LEAD_BLOCKS`) or by the security council `SunsetSuites` (no emergency window; lead `COUNCIL_SUNSET_LEAD_BLOCKS`).
- **Council lead, derived:** `COUNCIL_SUNSET_LEAD_BLOCKS = vault::MAX_DELAY_BLOCKS + agility::MIN_MIGRATION_WINDOW` = 1,000,000 + 172,800 = **1,172,800 blocks, about 13.6 days at one block per second.** The earlier draft's 7 days was the migration window alone, without the vault delay. The reviewer's "about 18.6 days" assumes a 7-day migration window (604,800 blocks). The code's `MIN_MIGRATION_WINDOW` is 172,800 (2 days), so the derived figure is 13.6 days. The constant is derived, not hard-coded. Changing the migration window to 604,800 would make the lead 18.6 days. Decide that before mainnet.
- **Why the bound:** a vault delay is at most `MAX_DELAY_BLOCKS` blocks. A council sunset announced just before a withdrawal could freeze funds past the sunset height unless the lead covers the delay. The migration window is the time users have to move funds to another suite.
- **No exit-only mode:** an exit a broken suite can sign would let an attacker exit a victim's funds too. Users migrate by transferring to an address under another suite.
- **Recorded in:** ADR-082, invariant 34, `crates/node/tests/council_pause_tests.rs`, `crates/node/tests/sunset_tests.rs`.

## 2026-11-02 — B51: join scripts seal the validator key with a generated passphrase file (ADR-049, operator tooling)

- Production builds refuse plaintext keys, so the installers (`join-validator.ps1`, `join-testnet.sh`) now make a 32-byte CSPRNG passphrase in `validator.pass` next to the key (`C:\ProgramData\Maya2C\`, `/var/lib/maya2c/`, `/Library/Application Support/Maya2C/`), pass it to keygen by file, and export `MAYA2C_VALIDATOR_PASSPHRASE_FILE` on every start. The passphrase never goes on a command line or into a log. Reinstall keeps it; Windows `-Everything` removes it with the key. Losing it loses the key, so the operator is told to back it up. Windows ACL: grant SYSTEM and Administrators first, then `/inheritance:r`. Unix: `umask 077`, mode 600.
- The Mac installer's run script now quotes its paths. macOS keeps data under `/Library/Application Support`, which word-split in the old `exec` line.
- `infra/testnet-vm/install.sh` (the single-VM testnet) follows the same rule: one `validator.pass` per `v<i>` directory, passed to keygen by file and set by `Environment=` in `maya2c-validator@.service`. A reinstall that finds a key without its passphrase file stops; it never makes a new passphrase for an existing key.

## 2026-11-02 — Owner approvals "approve all, recommended options": fee ceiling, supply wording, treasury, council, docs

Owner approved the recommended option for each item below. Docs only; no consensus code changed.

- **A4, fee ceiling (ADR-076, was ADR-071):** option B kept, 0.1 MAYA per standard transfer at the cap. ADR-076 status is Accepted (2026-11-01); no change.
- **A5 and B43, supply wording (ADR-044):** the text now matches the code.
  - One coin is 10^24 base units (`maya_amount::COIN_DECIMALS = 24`, `ONE_COIN = 10^24`, `crates/amount/src/lib.rs`).
  - `fee_market::supply::MAX_SUPPLY` = `Amount::MAX` = 2^256 − 1 base units (`crates/fee-market/src/supply.rs`).
  - 21,000,000 coins is the halving-phase emission budget (ADR-068), not the cap. The old "21M × 10^8" wording is removed from ADR-044 and `docs/fee-market.md`.
  - The reserve is an explicit allocation to the keyless `MINING_RESERVE`, not `MAX_SUPPLY − Σ allocations`. With a tail, genesis refuses a reserve below `lifetime_emission()` (`crates/node/src/genesis.rs`).
- **B-16, fee treasury (code check):** the 20% share is burned today, as decided.
  - The node sets `treasury_bps: 0` (`crates/node/src/genesis.rs`). The base fee moves wholly to `FEE_SINK` (`crates/node/src/state/fee_exec.rs`, `settle_fees`).
  - The 80/20 split in `crates/fee-market/src/execute.rs` has no caller outside the crate.
  - `docs/fee-market.md` and `docs/site/authored/transactions.mdx` now say so.
  - Still differs: `spec/04-fees.md` FEE-1 defines the treasury split as live, and the crate default `FeeConfig::TESTING` uses 2000 bps. Not changed here (consensus spec). Open item.
- **B30, council (ADR-050):** `max_pause_blocks` = 6 hours of blocks, the value ADR-050 already records (2026-10-19 settings). The block count is computed at the ceremony. The offline council key is held in owner-held offline hardware; the location is not published. ADR-050 now carries this decision.
- **B45:** the `release/*` ruleset is applied by the lead session, not by this PR.
- **C15, doc drift:**
  - `docs/architecture-vision.md` line 96 already reads SHIPPED / ADR-027 on master. No edit.
  - Validator votes are ML-DSA-87 in code (`crates/node/src/consensus/bft/auth.rs`, ADR-051 option 3). `docs/site/authored/quickstart.mdx` said ML-DSA-65; fixed. ADR-027 carries a supersede note. `consensus.mdx` and `validators.mdx` already said 87.
  - The macOS Hub installer claim in `docs/site/authored/mining.md` is corrected: no Hub installer is published for any platform.
  - Organization JSON-LD `sameAs` (`docs/site/astro.config.mjs`) keeps only the GitHub project repository. LinkedIn, Facebook, Instagram and the personal subdomain are removed.
- **B27, bootnode:** the mainnet bootnode peer id is `MAINNET_BOOTNODE_PEER_ID=SET-AT-GENESIS` in `deploy/genesis/mainnet/bootnode.env`. The mainnet join script does not exist yet. The testnet guides and `scripts/join-testnet.sh` keep the testnet id. No validators-guide generator exists, so the guide is hand-maintained and was not regenerated.

## 2026-11-01 — B50: work claims refused at launch until bound to a verified share (ADR-044, ADR-079)

- **Decision:** governance voting is stake-only at launch. `TxKind::ClaimWork` is refused at every height below `WORK_CLAIM_ACTIVATION_HEIGHT` (`u64::MAX`), before any credit or fee, with `NodeError::WorkClaimInactive`. Code: `crates/node/src/state/context.rs`, `crates/node/src/state/settlement.rs`, shipped in #317 (`f7f0958b`).
- **Why:** `claim_work` credited genesis-target work to any named beneficiary with no proof the sender mined, so one fee per block bought voting weight.
- **Lifting it:** only through a written activation height, bound to a claim that is backed by a verified share in the same block and credited to that share's miner (ADR-044). ADR-079 R2 is the first place that may do this; it needs its own consensus ADR.
- **Recorded in:** ADR-044 ("Work credit at launch"), `docs/audit/KNOWN_ISSUES.md` #2 and #18, tests in `crates/node/tests/governance_tests.rs`.

## 2026-11-07 — Zero premine with minimum disclosed validator bonds; tail rate accepted (Eric)

Eric decided both open questions from the genesis audit (PR #374). Decision only; the code and docs follow in the same branch.

- **Zero premine (ADR-044):** mainnet launches with `--supply 0`. The ceremony refuses any other supply on `maya-mainnet` and writes no root key or treasury. Genesis money is exactly the mining reserve plus the validator bonds; `genesis-check` refuses any other allocation.
- **Tiny bonds:** every mainnet validator bonds exactly `--min-self-bond` (1,000 coins). The ceremony and `genesis-check` both refuse any other bond, so stake concentration is the seat count, which the 20% operator cap already bounds.
- **Tail rate accepted:** about 1.07% a year at one block a second (210,000 coins a year on 19.69M). The rate follows block speed. It can be retuned later through an activation-height protocol upgrade.
- **Upgrade authority (Eric 2026-11-07):** protocol upgrades are scheduled on chain. A governance `ScheduleUpgrade` needs at least about 30 days of lead time. The 2-of-3 security council has a fast path for suite sunsets only, with at least about 7 days of lead time. Neither path can move or mint funds. Implemented in PR #376 (ADR-082).
- **Address format (Eric 2026-11-07):** Bech32m text form, with human-readable prefix `maya` on mainnet, `tmaya` on testnet and `dmaya` on devnet. Implemented in PR #375 (ADR-081).
- **Recorded in:** `deploy/genesis/mainnet/README.md`, `docs/runbooks/regenesis-checklist.md`, ADR-068, `bins/genesis-ceremony`, `xtask/src/genesis_check.rs`.

## 2026-11-08 — Mainnet min-self-bond is 1,000 coins; genesis carries 7,000 coins of bonds (Claude, under Eric's pre-approval)

A draft said 100 coins per bond. The tool does not allow that: `genesis-check` floors `min_self_bond` at 1,000 coins (decided 2026-10-30). Claude took the floor as the value, so the bond the ceremony writes is the one the tool enforces.

- Each of the 7 genesis validators bonds exactly `min_self_bond` = 1,000 coins (10^27 base units). Genesis holds 7,000 coins of bonds, about 0.036% of the 19.69M era issuance.
- The bonds are disclosed because they are minted value at genesis; they appear in the mainnet README and the checklist, not hidden.
- Mainnet launches with an empty protocol-upgrade schedule (ADR-082): `genesis-check` refuses any entry for `maya-mainnet`. Other chains may carry launch entries.
- Recorded in `deploy/genesis/mainnet/README.md`, `docs/runbooks/regenesis-checklist.md`, `docs/GENESIS.md` and STATE.md.

## 2026-11-08 — Reward split math stays within 256 bits; seven launch decisions confirmed (Eric)

Eric decided the open items from the pre-freeze review. These are decisions only, except the first, which lands with this entry.

- **`bps_of` in checked 256-bit math:** `bps_of` in `crates/node/src/state/mining.rs` now multiplies with `checked_mul` and divides with `checked_div`, instead of using `mul_div`'s 512-bit product (the 2026-11-01 rule: convert only with a written bound). The bound: every schedule value is at most `LIFETIME_EMISSION_CEILING` = 2^192, which `validate` enforces on every record, and bps is clamped to 10,000 < 2^14, so the product is below 2^206. A `const` assertion pins it. It is the same floor division of the same exact product, so the output does not change. A deterministic sweep against the old `mul_div` and the mainnet emission pins check this, since any difference would be a hard fork. Out of bound it returns `value`, the old fallback. The other 512-bit sites stay as they are until Eric decides each one.
- **License:** stays Apache-2.0, with the brand protected by `BRAND.md` (PR #387).
- **Validator bond:** 1,000 coins for each of the 7 genesis validators (entry above).
- **Council sunset lead:** 13.6 days (1,172,800 blocks, derived in ADR-082). The 2-day migration window stays.
- **Admin bypass:** removed from the `master` ruleset, so admins also merge only through the required checks.
- **Founder mining:** the founder mines from block 1, and this is disclosed publicly.
- **Watchdog alerts:** sent through ntfy.sh.
- **BitLocker:** turned on for the validator PC before genesis.

## 2026-11-21 — S-033 committee floor holds at mainnet bonds (Eric 2026-11-14)

Founder-brief audit question 17. Eric 2026-11-14 ("I approve everything, proceed") took the
recommended option A, "merge the fix before the freeze".

- **The merged floor did not protect a mainnet validator.** #246 (46a97a61, in the freeze
  bb4e0940) counted the floor after the 1% downtime slash, and mainnet bonds equal
  `min_self_bond` exactly (`xtask genesis-check`), so a down validator fell below the
  minimum and was jailed whatever the floor said. The brief assumed a fix only needed
  merging; it needed a rule change (Standing Order 9: reported in PR #524).
- **Chosen: option (a)** of the ADR-070 amendment 2026-11-21. The floor is counted before
  the slash; a kept validator is unpaid but slashed only if it stays at or above
  `min_self_bond`. Not (b), which removes the downtime slash for everyone at mainnet bonds,
  and not (c), which reverses the tiny-bond decision. Consensus-visible, so re-freeze work:
  PR #524 is retitled `[re-freeze]` and waits for Eric's merge with the re-genesis.
- **Economics note for Eric:** at mainnet bonds a kept validator loses its epoch reward but
  no bond. This is the one place the change touches economics; say so if you want (b) or
  (c) instead.
- **Beyond any fix**: more than f seated validators gone for good leaves no quorum to reseat
  anyone (the 2f + 1 rule); recovery is the social re-genesis (`docs/audit/KNOWN_ISSUES.md` #18).
- **Not decided here**: `cargo xtask go-no-go` counts every self-run `high` row that is not
  `closed` as a NO-GO; S-033 is `fixed`, not `closed`.
## 2026-11-14 — The neural fee model is deleted from the launch binary

Eric 2026-11-14 ("I approve everything, proceed"; founder-brief audit Q19,
recommended option A). The neural base-fee gain sat in `maya-fee-market`
and the node's `neural_gas` module at activation `u64::MAX`: dormant, but
compiled into the binary genesis freezes, against the rule that models never
sit on consensus. The model and its rule moved to `crates/neural-fee`
(RESEARCH, linked only by `neural-gas-trainer`); `FeeConfig` lost its neural
switch; the node's feature extractor, its join test and its bench are
deleted. Fee behaviour is unchanged on every network: no network set the
height and `FeeConfig` has no serialized form. Checked 2026-11-14 by `cargo
tree -i maya-neural-fee` on `custom-l1-node` and `maya2c-node` (not in either
graph), a `Cargo.lock` walk in `fee_market_tests`, and the fee-market,
neural-fee, trainer and node fee test runs recorded in the ADR-029 amendment.
The trainer's weight-drift check fails, as it already did at `3735252d`.
## 2026-11-14 — Contract gas is capped per transaction and per block, and native work is priced (Eric 2026-11-14 MCQ, ADR-142)

Eric chose "cap + price now" in the 2026-11-14 MCQ. A call's `gas_limit` was sender-chosen up to `u64::MAX`, nothing bounded a block's contract work, host functions and the per-call module compile were unmetered, and every call loaded the contract's whole storage. Now:

- **Caps:** `vm.max_tx_gas` (tag 17) and `vm.max_block_gas` (tag 18), 250 M each, governed within compiled bounds `[239,979,600, 500,000,000]`; a call is capped at the smaller, a block's calls and deployments share the block cap. Refused at admission and in block validation; the builder leaves what does not fit for a later block.
- **Prices** (`crates/vm/src/gas.rs`), at about 1 ns of measured worst-case native work per unit: 50,000 per call, 450 per module byte on a contract's first call in a block (the compile) and 1 after, 600 per host call, storage reads 5,000 + 1/byte, writes 5,000 + 240/byte (priced by persistence: ≤ ~1 MiB of new state per block), events 600 + 1/byte. No refunds.
- **Lazy storage:** the host reads committed storage one key at a time; randomized equivalence against the old whole-storage load is a test.
- **Not decided here, left open:** a fee per gas (economics, Eric's), charging failed plaintext calls (changes STF-8), and an incremental contracts root (the root still folds all contract state each block).

## 2026-11-14 — ADR-142 amended after the PR #549 review (Eric 2026-11-14 MCQ, same "cap + price now" decision)

The review found work running below its price or outside the block's budget; measured on this PC, the worst was a module of 200 functions with 50,000 locals each that compiled in 678 ms (release) against a price of 0.78 M gas, and 40,000 `if`s in one function that compiled in 10.4 s. Implementing "cap + price now" fully therefore needed:

- **Compile priced by shape** (`crates/vm/src/shape.rs`): a linear pre-pass before any compile; at most 1,024 locals and 2,000 control operators per function and 10,000 functions; cold price adds 125,000 per function, 170 per local, 30,000 per control operator, 8,000 per call; a module whose cold price exceeds 235,979,600 is refused at deployment, so the governance floor still keeps every deployed module callable.
- **Linear memory priced** at 6,000 a page held (GAS-7), and a call may hold only what its gas pays for.
- **Refused host calls trap**, and event topics are capped at 256 bytes.
- **Failed work stays counted:** a failed call spends the gas it used (not its limit) and a failed deployment its price, counted before the compile, in block selection and in revealed sealed actions.
- **Revealed sealed actions get their own budget**, a quarter of `vm.max_block_gas`, so a plaintext call cannot void a due sealed call.
- **Warm and cold storage reads:** the block's first read of a committed key pays 95,000 more (measured 73–113 µs from disk with direct I/O). A bloom filter was measured and left out (it made hits slower with a small cache).
- **No per-call copies** of the block's staged contract storage; contract trials no longer clone the overlay.
- **Ceiling 300 M** for both caps (was 500 M).

Raised with Eric, not decided here: one gas-filling call per block crowds out other contract calls for a byte fee (fee per gas or a per-sender share is economics); failing calls are free and stay pooled (eviction after a failed execution is node policy; charging them changes STF-8); the end-of-block bisection may re-run a block's contract work up to ~41 times on one anchor (audit finding 3); the contracts layer of the state root still folds all contract state each block (533 ms at 400,000 entries, dev; ~10 blocks of cheap writes) and blocks genesis until it is incremental or contract state is capped.

## 2026-11-14 — ADR-142 amendment 2: the second PR #549 review (Eric 2026-11-14 MCQ, same "cap + price now" decision)

- **Multi-value is bounded and priced:** a function type names at most 16 params and results together, a function holds at most 10,000 calls, and the cold price adds 2,500 per value carried by each function's type, typed block, `if` and call, and 30,000 per value a `loop` carries (typed loops compiled 5.09 ns/fuel at 2,500, their time per value growing with the loops in the function; measured in release, ADR-142 amendment 2). The review's `[1000]->[1000]` blocks compiled 166× slower than their price.
- **A failed call's gas is the same on every validator and counts all its work:** a stack overflow (whose point depends on the ISA) reports its limit plus every page its gas could pay for; any other failure reports what it ran plus its memory, not capped at the limit.
- **Builder work:** a call refused below its upfront price counts `50,000 + len`; one failing contract trial per sender per selection; deployments are shape-checked at admission only after their signature, and refused there above `MAX_COLD_CALL_FUEL`.
- **Not taken:** a separate failed-work budget in selection (the review's proposal). A call is only known to fail by running it, so it doubles the builder's worst case without letting through an honest call the shared budget refuses.
- **Genesis blockers, recorded in BACKLOG.md G1–G3:** free failing calls (needs failed calls included with fee and nonce bump, an STF-8 change: Eric's economics decision), the contracts root fold, and the bisection's re-runs.

## 2026-11-19 — ADR-142 amendment 3: failed builder work on its own count; compile prices kept (Eric 2026-11-17 pre-approval, re-freeze bundle 3)

- **Failed contract trials no longer share the applied calls' counter.** Selection moves a failed trial's gas off `Overlay::vm_gas` onto a builder-only count and tries a contract transaction only while applied + failed + its bound fit in `2 × vm.max_block_gas + 1,536,000`. One failing call at the cap no longer leaves the calls after it out. Builder policy only: the block validity rule (GAS-2) is unchanged. This reverses Amendment 2's "not taken": with a two-cap total, one failure at the cap leaves room for every call that passes GAS-2 after it, which a one-cap failure budget did not.
- **Cost, stated:** builder worst case `2 × cap + 3,072,000` per selection; producer ~816 ms of priced work at the 250 M default and ~978 ms at the 300 M ceiling, at 1 ns/unit.
- **Compile prices unchanged.** In release, three runs of the at-limit shapes gave worst 1.231 (loaded), 0.771 and 0.768 ns/fuel, all on `block (type []->[16])` x 2000. The ADR's 1 ns claim now gives the loaded figure. The constants were not tuned to one loaded run.
- **Needs Eric, not decided here:** charging failed calls (STF-8, economics; two failing calls at the cap from two senders still exhaust the builder budget, G1), and whether to lower `VM_GAS_CEILING` given the producer margin at 300 M (G1b).

## 2026-11-21 — ADR-142 amendment 4: re-freeze review R-2/R-5/R-6/R-10 on #549, and the gas caps wait the validity-rule lead (Eric 2026-11-17 pre-approval, re-freeze bundle)

- **R-2 verified, not closed.** One failing call at the cap, pooled and ordered first, no longer keeps honest contract calls out of any block, in the producer and the DAG-BFT paths (two new tests, passed on amendment 3's code). Two failing senders still exhaust the builder budget for free (G1). Charging failed calls is economics and goes to a separate `[needs-eric]` draft PR, not into #549.
- **R-5: scan skipped below the length price, and priced above it.** Measured in release: the shape scan of a 512 KiB module ran at up to 1.116 ns per unit of the old `50,000 + len` charge. A cold call below `deploy_fuel(len)` is now refused before the scan (charge unchanged); one refused after it counts `deploy_fuel(len)` (≤ 0.004 ns per unit measured). A stored cold price was not added: a new state record for a scan that is now priced.
- **R-6: measured and documented, not fixed.** The boundary depends on the build as well as the ISA: one recursion shape completes to depth 10,915 (release) and 10,901 (dev) on the same x86-64 machine. A boundary vector failed across profiles and was dropped; a 5,000-deep vector pins gas short of it. An independent rule needs a module rewriter or a fixed-frame tier, both larger than this amendment: G4, Eric's decision; until then validators run the one published release binary.
- **R-10: text fixed to the code.** GAS-2 now bounds a block at `vm.max_block_gas` plaintext plus `sealed_gas_budget` revealed (1.25 × the cap); the bound comment states 3.25 × for a producer.
- **GAS-5 with #575.** #549 now carries #575; tags 17 and 18 are validity rules, so a passed gas-cap change binds only after `MIN_UPGRADE_LEAD_BLOCKS`, range-checked again at promotion. Pinned by a governance test that votes `vm.max_block_gas` down through the lead.

## 2026-11-22 — ADR-142 amendment 7: x86-64-v2 code generation, and one node's engine faults are not failed calls (Eric 2026-11-17 pre-approval, re-freeze bundle)

- **ISA level measured, then pinned.** Float rounding runs at 0.52–0.67 ns per unit of gas under every Cranelift configuration (host-inferred, bare baseline, x86-64-v2), four to five times the `i64.div_u` loop the block-time derivation cited; the worst, 0.674 on the baseline, is about 211 ms at GAS-2's 1.25 × bound, inside 1 s, so nothing is repriced. The engine compiles at x86-64-v2 on x86-64 (popcnt 3x faster than the baseline, no float libcalls into each binary's C runtime) and refuses a CPU without it at start-up. Gas unchanged. One `unsafe` call (`cranelift_flag_enable`) with a SAFETY comment; needs a reviewer.
- **Local engine faults by type, not "not a trap".** An `io::Error` or wasmtime `OutOfMemory` becomes `VmError::LocalFault`, mapped to `NodeError::Storage`, so selection stops and apply refuses instead of recording a failed call (#647) or leaving the transaction out on one node (GAS-9). The review's "anything not a `Trap`" rule was rejected: a declared table fails instantiation with a plain error on every node, and would have stopped block building everywhere.
- **Recorded, not changed:** every module with a table fails every call (the limiter refuses tables); alike on every node, a contract-ABI question.

## 2026-11-22 — ADR-142 amendment 6: deployment scans counted, block selection is consensus (GAS-9), the stack boundary belongs to the binary (Eric 2026-11-17 pre-approval, re-freeze bundle)

- **Deployments are scanned only when the scan counts.** Refused on `deploy_fuel(len)` before the scan; any refusal after the scan counts `deploy_fuel(len)`, as a cold call does; block selection bounds a deployment by what the block has left, not by a scan. Four red-then-green tests.
- **The builder budget is GAS-9, block derivation.** Under DAG-BFT every validator runs the selection, so `BUILDER_GAS_CAPS`, `BUILDER_GAS_SLACK` and one-failure-per-sender are consensus, changed only by a hard fork. Four `builder_select` vectors pin them; CON-12 and CON-13 point to GAS-9.
- **Cranelift's target is named, so the host CPU no longer sets ISA flags.** Gas unchanged; pinned by a test that was red under inference.
- **R-6 restated:** release builds of one source on one CPU overflow at depth 10,915 (x86-64 Windows) and 10,919 (x86-64 Linux), so "x86-64 only" is not enough; the condition is one published release binary for every validator, which nothing enforces. BACKLOG G4 is a genesis blocker with three options for Eric (one binary by runbook, a deterministic call-depth bound as parity's `wasm-instrument` stack limiter, or the Pulley tier).

## 2026-11-14 — Notary (ADR-094) stays a tool and moves to working on its devnet test (Claude, under Eric's approval, Eric 2026-11-14)

- **Tool only:** the notary is `maya2c notary` on the existing `AnchorAttestation` payload (tag 34, schema `notary-v1`). No consensus, wire or state change; no node RPC added.
- **Status:** `features.toml` `notary` moves from stub to working on `bins/maya2c-cli/tests/notary_devnet_tests.rs` (a stamp lands in a block on a dev node, the receipt matches that block, one changed byte is refused). Class stays RESEARCH: no consensus path calls it.
- **Verify hardening:** verify checks each served block's body against the `tx_root` in the header its id hashes (not the separate JSON field), checks the id is the one named, refuses a non-contiguous batch, and checks the stamp's signature.
- **Shortcuts kept:** finality is the node's checkpoint with committee signatures unverified, and the chain tag comes from the node's `get_chain_info`.
- **Open anomaly:** one early manual run never saw the stamp land; it was not reproduced and its cause is unknown.

## 2026-11-24 — Staking and decentralization guarantees (Eric 2026-11-24)

Eric 2026-11-24 approved the recommended option for each item; each is built and described as a guarantee.

- **S-033: option A alone.** The floor is counted before the downtime slash and a validator it keeps stays eligible (ADR-070 amendment 2026-11-21, STK-11). Option B, the genesis bond margin of the 2026-11-22 draft, is not taken: mainnet seats still bond exactly the minimum. *The committee can never shrink below four seats by downtime punishment alone;* a double-sign retires the key at once, and at the floor one retired key at a time keeps its seat, so two equivocators in a four-seat committee leave three (STK-14).
- **CON-07: exits wait for a replacement.** A whole-bond unbond at the four-seat floor is accepted and deferred; a tombstone keeps its seat (at most one) until a replacement bonds; the slash is never deferred (ADR-070 amendment 2026-11-24, STK-13, STK-14).
- **CON-05: attestation double-signs are slashable at the proposal rate** (ADR-028 amendment 2026-11-24, STK-15).
- **CON-06: no operator holds more than 20% of the committee's voting weight while five or more operators sit**, enforced inside `stake_weights` in integers; stake above the cap still earns (ADR-040 amendment 2026-11-24, STK-16). Below five operators no weights can meet the cap and they are left unchanged, so a value-bearing genesis must bond at least five distinct operator addresses (STK-17).
- **C4, C5:** the node refuses a genesis with more validators than `max_validators`, and a value-bearing genesis with fewer than seven (STK-17). The ceremony floor is the same constant.
- **Staking rules in the genesis id:** slashing, jail, unbonding, downtime and commission are written in `bft.staking.rules` and hashed into the id; a value-bearing genesis must carry them; the launch values equal today's compiled values (ADR-028 amendment 2026-11-24, STK-18).
- **G6: governance weight is locked stake only**, in the weight function itself (ADR-044 amendment 2026-11-24, STK-19).
- **G4:** `ShieldedMaxPerBlock` is wired; the three VM keys nothing reads are no longer offered to a vote (ADR-082 amendment 2026-11-24, STK-20).
- **Recorded in:** the ADR amendments above, `spec/06-staking.md`, `features.toml`, `docs/architecture-vision.md`. Consensus-visible: re-freeze, re-genesis.
- **Review of PR #704 (same day, within Eric 2026-11-24):** the CON-06 product `w × level` overflowed u128 at mainnet stakes (wrapping in release, panicking in checked builds); it is now exact in 256 bits (STK-16). `genesis-check` now refuses `staking.rules` other than the ceremony's launch values. The documents now state what the cap and the held tombstone trade (ADR-040, ADR-070 amendments, STK-14, STK-16). **Open for Eric, not covered by the 11-24 decisions:** (1) a dual-threshold quorum so the cap never lowers attack cost against many small addresses; (2) the evidence window, `unbonding_epochs` = 7 (about eight hours with pruning) in the launch rules; (3) whether a held tombstone keeps its weight or holds the seat at zero weight.
## 2026-11-17 — PR #577 narrowed to the wasmtime pin; host-surface bounds left to #549 (Claude, under Eric 2026-11-17 pre-approval)

- **Proposed 11-17, superseded by #641:** `WASMTIME_VERSION` corrected to the pinned `48.0.8`; the pin test now reads `crates/vm/Cargo.toml` and `Cargo.lock` instead of comparing the constant with itself; `config_digest` hashes the constant instead of a stale `48.0.1` literal (module-cache key only, held in memory, never in a state root).
- **Dropped from #577, because #549 (ADR-142) already does them:** sizes checked before guest copies, an event topic cap (#549 sets 256 bytes; #577 had proposed 128), and one contract VM per `StateDB`. Two values for one consensus cap would contradict each other, so #549's stands.
- **Dropped:** the comment rewrites in `runtime.rs`, `host.rs`, `vm_exec.rs` and `contracts.rs`. #549 rewrites those functions (host failures trap, storage reads lazily), so the rewritten comments would be wrong once it merges.
- **Narrowed again at the 2026-11-29 merge with master:** #641 already moved the pin to `48.0.10`, made the pin test read the manifest and made `config_digest` hash `WASMTIME_VERSION`; master's versions of those stand. What #577 still adds is the lock check and `the_digest_hashes_the_pinned_wasmtime_version`.
- **Review of #577, 2026-11-30: the whole code generator is pinned, not only wasmtime.** A lock assertion on `wasmtime` alone could never fail first (the `=48.0.10` manifest pin already forces it), while every edge from wasmtime into Cranelift, `regalloc2` and `wasmparser` is a caret requirement that `cargo update` or a Dependabot security update can move under an unchanged wasmtime. `crates/vm/tests/compiler_pin_tests.rs` now walks `Cargo.lock` (read at run time) and holds all 25 `wasmtime`, `wasmtime-*`, `pulley-*` and `cranelift-*` packages to `WASMTIME_VERSION` / `CRANELIFT_VERSION`, the `regalloc2` and `wasmparser` the compiler resolves to `REGALLOC2_VERSION` / `WASMPARSER_VERSION`, each to the crates.io source (a same-version `[patch.crates-io]` path swap drops the source line, and cargo-deny does not check path sources). Mutations of the real lock (a moved `cranelift-codegen`, a path-patched `cranelift-frontend`, a moved `regalloc2`, an extra family crate) are refused in the same file. The digest test is behavioural now (`config_digest() == digest_for_compiler(WASMTIME_VERSION)`, and two versions differ) and says it guards hygiene, not a fork: the module cache is per process. Test-only: no consensus byte, rule or digest value changes.

## 2026-11-22 — Mempool keeps only entries that can execute; signature-path pins and verify order (Claude, re-freeze, independent AI audit CT-01, CT-04, CT-06, CT-14, CT-16)

- **No nonce gaps in the pool (CT-01):** a nonce is admitted only when every nonce from the account's up to it is already pooled. After a BFT round, the entries it ordered but did not execute are re-checked once (`Mempool::settle_round`: the included entries leave the pool, then `prune_invalid`; the driver reports them after the block committed, so the order does not change the result) and dropped if they can never execute. The re-check reads committed state only (fee, nonce, gap, balance, vault, breaker; for a share its epoch, budget and spent set) and never re-verifies a signature or re-hashes share work, both fixed at admission: it runs on the BFT consensus task each round, and re-running them over a full pool of v8 frames or over-cap shares would stall rounds (review of #653). Kept: a v7/v8 entry whose suite is sunset while pooled is not pruned here; the executor drops it until it is evicted. Before, such an entry was proposed, fee-free, every round. The node's gossip and RPC pools are linked (`Mempool::link_sibling`), so a nonce pooled in either one is no gap: a wallet that sends nonce n and n + 1 through two RPC endpoints is not refused (review of #653). Gapped entries wait, they are not refused (review of #653, 2026-11-24): refusing nonce n + 1 that gossip delivered before n lost it for good, because gossip's seen-cache drops later copies and nothing re-announces pooled entries, and a mesh peer could hold n back on purpose to strand a sender's run. An entry whose only fault is the gap now waits in a per-pool queue (`network/mempool/queue.rs`) that the BFT feed never reads, is relayed like any admitted entry so peers queue it too, and is moved into the pool when its predecessor is pooled, or at the next round once a commit or the sibling pool filled the gap. Bounds: one entry per sender and nonce, inside the sender's 64-entry cap, 64-nonce window and affordability sum (queued entries count); 1,024 entries and 16 MiB per pool (a quarter of the pool's defaults); 32 blocks of waiting. A full queue refuses, as the old rule did. Promotion re-runs the state checks only (signature, evidence and share work are fixed by the bytes and were checked when queued), because it also runs on the consensus task. Same shape as geth's pending/queued split. Not covered: an entry that passes every state check but fails on its payload when staged is still re-proposed each round; a strike counter would also evict entries left out for block room, so it waits for the builder to tell the two apart (BACKLOG.md, P2).
- **One share, one pool entry (CT-04):** a mining share is pooled once per `(epoch, work nonce)` per miner; the same work under other transaction nonces is refused. Shares now count toward the 64-per-sender cap and get the same gap rule as transfers, since the executor runs them at exact nonces.
- **`fips204` pinned `=0.4.6` (CT-06):** like the other signature-path crates. `verify_differential_tests.rs` pins that `fips204` (node) and `ml-dsa` (suite 0x30) give the same verdict on corrupted signatures, keys and messages. `docs/CRYPTO_WATCH.md` §5-6 record the domain-separation rule (CT-16) and every pinned signature-path crate, including the `slh-dsa` release candidate.
- **Suite 0x30 verify stops at the first failing half (CT-14):** lattice first, the node hybrid's order. Acceptance is unchanged (both halves required); every input is public, so the early exit reveals nothing secret.
- Admission and verification cost only: no block validity rule, wire byte or state byte changes, so no spec rule or ADR.

## 2026-11-24 — Evidence for the whole unbonding period; a held tombstone votes with zero weight (Eric 2026-11-24 (third round))

- **Decision 4: double-sign evidence is admissible for exactly the unbonding period.** Evidence of an offence in epoch `e` lands in epochs `e ..= e + unbonding_epochs − 1` and is refused outside them, checked in `Staking::report_double_sign`. Stake that backed epoch `e` and leaves in it or later is released no earlier than the boundary into `e + unbonding_epochs`, after that block's transactions, so evidence filed in time reaches it: *unbonding never outruns the evidence against it.* Committee records outlive the window by one epoch, keys are never dropped, and evidence reads no block body, so pruning cannot refuse it early (STK-21, ADR-028 amendment). The length is unchanged: `unbonding_epochs` = 7 in the launch rules; the decision ties the window to the period and names no new period, so a longer one stays an open value for Eric (economics), one line in three places before genesis.
- **Decision 5: a tombstone the floor holds in its seat has zero consensus weight.** `stake_weights` zeroes it; DAG-BFT keeps zero as zero and refuses an all-zero committee. *The committee floor keeps four seats and the safety of three.* (STK-22, ADR-070 amendment.)
- **With the dual quorum (decision 3):** the count rule's `n` and its signers are voters only (`Committee::voters`, `Committee::voters_in`); a held tombstone does not count. Built with CON-20 (#707 stacked on #706): see the 2026-11-25 entry "Decisions 3 and 5 together".
- **Consensus-visible:** the weights of any epoch that holds a tombstone, and which evidence a block accepts. Re-freeze, re-genesis.

## 2026-11-21 — Wasmtime 48.0.10 rides the mainnet genesis; gas pinned to golden vectors (Claude, under Eric 2026-11-17 pre-approval)

- **Why now:** RUSTSEC-2026-0566..0573 (fixed in 48.0.9) turned `cargo deny` red on master. 48.0.10 is the newest 48.x; its one further fix is in `wasmtime-wasi`, which the VM does not link. The pin is consensus-critical, and genesis is a fresh chain, so the bump costs no extra fork.
- **Reachability:** none of the eight reaches a contract here. Three are in `wasmtime-wasi`/`wasmtime-wasi-http` or the component model, not linked. The two GC-heap ones need GC objects, which a build without the `gc` feature cannot create. The `threads` one needs the threads proposal turned on, and the config never does. The no-`gc` one needs a runtime check against a non-final function type; the VM refuses every table, and the cast instructions need reference types, which are off (`vm_tests.rs` pins both). `Caller::get_module_export` is not called.
- **Gas evidence:** a `diff -r` of the registry sources (48.0.8 vs 48.0.10) shows one codegen change: 48.0.9's GC-object field address computation in `wasmtime-internal-cranelift` (`bounds_checks.rs`, `func_environ/gc.rs`). Linear-memory accesses pass `None` for the new backwards offset, so contract IR is identical. The `wasmtime` crate also caps non-moving memory growth at `memory_reservation`, unreachable with `MAX_MEMORY_PAGES` = 256 (16 MiB). `cranelift-codegen`, `cranelift-frontend` and `pulley-interpreter` are byte-identical, and no changed line in any wasmtime crate mentions fuel. `crates/vm/tests/gas_golden_tests.rs` was recorded on 48.0.8 and gave the same values on 48.0.10 on Windows (Linux differed on one vector; see the 2026-11-23 entry). It pins gas, the smallest sufficient gas limit and the output of seven modules.
- **Locks:** the root, `fuzz/`, `offsec-sandbox/` and `apps/wallet-gui/src-tauri/` locks change only the 25 wasmtime, cranelift and pulley packages (version and checksum). `cargo update` also rewrote unrelated dependency edges in the wallet lock, so that lock was spliced instead. `cargo metadata --locked` passes in all four.

## 2026-11-23 — VM data-segment gas made host-independent: copy-on-write memory images off (Eric, 2026-11-23, "#641 fix only")

- **Finding:** Linux CI on #641 measured 186 gas for the "host calls" golden vector where Windows recorded 4,283. PR #674 traced it to wasmtime's copy-on-write memory image: Linux maps a module's data segments for free, Windows copies the page-padded image through metered code. One 16-byte segment cost 2 gas on Linux and 4,099 on Windows **on Cranelift**, the tier the node runs, so validators on two operating systems could split on any call whose gas limit falls in the gap. Present on 48.0.8 too; not caused by the bump.
- **Decision:** `deterministic_config` sets `memory_init_cow(false)` (ADR-034 amendment 2026-11-23), in `config_digest`. Data-segment gas is now the segments' own copy, the same on every host and tier (20 for that module), pinned by `a_data_segment_costs_the_same_gas_on_every_host_and_tier`. The golden vector is re-recorded to 204 / 181 with its breakdown written beside it.
- **Takes effect at mainnet genesis.** Testnet validators move together or re-genesis (runbook row added).
- **Not done:** `spec/` has no VM gas section and `spec-ref` cannot compute wasm gas, so there is no conformance vector here; #674 adds spec rule VMI-1. Stack depth is still a byte budget that differs by tier (open, ADR-034 amendment).
## 2026-11-17 — Node-local network, RPC and validator-guard bounds enter re-freeze bundle 3 (Claude, Eric 2026-11-17 pre-approval)

## 2026-11-24 — Format room before genesis: evidence at any block size, versioned certificates, account auth kind, proof version (Eric 2026-11-24)

Eric 2026-11-24: every ceiling another network might one day need is closed before genesis, and each fix is a guarantee the chain makes from block 0. ADR-155.

- **Double-signing is provable at any block size (NEW-1).** The vertex digest hashes a parents root and a batch root (CON-18), so equivocation evidence is two signed vertex headers, each at most 101 bytes plus the largest validator signature (4,728 with ML-DSA-87). Before, two full-batch proposals made an 8,415,023-byte report against the 4 MiB transaction cap: the offence could not be filed.
- **Certificates name their format; ids fit any committee (C2, NEW-7).** A certificate record starts with version byte 1; every validator id on the BFT wire is four bytes, and the digest hashes the author as four. This build's index stays 16-bit and refuses a wider id at decode (CON-19). Broadcast and no-sender are `0xFFFFFFFF` on the wire, never an id at any width, so `0x0000FFFF` stays validator 65,535 after the widening (PR #696 review). Gossip frame version 2.
- **Accounts carry an auth kind (P7).** The record is 41 bytes, the last byte 0 (the authorization the address commits to: a single key of any transaction suite, or a v8 multisig policy) and refused otherwise; the byte is in every state leaf (ROOT-1). The stateless leaf value follows (41 bytes).
- **STARK proofs carry a version byte (P3).** Byte 1 before the Plonky3 encoding; another version is refused before decoding.
- **Takes effect at the re-genesis.** Block ids, state roots, the genesis id and certificate bytes change; the testnet re-genesises with the rest of the re-freeze.
- **Not changed here (at first):** the block attestation frame still carried a two-byte validator index (attestation evidence is #680/#686's). Widened 2026-12-01, below.
- **Evidence kind byte and four-byte attestation index (owner decision 2026-11-30 #6, hook X15; ADR-155 item 7, 2026-12-01).** The evidence action is `5 kind body`: kind 0 is today's equivocation report, unchanged after the byte; kinds 1 (invalid state transition) and 2 (account single voice) are reserved and refused at decode, as is any other kind, until a binary defines and activates them. The attestation frame's index is `u32` like the signed bytes (#693, CON-21), so CON-05 attestation evidence is fixed-width too. STF-10 states that applying a transaction is a pure function of its witness, the transaction and the block context. Re-genesis, with the rest of the format room.
## 2026-11-24 — Consensus signatures commit to their slot (audit CT-05, Eric 2026-11-24, option B1)

- **Guarantee:** a validator signature is valid for exactly one `(round, author)` slot. The signed bytes are `domain ‖ round ‖ author ‖ digest` for vertices, votes and block attestations (spec CON-21). A compromised node cannot get a remote-signer validator to equivocate by giving a false slot label: the signature it gets back fills the slot it named and verifies for nothing at the slot it hid.
- **Why B1:** it is the smallest change that removes the whole class. Requests stay a 32-byte digest plus the slot, and the signer never handles batch payloads, which option A would have required. ADR-033 amendment 2026-11-24, ADR-038 attestation bytes. The draft analysis is #685, and this change is stacked on it.
- **Consensus:** every vertex, vote and attestation signature changes bytes, landed with the genesis format. The testnet re-genesises or upgrades all validators and signers together (runbook row).
- **Attestations are protected per height (review of #693):** a committee index changes between epochs and the epoch is only inside the digest, so the signer's attestation record is keyed by height alone; a second attestation digest at a height is refused under any index. Signer-only change, no wire change. Test `an_attestation_at_a_signed_height_is_refused_under_another_committee_index`.
- **Author width (format-room window, 2026-11-30):** the signed author is `u32 LE` (`domain ‖ round ‖ author:u32 ‖ digest`), matching the four-byte validator ids #696 hashes into certificates and digests, so a committee wider than `u16` changes no signed byte. The rule is CON-21 (CON-14 belongs to #506). End-to-end vectors: `the_vote_signed_bytes_vector`, `the_attestation_signed_bytes_vector`.
- **Epochs: decided (a), sign the epoch (Eric, 2026-11-30; review of #693, CRITICAL):** DAG rounds restart at 0 each staking epoch, and the remote signer's records were keyed by `(round, author)` for the validator's life, so a remote-signer validator stopped signing at the first epoch switch. The signed bytes are now `domain ‖ epoch ‖ round ‖ author:u32 ‖ digest` (CON-21) for votes and attestations; `SignContext`, the signer `Request` and `Authenticator::verify` carry the epoch; the signer keys vertex and vote records by `(epoch, round, author)` with a per-epoch floor and watermark, keeps the current and previous epoch, refuses older ones and refuses one more than 2 ahead. Catch-up after a longer absence is the operator's `maya2c-signer open-epoch` (forward only). Attestations keep one slot per height across epochs. Protection files and interchange (`5-maya2c-3`) carry the epoch; old files are refused. ADR-033 amendment 2026-11-30; tests `crates/signer/tests/epoch_tests.rs`, `a_remote_signer_keeps_signing_across_an_epoch_switch`; vectors in `spec/tests/consensus.json`.
- **What:** PR #589 ([ADR-147](docs/adr/ADR-147-node-local-network-bounds.md)): the orphan pool is bounded at 512 blocks and 64 MiB of wire bytes with a per-parent share of 8, and refuses an over-cap block before buffering; the block-sync and RPC rate tables evict their oldest entry at the ceiling; the market HTTP server caps live connections at 256 and the request head at 10 s; a repeat of a counted attestation is ignored before signature checks; the double-sign guard needs `safety.log` itself; the node key file is created owner-only and never overwritten.
- **Why now:** each is a bound on one node's resources or a stricter restart check; none changes a validity rule, a state root or the wire format, so it fits the re-freeze without a re-genesis.
- **Accepted trade-off:** eviction at a full table lets the oldest entry regain its quota after a table's worth of newer ids; the previous behaviour refused newcomers (sync) or grew past the ceiling (RPC).
- **Accepted trade-off (follow-up review):** the market HTTP cap is global with no per-source share, so one client can hold all 256 permits; orphans still never expire, so junk orphans can hold a parent's share until backfill catches the node up. Both are node-local; ADR-147 Consequences records them.
- **Left open:** scoping the safety guard to the current epoch, Windows ACLs for the key file (ADR-049), a per-IP market connection share, the orphan TTL sweep, and the deferred items listed in PR #589.
- **Second review (2026-11-18, Eric 2026-11-17 pre-approval):** an orphan's `tx_root` is now checked before buffering (with the size check, in `insert_block`'s order), so the id-only duplicate skip cannot let a copy with another body displace the genuine block; when the pool is full, a block a buffered orphan waits on displaces the newest orphan nothing waits on (victims are counted first, so a block that cannot be made to fit evicts nothing), so an ancestor walk over a gap larger than the pool lands a run of blocks instead of one; `check_size` returns the wire length so the block is not encoded twice; the RPC table frees `MAX_TRACKED / 16` places per eviction pass instead of one; the node key's directory entry is synced on Unix. Still open: the orphan TTL (a pool held by junk still costs about k^2/2 fetches to catch up k blocks over gossip) and both orphan bounds following a scheduled block byte cap if one lands (#575 does not make `check_size` height-dependent, checked 2026-11-18).
- Review of #589 (2026-11-22): a quarter of the global block-sync serving budget (256 requests, 64 MiB per 10 s) is kept for peers this node dialed, so fresh inbound identities cannot starve its bootnodes and chosen peers. Recorded in ADR-147.
## 2026-11-22 — Node-local P2P and RPC bounds from the AI audit (Claude, under Eric's 2026-11-17 pre-approval)

- Recorded in [ADR-151](docs/adr/ADR-151-node-local-p2p-rpc-bounds.md). Each item was checked against the code first; the source is an AI review (2026-11-19), not an external audit.
- No validity rule, state root, gas figure or consensus message changes; no conformance vector changes.
- Bootnodes at public or DNS addresses must pin a peer id, or the node is started with `--allow-unpinned-bootnodes`. The k8s manifest and the operator pass the flag (their pod keys are generated at first start). The public join script already pins.
- Explicit gossipsub peers on every transport (audit P2P-01) are left as they are; changing them changes how validators reach each other, so that is a separate draft for Eric.
- The block-sync byte budgets, the RPC refund keying fix and the market server's remaining limits go on #589's branch (ADR-147), because they sit on the lines #589 changes.
- Review of #655 (2026-11-22), each point checked against the code: a `--catch-up-from` source whose tip is below this node's now abstains instead of vetoing a resume (a lagging restarted peer had sent every node listing it into follower mode); gossip block de-duplication is keyed on the message bytes, not the block id, which does not commit to multisig approvals; attested catch-up crosses a gap over its 1 GiB budget in steps tied to the checkpoint by headers instead of refusing it; the supply walk reads a snapshot taken with the tip and never falls back to walking under the chain lock; `threat_indicators` seeks to its page instead of decoding every indicator per page. ADR-151 items 1, 8, 9, 10 and 15 amended.
- Second review of #655 (2026-11-22), each point confirmed against the code: under `--trusted-block`, ordinary catch-up now compares the trusted id with the linked header at that height before returning any prefix (a stepped round could otherwise import blocks below the trusted height from a chain that contradicts it); the docker compose peers pass `--allow-unpinned-bootnodes` and the VM and Windows join installers require `/p2p/<id>`, with a test over every shipped deploy path; the supply cache is served only on an exact (height, tip) match, since a heaviest-work reorg can lower the height. ADR-151 items 4, 8 and 10 amended.

## 2026-11-24 — BFT frames are relayed only once verified; quarantine reaches the source IP; dials are filtered in the transport (Claude, under Eric's 2026-11-17 pre-approval and his 2026-11-24 security directive)

- Recorded as ADR-151 items 16-20. Node-local: no wire, validity, state or consensus-message change, no conformance vectors.
- Gossip holds a DAG-BFT frame's verdict until the BFT loop has verified its signatures, and relays only an authentic frame. A forgery is scored only against a relay that signed the gossip message itself. The first version of this PR blamed the gossip author, and review showed that both throwaway keys and replays of an honest validator's frames defeated it. The frame window is split by author (an eighth) and by relay (a half). A quarantined peer's IPv4 address or IPv6 /48 refuses new handshakes until the quarantine ends. The transport refuses to dial private addresses (without `--allow-private-peers`) and DNS names the operator did not configure.
- Topics are not namespaced by chain: the Noise prologue already binds every connection to one chain, and the check refuses another chain's tag.
- Trade-offs accepted: a NAT shared with an offender waits out its quarantine with it; relaying now waits for the BFT loop, and multi-machine latency is not measured. Left open, with reasons in the ADR: fetch replies against the author share (unmeasured), per-source caps behind a tunnel, block-sync reads off the swarm task.
## 2026-11-15 — Block-validity parameters wait a full upgrade lead; 15 s-era constants rescaled to 1 block/s (Eric 2026-11-14 MCQ)

## 2026-11-24 — Peers authenticate with static ML-KEM keys, not signatures (ADR-152, Eric 2026-11-24)

- **Guarantee (once wired):** a pinned peer cannot be impersonated even by an attacker who breaks X25519 and ed25519 while the connection is being made. The pinned peers are bootnodes, validator private links and sentries. Only the holder of the pinned static ML-KEM-1024 key can decapsulate the handshake secret and produce its confirmation tag.
- **Why KEM authentication:** it needs no signature, so a transcript is no transferable proof of who talked to whom, which serves user anonymity. It is smaller than ML-DSA-87, and it reuses the FIPS 203 code the transport already runs. The catalog row proposed signing the transcript with the validator key; ADR-152 records why that was rejected.
- **State:** a sans-IO core in `maya-crypto-pq` with tests. Wiring it into the libp2p stack, the pin syntax and the TOFU store come next. This is not consensus: the protocol is negotiated per connection, so it ships in any release.
## 2026-11-24 — A mainnet node starts only from a checkpoint it trusts (audit CON-08, Eric 2026-11-24, option A)

- **Guarantee:** the production binary has no `--allow-unconfirmed-start`. A fresh mainnet node that a source tells is behind a running chain joins only through `--trusted-block`, at start-up and in every follow round. No source decides which chain a new node follows. ADR-043 amendment 2026-11-24.
- **Launch is unaffected:** while every source reports genesis, or none answers, there is no block to trust and none is required. Inside the first unbonding window no validator has unbonded, so no long-range forgery exists.
- **Scope:** node policy in `bins/maya2c-node`, not a consensus rule. Test builds keep the flag for lab networks.
- **A halted or late-launched mainnet restarts from the production binary (review of #694):** without the flag, a mainnet halted past the window, or launched more than the window after its genesis timestamp, could not start at all. A `--trusted-block` naming the node's own tip (id checked) now lifts the unconfirmed refusal; a block below the tip still does not, and a head reported beyond the window still needs a recent block above the tip. Genesis no longer counts as a trusted block for a fresh join once a source reports height above 0. `cargo xtask genesis-check --launch` refuses a genesis timestamp more than the window before launch. Read as within "a fresh mainnet node needs --trusted-block" (Eric 2026-11-24): the flag stays gone and every start names a block; **for Eric to confirm** that the own-tip form is acceptable.
Eric chose "all format fixes" in the 2026-11-14 re-freeze MCQ. Two of them land together (ADR-082 amendment 2026-11-15):

- **Validity parameters through the schedule.** A passed change to a `ParameterKey` that decides block validity (tags 2-8: DEX fill and order ceilings, oracle and shielded per-block caps, VM memory/module/default-gas bounds) no longer lands at execution. It waits in `g:pending:<tag>` and is in force from execution + `MIN_UPGRADE_LEAD_BLOCKS` (30 days), the lead a protocol upgrade carries, which is what the 2026-10-28 entry's "parameters change by protocol upgrade at an activation height, not by a live governance knob" asked for. The protocol fee, proposal deposit and default suite still apply at execution. One change waits per key; a later passed change to the same key replaces it. The lead is compiled, not chosen by the proposal, so the transaction format does not change.
- **Rescale:** `WORK_HALF_LIFE_BLOCKS` 5,760 -> 86,400 (one day), DAG `EPOCH_LENGTH` 30,000 -> 450,000 (5.2 days; `DAG_ACTIVATION_HEIGHT` follows it), smart-account `BLOCKS_PER_DAY` 43,200 -> 86,400 (ADR-086 F7 closed), PQ transport `ROTATION_INTERVAL_BLOCKS` 1,000 -> 15,000 with the 15,000 s fallback unchanged. `TARGET_BLOCK_TIME` stays 15 and is documented as PoW-only. The governance windows, migration windows and the round-interval pin are in PR #500 (open).
- **Not rescaled:** `PRUNE_DEPTH` (node-local policy, was defined as `EPOCH_LENGTH`) is now its own constant and stays 30,000 (8.3 h at 1 block/s). Following the epoch would have raised a default pruned node's worst case to ~2.1 TiB at the 5 MiB block cap, and the default `--bootstrap-from` and snapshot-serve depths, which are `PRUNE_DEPTH`, would have served no snapshot for the first 5.2 days. The `get_balance_at_height` bound `MAX_BALANCE_REWIND` (was `PRUNE_DEPTH`) is its own 30,000, so one public call never walks 450,000 heights. Both pinned by unit tests.
- **Settle-time range check:** a passed proposal whose value fails `ParameterChange::validate` at execution (a release tightened the bound mid-vote) now expires instead of failing every candidate block, matching the promotion pass.
- **Review fixes (2026-11-16):** the spec rule is CON-17, not CON-16 (#573 holds CON-16 for the header hash id; claimed in adr-claims.txt). Execution writes `g:params` only when a key that applies at once changed, the rule promotion already follows, so a validity-only or upgrade-only proposal no longer materialises an unchanged table. Kept as they are, with the reason in ADR-082: `MAX_LINKED_GAP` stays 50,000 (13.9 h at 1 block/s, node-local, the byte cap binds), and the vote lock stays at execution for validity changes, as for upgrades. #549's `VmMaxTxGas`/`VmMaxBlockGas` must be classified as validity rules when the two PRs meet.
- Consequence for operators: default pruning, bootstrap and snapshot depths are unchanged. **This binary is not a rolling upgrade:** `dag_epoch()` divides by `EPOCH_LENGTH`, so old and new binaries hash mining shares against different DAG caches from height 30,000. It needs the planned re-genesis. Activating work claims later must re-check the work-to-stake weight ratio, since steady-state work credit grows with the 15x longer half-life.

## 2026-11-24 — Every consensus key names its suite (gap NEW-2, Eric 2026-11-24)

- **Guarantee:** validator keys (registration payload, key record), council keys (record v2) and council approvals carry a suite byte. A new signature family reaches validators and the council through an upgrade to a compiled list at an activation height, with no new payload, record or frame format. The BFT signature bound is derived from that list. ADR-153, spec CRY-7.
- **Departure from the gap note:** certificate entries get no suite byte. The voter's suite is stated by its key record, and a second copy could only disagree with it. Signatures on the BFT wire are already length-prefixed.
- **Consensus:** wire and state format, landed before genesis. Genesis ids of chains with validators or a council change. The testnet re-genesises (runbook row).

## 2026-11-24 — Dual quorum in DAG-BFT: two thirds of the stake and two thirds of the seats (Eric 2026-11-24 (third round), decision 3)

- **Decision (Eric 2026-11-24 (third round)):** consensus needs both two thirds of stake weight and two thirds of validator count; the 20% operator cap (CON-06) stays.
- **Built:** `maya_dag_bft::Committee::is_quorum` needs `W − f_W` of the weight and `n − f_n` of the members; `is_validity` (the commit rule) `f_W + 1` and `f_n + 1`; the head-count floor is at least `n − f_n`. Every quorum in the engine, the node's certificates, certificate replay, finality checkpoints and the light client counts through `Committee`, so they agree by construction. Spec rule CON-20 with 18 vectors, recomputed by `maya-spec-ref` and the TypeScript verifier and replayed against the engine. ADR-040 and ADR-027 amendments 2026-11-24 carry the two-measure intersection argument.
- **Guarantee:** finality is safe while the faulty side holds at most a third of the weight *or* at most a third of the seats; stake concentrated on a few addresses finalizes nothing without two thirds of the seats.
- **Finding, reported (Standing Order 9), for Eric to confirm before genesis:** the seat threshold reverses ADR-040 part 1's halt resistance. Absent registrations holding more than a third of the seats halt a stake-weighted chain again (never fork it): 4 online validators at 10,000 and 3 absent at 1,000 kept producing before and now halt (that test was retired with the halt it asserted; the pinned behaviour is now `absent_cheap_seats_join_one_per_epoch_so_a_weighted_chain_goes_on`). Also, the many-minimum-bond-address attack in ADR-040's CON-06 table is not stopped by a seat threshold (that attacker holds a larger share of the seats than of the weight). Neither is worked around here.
- **Takes effect at mainnet genesis** (re-freeze; testnet re-genesis).

## 2026-11-25 — Dual quorum, review fixes: seats join at a bounded rate, a held tombstone has no say (Eric 2026-11-24 (third round), decisions 3 and 5)

- **Basis:** Eric 2026-11-24 (third round), decision 3 (dual quorum) and decision 5 (a held tombstone has zero consensus weight); the attack review of #706 (2026-11-25).
- **Issue 1 (deliberate permanent halt), built — STK-23.** At most `entry_limit(seated) = max(MIN_COMMITTEE − seated, max(1, ⌊⌊(seated − 1) ÷ 3⌋ ÷ 2⌋))` newcomers join per epoch (`maya_staking::entry_limit`; `seated` counts seats per operator since 2026-11-28). **Guarantee:** from seven seats up, seats that joined in one epoch hold at most half of `f_n`, so seats that never come online cannot stop finality and are jailed and slashed at the next boundary. Red first: `committee_entry.rs` and the two node tests `absent_cheap_seats_join_one_per_epoch_so_*` (formerly asserting the halt).
- **Issue 2 (cheap seats added to capped stake), reported, partly closed.** STK-23 delays it: an attacker-only quorum after 6 epochs (19 seats, every attacker seat online) instead of one boundary (`cheap_seats_added_to_capped_stake_reach_no_quorum_in_one_epoch`, measured 2026-11-25); it does not price it. The guarantee text in CON-20, ADR-040, the site and features.toml now states the real cost (two thirds of the weight and of the voters, each seat at least `min_self_bond` or the smallest seated stake, at the STK-23 rate). Grouping seats by operator (review option c) does not close it: the operator is a payout address the registrant names, and the tests use a fresh one per seat. A weight floor (option b) moves with `W` and lets a heavy party push small honest seats out of the count. **For Eric before genesis:** a patient attacker that keeps its seats online can still hold a third of the seats after a few epochs (four from a seven-seat genesis) and halt, never fork, the chain; options in the ADR-040 amendment's table.
- **Issue 3 (CON-20 contradicted decision 5), fixed.** A member of weight 0 keeps its index and leader slot and counts for neither weight nor seats; `n` is the number of voters; a committee of zero weights is refused. Same names as the decision-5 lane (#707: `voters`, `voters_in`), so the two merge as one rule. CON-20 text, `maya-spec-ref`, `verify.ts` and five new vectors changed together; `quorum-zero-weight-counts-as-one` removed.
- **Takes effect at mainnet genesis** (re-freeze; testnet re-genesis).

## 2026-11-25 — Decisions 3 and 5 together: every quorum beside a held seat is all three voters (Eric 2026-11-24 (third round), review of #707)

- **Basis:** Eric 2026-11-24 (third round), decisions 3 and 5; the attack review of #707 (2026-11-25).
- **Issue 1 (safety with unequal stakes), fixed by stacking.** Weight alone does not give the floor the safety of three: on `[9000, 5000, 3000, 0]`, `W − f` = 11,334, so `{0, 1}` and `{0, 2}` are weight quorums sharing only validator 0, which could sign two certificates for one round or finalize two blocks at one height. #707 now stacks on #706 and is not merged ahead of it; CON-20's seat threshold, counted over voters, needs all three. **Guarantee:** *a held tombstone never completes a quorum by weight or by count, and four seats with one held keep the safety of three voters whatever their stakes.* Tests `unequal_stakes_beside_a_held_seat_need_every_voter` (dag-bft), `two_voters_beside_a_held_seat_never_make_conflicting_checkpoints` (node attest). ADR-070 and STK-14/STK-22 no longer say the weight rule alone requires three voters.
- **Issue 2 (merge order), resolved.** The merge keeps `weighted()` without `max(1)` and with the all-zero refusal, and `tally`, `count_faults`, `count_quorum`, `count_validity` and `min_quorum_size` count voters (the code #706 carries since its own review; identical names).
- **Issue 3 (liveness cost), stated.** With a held seat, liveness is that of three voters (`f = 0`): any one voter offline halts the chain until it returns. The held seat keeps its round-robin leader slot, so withheld anchors cost one timeout on every fourth anchor. **Open for Eric:** should the leader schedule skip zero-weight seats? That is a consensus change of its own and is not made here.

## 2026-11-28 — One seat per operator in the dual quorum's seat measure (Eric 2026-11-28, seat rule (c))

- **Decision (Eric 2026-11-28):** seat rule (c) of the ADR-040 options table. In the seats leg an operator counts as at most `N` seats however many validators it registers, with the operator identity the 20% cap and `genesis-check` use; a held tombstone votes with weight 0 and counts as 0 seats (Eric 2026-11-24).
- **N = 1** (`maya_staking::MAX_SEATS_PER_OPERATOR`, compiled; no governed-parameter machinery covers it, so a change is a re-freeze). Chosen because it is the only value under which one operator never holds more than the one seat fault of a five-seat committee, and because the seat measure then counts operators, the identity the weight measure caps.
- **Built (STK-24, CON-20, ADR-040 amendment 2026-11-28):** each epoch's seats are assigned at its boundary (and at genesis), the first voter of each operator in committee order, and frozen with the weights in `k:cmw:<epoch>` (`CommitteeVotes`: weight and seat per member). `Committee::seated` counts `n` over them; the driver, certificate replay, checkpoints, catch-up and the light client all read the one record. A seat is a fixed member: counting "any of an operator's validators" would let two quorums use two validators of one honest operator and share only faulty members (the ADR gives the five-validator case). STK-23 counts its `seated` argument in the same seats. STK-17 and `genesis-check` require seven seats on a stake-weighted mainnet genesis and compare operators as decoded addresses (`genesis-check` grouped the 20% cap by raw string, so one address in three spellings was three operators).
- **Guarantee, exactly:** a party that registers its validators under one operator address is one seat: absent, they are one seat fault; added to stake on capped addresses, they add no seat. **Not closed (Standing Order 9, for Eric):** a party that names a fresh address per validator is as many operators here as for the weight cap (the ADR-040 table said this of option (c)); its seats cost `min_self_bond` each and join at the STK-23 rate, and the patient halt (a third of the seats after four epochs from a seven-seat genesis) is unchanged. *(Corrected 2026-11-29: unchanged only where every honest operator runs one validator; see the next entry.)*
- **Price, for Eric:** a committee whose validators share an operator has one seat, which every quorum needs; with that validator offline nothing finalizes. *(Superseded 2026-11-29 by the seat floor.)* The stagenet generator (`infra/stagenet/gen.sh`) and the attacknet controller's lab genesis (`bins/attacknet-controller/src/lab.rs`) bond every validator from one address and are stake-weighted, and `xtask attacknet` does the same when run weighted, so each is a one-seat network. Not changed here.
- **Review of `2b2496f2` (the held Haiku-model commit):** kept the zero weight of a held tombstone on the chain and the weight cap's zero-member filter (both checked against the code; the filter fixed a real flattening of every voter to weight 1). Reverted the removal of `entry_limit`'s `max(1, …)` term: it froze every committee of four to six seats for good (no newcomer, no returning jailed validator; with seats per operator, no new operator below seven operators), which nobody decided. The two-boundary patient path it closed is disclosed in STK-23 and measured (`two_seats_that_serve_one_boundary_each_can_reach_past_a_third_of_six`). **For Eric:** keep the growth term, or accept the freeze.
- **Takes effect at mainnet genesis** (re-freeze; the `k:cmw` record changes shape, testnet re-genesis).

## 2026-11-29 — The seat floor: four eligible validators are four seats (dual-quorum review of `1cc9e157`; awaiting Eric's confirmation)

- **Basis:** the adversarial review of #706 at `1cc9e157` (three findings), each reproduced as a test that failed on `1cc9e157` before the fix. Not an owner decision: a review fix that keeps Eric's rule (c) wherever it can hold, made in the held draft for him to confirm or replace.
- **Finding 1 (high), fixed.** STK-23's refill term counted operators, so four validators of one operator (the shape of `xtask localnet`, `bft-devnet` and the stagenet) admitted three newcomers at one boundary. Three fresh-address registrations that never came online then held three of four seats, and the chain halted for good. Red: `7 members, 4 seats, 1 honest, seat quorum 3`.
- **Finding 2 (high), fixed.** The floors (S-033, CON-07) count eligible validators, so exits and jailing could leave four or more validators on one to three seats (`f_n` = 0). Red: one seat after six exits; jailing trace `(7, 5, 8), (5, 4, 7), (4, 3, 6)` at mainnet bonds.
- **Built (STK-24 seat floor, ADR-040 amendment 2026-11-29):** while fewer than four voters hold seats, further voters do, round by round (each operator's next voter in committee order), until four do or every voter does. A committee holds `max(operators, min(4, voters))` seats. So every validator-counted floor keeps one seat fault, and STK-23's `entry_limit` refills by members and grows by operators, the units the review asked for. From four operators up nothing changes. Spec STK-24, STK-23, STK-11, STK-14 and CON-20; 15 STK-24 vectors (seven new), replayed by the node's conformance test and `verify.ts`.
- **Finding 3 (medium), documented.** Rule (c) makes the fresh-address patient attack cheaper wherever honest operators run several validators. Seven honest operators with three validators each: four minimum bonds pass `f_n` after four boundaries, where counted per validator it took fifteen, and no fewer than eleven could (`honest_operators_running_several_validators_make_the_patient_attack_cheaper`). The 2026-11-28 entry's "unchanged" is corrected. Rule (c) is not described as closing the fresh-address attack anywhere.
- **For Eric (Standing Order 9):** (1) confirm or replace the seat floor. Its price below four operators: two validators of one address can hold two of four seats, and of two operators where one has a single voter and the other three or more, the other holds a seat quorum. Dropping it brings findings 1 and 2 back. (2) The fresh-address attack: a per-operator cap `N` > 1, a seat price, or newcomer probation. (3) Whether S-033's floor should count operators too, which would stop downtime jailing from taking a committee below four operators. Options with costs: ADR-040 amendment 2026-11-29.
- **Takes effect at mainnet genesis** (same re-freeze).

## 2026-11-24 — An unnamed shielded pool is off; the fee spec states the node's burn-all split (Eric 2026-11-24, P4 and FEE-1)

- **P4 (guarantee: the pool runs only where a genesis turns it on by name).** `GenesisConfig::shielded_activation()` reads an absent `shielded_activation_height` as `SHIELDED_NEVER`, not block zero. The genesis id rule is unchanged (absent folds nothing). The ceremony now always names the field (`u64::MAX` for an unaudited value-bearing chain, `0` otherwise). Red first: `genesis_tests::a_genesis_that_names_no_shielded_activation_keeps_the_pool_off` failed on master with `left: 0, right: 18446744073709551615`. ADR-037 amendment 2026-11-24. A testnet genesis without the field now runs the pool off; the testnet re-genesis (CT-05) uses a ceremony file that names `0`.
- **FEE-1 (guarantee: every base fee burns, and no vote can redirect fees).** Spec and code disagreed; the **spec was wrong**. `spec/04-fees.md` v0.1.0 said the fee market was "inactive on every network", that tips go "whole to the producer" and that a `max_fee` field is checked (FEE-5). The node (`state/fee_exec.rs`: `charge_fee` books `base_fee × size`, `settle_fees` moves exactly that from `FEE_COLLECTOR` to `FEE_SINK`; `take_fee_pool` hands the rest, the tips, to the epoch's staking reward pool) has run ADR-029's rule since it landed: FEE-1 with `bps = 0`, wherever genesis sets `bft.fees`, pinned by `fee_market_live_tests::an_unpaid_transfer_is_refused_and_a_paid_one_burns_its_base_fee`. The code is kept; v0.2.0 of the spec states it (FEE-1 note, FEE-5 rewritten, new FEE-7). ADR-029's "governance can add one" was also false (no parameter names a treasury share) and is corrected. No behaviour change, so no red test.

## 2026-11-29 — Heavy runs move to GitHub-hosted runners; the bench gate runs there report-only

- **Why:** the goal for this change is to take the heavy computing off the development PC (pending Eric's review of the PR). The repository is public, so standard GitHub-hosted runners cost nothing per minute.
- **What moved:** the tracked benchmarks and bench gate (`nightly.yml`), every other bench, `bench-tps`/`bench-finality`, state-root scaling and dudect (`benchmarks.yml`), long fuzz campaigns (`fuzz-campaign.yml`), attacknet in five variants (`attacknet.yml`), the verification sweep (`sweep.yml`). Kani heavy harnesses and the reproducible build were already there. List: docs/build.md.
- **What did not:** the 24 h proving run. A hosted job stops at 6 h and `cargo xtask proving` has no resume, so four short jobs would be four fresh chains, not one day-long chain. The day-long run needs a machine that stays up, which costs money and is Eric's call.
- **No mining on hosted runners (amended 2026-12-06):** a `proving-segment.yml` that ran 1-5 h of `cargo xtask proving` was dropped from this change before merge. `proving` starts `maya2c-gpu-miner --mine`, and GitHub's Acceptable Use Policies forbid cryptomining on GitHub-hosted runners. No workflow on master or in this change starts a miner; `proving`, `mining-localnet` and `ceremony-rehearsal` run on project-owned hardware only. Rule and check: docs/build.md "CI never mines".
- **Bench gate:** `--report-only` added. On a hosted runner the gate prints the table and any regression but never fails, and refuses `--record`, so a shared runner's figures never enter `benchmarks/history.csv`. With `BENCH_RUNNER` set it enforces as before. The features.toml entry stays `planned`.
- **Every figure carries its machine:** `scripts/bench_run.sh` writes commit, CPU model, nproc, RAM, disk, OS, kernel, toolchain and exact command above the raw output, and marks a hosted run as a shared runner, not a dedicated bench machine.
- **Nothing commits from CI:** all results are artifacts; a figure enters `reports/` by a person's commit.
## 2026-11-29 — Rust is the dated nightly everywhere; nothing downloads stable (Eric, 2026-11-29)

Eric: "we use only nightly of rust, don't ever download rust stable." `rust-toolchain.toml` already pinned `nightly-2026-07-15` (it needs `-Z build-std` for the eBPF program and the sanitizer flags for `fuzz/`), but other places still fetched stable: seven `toolchain: stable` CI jobs (ebpf-net ×3, offsec-sandbox harness, security-audit kani, geiger, consensus vectors), the wheel build's `"1.88"` (action input and manylinux rustup), the Ansible role's `maya_rust_version: "1.88"`, both production Dockerfiles (`FROM rust:1-alpine`), and all three cargo-deny jobs (the action's image is `FROM rust:1.85.0-alpine3.20`). In every case the download built nothing, because cargo runs inside the checkout and `rust-toolchain.toml` overrides the default; the CI logs say so ("nightly-2026-07-15 ... is currently in use (overridden by rust-toolchain.toml)"). `Dockerfile.pool` never copied the toolchain file, but it built nothing either: its stub stage copied 11 of the workspace's members (not `crates/node`, a path dependency of the pool) and a root `src/` that the move into `crates/` and `bins/` (8d0ff94e) removed on 2026-09-20, three hours after the toolchain file landed. *Corrected 2026-11-29: the first version of this entry said the pool binary was the one artefact a floating stable compiler built; no pool image could be built at all after that move.* `Dockerfile` cannot have built since `econ` became a member (9cdbd681, 2026-09-26) either, because it never copied `econ`. Both conclusions are read from the COPY lists against the member list; neither image was built to confirm them. Now: every job pins the nightly, the Dockerfiles start from a digest-pinned Alpine plus a SHA-256-checked `rustup-init --default-toolchain none` and install what the file names, cargo-deny is a SHA-256-checked release binary run on the pinned nightly, and `cargo xtask toolchain-check` (in the always-run `reality ledger` job) fails on any other selection. The `"1.88"` in the wheel build was not an MSRV check, because it never compiled; `rust-version = "1.88"` stays a declaration, checked for std APIs by clippy's `incompatible_msrv` and not for language syntax or dependency MSRVs. Not covered: the stable toolchain a GitHub-hosted runner image preinstalls (part of the image, not downloaded by any job). Details: docs/build.md, "Toolchain".

Amendment, same day, after an adversarial review of the first version (PR #715). The gate read physical lines, took any `$`-value on trust and matched case-sensitively, so `curl https://sh.rustup.rs | sh -s -- -y`, `rustup update stable`, `toolchain: ${{ matrix.rust }}` over `rust: [stable]`, `from rust:1.85` and `Dtolnay/rust-toolchain@stable` all passed it. It now joins continuation lines and folded YAML scalars before matching; resolves every `$NAME` and `${{ env.NAME }}` against the file's own assignments and fails when there is none; refuses any other `${{ }}` expression; fails on rustup-init without `--default-toolchain`, on every rustup alias that installs, on `rust` images in `docker run` and `docker://`, on distribution Rust packages, on the devcontainer Rust feature, and on any GitHub action outside a reviewed list; and reads scripts, `build.rs`, Makefiles, `package.json` and `.cargo/config.toml` anywhere in the tree, plus the site's install data. It still reads no Markdown: a guide's fenced block is checked by review. The review also found both production Dockerfiles unbuildable (above): they now copy the whole workspace, `docker-toolchain.yml` builds both files up to a new `sources` stage, which runs `cargo metadata --locked` over the copied workspace, whenever a Dockerfile, the root manifest or the lock changes, both runtime stages use the digest-pinned Alpine, and every `cargo build` there is `--locked`. The images build the default (devnet) features, not `--features production`, as before. CONTRIBUTING.md and the site's Windows and GPU-miner steps installed stable through rustup's default; they now pass `--default-toolchain none`. Nothing bumps a cargo-deny pinned in a shell script, so `scripts/check_cargo_deny_pin.sh` (security-audit, scheduled) fails once a newer release is 30 days old.
## 2026-11-24 — Call depth is bounded by the wasm, not the native stack (re-freeze R-6, G4 option b)

Recursion used to stop where wasmtime's native stack check fired, and that
point belongs to each validator's binary (10,915 levels on Windows release,
10,919 on Linux release, same CPU, ADR-142 amendment 6): one fee-paying call
recursing between the two split the state root. Eric's brief of 2026-11-24
puts security first, and the area brief lists R-6 as a fix, so G4's option
(b) is taken rather than (a), operating one binary, which nothing could
enforce. Every module is rewritten before it compiles (`maya_vm::depth`,
hand-written beside the shape scan, no new dependency): a counter of frame
slots, each frame `8 + params + locals + max operand height`, trapping above
16,384. Measured, the deepest admitted chain uses at most 26% of the 512 KiB
native stack on x86-64 Windows for every shape tested, and a CI test fails
if any shape passes a third on the platforms CI builds. The cost: 12 units of
fuel per function call (every gas vector moved by exactly that) and a
recursion depth of 1,487 for the smallest frame. Spec GAS-10 (10-vm-gas
v0.4.0), ADR-142 amendment 8, vectors at 1,486, 1,487 and 1,488 levels.

## 2026-11-24 — The call-depth bound counts what the compiler holds, and validates first (R-6 review)

Two review findings on the bound above, both reproduced before the fix. One:
the deployed bytes were rewritten before anything validated them, so a
`global.set` one past the module's own globals became valid and wrote the
counter, and an endless recursion ran into the native stack check again.
The deployed bytes are now validated first (`maya_vm::depth::compile`, the
one path deploy and execution share). Two: the frame weight counted what the
wasm holds, not what Cranelift holds. Equal pure computations before and
after a call are merged into one value kept live across it, which the wasm
names nowhere; 64 such terms overflowed the native stack inside the bound.
The weight now also counts every value an operator produces, 3 more for
operators lowered to several values, one block parameter per open block for
each `local.set`/`local.tee`, and 9 for the bound's own operators: an upper
bound on the values a frame can hold, whatever is merged or spilled. With
that, the budget doubled to 32,768 slots (worst case 8 bytes a slot, 256 KiB,
half the native stack); measured, the deepest admitted chain held at most
56,160 bytes (11%) over twelve shapes, four of them merged terms. The cost:
heavier frames, so the vectors' frame recurses 1,090 deep (was 1,487) and a
1,000-local frame 2 (was 15); a function weighing more than 32,768 slots traps
on every call. Spec GAS-10, ADR-142 amendment 8 (revised), vectors at 1,089,
1,090 and 1,091 levels.

## 2026-11-30 — curve25519-dalek is built with its serial backend, everywhere (RUSTSEC-2026-0620)

curve25519-dalek's AVX-512 IFMA backend returns wrong scalar multiplications for some points (upstream #934, fixed in 5.1.0 only). 4.1.3, which maya-vrf, maya-mev, maya-custody-mpc, the node, snow 0.10 and ed25519-dalek 2 require and which has no fixed release, picks that backend *at run time* when compiled on nightly, which this tree always is, on any CPU with avx512ifma + avx512vl. For maya-vrf that is a consensus divergence between validators on different hardware, not a red check. Decision: `.cargo/config.toml` passes `--cfg curve25519_dalek_backend="serial"` in a `[target.'cfg(all())']` table (joined with the per-target mold and getrandom flags instead of replaced by them, which a `[build] rustflags` would have been); 5.0.0 → 5.1.0 in every lockfile that had it; `RUSTSEC-2026-0620` ignored in `deny.toml` and `deny.tauri.toml` because 4.1.3 stays. Serial rather than AVX2 because the AVX2 path still lives inside the same `simd` backend that does the runtime AVX-512 selection, and serial is the one value both 4.x and 5.x build scripts accept unconditionally. It fails closed: maya-vrf, maya-mev and maya-custody-mpc `compile_error!` without the cfg, and their shared build script (`crates/build-guard/dalek_backend_build.rs`) refuses any `CARGO_CFG_CURVE25519_DALEK_BACKEND` but exactly `serial`, because dalek ignores the override once a second value is present. What anyone overriding flags must know: an environment `RUSTFLAGS` or `CARGO_ENCODED_RUSTFLAGS` replaces every config rustflag, so it must carry the cfg itself; cargo-fuzz, OSS-Fuzz, the Dockerfiles and `cargo xtask pgo` now do (docs/build.md). The cost of serial against AVX2 for VRF and ed25519 is not measured.

## 2026-12-01 — the launch phase ends at a genesis format-freeze height, and the operator floor binds there (CON-22, STK-25)

Owner decisions 2026-11-30 #1 and #3. `GenesisConfig.format_freeze_height` is a genesis value. It is folded into the id when non-zero, required on a value-bearing chain, and read through `ChainConfig::format_freeze_height`. Zero means no launch phase, so no existing genesis or id changes. The five-operator floor (STK-17) now binds from that height. Before it, a value-bearing genesis may bond exactly one operator, provided `bft.staking.single_operator` names it. The disclosure is part of the id and the commitment sheet, and it must match every bond. Inventing four operator addresses to pass the floor would have made the genesis misstate who runs the chain. Two to four operators stay refused, and the seven-seat floor is unchanged. The node, `genesis-ceremony` (`--format-freeze-height`, `--single-operator`) and `xtask genesis-check` apply the same rule. Built: the genesis-time check, judged at height 0, plus a height-parameterised `launch_phase::check_operator_floor`. Not built, and left for a decision: what a running node does at the freeze height if fewer than five operators are bonded, and whether the freeze height has an upper bound. ADR-082 and ADR-070 amendments 2026-12-01.
## 2026-12-05 — Governance and migration windows are sized for one-second blocks before genesis (Eric)

Eric decided on 2026-12-05 that the block-counted windows are fixed before genesis, not after it. The chain makes about one block a second (`docs/block-time.md`), and these compiled windows were sized at the 15 s proof-of-work spacing, so each lasted a fifteenth of what its comment promised: an 8-minute vote, a 16-minute exit window, a 4.8-hour emergency migration. A short window gives a captured majority less time to be noticed and dissenters less time to leave, which is the risk this closes. The values (consensus constants, a re-freeze change):

- **`MIN_VOTING_BLOCKS`** 480 -> 7,200 (2 h) and **`MIN_TIMELOCK_BLOCKS`** 960 -> 14,400 (4 h), `crates/governance/src/limits.rs` (invariant 12).
- **`MAX_VOTING_BLOCKS`** 100,000 -> 1,500,000 (about 17.4 d) and **`MAX_TIMELOCK_BLOCKS`** 200,000 -> 3,000,000 (about 34.7 d): the two ceilings keep the wall-clock time their 15 s sizes meant, so the x15 floors do not squeeze the legal range. Ceilings only; no minimum lead moves with them.
- **`EXECUTION_GRACE_BLOCKS` stays 100,000** (about 27.8 h). It is not in Eric's list, and rescaling it would cost without buying anything: `settle_governance` runs every block and executes a queued proposal, or expires it, at exactly `executable_from`, so no proposal ever waits inside the grace on chain; but `propose` measures a `ScheduleUpgrade` lead from `executable_from + EXECUTION_GRACE_BLOCKS`, so 1,500,000 would have added about 16.2 days to every governance upgrade and governance suite sunset. With it at 100,000 the shortest governance upgrade is 7,200 + 14,400 + 100,000 + 2,592,000 = 2,713,600 blocks from the proposal (about 31.4 d), and an emergency suite sunset through governance at least 2,972,800 (about 34.4 d), pinned by `the_shortest_governance_upgrade_from_proposal_is_pinned`. Eric may still choose 1,500,000; that is an owner question on the PR.
- **`MIN_MIGRATION_WINDOW`** 172,800 -> 2,592,000 (30 d) and **`MIN_EMERGENCY_WINDOW`** 17,280 -> 259,200 (3 d), `crates/crypto-pq/src/agility/mod.rs`. This replaces the 2026-11-08 "2-day migration window stays".
- **Council sunset lead** follows, being derived (`vault::MAX_DELAY_BLOCKS + MIN_MIGRATION_WINDOW`): 1,172,800 -> 3,592,000 blocks (about 41.6 d), replacing the 13.6 d recorded on 2026-11-08 (ADR-082 H3, invariant 34).
- **Unchanged:** `WORK_HALF_LIFE_BLOCKS` is already 86,400 on master. `MIN_UPGRADE_LEAD_BLOCKS` and `MAX_SCHEDULE_HORIZON_BLOCKS` were already sized at 1 block/s.

Why the longer ceilings are safe: the horizon stays one year, and the whole worst-case schedule fits inside it (open + 1,500,000 voting + 3,000,000 timelock + 100,000 grace + 2,592,000 upgrade lead = 7,192,000 blocks, against 31,536,000). All schedule arithmetic is `saturating_add` on `u64`. A stake lock lasts to the proposal's `executable_from`, so a voter's stake can now be held for up to 4,500,000 blocks (about 52 d) by a proposal that uses the longest windows; it was 300,000. The scope is the constants only: the certified-time windows, lead changes, storage fee and pruning (ADR-158, PR #500) are separate and await Eric. Pinned by the value tests in `crates/governance/tests/limits_tests.rs`, `crates/crypto-pq/src/agility/tests.rs`, `the_council_sunset_lead_is_the_vault_delay_plus_the_thirty_day_window` and `the_shortest_governance_upgrade_from_proposal_is_pinned`.

**Existing chains must restart from a new genesis on this binary.** There is no activation height: the constants change for every height, which is right before mainnet genesis and wrong for any chain already running. `effective_schedule_through` and `SuiteSunsets::new` re-validate every stored `up:` sunset on each read through `verification_policy` -> `with_deprecation`, so a testnet, attacknet or proving chain holding a governance or council sunset whose window lies between the old and the new floor (172,800 to 2,592,000 blocks ordinary, 17,280 to 259,200 emergency) would fail every block apply and every proposal after the upgrade, which halts it. Such networks are re-genesised, not upgraded in place.
## 2026-12-05 — Genesis reservation numbers confirmed (ADR-156, spec/11)

The owner confirms the renumbering in spec/11-registry.md: the genesis hooks take payload tags 69-74, state layers 22-26 (prefixes `pw:` and `pb:`), feature bits 47-62 and wire/txid kind 15, the next free values after ADR-086 and ADR-135. A read-only check of origin/master (60f77a14) and a separate design review both found no collision; ADR-135:119 names the same next-free values on its own. Released values (feature bits 11-17, wire and txid 11) stay unused before genesis, and ADR-108's bit 16 follows ADR-135's release. The registry gains R14, the signature-suite and KEM id tables, with `0x31` reserved for the Fortress suite (ML-DSA-87 + SLH-DSA-SHA2-256s), to be built after genesis; KEM `0x31` is a separate namespace. Recorded in the same review: block-time constants written for 15 s blocks get fixed before genesis in their own PR, and the u64 → u128 feature-set widening (#506, then #700) lands only if green by 2026-12-15, otherwise mainnet launches on u64.
## 2026-12-05 — Wasmtime 48.0.11 and snow 0.10.2 ride the mainnet genesis (RUSTSEC-2026-0626; wasmtime 0633..0643 and 0646..0648)

- **Why now:** the required `cargo-deny` check went red on master and on every queued PR. RUSTSEC-2026-0626 (snow 0.10.0, the P2P Noise handshake: crafted input can stall a connection, and a limited disclosure of a sealed public key in the XX pattern) and a yanked pin-project-lite 0.2.17 stopped the merge queue from 2026-12-01; on 2026-12-04, 14 advisories were published against wasmtime 48.0.10, all fixed in 48.0.11.
- **Reachable in the consensus VM:** Cranelift spill-slot and jump-offset overflows (0634, 0637, critical), LICM fuel amplification (0638: execution time superlinear in fuel, a way for a contract to stall validators) and missing Spectre guards on `memory.copy`/`memory.fill` (0639). The component-model and GC advisories sit in features `crates/vm` compiles out.
- **Fork cost:** the wasmtime pin is consensus-critical (a bump is a hard fork). Genesis is a fresh chain, so it costs no extra fork. `WASMTIME_VERSION`/`CRANELIFT_VERSION` move to 48.0.11/0.135.11; `compiler_pin_tests.rs` holds all 25 compiler packages to them; regalloc2 and wasmparser did not move.
- **snow 0.10.2 moves its own crypto a major line** (from 0.10.1): curve25519-dalek 4.1.3 -> 5.1.0 (the fixed release; the serial cfg still applies), chacha20poly1305, sha2, blake2 and aes-gcm 0.10 -> 0.11, and a new crate `cpubits` 0.1.1 (crates.io, used by aes 0.9 / polyval 0.7). All are snow-only reverse dependencies, reached through libp2p-noise 0.47. Wire compatibility with 0.10.0 peers: NOT VERIFIED locally; the P2P tests in CI cover it.
- **Nested lockfiles** (`fuzz`, `offsec-sandbox`, `apps/wallet-gui/src-tauri`, `apps/chat-gui/src-tauri`) move with the root in the same PR, so the shipped wallet and chat installers drop the vulnerable snow too.
- **Gas evidence:** `crates/vm/tests/gas_golden_tests.rs` (recorded on 48.0.8) must pass unchanged in CI's VM job before merge. Local run NOT VERIFIED: the build-slot memory gate held it (commit free 10.9 GB < 12 GB) and heavy tests run on GitHub.
- **snow 0.10.2 moves its own crypto a major line** (from 0.10.0): curve25519-dalek 4.1.3 -> 5.1.0 (the fixed release; the serial cfg still applies), chacha20poly1305, sha2, blake2 and aes-gcm 0.10 -> 0.11, and a new crate `cpubits` 0.1.1 (crates.io, used by aes 0.9 / polyval 0.7). New or moved in the root lock and reached only through snow (libp2p-noise 0.47): aes 0.9.2, aes-gcm 0.11.1, blake2 0.11.0, cpubits 0.1.1, ctr 0.10.1, ghash 0.6.0, polyval 0.7.3. Not snow-only: chacha20poly1305 0.11 is also used by `bins/l1-wallet` and `apps/wallet-gui/core`, and curve25519-dalek 5.1 and sha2 0.11 were already in the tree through libp2p. Wire compatibility with 0.10.0 peers: NOT VERIFIED locally; the P2P tests in CI cover it.
- **Nested lockfiles** (`fuzz`, `offsec-sandbox`, `apps/wallet-gui/src-tauri`, `apps/chat-gui/src-tauri`) move with the root in the same PR, so the shipped wallet and chat installers drop the vulnerable snow too. `apps/dashboard`, `apps/hub/src-tauri` and `apps/wallet-gui/ui` take only pin-project-lite 0.2.19 (none of them resolves snow or wasmtime).
- **Gas evidence:** `crates/vm/tests/gas_golden_tests.rs` (recorded on 48.0.8) passed unchanged on 48.0.11 in CI run 47543636236 at fe748fa7: job `nextest (core)` (ubuntu-26.04; `gas_golden_tests` 2/2 and `compiler_pin_tests` 5/5 PASS) and job `vm gas (aarch64)` (ubuntu-24.04-arm). Local run NOT VERIFIED: the build-slot memory gate held it (commit free 10.9 GB < 12 GB) and heavy tests run on GitHub.
- **Native code changes, fuel does not:** upstream 48.0.11 turns Cranelift LICM off whenever fuel metering is on (`wasmtime-internal-cranelift` `builder.rs` `set_tunables`: hoisted code in an untaken block was unmetered work, advisory 0638). `crates/vm` sets `consume_fuel(true)`, so fuel counts per instruction are unchanged (the golden vectors above), but the machine code Cranelift emits for loops differs from 48.0.10. The ADR-142 ns-per-fuel calibration was measured on the earlier compiler; on 48.0.11 it is MISSING until re-measured.
## 2026-12-06 — the format-freeze height is capped at the schedule horizon, and the spec states that nothing enforces the operator floor in-run (CON-22, STK-25)

Review of #704. A value-bearing genesis could name `format_freeze_height = u64::MAX` and keep the one-operator exception for ever; the node, `genesis-ceremony` and `xtask genesis-check` now refuse `F` above `MAX_FORMAT_FREEZE_HEIGHT` = `MAX_SCHEDULE_HORIZON_BLOCKS` = 31,536,000 on a value-bearing chain (a ceiling, not the launch value; the owner may lower it). The 2026-12-01 heading above says the floor "binds there": only the genesis-time half of decision 3 is built. CON-22 and STK-25 now say the floor is judged at height 0 only and that a client must not refuse a block for crossing `F`, so a second client built from the spec cannot split from this node. The in-run behaviour at `F` is NOT BUILT and goes to the owner, with refusal of blocks at `h ≥ F` (preceded by a public warning a lead ahead) recommended. ADR-070 and ADR-082 amendments 2026-12-06.
## 2026-12-06 — STK-23 refill slots go only to proven-live newcomers, strict from genesis; a disclosed one-operator launch is excused the seven seats (owner decisions 2026-11-30 #22 and #3)

Decision 22 is read as touching STK-23's refill slots (what `MIN_COMMITTEE − seated` adds past the growth term below four seats), not its growth slots, which the fault budget covers from seven seats up and without which a committee could not grow. Only members of the ending committee attest checkpoints or lead anchor slots, and a member is never a newcomer, so no consensus-visible record can show a newcomer is live: the node passes an empty liveness set and the refill slots stay empty, at most `growth_limit(seated)` newcomers per boundary. That is the strict form at genesis; a liveness source loosens it later with its own activation height. The source is an owner question with two candidates (ADR-040 amendment 2026-12-06): a probation seat (first committee epoch at weight 0 and no seat, judged on the anchor participation already counted; recommended, with the sub-question whether a probationer leads anchor slots) or a signed liveness action (needs a registry number, a signing domain and recent block ids in state). Separately, decision 3's disclosed one-operator genesis collided with STK-17's seven-seat rule (one operator is four seats under the seat floor); the seven seats are waived exactly where the operator floor is, the seven validators still bind. STK-23 and STK-17/STK-25 say so, with `committee_entry` vectors in `consensus.json`. #706.

## 2026-12-06 — a launch unbonds over 833 epochs, from one constant; a held tombstone stays at zero weight (owner decisions 2026-11-30 #23 and #21)

Decision 23 sets the launch `unbonding_epochs` to 833, which is also the STK-21 evidence window. The value had three hand-kept copies: the ceremony's `LAUNCH_STAKING_RULES`, the `genesis-check` copy and `xtask/src/proving.rs`. It now lives once, as `maya_staking::LAUNCH_UNBONDING_EPOCHS`. The ceremony reads it through `StakingRules::LAUNCH_UNBONDING_EPOCHS`, genesis-check reads it directly, and the rehearsal serializes genesis-check's rules. The light client gains `TrustPolicy::for_unbonding` and `TrustPolicy::launch`, which trust `unbonding_epochs − 1` epochs, the node's own rejoin window. `Params::DEVNET` keeps 7. The node does not enforce 833: like every launch staking value, it is held by the launch gate. Decision 21 needs no code; a test now names it. ADR-028 and ADR-070 amendments of 2026-12-06. #707.
