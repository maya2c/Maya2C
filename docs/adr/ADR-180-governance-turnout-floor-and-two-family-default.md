# ADR-180: An absolute turnout floor for governance, and a two-family rule for the default suite

- **Status:** accepted, 2026-12-06. Lands before genesis with the re-freeze.
- **Decision owner:** Eric, 2026-12-06 (pre-genesis security fixes).
- **Related:** invariant 12 (governance cannot make governance unsafe), invariant 34 (schedule entries), ADR-082 (upgrade levers), ADR-028 (staking), ADR-068 (emission), spec CON-26 and CON-27. Nearby open work: PR #733 (governance windows at one block a second) and PR #691 (default-suite allow-list, CRY-6).

## Context

**Low-turnout capture.** A proposal passes when turnout reaches `MIN_QUORUM_BPS` (10%) of *eligible* weight and approval reaches a strict majority (`crates/governance/src/limits.rs`, `crates/node/src/state/governance_exec.rs` `settle_governance`). Eligible weight is locked stake plus decayed work credit. Locking is voluntary, and nothing is locked at genesis, so the first address to lock anything is the whole electorate: it meets the 10% quorum alone with 100% turnout and passes any parameter it likes. Voting is 480 blocks and the timelock 960 at about one block a second, so the window from lock to binding change is about 24 minutes. The quorum was relative only; there was no amount below which a result is refused regardless of who else showed up.

The harm is not limited to the parameter table. A passed `ScheduleUpgrade` writes an append-only schedule entry (invariant 34), and the default signature suite is a governed parameter. A captured vote early in the chain's life could therefore write something that outlives the capture.

**Default-suite downgrade.** `DefaultSignatureSuite` (tag 10) is bounded to `0x10..=0x30` (`crates/governance/src/params.rs`), and the node refuses only bytes that name no suite or a suite mainnet does not permit (`crates/node/src/crypto/suites.rs` `suite_for_default`). Any single-family suite in that range was therefore a legal governance outcome. The default is the suite new accounts are created under. A captured majority could move it to one hardness assumption, which is a negotiated downgrade of the kind FREAK and Logjam were.

## Decision

### 1. A compiled absolute turnout floor: 100,000 coins

`maya_governance::limits::MIN_QUORUM_WEIGHT` = 100,000 coins = 10^29 base units. A proposal whose turnout (for + against + abstain) is below it is **Rejected** when its vote closes, whatever its approval and whatever its relative turnout. `Proposal::finalize` takes the floor as an argument, as it already takes the quorum and approval floors. The node passes the compiled constant, and no `ParameterKey` names it. It is invariant 12's kind of rule: a floor governance cannot vote away.

Rejected, not held open. A proposal kept in `Voting` until the floor is met would keep its voters' locks stranded and its deposit held. That would make the end-of-block pass revisit it forever. Rejection settles it, returns the deposit, and leaves the question to be asked again when the stake exists.

**Why 100,000 coins.** The figure comes from the genesis and staking numbers already decided, not from a target:

| Figure | Value | Source |
|---|---|---|
| Validator self-bond floor | 1,000 coins | DECISIONS.md 2026-10-30; `genesis-check` |
| Committee size | 100 seats | `max_validators`, the genesis default (`crates/node/src/genesis.rs`, from `crates/staking/src/params.rs`) |
| Whole committee at its bond floor | **100,000 coins** | 100 × 1,000 |
| Genesis bonds | 7,000 coins (7 × 1,000) | DECISIONS.md 2026-11-08 |
| Halving-phase issuance | 19,687,500 coins | ADR-068; `mining.rs` test pins it |
| Issuance per one-hour epoch, first era | 299.45 coins | `deploy/genesis/mainnet/mining.json` |

- The floor equals the stake that would fill every seat of the committee at its minimum bond. Rewriting the rules then costs as much locked weight as the minimum bonds of the whole validator set.
- It is 14.3 times the genesis bonds, so no genesis allocation reaches it alone.
- It is about 0.51% of the halving-phase issuance. It does not stay a barrier forever: once locked weight passes 1,000,000 coins, the 10% relative quorum is the higher bar and the floor stops binding.
- At 299.45 coins an hour (about 7,187 a day, all recipients together), total issuance reaches 100,000 coins about 13.9 days after genesis. Until then **no proposal can pass**, because the coins do not exist yet. After that, a capture has to lock at least that much until execution. That stake is exposed to the exit window, and while it is locked it cannot be spent, delegated or bonded elsewhere.

**Alternatives considered.**

- *A percentage of circulating supply.* Governance would have to read supply inside `settle_governance`. Supply is an emission figure with its own accounting and burn paths, so a bug there would move the quorum. A fixed figure is deterministic, cheap and easy to check.
- *Governance dark until a written height.* This also closes the window, but somebody has to pick a date. A date set too early reopens the window, and one set too late keeps governance off after the stake exists. The floor switches governance on by itself once enough stake takes part.
- *A denominator floor* (`eligible = max(eligible, 1,000,000 coins)` at 10%). For a single voter this works out the same, but it is harder to state. "Turnout of at least 100,000 coins" is a sentence an operator can check against an explorer.

### 2. Governance may set the default suite only to a two-family suite

`crypto::suites::check_parameter`, which runs when a proposal is made, when it executes, and for no other path, now refuses a `DefaultSignatureSuite` value naming a suite that needs fewer than two independent signature families to forge. `signature_families` is an exhaustive match over `SuiteId`. A suite added later fails to compile until somebody decides how many families it has.

Today one suite qualifies: `0x30`, ML-DSA-65 and SLH-DSA-SHA2-128s, where both must verify. ML-DSA-65, ML-DSA-87, both SLH-DSA sets and Ed25519 count as one family each.

The compiled default (`0x11`, ML-DSA-87) is unchanged. The rule restricts what a vote can *change the default to*. It does not restrict the value the table holds before any vote. So genesis, the genesis id and every existing account are unaffected. `default_suite` and `suite_for_default`, which read the table, are untouched.

The bounds in `params.rs` stay `0x10..=0x30`. Raising their minimum to `0x30` would put the compiled default outside its own range. That breaks the `every default is in range` check, and the governance crate cannot know the registry anyway (invariant 12 keeps it dependency-free).

## Consequences

- **Consensus change.** It changes which proposals are admitted, and which closed votes queue rather than reject. Nodes before and after this change disagree on both, so it must land before genesis. No genesis document field changes and no genesis id changes. Spec: CON-26 (turnout floor) and CON-27 (two-family default), with external vectors in `crates/node/tests/governance_tests.rs`.
- **Early governance is effectively off.** For about the first two weeks no proposal can pass. This is intended, and it is the alternative above without having to pick a date.
- **Changing the floor is a release.** If the coin's value moves far from what makes 100,000 coins meaningful, the remedy is a hard fork every operator chooses to run, not a vote. That is the same property invariant 12 gives the other floors.
- **Interaction with PR #691 (CRY-6, not merged at the time of writing).** #691 lets the default be only a suite with at least 192 claimed post-quantum bits. The registry records `0x30` at 128 bits, the weaker half. With both rules in force, no suite is admissible as a governance change to the default today, and the default stays `0x11` until a release registers a two-family suite of at least 192 bits (for example a `0x31` ML-DSA-87 + SLH-DSA-SHAKE-256f hybrid). That matches the plan to raise the floor to `0x31` later. It does mean the default cannot be moved by governance at all until then. The emergency paths (suite sunsets and freezes) do not go through this parameter.
- **Work credit.** Work claims are refused at launch (`WorkClaimInactive`). Work credit is measured in hash units, far below a coin-denominated floor. If work claims are activated, the floor counts their weight 1:1 with base units. That conversion has to be revisited in the activation ADR. One node test (`work_credit_held_by_those_who_stay_home_counts_in_the_quorum_denominator`) is now also rejected by the floor. At hash-unit scale it no longer separates the denominator rule from the floor.
- **Not solved here.** A single holder who really owns 100,000 coins can still pass anything with no other voters. The floor raises the price of capture, and the timelock leaves room to react. Neither replaces turnout. The window lengths at one block a second are PR #733's subject and are independent of this change.
