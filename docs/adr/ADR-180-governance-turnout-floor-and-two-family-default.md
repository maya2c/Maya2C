# ADR-180: An absolute turnout floor for governance, and a two-family rule for the default suite

- **Status:** proposed, 2026-12-06. Not accepted until the owner confirms it as a defence under the governance activation-height gate (see Scope).
- **Decision owner:** Eric, confirmation pending. The pre-genesis direction for this gap is the activation-height gate described under Scope, not this floor; this ADR does not record a choice of the floor over that gate.
- **Related:** invariant 12 (governance cannot make governance unsafe), invariant 34 (schedule entries), ADR-082 (upgrade levers), ADR-028 (staking), ADR-068 (emission), spec CON-26 and CON-27. Nearby open work: PR #733 (governance windows at one block a second) and PR #691 (default-suite allow-list, CRY-6).

## Scope: a partial measure

This ADR does **not** close low-turnout governance capture. The pre-genesis review of that gap rated it among the most severe and asked for a different fix: keep governance off until a height written in the genesis document, enforced by `genesis-check` the same way the shielded pool's activation is, and gate proposing, voting and settlement on that height rather than on a module pause. The same change should leave the launch binary with no admissible features, narrow the deposit range, and measure windows in days bounded by certified time. A turnout floor (a share of circulating supply plus a minimum) belongs before the activation height, not before genesis. The review preferred off-until-height over a coin floor, because a coin floor is either unreachable, which leaves governance off for an unstated time, or it is reached first by the biggest miner, who receives 70% of issuance.

What this change contributes is the "minimum" half of that turnout floor, plus the two-family bound on the default suite. Both are meant to sit **under** the activation-height gate as defence in depth.

Still open, and needed before the gap can be called closed:

1. **Governance off until a written height.** Add a governance activation height to the genesis document, have `genesis-check` refuse a document without it, and gate Propose, CastVote and `settle_governance` on it. Its test must be seen failing first. This is the change that closes the gap.
2. **A narrower proposal-deposit range**, so a captured vote cannot raise the deposit until nobody can propose again.
3. **An empty admissible-feature set in the launch binary**, so no vote can schedule a research bit.
4. **Voting and timelock windows in days, bounded by certified time** (PR #733 and PR #500 cover parts of this).
5. **The share-of-circulating-supply half of the floor.** Today the floor is a fixed figure only (see Alternatives).

Until item 1 merges, `governance-low-turnout-capture` stays open. Merging this PR must not mark it closed.

## Context

**Low-turnout capture.** A proposal passes when turnout reaches `MIN_QUORUM_BPS` (10%) of *eligible* weight and approval reaches a strict majority (`crates/governance/src/limits.rs`, `crates/node/src/state/governance_exec.rs` `settle_governance`). Eligible weight is locked stake plus decayed work credit. Locking is voluntary, and nothing is locked at genesis, so the first address to lock anything is the whole electorate: it meets the 10% quorum alone with 100% turnout and passes any parameter it likes. When this was written, voting was 480 blocks and the timelock 960 at about one block a second, so the window from lock to binding change was about 24 minutes. PR #733 (2026-12-06) rescales them to 7,200 and 14,400 blocks, about 6 hours together; the floor below is still needed, because a lone early locker can still wait out 6 hours. The quorum was relative only; there was no amount below which a result is refused regardless of who else showed up.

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

**Limitations.** These figures are derived from `deploy/genesis/mainnet/mining.json` (`initial_epoch_reward` 299.45 coins per one-hour epoch, `miner_share_bps` 7000, `halving_epochs` 35,064). They are not measured.

- **The largest miner reaches the floor first.** There is no premine, and miners take 70% of issuance, about 209.6 coins an hour. A single miner who wins all of that holds 100,000 coins after about 477 hours, roughly 20 days after genesis. An outsider who rents more hashpower than a single-machine launch has is exactly that miner. Once they hold the floor, they can lock it, propose and vote alone, with 100% turnout of an electorate nobody else joined, and the vote passes 1,440 blocks later. The permanent outcomes stay reachable: raising the proposal deposit so nobody else can propose, scheduling research bits, closing the schedule with `u32::MAX`, and halting nodes through the version bit.
- **The floor gets weaker relative to supply.** It is fixed, so its share of issued supply falls: about 10% at day 140 (about 1.0 million coins issued) and about 3.8% after one year (about 2.62 million coins), before the first halving at 35,064 epochs. The 10% relative quorum takes over only if others voluntarily lock more than 1,000,000 coins.

The activation-height gate (Scope, item 1) is what addresses both limitations: no vote counts before a height written in the genesis document, however much one party holds.

**Alternatives considered.**

- *A percentage of circulating supply.* Governance would have to read supply inside `settle_governance`. Supply is an emission figure with its own accounting and burn paths, so a bug there would move the quorum. It is left out of *this* change for that reason, not rejected. The review asks for a share of circulating supply plus a minimum before the activation height, and this change supplies only the minimum.
- *Governance off until a written height.* This is the review's chosen fix, and it is still to come (Scope, item 1). It is not an alternative to this floor. The two work together: the height keeps governance off while the electorate is whoever mines most, and the floor raises the minimum turnout once governance turns on.
- *A denominator floor* (`eligible = max(eligible, 1,000,000 coins)` at 10%). For a single voter this works out the same, but it is harder to state. "Turnout of at least 100,000 coins" is a sentence an operator can check against an explorer.

### 2. Governance may set the default suite only to a two-family suite

`crypto::suites::check_parameter`, which runs when a proposal is made, before it executes, when its changes are applied, and when a waiting change is promoted, now refuses a `DefaultSignatureSuite` value naming a suite that needs fewer than two independent signature families to forge. `signature_families` is an exhaustive match over `SuiteId`. A suite added later fails to compile until somebody decides how many families it has.

Today one suite qualifies: `0x30`, ML-DSA-65 and SLH-DSA-SHA2-128s, where both must verify. ML-DSA-65, ML-DSA-87, both SLH-DSA sets and Ed25519 count as one family each.

The compiled default (`0x11`, ML-DSA-87) is unchanged. The rule restricts what a vote can *change the default to*. It does not restrict the value the table holds before any vote. So genesis, the genesis id and every existing account are unaffected. `default_suite` and `suite_for_default`, which read the table, are untouched.

The bounds in `params.rs` stay `0x10..=0x30`. Raising their minimum to `0x30` would put the compiled default outside its own range. That breaks the `every default is in range` check, and the governance crate cannot know the registry anyway (invariant 12 keeps it dependency-free).

**Scope of this half: it narrows `governance-suite-downgrade`, it does not close it.**

- The compiled default `0x11` is already one family. The rule constrains the destination of a vote, not the starting point.
- The one move it admits, `0x11` to `0x30`, lowers the registry's recorded `pq_security_bits` for the default from 256 to 128 (`crates/crypto-pq/src/suite/mod.rs`: `0x30` is recorded at its weaker half). Once made it cannot be voted back, because `0x11` is one family.
- A captured vote, or the council, can still sunset `0x30`, the only two-family suite, through `ScheduleUpgrade`. This rule does not touch the schedule. Combined with this rule, that sunset becomes a lock-in master did not have: `check_parameter` also refuses a default that has any schedule entry, so one append-only sunset entry for `0x30` leaves no admissible destination, fixes the default at single-family `0x11` for good, and, because a sunset of the default suite is refused on every path, makes `0x11` impossible to sunset on chain. On master the default could still have moved to `0x20` or `0x21` first.
- The review's fix is not delivered here: decide the launch default, pin the governable range to it (min = max), and give tag 10 a validity-rule lead. Those are owner decisions, listed in the PR. Until they land, what keeps a captured vote away from all three paths at launch is the governance activation-height gate (Scope, item 1), not this rule.

## Consequences

- **Consensus change.** It changes which proposals are admitted, and which closed votes queue rather than reject. Nodes before and after this change disagree on both, so it must land before genesis. No genesis document field changes and no genesis id changes. Spec: CON-26 (turnout floor) and CON-27 (two-family default), with external vectors in `crates/node/tests/governance_tests.rs`.
- **Early governance is off only by accident of supply.** For about the first two weeks no proposal can pass, because 100,000 coins do not exist yet. That is not a replacement for the activation-height gate: after day 13.9 the floor is reachable, and the largest miner reaches it first (Limitations).
- **Changing the floor is a release.** If the coin's value moves far from what makes 100,000 coins meaningful, the remedy is a hard fork every operator chooses to run, not a vote. That is the same property invariant 12 gives the other floors.
- **Pinned by PR #691, 2026-12-07 (ADR-082 amendment 2026-12-07; CRY-9, CON-27).** The review's fix is delivered for the first two of its three parts: the launch default is the hybrid `0x30` (owner decision 2), and tag 10 is pinned to it (`min = max = 0x30`, `ParameterKey::is_pinned`), so every proposal naming tag 10 is refused, `0x30` included. The family rule of section 2 now lives in `suite_for_default`, so a table read is held to it as well as a vote. `0x30` cannot be sunset on any path, genesis, vote or council, so neither can move or retire it; moving it is a release. The third part, a validity-rule lead for tag 10, is not added: with every change refused there is nothing for the lead to delay. The 192-bit strength rule #691 first proposed is removed. The two paragraphs below describe earlier states.
- **Resolved by PR #691 as amended 2026-12-06 (owner decision 2; CRY-9, formerly CRY-6).** The compiled default is now `0x30` and the allow-list admits a hybrid at its recorded 128 bits, so the paragraph below describes the state before that amendment. The default cannot be moved by a vote (it already holds the only admissible value), and `0x30` cannot be sunset while it is the default; neither half's break alone needs it retired.
- **Interaction with PR #691 (CRY-6, not merged at the time of writing).** #691 lets the default be only a suite with at least 192 claimed post-quantum bits. The registry records `0x30` at 128 bits, the weaker half. With both rules in force, no suite is admissible as a governance change to the default today, and the default stays `0x11` until a release registers a two-family suite of at least 192 bits under a new suite number (`0x31` stays reserved). The direction already set is that a new suite number becomes the wallet default; whether that suite is two-family, and so whether this rule ever admits it, is part of that decision. It does mean the default cannot be moved by governance at all until then. This also limits the sunset path. A sunset of the default suite is refused on every path, vote and council (`EffectiveSchedule::admit`, test `the_governance_default_suite_cannot_be_sunset`), so a default that cannot be moved cannot be retired on chain. With both rules in force, `0x11` cannot be sunset until a release registers an admissible suite, and a break of ML-DSA would then need a hard fork rather than a vote. Pinning tag 10 (min = max) has the same effect on whichever suite is pinned, unless the sunset rule changes with it. No freeze path exists in this tree.
- **Work credit.** Work claims are refused at launch (`WorkClaimInactive`). Work credit is measured in hash units, far below a coin-denominated floor. If work claims are activated, the floor counts their weight 1:1 with base units. That conversion has to be revisited in the activation ADR. The node test for the work-credit denominator (`work_credit_held_by_those_who_stay_home_counts_in_the_quorum_denominator`, audit H-2) now gives its voter stake at exactly the floor and puts the case on the quorum boundary, with a control that passes; so it still fails if the denominator drops work credit, and the floor cannot be what rejects it. `a_proposal_that_misses_quorum_is_rejected_and_changes_nothing` is likewise above the floor, with a control.
- **Not solved here.** A single holder who really owns 100,000 coins can still pass anything with no other voters. The floor raises the price of capture, and the timelock leaves room to react. Neither replaces turnout. Low-turnout capture stays open until the activation-height gate and the rest of the Scope list merge. The window lengths at one block a second are PR #733's subject and are independent of this change.
- **Test names.** The floor's tests are named `governance_turnout_floor_*`, not after the capture finding, so that no name-based coverage check counts them as closing it.
