# ADR-170: The compiled constitution, promises no vote can lift

- **Status:** proposed, 2026-12-06. Lands before genesis with the re-freeze, after #700.
- **Decision owner:** Eric, owner decisions 13 and 14 and hook X9 (2026-11-30), with the X9 wording he corrected the same day. Two points below wait for him: the CNS-3 family rule (§Open 1) and the council term ceiling (§Open 2).
- **Related:** ADR-082 (upgrade levers, and its 2026-12-05 amendment that introduced `MAINNET_ALLOWED`), ADR-155 (the `up:v` record), ADR-156 and spec/11 R13 (the promise list), R14 (suite ids); spec CON-14, CON-15, CRY-3 to CRY-5; invariants 12, 29, 34 and **35** (new).

## Context

Hook X9 asked for a short list of promises that neither governance nor the
security council can vote away, each a compiled check that refuses any act
breaking it. Owner decision 14 already put one in place on #570/#700: a
value-bearing chain refuses, at scheduling, any feature bit outside a compiled
allow-list (`state::constitution::MAINNET_ALLOWED`).

A compiled promise binds only binaries that contain it, and an admission check
sees only what an act names: a version, a height, feature bits, a release
hash, suite sunsets, a parameter key and value, a council term. It cannot see
what the code those name does. Two of the promises as first written ("transfer
semantics never change", "nothing is ever deleted") are of the second kind,
and "no balance is ever reduced" contradicted every fee, bond and lock already
on the chain. Eric's corrected wording (2026-11-30) is:

> No balance is reduced except by a fee, or a bond or lock its owner posted
> under a published rule. No record leaves the state except under a rule
> published at genesis, or into the permanent graveyard. Delegated keys never
> govern.

## Decision

**One module of pure checks, `crates/node/src/state/constitution.rs`, holds
every mechanical promise. Each is a spec rule in spec/11 R13 (CNS-n), pinned
by `crates/node/tests/constitution_tests.rs`. The promises no admission check
can see are written down there as such, and nothing claims a check holds
them.**

| Rule | Promise | Where it binds in this change |
|---|---|---|
| CNS-1 | no feature bit outside `MAINNET_ALLOWED` on a value-bearing chain | `admit_entry`, from `EffectiveSchedule::admit` (proposal and execution), as before |
| CNS-2 | no classical-only suite is ever allowed for accounts or consensus keys | a compile-time assertion over the suite registry; `admit_param_change` for `DefaultSignatureSuite`, from `crypto::suites::check_parameter` |
| CNS-3 | no sunset, emergency or not, leaves a post-quantum family without a live suite | `admit_suite_change`, from `EffectiveSchedule::admit` for an entry that adds a sunset (governance and council), and from `GenesisConfig::suite_sunsets` (genesis) |
| CNS-4 | no governable parameter change raises issuance above the compiled schedule | `admit_param_change`, from `check_parameter` |
| CNS-5 (planned) | every council power expires | `admit_council_term`, `admit_council_action`; called by nothing until the council record carries an expiry (hook X16, #627) |

Each refusal is `NodeError::Governance` and names its rule, so a test cannot
pass on an unrelated error.

**CNS-2.** Suites are compiled (invariant 29): no vote can add one. What a
vote can do is choose the default, so the check sits on that parameter and
refuses the classical range `0x00..=0x0f` and any row claiming zero
post-quantum bits, whatever the governance bounds say. The rest is a
`const` assertion: the binary does not build if a registry row that may sign
on mainnet is classical-only. The consensus verification policy is the
mainnet one on every network, so that covers accounts and, through CRY-4,
consensus keys.

**CNS-3.** Counting every written and proposed sunset as in effect, each of
the lattice (`0x1_`) and hash-based (`0x2_`) families keeps a permitted suite
with no sunset. Hybrids count toward neither, because they stand on both
assumptions. The check reads the set of entries, not their order. It is the
build map's form (SP4 (c): two families always live; L5.5: the floor wins over
the canary).

The `emergency` flag does not lift the floor. On the governance path any
passed proposal can set it (only the council path refuses it), and nothing in
this binary can tell a broken family from an unbroken one: decision 16(c)'s
emergency path is canary-evidenced, and that evidence does not exist until
L5.5. An exception for the flag would let one vote move the default to SLH-DSA
and emergency-sunset ML-DSA-65 and ML-DSA-87 together. An emergency sunset of
one suite, while its family keeps another, stays possible.

Two placements follow from the floor being a property of the whole schedule.
Genesis sunsets are checked too (`GenesisConfig::suite_sunsets`, run by
`validate` and by state seeding): every later entry is judged against them, so
a genesis that broke the floor would leave no sunset governance could ever
add. And only an entry that adds a sunset is judged: a plain version upgrade
cannot move the floor, so a written schedule that somehow broke it never
blocks one.

#691 puts a floor into the agility layer (CRY-5, `PolicyError::LastOfFamily`)
that still lets an emergency retire a family. Both run on the admission path
once #691 merges, so the stricter rule decides; they should still be made one
rule, with one calling the other or a test running both over the same
schedules (§Open 1).

**CNS-4.** No `ParameterKey` this binary defines touches issuance. Rather than
compute a ceiling nobody can exceed, the constitution lists every key as
issuance-neutral and refuses any key it does not list. `ParameterKey` is
`#[non_exhaustive]`, so the refusal is the wildcard arm: a later key cannot
become governable until someone writes, in a binary, whether it mints and
under what ceiling. A test walks `ALL_KEYS` at each bound, so an unclassified
key fails the build's tests the day it is added. No defined key can reach the
refusal, so the negative case is that test, not a crafted value.

**CNS-5.** `MIN_COUNCIL_TERM_BLOCKS = 2 × MIN_UPGRADE_LEAD_BLOCKS` (Eric's X16
answer: at least twice the lead, 2 × 2,592,000 blocks), derived so it follows
the lead if the block-time item changes it. `MAX_COUNCIL_TERM_BLOCKS =
MAX_SCHEDULE_HORIZON_BLOCKS` (31,536,000), proposed (§Open 2). An act at or
after the expiry, or under a power with no expiry, is refused.

**What this does not do.** It does not check transfer semantics, deletion,
delegation or proof verifiability: no admission check can see them. It does
not wire the council term or the agility layer; those calls belong to the PRs
that own them (#627 with the X16 field, #691, and L5.5's canary path, which
must call `admit_suite_change` before it stages a sunset).

## Consequences

- Behaviour changes in two places: a schedule entry that would retire the
  last suite of a family, with or without the emergency flag, is now refused
  at the proposal and at execution, and so is a genesis document that does.
  No chain has scheduled one; the mainnet genesis schedules no sunset. CNS-2 and CNS-4 refuse nothing a valid change could carry today,
  because the governance bounds already exclude the classical range and no
  key mints.
- **Invariant 35**, "no scheduled entry, governable parameter change or council
  act breaks a compiled promise", is pinned by `constitution_tests.rs` for
  CNS-1 to CNS-4, and CNS-3 also by `genesis_tests.rs`, `council_pause_tests.rs`
  and spec-ref vectors in `spec/tests/consensus.json` that the node and the
  TypeScript verifier both replay. CNS-5 joins it in the change that wires the
  council.
- Loosening a promise takes a new binary that removes the check. That cannot
  be hidden: the module is small, named, and every rule is in spec/11.

## Open (for the owner)

1. **CNS-3 against a break of a whole family.** This change takes the strict
   form: no sunset, emergency or not, retires a family, so after a real break
   of one assumption the last suite of that family keeps signing until a new
   binary changes the rule. The cost is real: accounts under that suite stay
   forgeable in the meantime. The alternative, which #691's CRY-5 still has,
   lets an emergency retire the broken family while the other lives; as
   written it trusts a flag any passed vote can set. Recommended: keep the
   strict form at genesis, and decide with L5.5 whether a sunset backed by
   canary evidence (a spent canary of the family, recorded as such in state,
   which a vote cannot produce) may retire a family, then align #691 with
   whichever rule is chosen.
2. **A council term ceiling.** X16 fixed a floor (twice the lead) but no
   ceiling; without one, "every power expires" is met by an expiry no one will
   see. Proposed: the schedule horizon, 31,536,000 blocks. Not enforced
   anywhere until the council record carries the field.

## Prior art

Limits on on-chain governance exist elsewhere. Cosmos SDK modules validate
parameter changes against bounds compiled into the module, as
`ParameterKey::bounds` already does here. Tezos and Polkadot let a passed vote
replace the protocol, amendment rules included, so their limits are whatever
the current code checks. This change claims no novelty; it writes down which
promises a compiled check can hold and which it cannot.
