# ADR-172: No vote or council act takes the emergency sunset window

- **Status:** proposed, 2026-12-06. Lands before genesis with the re-freeze, after ADR-170 (#752).
- **Decision owner:** Eric, owner decision 16(c) and hook X1 (2026-11-30). Part 2 below waits for him (§Open).
- **Related:** ADR-082 (the upgrade schedule and its H3 council lead), ADR-156 and spec/11 (TxKind 69 `ProveCanary`, feature bit 47 `CANARY_SUNSET`, both reserved), ADR-170 (CNS-3, the family floor); spec CON-14, **CON-25** (new); invariants 34 and 35.

## Context

A suite sunset carries an `emergency` flag. With it, the shortest window
between the announcement and the sunset height is `MIN_EMERGENCY_WINDOW`
instead of `MIN_MIGRATION_WINDOW` (`crates/crypto-pq/src/agility/mod.rs`),
so holders of the suite get days rather than a month to move their funds.

Two paths write sunsets into the schedule. The security council's
`SunsetSuites` already refused the flag (`stage_council_sunset`, ADR-082 H3).
Governance's `ScheduleUpgrade` did not: any passed proposal could mark its
sunsets emergency, with nothing on chain showing that the suite was broken.
ADR-170 records the same gap from the other side: CNS-3 cannot let the flag
lift the family floor, because a vote can set it.

Decision 16(c) asks for "a narrow emergency path that can only sunset a broken
suite", evidenced by a canary (hook X1): a key under the suite whose secret
nobody holds, so a valid signature under it is evidence that the suite is
broken. A vote is not that evidence, and neither is a council quorum.

## Decision

**CON-25: `EffectiveSchedule::admit` refuses any entry that carries an
emergency sunset.** Both writers call it, governance at the proposal and again
at execution, the council once, so the rule is one check:

- a governance proposal that marks a sunset emergency is refused when it is
  opened; if one ever reached execution, the re-check expires it there (a
  refused entry never stops a block, ADR-082);
- the council keeps its own earlier refusal, so neither wall depends on the
  other;
- the same sunset on the ordinary window is admitted exactly as before.

Genesis sunsets are not admitted through `admit` and are unchanged: a genesis
document may still carry an emergency sunset, which its signers and witnesses
see before the chain exists.

The emergency window stays in the code for the path decision 16(c) names:
part 2, a keyless canary proof that stages an emergency sunset without a vote.
Until that path exists nothing on chain can take the short window, which is
the intent: no human-started act shortens a migration.

## Part 2, not built in this change

The canary path (TxKind 69, feature bit 47, rule CON-26) is not built here.
Its inputs are not settled:

- the canary key list in the genesis document (build item L8.2) does not
  exist yet, so a proof would have nothing to be checked against;
- the effect of a proof is open: one proposal stages an emergency sunset of
  the proven suite; another gives a proof a different effect depending on
  the kind of canary it spends. These lead to different proof formats and
  different state records, and the format is fixed at genesis.

Building either now would fix a format before the choice is made.

## Consequences

- Behaviour change: a governance `ScheduleUpgrade` whose sunset is marked
  emergency is refused. No chain has scheduled one. The mainnet genesis
  schedules no sunset.
- After a real break of a suite, before part 2 lands, the fastest on-chain
  response is an ordinary sunset (governance or council lead plus the
  migration window), or a new binary. The short window is not available to
  any key holder in the meantime.
- Pinned by `upgrades.rs` `no_schedule_entry_takes_the_emergency_window`,
  `upgrade_schedule_tests.rs` `a_governance_proposal_cannot_take_the_emergency_window`,
  `constitution_tests.rs` `cns3_a_vote_marking_its_sunsets_emergency_still_cannot_retire_a_family`,
  and, for the council's own refusal, `council_pause_tests.rs`
  `a_council_sunset_has_no_emergency_window_so_no_path_exits_a_frozen_vault_early`.
- No language-neutral vector: like the rest of CON-14's admission rules, the
  rule lives in typed governance payloads, which `crates/spec-ref` does not
  model.

## Open (for the owner)

1. **Which canary semantics to build** (part 2): one valid proof stages an
   emergency sunset of that suite (the family floor wins, and the proof then
   only flags), or the effect depends on the kind of canary. The proof
   format, its state record and CON-26 follow from the choice. Recommended:
   decide this first, because it decides the genesis format, and keep the
   canary key list (L8.2) in the genesis document either way, since canary
   age counts from block 0.
2. **The lead of a canary sunset.** The council lead adds the vault's
   longest delay (`MAX_DELAY_BLOCKS`) to the migration window so a frozen
   vault can finish a withdrawal. Whether a canary sunset waits for the vault
   delay, or only for `MIN_EMERGENCY_WINDOW`, is a trade between vault owners
   under a broken suite and the exposure of everyone else under it.
