# 2026-12-05 — A value-bearing chain refuses a bit outside the allow-list at scheduling (PR #570 extended)

Owner decision 2026-11-30 #14: refuse at scheduling time any feature bit
outside the compiled allow-list, so a passed vote never halts a value-bearing
chain. ADR-082 amendment 2026-12-05, CON-14, invariant 34.

## What changed

- `crates/node/src/state/constitution.rs` (new): `MAINNET_ALLOWED`
  (`FeatureSet::IMPLEMENTED` less DVP, STATELESS, HTLC_LATTICE, IOT,
  THREAT_INTEL, WORK_CLAIM, ZKML; `RWA_STRICT` today), `is_value_bearing`
  (chain id contains `mainnet`, as `genesis-ceremony`), `admit_entry`.
- `EffectiveSchedule::admit` takes `value_bearing` and calls `admit_entry`
  before its other rules. Callers: the governance proposal, governance
  execution and the council sunset path.
- `ChainConfig::value_bearing` (default `true`), set by
  `GenesisConfig::chain_config` from the chain id; `Chain::open` binds it to
  the state (`StateDB::bind_value_bearing`, a second different answer is
  refused; unbound reads `true`).
- `WORK_CLAIM` stays outside `IMPLEMENTED` (unchanged from the PR).
- Tests: devnet fixtures bind `false` explicitly; four new integration tests
  and one unit test cover the value-bearing path.

## Red run (admission call disabled, temporary branch `tmp/l5.2-red`, deleted)

GitHub `test-scope` run 47524060690:

```
-p custom-l1-node --lib state::upgrades: failure
test state::upgrades::tests::a_value_bearing_chain_refuses_a_bit_outside_the_allow_list_at_admission ... FAILED
test result: FAILED. 7 passed; 1 failed; 0 ignored; 0 measured; 613 filtered out

-p custom-l1-node --test upgrade_schedule_tests: failure
test a_value_bearing_chain_refuses_every_bit_outside_the_allow_list_at_the_proposal ... FAILED
test work_claim_is_refused_at_scheduling_on_a_value_bearing_chain_not_at_activation ... FAILED
test result: FAILED. 14 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out
```

The other two new tests (`a_value_bearing_chain_still_schedules_the_allow_list_and_a_later_version`,
`a_mainnet_named_genesis_binds_its_state_as_value_bearing`) pin the positive
path and the binding, so they pass with or without the call.

## Green run (branch `refreeze/work-kind-byte` at 24bf4f86)

GitHub `test-scope` run 47524063212:

```
-p custom-l1-node --lib                         ok. 620 passed; 0 failed; 1 ignored
-p custom-l1-node --test upgrade_schedule_tests ok. 16 passed; 0 failed
-p custom-l1-node --test unknown_bit_halt_tests ok. 1 passed; 0 failed
-p custom-l1-node --test governance_tests       ok. 35 passed; 0 failed
-p custom-l1-node --test genesis_tests          ok. 25 passed; 0 failed
-p custom-l1-node --test council_pause_tests    ok. 5 passed; 0 failed
-p custom-l1-node --test conformance            ok. 6 passed; 0 failed
-p custom-l1-node --test payload_tests          ok. 33 passed; 0 failed
-p maya-spec-ref                                ok. 8 passed; 0 failed
-p custom-l1-node --test pruned_node_tests      ok. 19 passed; 0 failed
-p custom-l1-node --test bft_node_tests         ok. 17 passed; 0 failed
```

Local: `node spec/verifier-ts/verify.ts`:

```
verifier-ts (independent, signatures trusted from vectors): {"state_transitions":20,"encoding":9,"fees":20,"headers":3,"mining":67,"consensus_signed_bytes":7,"keys":4} cases, 0 mismatches
```

## NOT VERIFIED

- No local cargo build: the build-slot memory gate held (commit free about
  7.3 GB against a 12 GB gate) for the whole session, so every compile ran on
  GitHub.
- `spec-vectors -- --check` was not run: CON-14 has no language-neutral
  vector (it is pinned by the node's tests, as before), and no vector file
  changed.
- clippy, coverage and the pedantic ratchet: left to the PR's CI.
- `is_value_bearing` also exists, with the same body, in
  `genesis/staking_rules.rs` on `refreeze/staking-decentral-1124` (L4.1);
  whichever merges second should call one of them.

## Review fixes (later 2026-12-05, commits a0f54e7b and b6eaf823)

An independent review of c13617f3 found the allow-list failed open: it was
`IMPLEMENTED` less a deny-list, so a later binary defining or implementing a
bit would have put it on the mainnet list by accident. Changed:

- `MAINNET_ALLOWED = FeatureSet::RWA_STRICT`, named bit by bit, with a
  compile-time assertion that it stays inside `IMPLEMENTED`. The excluded
  bits are kept as a unit test that none is on the list, and a new unit test
  checks that every `KNOWN | IMPLEMENTED` bit not named is refused.
- `constitution::mainnet_allowed_at(height)` returns the genesis list at every
  height; it is the place a later binary gates a wider list. `admit_entry`
  and `EffectiveSchedule::admit` take a `ChainRule { value_bearing, height }`;
  the governance proposal, governance execution and the council path pass
  `StateDB::chain_rule_at(context.height)`, the block running the check. Not
  the proposal path's `now` (its last execution height): a list keyed on a
  future height would let two binaries disagree about the block carrying the
  proposal.
- `is_value_bearing` has one definition (`constitution`); `genesis-ceremony`
  and the node's shielded startup guard call it, so `maya2c-mainnet` is
  value-bearing for both (the guard's test now covers that spelling).
- New integration test
  `execution_re_checks_the_allow_list_and_expires_a_passed_entry_it_refuses`:
  a proposal admitted under the devnet rule, voted and executed on the same
  state under the value-bearing rule, expires and writes nothing.
- Docs: the work-claim halt is qualified as devnet-only in `upgrade.rs`,
  `features.toml`, spec/09 and DECISIONS.md 2026-11-15; the 2026-12-05
  DECISIONS entry records that decision 14 answers the 2026-11-15 open item;
  ADR-082, invariant 34 and CON-14 describe the named list and the height rule;
  MINE-11 notes the WorkKind byte as a registry number space.

### Red run (execution passes `ChainRule::DEVNET`, temporary branch `tmp/l5.2-red2`, deleted)

GitHub `test-scope` run 47527511405 (7465976c):

```
-p custom-l1-node --test upgrade_schedule_tests: failure
test execution_re_checks_the_allow_list_and_expires_a_passed_entry_it_refuses ... FAILED
assertion `left == right` failed: a passed entry outside the allow-list expires at execution
test result: FAILED. 16 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out
```

The fail-open finding has no red run against c13617f3: with today's eight
bits both definitions give the same list. The failure it prevents needs a
later binary that adds a bit; the compile-time assertion and the unnamed-bit
test pin the shape instead.

### Green run (a0f54e7b)

GitHub `test-scope` run 47527514630, conclusion success:

```
-p custom-l1-node --lib                              ok. 622 passed; 0 failed; 1 ignored
-p custom-l1-node --test upgrade_schedule_tests      ok. 17 passed; 0 failed
-p custom-l1-node --test unknown_bit_halt_tests      ok. 1 passed; 0 failed
-p custom-l1-node --test governance_tests            ok. 35 passed; 0 failed
-p custom-l1-node --test genesis_tests               ok. 25 passed; 0 failed
-p custom-l1-node --test council_pause_tests         ok. 5 passed; 0 failed
-p custom-l1-node --test conformance                 ok. 6 passed; 0 failed
-p custom-l1-node --test payload_tests               ok. 33 passed; 0 failed
-p custom-l1-node --test mining_rewards_tests        ok. 17 passed; 0 failed
-p custom-l1-node --test bft_node_tests              ok. 17 passed; 0 failed
-p maya2c-node                                       ok. 107 passed; 0 failed
-p genesis-ceremony                                  ok. 33 passed; 0 failed
-p maya-spec-ref                                     ok. 8 passed; 0 failed
```

b6eaf823 changes only a doc comment's wrapping and a comma in spec/05. PR CI
on b6eaf823: clippy pass, rustfmt pass, doc links pass. `cargo-deny` and
`advisories and licences` fail on advisories against `snow` 0.10.0 and
`wasmtime` 48.0.10; `Cargo.lock` is not in this PR's diff (snow is handled by
#736).

Local: `node spec/verifier-ts/verify.ts` — 0 mismatches (same case counts as
above). No vector changed, so `spec-vectors -- --check` was not rerun.

### Still open

- `registry:workkind` table in spec/11: spec/11 is on #729, not on this
  branch; whichever of #729 and #570 merges second adds it (0 DagPow live,
  1 claimed ADR-079, 2-255 unassigned) with a decoder check in
  `reservation_table_tests`. Whether feature bits 4 (WORK_CLAIM) and 6 (ZKML)
  read `dormant` rather than `live` in R4 is for the registry PR.
- `is_value_bearing` in `genesis/staking_rules.rs` on the L4.1 branch: not on
  this branch; whichever merges second should call `constitution`'s.
- No local cargo build: the build-slot memory gate held (commit free 10 GB
  against a 12 GB gate).
