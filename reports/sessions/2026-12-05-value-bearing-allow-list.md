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
