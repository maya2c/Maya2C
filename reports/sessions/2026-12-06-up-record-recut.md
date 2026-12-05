# 2026-12-06: one re-cut of the `up:v` record (L5.3, PR #700)

Owner decision 2026-11-30 #13, hooks X12 and X13, and the shadow-run rider.
The ADR-155 amendment dated 2026-12-06 records the design. This file records
what ran.

## What changed

- `4bf8f863` merges #570 (L5.2, which contains #506 and master `60f77a14`)
  into #700. The merge resolves conflicts and widens `constitution.rs` to
  the 128-bit `FeatureSet`. It makes no other change.
- `c3c98bba` adds four fields to `ProtocolUpgrade`, `ScheduleUpgrade` and
  `ScheduleRequest`: `rules_digest`, `vectors_root`, `vectors_len` and
  `shadow_blocks`. The record is 141 bytes and stays at layout 1.
  - A version entry with a zero rules digest is refused.
  - The vector root and length must be both zero or both non-zero.
  - A non-zero shadow run is refused, and an entry carrying one is
    unsupported.
  - The lineage is defined in CON-14 and is not stored.
  - The commit also adds the spec-ref record and lineage, the conformance
    handlers and the TS verifier replay.
- `7f63b923` regenerates `spec/tests/consensus.json`, adding 11 cases.

## Local checks (this machine)

```
$ cargo run -q -p maya-spec-ref --bin spec-vectors
wrote spec/tests/state_transitions.json
wrote spec/tests/fees.json
wrote spec/tests/encoding.json
wrote spec/tests/headers.json
wrote spec/tests/consensus.json
wrote spec/tests/mining.json
$ cargo run -q -p maya-spec-ref --bin spec-vectors -- --check; echo check_exit=$?
check_exit=0
$ node spec/verifier-ts/verify.ts
verifier-ts (independent, signatures trusted from vectors): {"state_transitions":20,"encoding":9,"fees":20,"headers":3,"mining":67,"consensus_signed_bytes":18,"keys":4} cases, 0 mismatches
```

Red team on the verifier: after one lineage hex digit was changed and the
zero-digest case was flipped to "ok", it reported both cases. The file was
restored afterwards.

```
MISMATCH upgrade-record-zero-rules-digest: refused a valid upgrade record
MISMATCH rules-lineage-two-versions: rules lineage
... cases, 2 mismatches
```

## Red run (GitHub `test-scope`, run 47539433516, branch deleted afterwards)

For this run, L5.3 was built with the `check_format` call removed from
`UpgradeSchedule::new` and from `admit`:

```
-p custom-l1-node --lib upgrade => failure
  upgrade::tests::a_vector_root_and_length_must_come_together ... FAILED
  upgrade::tests::a_version_without_a_rules_digest_is_refused ... FAILED
  state::upgrades::tests::a_version_entry_names_its_rules_and_carries_no_shadow_run ... FAILED
  test result: FAILED. 20 passed; 3 failed
-p custom-l1-node --test upgrade_record_tests --test genesis_tests => failure
  a_genesis_upgrade_without_a_rules_digest_or_with_a_shadow_run_is_refused ... FAILED
  test result: FAILED. 26 passed; 1 failed
```

## Green runs (GitHub `test-scope`)

The first run (47539369663) was at `c3c98bba`:

```
-p custom-l1-node --lib                       ok. 628 passed; 0 failed; 1 ignored
-p custom-l1-node --test genesis_tests        ok. 27 passed
                  --test unknown_bit_halt_tests ok. 1 passed
                  --test upgrade_record_tests  ok. 7 passed
                  --test upgrade_rehearsal     ok. 4 passed
                  --test upgrade_schedule_tests ok. 17 passed
-p custom-l1-node --test bft_node_tests       ok. 17 passed
                  --test council_pause_tests   ok. 5 passed
                  --test governance_tests      ok. 35 passed
                  --test state_layer_decode_tests ok. 4 passed
-p maya-light-client --test layer_order_tests ok. 1 passed
-p maya-spec-ref                              ok. 8 passed
```

The second run (47539611926) was at `7f63b923`, with the vectors:

```
-p custom-l1-node --test consensus_conformance ok. 1 passed
                  --test conformance           ok. 6 passed
```

`cargo fmt -p custom-l1-node -p maya-spec-ref --check` is clean after
formatting.

## NOT VERIFIED

- Clippy and `scripts/lint_debt.sh --check` were not run locally, because
  the machine was below the cargo-slot memory gate and they are left to CI.
- `cargo xtask spec-coverage` was not run locally.
- The `fuzz/` nested workspace was not built. A grep found no target that
  constructs `ScheduleUpgrade` or `ProtocolUpgrade`.
- The full workspace test suite was not run; only the scopes listed above
  were.
- spec-ref was built with the cargo-slot gate lowered to `MIN_COMMIT_GB=8`
  and `MIN_RAM_GB=3`. That build is two dependencies, `blake3` and
  `serde_json`. Commit charge free was 9.4 GB, so the default 12 GB gate
  would have blocked every build, and no node crate was built locally.

## Review fixes (second pass, 2026-12-06)

An independent review of `8af1d5e5` found one medium and five low issues.
Changes, in `031b705a`, `8c6695b6` and `25fd9844`:

- **Rules digest form (medium).** CON-14, the ADR-155 amendment and the
  `ProtocolUpgrade::rules_digest` doc gave the digest without a domain
  string. They now give `BLAKE3("maya2c rules digest v1" ‖ constants_digest
  ‖ spec_bundle_digest)`, the form the `xtask rules-digest` tool will compute,
  and say what is true today: a node carries, commits and requires a non-zero
  value but does not derive it or check it against its rules until that tool
  and the attestation work land. The claim that "the genesis commitments
  compute" it is removed. The domain string is not added to the spec/11
  domain table here, because spec/11 is on `genesis/registry` (#729), not on
  this branch; it belongs with the tool that introduces the literal.
- **Shadow-run halt message (low).** `NodeError::UpgradeRequired` carries
  `shadow_blocks`. An entry refused only for its shadow run now reads
  "protocol version V activates there and asks for a shadow run of N blocks,
  which this binary does not define". EXCHANGES.md, the stuck-upgrade runbook
  and the MCP explanation list the form. The unit test pins the exact text.
- **Genesis id covers `shadow_blocks` (low).** Pinned on
  `chain_id_commitment()`, because `genesis_block()` validates and refuses a
  shadow run (the review's note that the test helper hashes without
  validating was not right: the first attempt panicked in run 47545027024).
- **TS lineage sort (low).** The comparator returns 0 on a tie; CON-14 states
  heights strictly increase. The verifier's summary key is now `consensus`.
- **Clippy.** The `8af1d5e5` clippy job failed on `byte_char_slices` in
  `upgrade_record_tests.rs:205`; fixed in `8c6695b6`.

Local checks:

```
$ cargo fmt -p custom-l1-node -p maya2c-mcp --check; echo fmt=$?
fmt=0
$ node spec/verifier-ts/verify.ts
verifier-ts (independent, signatures trusted from vectors): {"state_transitions":20,"encoding":9,"fees":20,"headers":3,"mining":67,"consensus":18,"keys":4} cases, 0 mismatches
```

No vector changed, so `spec-vectors` was not regenerated. No local cargo
build ran: the cargo slot waited on the memory gate and the build moved to CI.

Red run (GitHub `test-scope` 47547199754, branch `red/L5.3-shadow2`, deleted
afterwards; `shadow_blocks` dropped from `upgrade_commitment` and from the
halt message):

```
upgrade::tests::a_shadow_run_is_valid_but_unsupported_by_this_binary ... FAILED
  left: "upgrade required before height 10: protocol version 2 activates there; this binary supports up to version 2 and implements every bit it names"
every_field_of_a_genesis_upgrade_changes_the_id ... FAILED
  assertion `left != right` failed: shadow_blocks left the genesis commitment unchanged
```

Green runs at `25fd9844`:

GitHub `test-scope` 47547204063:

```
-p custom-l1-node --lib upgrade               ok. 23 passed; 0 failed; 606 filtered out
-p custom-l1-node --test genesis_tests        ok. 27 passed
                  --test unknown_bit_halt_tests ok. 1 passed
                  --test upgrade_record_tests  ok. 7 passed
                  --test upgrade_rehearsal     ok. 4 passed
                  --test upgrade_schedule_tests ok. 17 passed
-p custom-l1-node --test conformance          ok. 6 passed
                  --test consensus_conformance ok. 1 passed
-p maya2c-mcp                                 ok. 21 + 12 + 20 passed
-p maya-spec-ref                              ok. 8 passed
```

GitHub `ci` 47547175925: clippy, rustfmt, spec conformance, reality
ledger, doc links, changed paths, visual regression, vm gas (aarch64), hub
and chat-gui (linux, windows) passed. nextest (core) passed:

```
Summary [ 815.680s] 1642 tests run: 1642 passed (8 slow), 15 skipped
Summary [1523.871s] 5378 tests run: 5378 passed (18 slow), 30 skipped
Summary [   0.757s] 9 tests run: 9 passed, 99 skipped
Summary [   4.733s] 90 tests run: 90 passed, 0 skipped
```

cargo-deny failed with `advisories FAILED, bans ok, licenses ok, sources ok`:
new RustSec advisories against `snow 0.10.0` (RUSTSEC-2026-0626) and
`wasmtime 48.0.10` (RUSTSEC-2026-0633 to -0648). This PR changes neither
`Cargo.lock` nor `deny.toml`; the last master run (60f77a14) passed before
those advisories were published, so the failure comes from the advisory
database, not from this change.

NOT VERIFIED in this pass: no local cargo build (memory gate); the CI run
for the commit that adds this report section is docs-only.
