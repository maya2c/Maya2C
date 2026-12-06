# 2026-11-14: council hardening, review fixes (PR #544)

PR #544's first commit (385a6858) plus the review-fix commit. Machine: the
owner's Windows 11 PC, builds through `cargo-slot.sh`. Real output below,
trimmed to the result lines.

## Red: the cooldown read from the breaker record

The pause cooldown temporarily put back to the PR's first version (read from
`g:guard:<module>`, filtered to `CouncilPause`), with the new unit test:

```text
$ cargo test -p custom-l1-node --lib state::council
running 3 tests
test state::council::tests::a_pending_rotation_takes_over_at_its_activation_and_not_before ... ok
test state::council::tests::the_record_round_trips ... ok
test state::council::tests::an_automatic_trip_does_not_reset_the_council_renewal_cooldown ... FAILED

failures:

---- state::council::tests::an_automatic_trip_does_not_reset_the_council_renewal_cooldown stdout ----

thread 'state::council::tests::an_automatic_trip_does_not_reset_the_council_renewal_cooldown' (47208) panicked at crates\node\src\state\council.rs:584:14:
called `Result::unwrap_err()` on an `Ok` value: ()
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace


failures:
    state::council::tests::an_automatic_trip_does_not_reset_the_council_renewal_cooldown

test result: FAILED. 2 passed; 1 failed; 0 ignored; 0 measured; 544 filtered out; finished in 0.06s
```

## Green

```text
$ cargo test -p custom-l1-node --lib council
running 9 tests
test state::upgrades::tests::a_far_council_sunset_does_not_block_a_later_governance_upgrade ... ok
test state::council::tests::a_pending_rotation_takes_over_at_its_activation_and_not_before ... ok
test core::council_payload::tests::a_sunset_flag_byte_other_than_0_or_1_is_refused ... ok
test state::upgrades::tests::a_council_sunset_after_a_pending_upgrade_does_not_veto_a_later_upgrade ... ok
test core::council_payload::tests::a_rotation_missing_an_acceptance_does_not_decode_and_accepting_is_not_approving ... ok
test core::council_payload::tests::a_rotation_naming_more_members_than_approvals_can_reach_is_refused ... ok
test core::council_payload::tests::actions_round_trip_and_the_nonce_is_signed ... ok
test state::council::tests::the_record_round_trips ... ok
test state::council::tests::an_automatic_trip_does_not_reset_the_council_renewal_cooldown ... ok

test result: ok. 9 passed; 0 failed; 0 ignored; 0 measured; 538 filtered out; finished in 0.05s

$ cargo test -p custom-l1-node --test council_pause_tests
running 17 tests
test a_genesis_council_of_more_than_32_members_is_refused ... ok
test the_committed_council_read_after_activation_is_the_new_one ... ok
test a_council_sunset_has_no_emergency_window_so_no_path_exits_a_frozen_vault_early ... ok
test approvals_signed_for_another_chain_are_refused ... ok
test a_rotation_with_too_few_approvals_is_refused ... ok
test a_rotation_past_the_schedule_horizon_is_refused ... ok
test a_council_sunset_is_scheduled_only_at_the_council_lead_and_never_as_a_version ... ok
test the_council_can_neither_pause_nor_resume_governance ... ok
test a_later_rotation_replaces_a_pending_one_and_clears_the_lead_again ... ok
test a_rotation_naming_a_key_nobody_signed_for_is_refused ... ok
test a_pause_expires_without_anyone_acting ... ok
test a_council_sunset_cannot_follow_another_within_the_cooldown ... ok
test a_rotation_must_clear_the_lead_and_name_a_sound_set ... ok
test a_council_pause_that_expires_unresumed_cools_down_from_its_end ... ok
test a_rotation_takes_effect_at_its_height_and_not_before ... ok
test a_council_pause_cannot_be_renewed_within_the_cooldown ... ok
test a_council_quorum_pauses_one_module_transfers_continue_and_the_pause_ends ... ok

test result: ok. 17 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 2.09s

$ cargo test -p genesis-ceremony council
running 12 tests
test council::tests::module_names_map_to_their_tags ... ok
test council::tests::approvals_for_another_chain_do_not_combine ... ok
test council_rotate::tests::a_set_the_chain_would_refuse_is_refused_before_anyone_signs ... ok
test council::tests::a_repeat_is_refused_even_when_it_would_reach_the_majority ... ok
test council::tests::two_of_three_combine_into_an_action_that_round_trips ... ok
test council::tests::no_approvals_or_an_index_past_the_council_is_refused ... ok
test council::tests::malformed_approval_files_are_errors_not_panics ... ok
test council::tests::a_council_directory_with_a_sealed_secret_a_repeat_or_junk_is_refused ... ok
test council::tests::half_is_not_a_majority ... ok
test council::tests::a_message_with_trailing_bytes_is_refused ... ok
test council::tests::one_approval_a_repeat_a_forgery_or_a_different_action_is_refused ... ok
test council_rotate::tests::every_new_member_must_accept_once_for_this_rotation ... ok
test result: ok. 12 passed; 0 failed; 0 ignored; 0 measured; 17 filtered out; finished in 0.03s

$ cargo test -p custom-l1-node --lib describe
test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 536 filtered out; finished in 0.00s

$ cargo xtask spec-coverage --strict
CNL-1    03-state.md             0    0  covered (external vectors)
CNL-2    03-state.md             0    0  covered (external vectors)
CNL-3    03-state.md             0    0  covered (external vectors)
CNL-4    03-state.md             0    0  covered (external vectors)
66 rules, 164 vectors; 63 consensus rules covered, 0 gaps: 

$ cargo xtask claims-check
claims-check: 97 public files scanned, 0 unauthorised claims
```

`cargo clippy -p genesis-ceremony --all-targets` (which also lints the node
library as a path dependency): two `vec_box` warnings in the new
`bins/genesis-ceremony/src/council_rotate.rs` (the node's acceptance type),
allowed with a comment afterwards; that allow was not re-linted. No warning
pointed at `state/council.rs`, `core/council_payload.rs`, `core/describe.rs`
or `genesis.rs`.

## NOT VERIFIED

- `cargo xtask coverage --verify-targets` and workspace clippy: left to CI
  (agent rules, 2026-11-12).
- Node integration test targets other than `council_pause_tests` were not run
  locally.
- `features.toml` stays `working` until CI is green on PR #544.

## Resume 2026-11-17: master merged

PR #544 showed as conflicting after master moved. `git merge origin/master`
(dc65ea7a) went through with no textual conflict. On master, the only change
to a file this PR touches is `bins/genesis-ceremony/src/main.rs`, from the
ceremony hardening in #595; this PR adds one `mod council_rotate;` line to that
file. Earlier CI reds were not from this PR. nextest (core) and clippy failed
on `apps/explorer/src/explain.rs:80` (E0593, which was broken on master then),
and cargo-deny failed on RUSTSEC-2026-0534 (libp2p-gossipsub).

Re-run after the merge, on Windows:

- `cargo test -p custom-l1-node --test council_pause_tests`: 17 passed, 0 failed.
- `cargo test -p genesis-ceremony council`: 12 passed, 0 failed, 22 filtered out.
  It printed one warning: `write_secret` is an unused import at `main.rs:1406`.
  That code is on master, and the import is used under `#[cfg(unix)]`.
- `cargo xtask spec-coverage --strict`: 66 rules, 164 vectors, 63 consensus
  rules covered, 0 gaps.
- `cargo xtask claims-check`: 99 public files scanned, 0 unauthorised claims.

NOT VERIFIED after the merge: `--lib council`, `--lib describe`, and clippy.
They are left to CI.

## Review fixes 2026-11-21

Found in review: an approval signs the nonce, not the member set, and the
nonce carried across a rotation's handover. So an approval from a key kept in
the new set, given under the old quorum, could count toward the new one.
`CouncilRecord::at` now advances the nonce at the handover. Two tests were
added: `an_approval_given_before_a_rotation_does_not_count_after_it` and
`the_renewal_cooldowns_survive_a_rotation`.

Red, before the one-line fix (Windows):

- `cargo test -p custom-l1-node --test council_pause_tests`: 16 passed,
  4 failed. `an_approval_given_before_a_rotation_does_not_count_after_it`
  failed with "called `Result::unwrap_err()` on an `Ok` value", so the carried
  approval was accepted. The other three are the nonce expectations updated
  for the handover.

Green, after the fix:

- `cargo test -p custom-l1-node --test council_pause_tests`: 20 passed, 0 failed.
- `cargo test -p custom-l1-node --lib state::council`: 3 passed, 0 failed.
- `cargo clippy -p custom-l1-node --test council_pause_tests`: no warning in
  `state/council.rs` or `council_pause_tests.rs`. The lib's 77 warnings are
  the ratcheted pedantic debt.
- `cargo xtask spec-coverage --strict`: 66 rules, 164 vectors, 63 consensus
  rules covered, 0 gaps. CNL-1 to CNL-4 still have no conformance vectors;
  they count as covered only through the external-vectors label (BACKLOG P2).
- `cargo xtask claims-check`: 99 public files scanned, 0 unauthorised claims.

CI on the PR: on master f2305189, these jobs fail too: "advisories and
licences", the three report-only advisories jobs and cargo vet. Neither
CodeQL (4 s) nor cargo-deny was compared against master. The cargo-deny log
on the PR is from 2026-11-17: a toolchain-not-installed error plus duplicate
warnings. `features.toml` stays `working`.

## Review fixes 2026-11-23, at head 7e52c2fb (after the master merge)

Re-run through cargo-slot on Windows, at 7e52c2fb (docs-only edits on top):

- `cargo test -p custom-l1-node --test council_pause_tests`: 20 passed, 0 failed.
- `cargo test -p custom-l1-node --lib state::council`: 3 passed, 0 failed, 545 filtered out.
- `cargo test -p genesis-ceremony council`: 12 passed, 0 failed, 22 filtered out.

**Conformance vectors: NOT MET.** CNL-1 to CNL-4 change consensus behaviour
and have no vectors in `spec/tests/`; `spec-ref` has no council model. Every
`spec-coverage --strict` "0 gaps" line in this report counts them as covered
only through the `(external vectors: crates/node/tests/council_pause_tests.rs)`
label. It is not evidence that the vector requirement is met (BACKLOG P2).

NOT VERIFIED at 7e52c2fb: `cargo xtask coverage --verify-targets` (agent
rules forbid it locally since 2026-11-12; CI's reality-ledger check runs it).
The entry `security-council-pause` names `crates/node/tests/council_pause_tests.rs`,
which exists. `--lib describe` and clippy were not re-run at this head.

Docs: ADR-082 amendment records two residuals (a rotation may shrink the
council down to 1-of-1; the rotation lead gives visibility, no veto), and
invariant 34 says an automatic trip can still be lifted by a council resume
until #627. The founder-brief audit file named in the task
(`founder-brief-audit-2026-11-13.md` in an old scratchpad) no longer exists;
Q7 A / Q8 A were checked against DECISIONS.md (2026-11-14 entry) only.

`cargo xtask claims-check` at this head: NOT VERIFIED. xtask does not
compile: `error[E0433]: cannot find module or crate chrono` at
`xtask/src/devlog.rs:84` and `:212`. That file is identical to origin/master,
where #539 uses `chrono` after #632 removed the dependency, so master's xtask
is broken the same way; not from this PR. The added lines were scanned by
hand for the claims words.

## Review fixes 2026-12-06 (independent review of f394547)

What changed:

- ADR-082 residuals (2026-11-21 trip lifting, 2026-11-23 rotation floor),
  DECISIONS.md and the `state::council` module doc now say these are gaps
  that owner decisions 2026-11-30 #19/#20 (PR #627, L6.4) and #18 (PR #691,
  L6.5) close, not kept designs. spec/03 CNL-3 no longer states trip lifting
  as a rule, and spec/03 Gaps names both supersessions.
- Known-answer tests for the frozen layouts: `council_payload::tests::known_answer_*`
  (member-set digest, pause signing message in full, rotate signing message,
  rotation acceptance message) and `council::tests::known_answer_record_version_2`
  / `_3`. The expected values were computed by a separate Python model written
  from spec/03 (`blake3` 1.0.5), not by the Rust encoders.
- `const _: () = assert!(COUNCIL_SUITES.len() == 1)` in `state/council.rs`;
  the module doc, the constant's doc and the ADR-082 record-format paragraph
  now say the wire format reserves the suite byte, not that the types can hold
  a second family.

Local runs (cargo-slot, `CARGO_TARGET_DIR=D:/maya-targets/L6.2`, Windows):

Red, with `MEMBERS_DIGEST_CONTEXT` changed to `.../members/v2` (a drift that
changes encode and decode together; every round-trip test still passes):

```
core::council_payload::tests::known_answer_member_set_digest --- FAILED
core::council_payload::tests::known_answer_pause_signing_message --- FAILED
core::council_payload::tests::known_answer_rotate_signing_message --- FAILED
test result: FAILED. 17 passed; 3 failed; 0 ignored; 0 measured; 631 filtered out; finished in 0.65s
```

Green, after reverting the mutation:

```
cargo test -q -p custom-l1-node --lib -- council
test result: ok. 20 passed; 0 failed; 0 ignored; 0 measured; 631 filtered out; finished in 0.04s
```

`council_pause_tests` (21 tests) and `genesis-ceremony council` were run on
CI at the new head, not locally (one build slot); the run is recorded below.

Follow-up for #627 (L6.4): when `expires_at` enters the signed bytes the
council domain must move to `maya2c/security-council/v4` (v3 is the
member-digest layout here), and the known answers above change with it.

CI at 81451771 (the review-fix commit above):

- test-scope run 47643670004 (`cargo test --locked --profile ci`):
  `-p custom-l1-node --test council_pause_tests`: `test result: ok. 21 passed; 0 failed`;
  `-p custom-l1-node --lib council`: `test result: ok. 20 passed; 0 failed; 632 filtered out`
  (the six `known_answer_*` tests listed as `ok`);
  `-p genesis-ceremony council`: `test result: ok. 16 passed; 0 failed; 38 filtered out`.
- PR #544 checks, CI run 47643665982 and siblings: 57 pass, 3 skipping
  (`vm gas (aarch64)`, `cargo-deny pin is current`, `consensus vectors`), 0 failing.
  `nextest (core)`: success (core tier, whole workspace, production feature,
  research features, ledger targets).
- CodeQL: the 89 open `rust/hard-coded-cryptographic-value` alerts at this head
  (88 in `crates/node/tests/council_pause_tests.rs`, 1 in the `#[cfg(test)]`
  module of `bins/genesis-ceremony/src/council.rs`) were dismissed as "used in
  tests": each is a fixed seed for a deterministic test key. `CodeQL` then
  reported pass.

NOT VERIFIED: `consensus vectors` was skipped by its path filter (no spec-ref
or vector change in this PR); spec-ref still has no council model, so the
known-answer tests are the only layout pins.
