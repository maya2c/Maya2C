# 2026-12-07: council action expiry, council term, resume after the trip window (PR #627)

Build-map item L6.4: owner decisions 2026-11-30 #7, #19 (option B) and #20,
and hook X16 (council term at least 2 x 2,592,000 blocks, renewable only by
governance). ADR-197; spec/03 CNL-1, CNL-4, CNL-6 to CNL-9; spec/11 R11 and
the CNS-5 note; invariant 34.

Branch `refreeze/council-trip-guard`, stacked on #544, with #734 (STF-9,
`core::expiry`) merged in. CNL-5 is #761's rotation floor, so this PR's
earlier CNL-5 and CNL-6 are now CNL-6 and CNL-7.

The local machine could not build in the session: a `cargo check -p
custom-l1-node --tests` through `cargo-slot.sh` hit its 50-minute timeout
with other agents' builds holding the slots, and so did `spec-vectors
--check`. Every test result below comes from GitHub-hosted runners
(`test-scope.yml`, `cargo test --locked --profile ci`).

## Green: commit eae280f2 (run 47669369502) and 88cf6196 (run 47672814008)

```text
-p custom-l1-node --test council_expiry_tests  => success
    test result: ok. 11 passed; 0 failed; 0 ignored
-p custom-l1-node --test council_pause_tests   => success
    test result: ok. 21 passed; 0 failed; 0 ignored
-p custom-l1-node --lib                        => success
    test result: ok. 664 passed; 0 failed; 1 ignored
-p custom-l1-node --test governance_tests --test payload_tests
   --test upgrade_schedule_tests --test reservation_table_tests
   --test genesis_tests                        => success
    test result: ok. 24 passed / 39 passed / 29 passed / 11 passed / 9 passed; 0 failed
-p maya-governance                             => success
    test result: ok. 34 / 11 / 2 / 0 passed; 0 failed
-p l1-wallet -p xtask --no-run                 => success
-p genesis-ceremony                            => failure at eae280f2
    error: could not compile `genesis-ceremony` (bin "genesis-ceremony" test)
    (the rotation test called summary() in its old form; fixed in 88cf6196)
-p genesis-ceremony (run 47672814008, 88cf6196) => success
    test result: ok. 54 passed; 0 failed; 0 ignored
```

PR checks on 88cf6196 at the time of writing: `rustfmt` pass, `spec
conformance` pass, `reality ledger` pass, `cargo-deny` pass; `clippy`,
`nextest (core)` and `doc links` still pending.

`node spec/verifier-ts/verify.ts` (local):

```text
verifier-ts (independent, signatures trusted from vectors): {"state_transitions":37,"encoding":9,"fees":20,"headers":3,"mining":57,"consensus_signed_bytes":19,"keys":4} cases, 0 mismatches
```

## Red: the same tests with the behaviour undone

A throwaway branch (`red/L6.4-mutation`, commit 51944936, deleted after the
runs) kept every test and undid the behaviour in `state/council.rs` and
`core/council_payload.rs`: the term check skipped, the expiry check
skipped, every resume over a trip refused (as #627 first did), and the
domain back to v3.

```text
run 47669887329, -p custom-l1-node --test council_expiry_tests => failure
    test a_council_action_lands_through_its_expiry_height_and_not_after ... FAILED
    test a_council_action_with_no_expiry_or_one_too_far_ahead_is_refused ... FAILED
    test the_council_acts_before_its_term_ends_and_never_at_or_after_it ... FAILED
    test a_governance_vote_renews_the_term_and_the_council_acts_again ... FAILED
    test result: FAILED. 7 passed; 4 failed
run 47672494381, -p custom-l1-node --lib core::council_payload => failure
    test core::council_payload::tests::known_answer_rotate_signing_message ... FAILED
    test core::council_payload::tests::known_answer_pause_signing_message ... FAILED
    test result: FAILED. 7 passed; 2 failed
run 47672494381, -p custom-l1-node --lib state::council => failure
    test state::council::tests::a_council_resume_ends_its_absorbed_pause_only_after_the_trip_window ... FAILED
    test result: FAILED. 10 passed; 1 failed
```

The seven expiry tests that stayed green under the mutation check things the
mutation did not touch: genesis bounds, the term in the genesis root, the
proposal-time renewal checks, the section mask, and approvals broken by a
changed layout (the mutated v3 domain still signs the new layout, so a
genuine v3 approval stays refused either way).

## Red team, what was tried

- An expiry re-labelled after signing: every approval fails (the expiry is
  in the signed bytes).
- A v3 approval (old domain, no expiry): refused.
- Zero, passed, and 86,401-ahead expiries: refused, nonce unspent.
- The council at `TERM` exactly: refused, pause and resume alike.
- A renewal that shortens the term, overshoots the ceiling, or targets a
  chain with no council: refused at proposal.
- A section mask with an unknown bit: does not decode.

## NOT VERIFIED

- `cargo run -p maya-spec-ref --bin spec-vectors -- --check`: timed out
  locally waiting for a build slot (first round). The PR check `spec
  conformance` passed on 88cf6196. Run locally in the review round below.
- `cargo xtask spec-coverage`, `cargo xtask claims-check`, clippy ratchet:
  not run locally; left to the PR checks.
- Second human reviewer for a consensus change: not done.

## Review round, 2026-12-07 (commits d4aff873, ff1f465d, 0fc6adf8)

An independent review of 4b631069 found one medium and five low issues.

- **Medium, fixed:** at execution `renewed_council(..).ok()` turned a storage
  read or record-decode failure into a permanent `Expired`, so one node's
  transient I/O error became a state divergence. `renewed_council` now
  returns `Result<Result<CouncilRecord, String>>`; the outer error fails the
  block with `?`, as `default_after` and the schedule read beside it do, and
  only the inner governance refusal expires the proposal. New test
  `a_renewal_the_state_refuses_at_execution_expires_and_leaves_the_term`. It
  pins that refusals still expire; it would also pass before the fix,
  because no test can inject a RocksDB read failure into `apply_block`. The
  I/O half of the fix is checked by reading the code, not by a red run.
- **Low, fixed:** the stray spaces in `check_term`'s message; the three
  comments that contradicted the code (Resume arm, `run_expiry_case`, the
  fuzz target's record versions).
- **Low, fixed:** `spec-ref` gained a council model
  (`crates/spec-ref/src/council.rs`): member digest, v4 signing message, v4
  and v5 record bytes without a pending rotation, and the refusal order
  term, expiry, nonce, approvals. `spec/tests/council.json` has 18 cases.
  The node replays the layouts in `conformance.rs` (`council_vectors`) and
  the order through `apply_block` in `council_expiry_tests.rs`
  (`the_refusal_order_matches_the_reference_vectors`); `verifier-ts`
  recomputes all 18. Not modelled: the rotation acceptance message, the
  sunset and rotate kind bytes, a v5 record holding a pending rotation, and
  the effects of each kind (still node known answers and node tests).
- **Low, open for the owner:** the recent-block anchor (item 1 below).
- **Low, partly open:** the second human reviewer has not reviewed.
- **Merge of master (#743):** `BREAKER_BLOCKS` went from 100 to 3,600, which
  broke two `state::council` unit tests that hard-coded a 300-block pause as
  the one that outlasts a trip (run 47688794659, `--lib state::council`
  failure, `left: (PoolValuePerShare, 3605) right: (PoolValuePerShare,
  306)`). Fixed in 0fc6adf8 with `LONG_PAUSE = BREAKER_BLOCKS + 200`.
  spec/03 is now 0.4.1 (master's 0.4.0 plus CNL-8/CNL-9).

Local, at ff1f465d:

```text
cargo check -q -p custom-l1-node --tests -p maya-spec-ref   => no errors, no warnings
cargo run -q -p maya-spec-ref --bin spec-vectors -- --check => CHECK-OK (only council.json new)
node spec/verifier-ts/verify.ts
verifier-ts (independent, signatures trusted from vectors): {"state_transitions":37,"encoding":9,"fees":20,"headers":3,"mining":57,"consensus_signed_bytes":19,"council":18,"keys":4} cases, 0 mismatches
```

GitHub, run 47691235989 (`test-scope.yml`, 0fc6adf8): all six jobs success.

```text
-p custom-l1-node --test council_expiry_tests   test result: ok. 13 passed; 0 failed
-p custom-l1-node --test conformance            test result: ok. 7 passed; 0 failed (council_vectors ... ok)
-p custom-l1-node --test council_pause_tests    test result: ok. 21 passed; 0 failed
-p custom-l1-node --lib state::council          test result: ok. 11 passed; 0 failed
-p custom-l1-node --lib core::council_payload   test result: ok. 9 passed; 0 failed
-p custom-l1-node --test exploit_replays        success
```

Run 47688794659 (ff1f465d): `governance_tests` 39 passed, `maya-spec-ref`
success; `state::council` failed as described above.

Red, run 47688865113 (throwaway branch `red/L6.4-mutation-2`, deleted
after the run): nonce checked before expiry in `apply_council`, and the
record's rotation flag written before the sunset fields.

```text
test council_vectors ... FAILED
  council-record-version-5-sunset: record encoding (left != right)
test the_refusal_order_matches_the_reference_vectors ... FAILED
  council-admit-expiry-missing-before-nonce: ... nonce 5 is not 0
  left: "StaleNonce"  right: "ExpiryMissing"
```

NOT VERIFIED in this round: local clippy (the slot run was stopped while it
waited for memory; the PR's `clippy` check is the evidence), `cargo xtask
spec-coverage`, `cargo xtask claims-check`, the lint ratchet, and the PR's
`nextest (core)` and `doc links` checks, still pending when this was
written.

## Open for the owner

1. Recent-block anchor in the council's signed bytes (bounds a signature's
   age, not only its landing window); needs a canonical hash lookup on the
   apply path.
2. Term ceiling of one year (31,536,000), a technical default.
3. "2 x the sunset lead": used 2 x 2,592,000 (the governance upgrade lead);
   the council sunset lead on master is now 3,592,000.
4. Founder clause: whether a renewal may keep the genesis council as-is.
5. Action TTL of 86,400 blocks, a technical default.
