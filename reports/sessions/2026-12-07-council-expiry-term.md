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
  locally waiting for a build slot. The council has no `spec-ref` model, so no
  vector changes; the PR check `spec conformance` passed on 88cf6196.
- `cargo xtask spec-coverage`, `cargo xtask claims-check`, clippy ratchet:
  not run locally; left to the PR checks.
- Second human reviewer for a consensus change: not done.

## Open for the owner

1. Recent-block anchor in the council's signed bytes (bounds a signature's
   age, not only its landing window); needs a canonical hash lookup on the
   apply path.
2. Term ceiling of one year (31,536,000), a technical default.
3. "2 x the sunset lead": used 2 x 2,592,000 (the governance upgrade lead);
   the council sunset lead on master is now 3,592,000.
4. Founder clause: whether a renewal may keep the genesis council as-is.
5. Action TTL of 86,400 blocks, a technical default.
