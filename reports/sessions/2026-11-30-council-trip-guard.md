# 2026-11-30: council over a breaker trip, review fixes (PR #627)

PR #627 after merging #544's head (d977b4f5) and the fixes for the
2026-11-30 review: CNL-3 (a council resume with no breaker record in force
is refused), CNL-6 (a trip at the end of the block that carried a council
pause keeps the pause's later end, `StateDB::trip_module`), and tests for
CNL-5's last clause. Machine: the owner's Windows 11 PC, builds through
`cargo-slot.sh`.

## Runs

NOT VERIFIED: no test of this commit has run yet. The machine-wide build
slot did not open during the session: its gate needs 8 GB of free RAM, and
free RAM stayed between 6.8 and 7.4 GB for over an hour (other queued jobs
had waited since 02:13). No cargo or rustc process ran in that time.

Commands to run, one scope at a time through the slot lock:

```text
cargo test -p custom-l1-node --lib -- state::council state::invariant_guard
cargo test -p custom-l1-node --test council_pause_tests
cargo run -p maya-spec-ref --bin spec-vectors -- --check
```

Expected to change from red to green: the new unit tests
`a_council_resume_with_nothing_in_force_is_refused_and_starts_no_cooldown`,
`a_trip_in_the_block_of_a_council_pause_keeps_the_pause_end`, and the
extended `a_council_resume_does_not_lift_an_automatic_trip_in_force` (a
resume refused at height 6 is still refused at `trip.until`, with the nonce
and `last_pause_end` unchanged). Before the fixes they would fail: the old
test asserted that the late resume lands.

Replace this section with the real output once the runs complete.
