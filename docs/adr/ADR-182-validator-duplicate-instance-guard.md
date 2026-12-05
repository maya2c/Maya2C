# ADR-182: One running instance per validator key — directory lock and doppelganger listen

- Status: Accepted (re-freeze; node-local, no consensus change)
- Date: 2026-12-06
- Related: ADR-027 (DAG-BFT in the node, the safety log), ADR-033 (remote signer),
  ADR-038 (checkpoints and followers), audit L-2 (`safety_guard`, missing log refused)

## Context

A validator's safety log (`<data-dir>/bft/epoch-N/safety.log`,
`crates/node/src/consensus/bft/store.rs`) is fsynced before any proposal or vote
leaves the node, and is replayed on restart. That stops **one process** from signing
a slot twice. It cannot stop **two processes** holding one key, because each has its
own log and each log is honest about what its own process signed:

- a validator restored from a backup or VM snapshot while the original still runs;
- a watchdog or service manager that starts a second copy on the same data directory;
- failover to a standby host while the old host is still alive;
- a re-sync after database corruption that started from a stale copy of `bft/`.

Each instance then signs a different vertex for a round the other already signed.
That is equivocation: two certified histories are possible, and once equivocation is
slashed every affected seat loses stake. Where several seats run from one host, one
operational mistake hits all of them at once. Industry precedent is the same failure
on other chains: double-signing from duplicated validator instances has slashed
dozens of validators at once.

Before this change the node had no guard of either kind: no lock on the data
directory (a grep for `flock`, `try_lock` and "already running" in the consensus code
found none) and no detection of its own key on the network. `safety_guard` refuses
only a *missing* log, not a stale one or a second process.

## Decision

Two guards, both node-local. Neither changes a validity rule, a message format, a
state root or what any other node accepts.

1. **Directory lock.** A node running DAG-BFT takes an exclusive OS lock on
   `<data-dir>/bft/instance.lock` before it opens the state or `bft/`, and holds it
   until the process ends (`InstanceLock`, `consensus/bft/doppelganger.rs`;
   `bins/maya2c-node/src/main.rs`). A second process on the same directory exits
   with `DuplicateInstance` and a message telling the operator to stop the other
   process. The lock is `File::try_lock` (Rust 1.89, so `rust-version` moves from
   1.88 to 1.89; the pinned nightly is newer than both): `flock` on Unix,
   `LockFileEx` on Windows. The OS releases it when the holder exits, however it
   exits, so a crash never leaves a stale lock to delete by hand. No dependency and
   no `unsafe` was added.

2. **Doppelganger listen.** A validator starts as an **observer**: its engine follows
   certificates and builds blocks but holds no key, so nothing it does can sign
   (`BftDriver::open_listening` / `begin_listen`, `driver/listen.rs`). During the
   listen it compares every frame with its own safety log for the epoch:
   - a proposal by its validator index whose `(round, digest)` the log does not hold;
   - a vote by its index for a `(round, author, digest)` the log does not hold;
   - a certificate carrying its signature over such a slot;
   - an attestation by its index above the height the listen started at.

   Any of these, **once its signatures verify**, means another process signs with
   this key. The driver returns `DuplicateInstance` once, stays an observer for the
   life of the process, and never signs. Signatures are checked before a frame can
   raise the alarm or count toward ending the listen, so a forged frame in a
   validator's name cannot keep it from signing.

   The listen ends when the node has seen authentic proposals from other validators
   in `--doppelganger-rounds` distinct rounds (default 8), or after
   `--doppelganger-window-ms` (default 15,000 ms), whichever comes first. The node
   then boots as the validator from its own log — the restart path — and signs.
   The time bound exists because a committee that restarts all at once has no
   proposals to show, and a listen that waited for rounds would wait for ever. A
   twin on a stalled network still re-sends its pending proposal every resend
   interval (half the anchor timeout, 500 ms by default), so it is seen inside the
   window. `--doppelganger-rounds 0` turns the listen off; the node then warns.

   The listen starts after catch-up, so its window is spent on the live network and
   its attestation threshold is the tip this node will sign above. A certificate
   replay rescue is not run while listening, because a replay opens a signing engine.

## Consequences

- A restart of a validator costs a delay before it signs again: typically eight
  rounds of the live network, at most fifteen seconds. A full-committee restart
  (including the genesis launch) waits the whole window once.
- A twin is caught only if it signs while this node listens. A second instance
  started *after* this node's listen ended is caught by that second instance's own
  listen (it sees this node signing), not by this one. Both guards together mean
  that, of two instances, the one that starts later refuses.
- The lock covers one host. Two hosts with copies of one directory are covered only
  by the listen. The register's further items stay open: always signing through the
  signer's slashing database on one host, persisting own attestations before send,
  a backup format that seals the key with its safety log, a correlated-slash cap,
  and runbook text telling operators to keep `bft/` across re-syncs.
- An own attestation from before a crash, re-gossiped above the restarted node's
  tip, would be read as a twin's. Gossip does not replay old messages after its
  short cache window, so this needs a crash and restart inside that window; the cost
  is one refused start that a second restart clears.
- Tests: `doppelganger.rs` unit tests (what is sighted, what is not, how the listen
  ends, the lock refusing a second holder and releasing on drop);
  `crates/node/tests/bft_node_tests.rs`
  `duplicate_instance_equivocation_self_slash_a_twin_from_a_restored_backup_never_signs`
  (a restored backup beside the live validator: forged frames ignored, one refusal,
  zero signed frames) and
  `a_restarted_validator_with_no_twin_listens_then_signs_without_equivocating`.
