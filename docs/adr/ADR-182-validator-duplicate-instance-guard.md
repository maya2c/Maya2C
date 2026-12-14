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

Two guards with two supporting changes, all node-local. None changes a validity
rule, a message format, a state root or what any other node accepts.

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

   The listen lasts at least a **floor** (5,000 ms) that nothing on the network can
   shorten. After the floor it ends once the node has seen authentic **certificates**
   for `--doppelganger-rounds` new rounds (default 8), or at
   `--doppelganger-window-ms` (default 15,000 ms), whichever comes first. Both
   deadlines carry the same random **jitter** of up to 5,000 ms, drawn per listen,
   and so does the round ending: the listen ends on rounds only that jitter after
   the last round it needed was seen.
   The node then boots as the validator from its own log — the restart path — and
   signs. `--doppelganger-rounds 0` turns the listen off; the node then warns.

   - *Why certificates, and only new ones.* A round counts only if it is above
     every round the node knew when the listen started (the engine's DAG and its
     own log) and above every round already counted. Proposals never count: one
     Byzantine member can sign proposals for any rounds it likes, while a
     certificate needs a quorum. Replayed certificates name rounds the node already
     knows. Replays of certificates the node missed while it was down still count,
     which is why the floor exists.
   - *Why a floor.* A twin on a stalled or lagging network re-sends its pending
     proposal every resend interval (half the anchor timeout, 500 ms by default).
     Five seconds is ten of them, and fast rounds under load cannot cut it short.
   - *Why a window.* A committee that restarts all at once has no rounds to show,
     and a listen that waited for rounds would wait for ever.
   - *Why jitter.* Two instances that start together (a shared power loss, or one
     epoch boundary seating both) would otherwise end their listens together and
     sign together. With jitter one usually ends first and the other, still
     listening, sees it. It is applied to the round ending as well as to the floor
     and window because both instances see the same certificates at the same
     moments: with one-second rounds, eight rounds finish after the floor, and a
     jitter on the floor alone would be swallowed. Two draws within about one round
     of each other still end together; the live watch (3.) is what stops those.
   - *Why the vertex's epoch must be the watch's.* A proposal or certificate is
     verified at the epoch inside its vertex, not the envelope's, and committee
     indices and keys often carry over between epochs (order is stake, then id). A
     previous epoch's frame re-wrapped in this epoch's envelope therefore verifies
     as authentic and is in no log of this epoch. Old certificates are public and
     carry a quorum, so without this check any gossip peer could stop every
     listening or live validator from signing by replaying one, or count its round
     toward ending a listen. The engine already ignored such frames; the watch now
     ignores them too, before acting on anything. Votes and attestations carry no
     such gap: they are verified at the envelope's or the attestation's own epoch.
   - *Why not outside the committee.* A key that is not in the epoch's committee
     (jailed, or not yet seated) signs nothing, and neither does its twin, so a
     listen spent there proves nothing. Its clock does not run: the listen starts
     at the epoch boundary where the key is seated, from scratch.

3. **The watch stays on after the listen.** Once the driver signs, every proposal
   and vote is added to the watch as the safety log records it, and every
   attestation as it is made, before either is sent. An authentic frame by this key
   that this process did not sign makes the driver boot back into an observer at
   once, report `DuplicateInstance` once, and never sign again in this process. Two
   instances that both got past their listens therefore stop at the first round in
   which both sign, instead of equivocating for as long as both run.

   If booting back into an observer fails at that moment (a storage or chain
   fault), the driver fails closed: it halts its DAG-BFT engine (the same sticky
   halt an unimplemented protocol version causes), so the engine that holds the
   key is fed nothing more and signs nothing more, and it keeps reporting itself
   as listening so the binary's certificate replay does not open a signing engine
   in its place. When the follower's certificate replay does replace a signing
   driver after the listen, the replacement takes over the live watch
   (`adopt_live_watch`), moved to its epoch and log, and keeps the attestations
   the watch already holds as this process's own while the epoch is the same. At
   an epoch switch the watch moves to the new epoch even if that epoch's safety
   log cannot be read, comparing with an empty log (fail closed: an echo then
   stops it signing), instead of staying on the old epoch and ignoring every new
   frame.

4. **A keyless observer sends no fetch.** A listening validator runs as an observer
   with no committee index, so a fetch for missing parents would leave with
   `from = BROADCAST`. Every peer's frame check judges that forged and punishes the
   sender (quarantine, gossip blacklist, an IP ban), and no peer answers it anyway
   (`on_fetch` ignores a sender outside the committee). Before this change a
   restarted validator would have been quarantined by its direct peers just before
   it began to sign. The same defect existed for plain observers on master; the
   fix covers them too (`absorb`, `driver.rs`).

   The listen starts after catch-up, so its window is spent on the live network and
   its attestation threshold is the tip this node will sign above. A certificate
   replay rescue is not run while listening, because a replay opens a signing engine.

5. **After a long halt: the log is required, and a restored copy proves it is
   alone.** "Long halt" means a chain past genesis whose tip is older than the
   unbonding window (`rejoin::time_old`, node-local time, the test the safety guard
   already used). That is a validator that was away while the network moved on,
   but it is also what every seat sees after the host was lost and the network
   stopped with it, and what a backup old enough looks like. Node policy only
   (`bins/maya2c-node/src/safety_guard.rs`); nothing any other node accepts
   changes.
   - **The safety log is required.** The guard used to exempt this case, which is
     exactly the host-loss restart: the network resumes at the rounds the key
     already signed. A local key in the committee with no log for its epoch is now
     refused there too. `--i-know-this-validator-never-signed` alone no longer
     passes; it needs `--sole-instance <key id>` beside it.
   - **`--sole-instance <key id>` is per key.** The id is the hex of the first
     eight bytes of the validator's public key (the bytes its `Debug` shows); the
     node prints it, and a value naming another key is refused at start. A start
     script copied between seats therefore cannot vouch for all of them.
   - **No-second-restore rule.** A validator starting after a long halt, local key
     or remote signer, without `--sole-instance` naming its key, runs its listen
     under `Listen::proving_sole`: the listen ends only on new certified rounds in
     which this key signed nothing (eight by default, after the floor and the
     jitter), never on the window, and `--doppelganger-rounds 0` does not turn it
     off. A window that ran out proves nothing about an original still running
     elsewhere; certified rounds without this key show a committee moving on
     without any other instance of it. Where nothing can be certified without this
     seat (every seat restored together), nothing ends the listen, and the operator
     ends it by restarting with `--sole-instance <key id>` after checking that no
     other copy runs anywhere (`docs/runbooks/chain-halt.md`). That restart runs the
     ordinary listen. The written rule beside the code: a backup is restored once,
     onto one host, and only after the original host is known to be off; never
     keep a restored copy and the original able to start at the same time.

## Consequences

- A restart of a validator costs a delay before it signs again: at least five
  seconds plus the jitter, at most twenty. A full-committee restart (including the
  genesis launch) waits the whole window once. A validator restarted while jailed
  stays an observer until the epoch that seats it, then listens.
- What is caught, and what is not:
  - A twin that signs while this node listens: refused before this node signs.
  - A second instance started after this node's listen ended: its own listen sees
    this node signing, and it never signs.
  - Two instances that both got past their listens without seeing each other
    (listens that overlapped and ended within one propagation delay of each other
    despite the jitter, or both seated at one epoch boundary): **not prevented**.
    Both sign the first round they reach, which can be one equivocation per seat;
    each then sees the other's frame and stops. The cost is bounded to about one
    round and a seat that stops signing, not removed. With several seats on one
    host restored together, that is one round of equivocation per seat.
  - A twin whose frames never reach this node (a partition between the two) is
    not seen by either watch.
  So the guarantee is "the later instance refuses, and two instances that both
  start signing stop after about one round", not "equivocation cannot happen".
- The lock covers one host. Two hosts with copies of one directory are covered only
  by the listen and the live watch. The register's further items stay open: always
  signing through the signer's slashing database on one host (which would make two
  instances impossible rather than detected), persisting own attestations before
  send, a backup format that seals the key with its safety log, a correlated-slash
  cap, and runbook text telling operators to keep `bft/` across re-syncs. Also open:
  the overlap case above, and a drill across two machines; neither is closed here.
- Decision 5 costs a restart after a long halt its automatic end. A single seat
  restored while the rest of the committee runs signs after eight certified rounds,
  as before. A committee restored all at once (every seat on one lost host) waits
  until an operator restarts each seat with `--sole-instance <its key id>`: one
  explicit statement per key, on purpose. Decision 5 covers only a long halt (tip
  older than the unbonding window). A copy restored while its chain is still inside
  the unbonding window runs the ordinary listen and signs after at most about 20 s
  unheard; only rule 1 of the runbook (restore once, onto one host, after the
  original is known to be off) protects that case. A validator away longer than the
  unbonding window whose `bft/` was lost needs both flags. What decision 5 does not
  do: tell a restored copy from the original by local evidence (a VM snapshot is
  bit-identical), or catch an original that is running but partitioned from the
  copy. Both stay with the written rule and the drill.
  Tests: `safety_guard.rs`
  `duplicate_instance_equivocation_self_slash_a_long_halt_requires_the_log_or_a_per_key_statement`,
  `duplicate_instance_equivocation_self_slash_a_restored_copy_owes_certified_rounds`,
  `a_key_id_is_the_hex_of_the_keys_leading_bytes`; `doppelganger/tests.rs`
  `duplicate_instance_equivocation_self_slash_a_restored_copy_signs_only_after_rounds_prove_it_alone`.
- A live watch keeps every slot this process signed in the current epoch in memory
  (a proposal and at most one vote per member per round, plus one attestation per
  height) and drops it at the epoch switch. It also decodes every gossiped DAG frame
  once more before the engine does; signatures are verified only for the rare frame
  that names this key. The cost of that extra decode on a full block is MISSING
  (not measured).
- **A false alarm any peer can trigger, under one precondition.** Gossip message ids
  are author plus sequence number, never the data
  (`crates/node/src/network/node/guard.rs`), so any peer can re-publish an authentic
  old attestation of this validator at any time, not only inside a cache window.
  The watch reads such a frame as a twin's when it is an attestation of the current
  epoch, above the chain height at which this run's listen started, that the watch
  does not hold as this process's own. Only an earlier run of the process can have
  made one: the precondition is a chain database behind the node's own attestations
  when it restarts (a power loss that lost the newest blocks, or a restored or
  re-synced state with `bft/` kept) and a catch-up that stops below those heights.
  The cost is a validator that stops signing until an operator restarts it with its
  chain at or above the heights it had attested (`docs/runbooks/chain-halt.md`).
  A driver replaced within an epoch by the follower's certificate replay keeps the
  attestations it made (`Watch::rearm` clears them only when the epoch changes), so
  that rescue path is not exposed; pinned by
  `duplicate_instance_equivocation_self_slash_a_replayed_own_attestation_does_not_stop_a_replaced_driver`.
  Persisting own attestations before send (an open register item) would close the
  precondition.
- Tests: `doppelganger/tests.rs` unit tests (what is sighted, what is not; the floor,
  rounds and window; replayed certificates and one member's proposals not ending
  the listen; no listen outside the committee and a fresh one on being seated; the
  live watch sighting a twin and not its own frames; another epoch's frames
  re-wrapped in this epoch's envelope neither sighted nor counted; the jitter
  separating listens that end on rounds; the lock refusing a second
  holder and releasing on drop); `crates/node/tests/bft_node_tests.rs`
  `duplicate_instance_equivocation_self_slash_another_epochs_frame_in_this_epochs_envelope_is_no_sighting`
  (frames signed with real keys at another epoch, which the relay check judges
  authentic, neither refuse a listening validator nor end its listen),
  `duplicate_instance_equivocation_self_slash_a_driver_replaced_after_the_listen_keeps_watching`
  (the replay's replacement driver keeps the live watch and stops at a sighting),
  `duplicate_instance_equivocation_self_slash_a_replayed_own_attestation_does_not_stop_a_replaced_driver`
  (after that replacement, replays of the attestations it made before are not
  sightings; its key on another block at one of those heights is),
  `duplicate_instance_equivocation_self_slash_a_twin_from_a_restored_backup_never_signs`
  (a restored backup beside the live validator: forged frames ignored, one refusal,
  zero signed frames),
  `duplicate_instance_equivocation_self_slash_a_twin_that_heard_nothing_stops_at_its_first_sighting`
  (a twin past its listen stops at its first sighting and signs nothing after) and
  `a_restarted_validator_with_no_twin_listens_then_signs_without_equivocating`
  (nothing a listening validator sends is judged forged by a peer).
