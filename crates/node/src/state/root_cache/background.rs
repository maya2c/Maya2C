//! The periodic full check of the root cache, off the consensus path (owner
//! decision 9, 2026-11-30; ADR-062a amendment 2026-12-07).
//!
//! ## Why
//!
//! The check is O(N) in accounts (a build over every account, compared
//! branch by branch). Run inline, it stalled the preview or the apply of one
//! block in every [`super::CONFIRM_EVERY`] for that long, on every validator
//! at the same height: at one-second blocks and a large account set, a
//! liveness cost every node pays together. It never decided a block's
//! validity on a healthy cache either way; the full rebuild decides that
//! (`StateDB::check_declared_root`).
//!
//! ## What runs where
//!
//! - The consensus thread only starts a check ([`Counters::start_check`]): a
//!   flag swap and, at most once per confirm height, a thread spawn.
//! - The check thread takes one RocksDB snapshot and runs
//!   [`super::check`] on it. Marker, branches and accounts land in one
//!   `WriteBatch` (invariant 26), so the snapshot is one committed state.
//! - On a cache that does not hold, the next plan is a rebuild
//!   ([`Counters::take_refuted`] in `StateDB::checked_plan`).
//! - When the wrong root in the marker is one a header this node committed
//!   carries ([`Counters::note_declared`]), the node stops ([`Counters::diverge`]),
//!   exactly as the inline check did through `StateDB::cache_refuted`.
//!
//! Nothing here is state and nothing here is consensus: two nodes with
//! different caches, or checks finishing at different times, accept and
//! refuse the same blocks.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use rocksdb::DB;

use super::{Counters, Digest, Verdict, check};

/// How many declared commits' cache roots a check can match its snapshot's
/// marker against. Commits are serial and each lands a write, so this covers
/// three commits landing between a check's snapshot and its read of the
/// list; past that a wrong root is repaired, not stopped on.
const DECLARED_KEPT: usize = 4;

/// The background check's state, kept in [`Counters`].
#[derive(Debug, Default)]
pub(crate) struct Checks {
    /// A check is running. At most one at a time: a check that outlasts
    /// `CONFIRM_EVERY` heights makes the next start a no-op, not a pile-up.
    running: AtomicBool,
    /// A finished check found the cache wrong; the next plan rebuilds it.
    refuted: AtomicBool,
    /// The cache roots the last [`DECLARED_KEPT`] commits under a declared
    /// header left in the marker, newest last. More than one, because a
    /// commit notes its root before it writes and a check reads this just
    /// after its snapshot, so the marker in the snapshot may be the one
    /// before the newest, or (with commits landing in that instant) older.
    declared: Mutex<[Option<Digest>; DECLARED_KEPT]>,
    /// The last check's thread, so a test can wait for it.
    #[cfg(test)]
    last: Mutex<Option<std::thread::JoinHandle<()>>>,
}

/// Clears `running` however the check thread ends, a panic included, so one
/// failed check does not stop every later one.
struct Running<'a>(&'a AtomicBool);

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl Counters {
    /// Records, before a commit under a declared header writes, the cache
    /// root it stages in the marker (`None` when it withdraws the cache).
    pub(crate) fn note_declared(&self, staged: Option<Digest>) {
        let mut declared = self
            .checks
            .declared
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        declared.rotate_left(1);
        declared[DECLARED_KEPT - 1] = staged;
    }

    /// Whether a background check found the cache wrong since the last call.
    pub(crate) fn take_refuted(&self) -> bool {
        self.checks.refuted.swap(false, Ordering::AcqRel)
    }

    /// Starts a full check of the cache in `db` on its own thread, unless one
    /// is running. Never blocks on the check and never fails the caller: a
    /// thread that cannot be spawned is logged and the next confirm height
    /// tries again.
    pub(crate) fn start_check(self: &Arc<Self>, db: &Arc<DB>) {
        if self.checks.running.swap(true, Ordering::AcqRel) {
            return;
        }
        let (counters, db) = (Arc::clone(self), Arc::clone(db));
        let spawned = std::thread::Builder::new()
            .name("root-cache-check".into())
            .spawn(move || {
                let _running = Running(&counters.checks.running);
                counters.run_check(&db);
            });
        match spawned {
            #[cfg(test)]
            Ok(handle) => {
                *self
                    .checks
                    .last
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(handle);
            }
            #[cfg(not(test))]
            Ok(_detached) => {}
            Err(error) => {
                self.checks.running.store(false, Ordering::Release);
                eprintln!("state: sparse root cache check not started: {error} (ADR-062a)");
            }
        }
    }

    /// One check, on the calling thread.
    fn run_check(&self, db: &DB) {
        let snapshot = db.snapshot();
        // Read right after the snapshot, so the commit that wrote its
        // marker has noted it (`DECLARED_KEPT`).
        let declared = *self
            .checks
            .declared
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match check(&snapshot) {
            Ok(Verdict::Absent | Verdict::Holds) => {}
            Ok(Verdict::Wrong { claimed, actual }) => {
                if claimed != actual && declared.contains(&Some(claimed)) {
                    // A header this node committed folds a root the full
                    // rebuild refutes. A repair alone would put the right
                    // root in the next header on top of it (PR #540 review).
                    self.diverge();
                }
                self.checks.refuted.store(true, Ordering::Release);
                eprintln!(
                    "state: sparse root cache failed its periodic check against a full \
                     rebuild; the next block rebuilds it (ADR-062a)"
                );
            }
            Err(error) => eprintln!("state: sparse root cache check could not read: {error}"),
        }
    }

    /// Waits for the last check started, if any.
    #[cfg(test)]
    pub(crate) fn await_check(&self) {
        let handle = self
            .checks
            .last
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(handle) = handle {
            handle.join().expect("the check thread");
        }
    }
}
