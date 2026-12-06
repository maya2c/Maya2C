//! The periodic full check of the root caches, off the consensus path (owner
//! decision 9, 2026-11-30; ADR-062a amendment 2026-12-07).
//!
//! ## Why
//!
//! The check is O(N): a build over every account compared branch by branch,
//! and a fold over every contract entry. Run inline, it stalled the preview or
//! the apply of one block in every [`super::CONFIRM_EVERY`] for that long, on
//! every validator at the same height: at one-second blocks and a large state,
//! a liveness cost every node pays together.
//!
//! ## A height, not a thread, decides when a verdict counts
//!
//! A verdict changes what this node computes: a cache found wrong is withdrawn,
//! so the next root is a full build, and a block declaring the wrong cache's
//! root is then refused. If that took effect whenever the thread finished, a
//! block's validity on a damaged cache would hang on wall-clock timing. On a
//! cache every node shares (a deterministic bug in the walk, reachable by
//! crafted addresses), nodes would accept or refuse the same block depending on
//! how fast their check ran (PR #764 review). So:
//!
//! - a check starts at a confirm height `H`, over one RocksDB snapshot taken
//!   while writes are held off, after `H`'s root and before `H` commits: the
//!   post-state of `H - 1`. The consensus thread waits for the snapshot (a
//!   thread spawn and a handshake), not for the check;
//! - its verdict is settled at the first preview or unpreviewed apply at
//!   height `H + VERDICT_AFTER` or later, *before* that block's root is
//!   computed. A thread still running then is waited for there.
//!
//! Every node with the same history and code reaches the same verdict about
//! the same state and acts on it at the same height. Only how long a slow
//! node waits at `H + VERDICT_AFTER` differs. A restart drops a pending check;
//! `verify_root_cache` at open checks the accounts cache in full instead.
//!
//! ## What a verdict does (`StateDB::settle_root_cache_check`)
//!
//! - The accounts marker's root is wrong and a header this node committed
//!   carries it ([`Counters::note_declared`]): the node stops, as
//!   `StateDB::cache_refuted` does.
//! - Either cache wrong otherwise: what this node committed is checked
//!   (`StateDB::committed_roots_hold`), then the cache is withdrawn, on disk
//!   for accounts, so a preview that is then discarded cannot lose the repair.
//! - A check that could not read, or whose thread died, is counted
//!   (`RootCacheStats::check_failures`), logged, and both caches are
//!   withdrawn: the next root is a full build, right whatever they held.

use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;

use rocksdb::{DB, Direction, IteratorMode, SnapshotWithThreadMode};

use super::{Counters, Digest, Verdict, check};
use crate::state::db::{CODE_PREFIX, CSTATE_PREFIX, record_leaf_bytes};
use crate::state::merkle::merkle_root;

/// Heights between a check's start and the block whose root its verdict first
/// decides. Half of `CONFIRM_EVERY`, so a check always settles before the next
/// one starts; at one-second blocks a check has about two minutes before a
/// node waits on it.
pub(crate) const VERDICT_AFTER: u64 = super::CONFIRM_EVERY / 2;

// A check settles before the next one starts, and never at its own height.
const _: () = assert!(VERDICT_AFTER > 0 && VERDICT_AFTER < super::CONFIRM_EVERY);

/// What one check found about one snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Finding {
    /// The accounts cache against a full build, or why it could not be read.
    pub(crate) accounts: Result<Verdict, String>,
    /// Whether the contracts cache's committed root equals a full fold, or
    /// why either could not be read.
    pub(crate) contracts_hold: Result<bool, String>,
    /// The accounts marker's root is refuted and is the root the last
    /// declared commit staged: a header this node committed carries it.
    pub(crate) stop: bool,
}

impl Finding {
    fn failed(why: &str) -> Self {
        Self {
            accounts: Err(why.to_string()),
            contracts_hold: Err(why.to_string()),
            stop: false,
        }
    }

    /// The first reason the check could not decide, if any.
    pub(crate) fn failure(&self) -> Option<&str> {
        self.accounts
            .as_ref()
            .err()
            .or(self.contracts_hold.as_ref().err())
            .map(String::as_str)
    }
}

#[derive(Debug)]
enum Outcome {
    Running(JoinHandle<Finding>),
    Done(Finding),
}

impl Outcome {
    fn finish(self) -> Finding {
        match self {
            Self::Running(handle) => handle
                .join()
                .unwrap_or_else(|_| Finding::failed("the check thread panicked")),
            Self::Done(finding) => finding,
        }
    }
}

#[derive(Debug)]
struct Pending {
    settle_at: u64,
    outcome: Outcome,
}

/// The background check's state, kept in [`Counters`].
#[derive(Debug, Default)]
pub(crate) struct Checks {
    /// The check started and not yet settled. At most one.
    pending: Mutex<Option<Pending>>,
    /// The cache root the last commit under a declared header staged in the
    /// marker (`None` when it withdrew the cache).
    last_declared: Mutex<Option<Digest>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Counters {
    /// Records the cache root a commit under a declared header stages in the
    /// marker (`None` when it withdraws the cache).
    pub(crate) fn note_declared(&self, staged: Option<Digest>) {
        *lock(&self.checks.last_declared) = staged;
    }

    /// Starts a full check of both caches on its own thread, to settle at
    /// `height + VERDICT_AFTER`. The caller holds writes off, so the snapshot,
    /// `contracts_cached` (the contracts cache's root with nothing staged) and
    /// the declared root are one committed state. Returns once the snapshot
    /// is taken. A thread that cannot be spawned is logged and the check runs
    /// here instead: slower, but the verdict, and so validity, is the same.
    pub(crate) fn start_check(
        &self,
        db: &Arc<DB>,
        height: u64,
        contracts_cached: Result<Option<Digest>, String>,
    ) {
        let mut pending = lock(&self.checks.pending);
        if pending.is_some() {
            // The settle before every start empties it; never two at once.
            return;
        }
        let declared = *lock(&self.checks.last_declared);
        let (owned, cached) = (Arc::clone(db), contracts_cached.clone());
        let (taken, snapshot_taken) = sync_channel::<()>(0);
        let spawned = std::thread::Builder::new()
            .name("root-cache-check".into())
            .spawn(move || {
                let snapshot = owned.snapshot();
                // The receiver waits for this; a send error means it is gone.
                let _ = taken.send(());
                run(&snapshot, declared, cached)
            });
        let outcome = match spawned {
            Ok(handle) => {
                // An error here is a thread that died before its snapshot:
                // its join reports it as a failed check.
                let _ = snapshot_taken.recv();
                Outcome::Running(handle)
            }
            Err(error) => {
                eprintln!(
                    "state: root cache check thread not started: {error}; checking inline \
                     (ADR-062a)"
                );
                Outcome::Done(run(&db.snapshot(), declared, contracts_cached))
            }
        };
        *pending = Some(Pending {
            settle_at: height.saturating_add(VERDICT_AFTER),
            outcome,
        });
    }

    /// The finding of the pending check when `height` is the one it settles
    /// at or past, waiting for its thread if it is still running.
    pub(crate) fn settle_due(&self, height: u64) -> Option<Finding> {
        let pending = {
            let mut slot = lock(&self.checks.pending);
            if !slot.as_ref().is_some_and(|p| p.settle_at <= height) {
                return None;
            }
            slot.take()?
        };
        let finding = pending.outcome.finish();
        self.count_settled(&finding);
        Some(finding)
    }

    /// Waits for the pending check's thread and drops its finding: what a
    /// closing database does, so the thread's handle on RocksDB (and its LOCK
    /// file) is released with the database.
    pub(crate) fn abandon_check(&self) {
        let pending = lock(&self.checks.pending).take();
        if let Some(pending) = pending {
            drop(pending.outcome.finish());
        }
    }

    /// Waits for the pending check's thread, keeping its finding for the
    /// height it settles at: a finished check changes nothing before then.
    #[cfg(test)]
    pub(crate) fn await_check(&self) {
        let mut slot = lock(&self.checks.pending);
        if let Some(pending) = slot.take() {
            *slot = Some(Pending {
                settle_at: pending.settle_at,
                outcome: Outcome::Done(pending.outcome.finish()),
            });
        }
    }
}

/// One check over `snapshot`.
fn run(
    snapshot: &SnapshotWithThreadMode<'_, DB>,
    declared: Option<Digest>,
    contracts_cached: Result<Option<Digest>, String>,
) -> Finding {
    let accounts = check(snapshot).map_err(|error| error.to_string());
    let contracts_hold = contracts_cached.and_then(|cached| {
        contracts_root_in(snapshot)
            .map(|full| full == cached)
            .map_err(|error| error.to_string())
    });
    let stop = matches!(
        accounts,
        Ok(Verdict::Wrong { claimed, actual }) if claimed != actual && declared == Some(claimed)
    );
    Finding {
        accounts,
        contracts_hold,
        stop,
    }
}

/// The contracts layer root of `snapshot` by a full fold: the leaves of every
/// `code:` then `cstate:` entry in stored-key order (ROOT-5; `code:` sorts
/// before `cstate:`), as `StateDB::contracts_root_full` folds them.
fn contracts_root_in(
    snapshot: &SnapshotWithThreadMode<'_, DB>,
) -> crate::error::Result<Option<Digest>> {
    let mut leaves = Vec::new();
    for prefix in [CODE_PREFIX, CSTATE_PREFIX] {
        for item in snapshot.iterator(IteratorMode::From(prefix, Direction::Forward)) {
            let (key, value) = item.map_err(|error| super::walk::storage_err(&error))?;
            if !key.starts_with(prefix) {
                break;
            }
            leaves.push(record_leaf_bytes(&key, &value));
        }
    }
    Ok((!leaves.is_empty()).then(|| merkle_root(&leaves)))
}
