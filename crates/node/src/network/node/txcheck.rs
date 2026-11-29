//! Gossiped transactions are checked off the swarm task (audit BFT-06).
//!
//! A transaction check reads state and verifies a post-quantum signature
//! (`Mempool::insert`). Run inline, a flood of valid-looking transactions held
//! up every other message the swarm task delivers, DAG-BFT votes included,
//! which is a liveness risk. Gossipsub validation is already asynchronous
//! (`validate_messages`): nothing is relayed until a verdict is reported, so
//! moving the check changes when the verdict comes, never what is relayed
//! unchecked. A verdict has a deadline, though: gossipsub keeps an unvalidated
//! message only `history_length` heartbeats (5 x 200 ms: 0.8 to 1 s).
//! A verdict reported after that is dropped (`report_message_validation_result`
//! returns `false`): the transaction is pooled here but never forwarded by this
//! node, and a late `Reject` loses its gossipsub penalty (the local strike
//! still applies). A job at the tail of a full backlog waits 1,024 / 4 = 256
//! check-times, so that happens once checks average more than about 3 ms. Not
//! measured under load; the per-relay share below keeps one relay from being
//! the cause.
//!
//! The backlog is bounded in count and bytes, and each relay holds at most
//! [`MAX_TX_CHECKS_PER_SOURCE`] waiting places. A transaction that finds no
//! room is ignored: not relayed by this node and not held against its sender,
//! since overload is not the sender's fault. The mesh's other peers still relay
//! it. A waiting job whose relay was quarantined after it queued is ignored
//! unchecked when its turn comes.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use libp2p::PeerId;
use libp2p::gossipsub::MessageId;
use tokio::task::{JoinError, JoinSet};

use crate::error::Result;

/// Checks running at once on the blocking pool. Each is CPU-bound, so more
/// than a few only contend with block execution for cores.
const TX_CHECK_WORKERS: usize = 4;

/// Transactions waiting for a worker.
const MAX_TX_CHECKS_WAITING: usize = 1024;

/// Wire bytes waiting in all. A count alone would let 1,024 maximum-size
/// transactions pin 4 GiB.
const MAX_TX_CHECK_BYTES: usize = 32 * 1024 * 1024;

/// Waiting places one relay may hold, so one connection cannot fill the
/// backlog and shut every honest transaction out of it. The same share an
/// orphan-pool relay gets.
const MAX_TX_CHECKS_PER_SOURCE: usize = 64;
const _: () = assert!(MAX_TX_CHECKS_WAITING >= 8 * MAX_TX_CHECKS_PER_SOURCE);

/// One gossiped transaction and what reporting its verdict needs.
pub(super) struct TxJob {
    pub(super) source: PeerId,
    pub(super) id: MessageId,
    pub(super) author: Option<PeerId>,
    pub(super) sequence_number: Option<u64>,
    /// The author's gossip signature, kept for evidence (`node::threat`).
    pub(super) signature: Vec<u8>,
    pub(super) data: Vec<u8>,
}

/// The check itself: in the node, `Mempool::insert_encoded`.
pub(super) type Check = Arc<dyn Fn(&[u8]) -> Result<bool> + Send + Sync>;

/// A finished check, or the worker's panic (the job is lost with it, and
/// gossipsub ages the unreported message out unrelayed).
pub(super) type Finished = std::result::Result<(TxJob, Result<bool>), JoinError>;

/// Bounded pool of transaction checks.
pub(super) struct TxChecks {
    check: Check,
    running: JoinSet<(TxJob, Result<bool>)>,
    waiting: VecDeque<TxJob>,
    waiting_bytes: usize,
    /// Waiting places each relay holds ([`MAX_TX_CHECKS_PER_SOURCE`]).
    per_source: HashMap<PeerId, usize>,
}

impl TxChecks {
    pub(super) fn new(check: Check) -> Self {
        Self {
            check,
            running: JoinSet::new(),
            waiting: VecDeque::new(),
            waiting_bytes: 0,
            per_source: HashMap::new(),
        }
    }

    /// Starts or queues `job`. `false` means the backlog is full and the
    /// caller reports the message as ignored.
    pub(super) fn submit(&mut self, job: TxJob) -> bool {
        if self.running.len() < TX_CHECK_WORKERS {
            self.start(job);
            return true;
        }
        let bytes = job.data.len();
        let share = self.per_source.get(&job.source).copied().unwrap_or(0);
        if self.waiting.len() >= MAX_TX_CHECKS_WAITING
            || self.waiting_bytes.saturating_add(bytes) > MAX_TX_CHECK_BYTES
            || share >= MAX_TX_CHECKS_PER_SOURCE
        {
            return false;
        }
        self.waiting_bytes += bytes;
        *self.per_source.entry(job.source).or_default() += 1;
        self.waiting.push_back(job);
        true
    }

    /// Takes the next waiting job off the queue, releasing its places.
    fn pop_waiting(&mut self) -> Option<TxJob> {
        let job = self.waiting.pop_front()?;
        self.waiting_bytes -= job.data.len();
        if let Some(count) = self.per_source.get_mut(&job.source) {
            *count -= 1;
            if *count == 0 {
                self.per_source.remove(&job.source);
            }
        }
        Some(job)
    }

    /// Starts waiting jobs until every worker is busy, skipping (and
    /// returning, for the caller to report as ignored) each one whose relay
    /// `skip` names: a relay quarantined after its jobs queued.
    pub(super) fn start_waiting(&mut self, skip: impl Fn(&PeerId) -> bool) -> Vec<TxJob> {
        let mut skipped = Vec::new();
        while self.running.len() < TX_CHECK_WORKERS {
            let Some(job) = self.pop_waiting() else {
                break;
            };
            if skip(&job.source) {
                skipped.push(job);
            } else {
                self.start(job);
            }
        }
        skipped
    }

    fn start(&mut self, job: TxJob) {
        let check = Arc::clone(&self.check);
        self.running.spawn_blocking(move || {
            let result = check(&job.data);
            (job, result)
        });
    }

    /// The next finished check. The caller then fills the freed worker with
    /// [`TxChecks::start_waiting`]. `None` at once when nothing runs, which
    /// disables a `select!` branch. Cancel-safe: `JoinSet::join_next` is.
    pub(super) async fn finished(&mut self) -> Option<Finished> {
        self.running.join_next().await
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use std::sync::Mutex;
    use std::sync::mpsc;
    use std::time::Duration;

    fn job(data: Vec<u8>) -> TxJob {
        TxJob {
            source: PeerId::random(),
            id: MessageId::new(&data),
            author: None,
            sequence_number: None,
            signature: vec![],
            data,
        }
    }

    /// A check that blocks until the returned sender is dropped or sent to.
    fn gated() -> (Check, mpsc::Sender<()>) {
        let (release, gate) = mpsc::channel::<()>();
        let gate = Arc::new(Mutex::new(gate));
        let check: Check = Arc::new(move |_| {
            let _ = gate.lock().unwrap().recv();
            Ok(true)
        });
        (check, release)
    }

    #[tokio::test]
    async fn a_stuck_check_does_not_hold_up_the_caller() {
        let (check, release) = gated();
        let mut checks = TxChecks::new(check);
        // Every worker is stuck; submitting more still returns at once.
        for i in 0..TX_CHECK_WORKERS + 8 {
            assert!(checks.submit(job(vec![u8::try_from(i).unwrap()])));
        }
        assert_eq!(checks.waiting.len(), 8, "jobs ran past the worker cap");
        drop(release);
        let mut done = 0;
        while let Some(finished) = tokio::time::timeout(Duration::from_secs(30), checks.finished())
            .await
            .expect("a check never finished")
        {
            let (_, result) = finished.unwrap();
            assert!(result.unwrap());
            assert!(checks.start_waiting(|_| false).is_empty());
            done += 1;
        }
        assert_eq!(done, TX_CHECK_WORKERS + 8, "a queued check was lost");
        assert_eq!(checks.waiting_bytes, 0);
    }

    #[tokio::test]
    async fn a_full_backlog_refuses_instead_of_growing() {
        let (check, _release) = gated();
        let mut checks = TxChecks::new(check);
        for _ in 0..TX_CHECK_WORKERS + MAX_TX_CHECKS_WAITING {
            assert!(checks.submit(job(vec![0])));
        }
        assert!(
            !checks.submit(job(vec![0])),
            "the backlog grew past its count"
        );
    }

    #[tokio::test]
    async fn the_backlog_is_bounded_in_bytes() {
        let (check, _release) = gated();
        let mut checks = TxChecks::new(check);
        for _ in 0..TX_CHECK_WORKERS {
            assert!(checks.submit(job(vec![])));
        }
        let big = MAX_TX_CHECK_BYTES / 4;
        for _ in 0..4 {
            assert!(checks.submit(job(vec![0; big])));
        }
        assert!(
            !checks.submit(job(vec![0; 1])),
            "the backlog grew past its bytes"
        );
    }

    fn job_from(source: PeerId, data: Vec<u8>) -> TxJob {
        TxJob {
            source,
            ..job(data)
        }
    }

    #[tokio::test]
    async fn one_relay_cannot_fill_the_backlog() {
        let (check, _release) = gated();
        let mut checks = TxChecks::new(check);
        let flood = PeerId::random();
        for i in 0..TX_CHECK_WORKERS + MAX_TX_CHECKS_PER_SOURCE {
            let data = u32::try_from(i).unwrap().to_be_bytes().to_vec();
            assert!(checks.submit(job_from(flood, data)));
        }
        assert!(
            !checks.submit(job_from(flood, vec![0xff])),
            "one relay held more than its share of the backlog"
        );
        assert!(
            checks.submit(job_from(PeerId::random(), vec![0xfe])),
            "another relay found no room"
        );
    }

    #[tokio::test]
    async fn a_quarantined_relays_waiting_jobs_are_skipped_unchecked() {
        let checked = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&checked);
        let check: Check = Arc::new(move |data| {
            seen.lock().unwrap().push(data.to_vec());
            Ok(true)
        });
        let mut checks = TxChecks::new(check);
        let (bad, good) = (PeerId::random(), PeerId::random());
        for i in 0..TX_CHECK_WORKERS {
            assert!(checks.submit(job_from(good, vec![u8::try_from(i).unwrap()])));
        }
        assert!(checks.submit(job_from(bad, vec![0xb0])));
        assert!(checks.submit(job_from(good, vec![0xa0])));
        assert!(checks.submit(job_from(bad, vec![0xb1])));

        // One worker frees up; `bad` was quarantined while its jobs waited.
        let _ = tokio::time::timeout(Duration::from_secs(30), checks.finished())
            .await
            .expect("a check never finished");
        let skipped = checks.start_waiting(|peer| *peer == bad);
        assert_eq!(
            skipped.len(),
            1,
            "the quarantined relay's job was not skipped"
        );
        assert_eq!(skipped[0].data, vec![0xb0]);
        assert_eq!(checks.waiting.len(), 1, "more than one worker was filled");
        while let Some(done) = tokio::time::timeout(Duration::from_secs(30), checks.finished())
            .await
            .expect("a check never finished")
        {
            done.unwrap();
            for job in checks.start_waiting(|peer| *peer == bad) {
                assert_eq!(job.source, bad);
            }
        }
        let checked = checked.lock().unwrap();
        assert!(
            checked.iter().all(|data| data[0] & 0xf0 != 0xb0),
            "a quarantined relay's job was checked: {checked:?}"
        );
        assert!(checked.contains(&vec![0xa0]), "the honest job was lost");
        assert!(checks.per_source.is_empty(), "shares not released");
    }
}
