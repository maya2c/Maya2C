//! Two guards against a second instance of one validator (ADR-182).
//!
//! The safety log (`store`) stops one process from signing a slot twice. It
//! cannot stop two processes holding the same key: a restored backup or VM
//! snapshot, a watchdog that starts a second copy, or a failover host brought
//! up while the old one still runs. Each opens its own log, each log is
//! honest about what *that* process signed, and between them they sign two
//! vertices for one round. That is equivocation, the one thing certification
//! exists to prevent, and with every seat on one host it is every seat at
//! once.
//!
//! - [`InstanceLock`] covers one host: an exclusive OS lock on a file in the
//!   validator's BFT directory, held for the life of the process. A second
//!   process pointed at the same directory refuses to start. The OS releases
//!   the lock when the holder exits, however it exits, so a crash leaves
//!   nothing to clean up.
//! - [`Watch`] covers the network: a validator that starts listens before it
//!   signs. A frame carrying this validator's signature for a slot its own
//!   safety log does not hold, or an attestation above the height it started
//!   at, was signed by someone else with this key. It then refuses to sign.
//!
//! Neither changes what any other node accepts: both decide only whether
//! *this* node signs. Two honest nodes with different settings here agree on
//! every block.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};

use maya_dag_bft::{Digest, Message, ValidatorId};

use super::attest::{ATTEST_FRAME, Attestation};
use super::wire::Envelope;
use crate::error::{NodeError, Result};

/// File in the BFT directory whose lock marks the directory as in use.
pub const INSTANCE_LOCK: &str = "instance.lock";

/// An exclusive lock on a validator's BFT directory, released on drop or
/// when the process exits.
#[derive(Debug)]
pub struct InstanceLock {
    /// Held only for its lock: the OS ties the lock to this handle.
    _file: File,
    path: PathBuf,
}

impl InstanceLock {
    /// Locks `bft_dir`, creating it if needed.
    ///
    /// # Errors
    ///
    /// [`NodeError::DuplicateInstance`] if another process (or another handle
    /// in this one) holds the lock; [`NodeError::Storage`] if the directory or
    /// the lock file cannot be created or locked for another reason.
    pub fn acquire(bft_dir: &Path) -> Result<Self> {
        let storage = |what: &str, path: &Path, e: &std::io::Error| {
            NodeError::Storage(format!("{what} {}: {e}", path.display()))
        };
        std::fs::create_dir_all(bft_dir).map_err(|e| storage("create", bft_dir, &e))?;
        let path = bft_dir.join(INSTANCE_LOCK);
        // Never truncated: the file is only a handle to lock, and truncating
        // one another process holds would be a write to it.
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(|e| storage("open", &path, &e))?;
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file, path }),
            Err(TryLockError::WouldBlock) => Err(NodeError::DuplicateInstance(format!(
                "{} is locked by another running process. Two processes with one validator \
                 key sign two vertices for one round, which is equivocation and is slashed. \
                 Stop the other process; do not delete the lock file",
                path.display()
            ))),
            Err(TryLockError::Error(e)) => Err(storage("lock", &path, &e)),
        }
    }

    /// The locked file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// How long a starting validator listens before it signs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Listen {
    /// Distinct rounds of live proposals from other validators to observe.
    /// Zero turns the listen off.
    pub rounds: u64,
    /// Longest the listen lasts, in milliseconds, however few rounds were
    /// seen. Zero turns the listen off.
    pub window_ms: u64,
}

impl Listen {
    /// Eight rounds, or fifteen seconds. Eight live rounds are eight rounds in
    /// which a running twin proposes too. Fifteen seconds is thirty of the
    /// node's re-broadcast intervals at the default one-second anchor
    /// timeout, so a twin on a stalled network still re-sends its pending
    /// proposal many times inside it. It is an upper bound because every
    /// seat restarting at once sees no proposals at all, and a listen that
    /// waited for rounds would then wait for ever.
    pub const DEFAULT: Self = Self {
        rounds: 8,
        window_ms: 15_000,
    };

    /// No listen: sign at once, as before ADR-182.
    pub const OFF: Self = Self {
        rounds: 0,
        window_ms: 0,
    };

    /// Whether a listen runs at all.
    #[must_use]
    pub const fn enabled(&self) -> bool {
        self.rounds > 0 && self.window_ms > 0
    }
}

/// What one frame means to a listening validator, before its signatures are
/// checked. The caller verifies the frame before acting on anything but
/// [`Seen::Nothing`], so a forged frame can neither raise the alarm nor end
/// the listen early.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Seen {
    /// Not about this validator, and no new round.
    Nothing,
    /// Another validator's proposal for a round not yet counted.
    Round(u64),
    /// Something this validator's key signed that this process did not.
    Sighting(String),
}

/// The listen's state: what this validator signed before, and what it has
/// seen since it started.
#[derive(Clone, Debug)]
pub struct Watch {
    listen: Listen,
    epoch: u64,
    me: Option<ValidatorId>,
    /// `(round, author)` slots this validator signed, with the digest
    /// signed: its own proposals (author = itself) and its votes.
    signed: BTreeMap<(u64, ValidatorId), Digest>,
    /// The chain height when the listen started. This process attested
    /// nothing above it, so an attestation from this key above it is a twin's.
    above_height: u64,
    /// Distinct rounds of authentic proposals seen, at most `listen.rounds`.
    rounds: BTreeSet<u64>,
    until_ms: u64,
}

impl Watch {
    /// Starts a listen at `now_ms` for validator `me` of `epoch`, whose
    /// safety log for that epoch holds `own`.
    #[must_use]
    pub fn new(
        listen: Listen,
        epoch: u64,
        me: Option<ValidatorId>,
        own: &[Envelope],
        above_height: u64,
        now_ms: u64,
    ) -> Self {
        Self {
            listen,
            epoch,
            me,
            signed: index(own),
            above_height,
            rounds: BTreeSet::new(),
            until_ms: now_ms.saturating_add(listen.window_ms),
        }
    }

    /// The epoch whose log this watch compares against.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Moves the watch to a new epoch, whose committee may place this key at
    /// another index and whose log is a different file. What was seen and the
    /// deadline carry over: the listen is about this process, not the epoch.
    pub fn rearm(&mut self, epoch: u64, me: Option<ValidatorId>, own: &[Envelope]) {
        self.epoch = epoch;
        self.me = me;
        self.signed = index(own);
        self.rounds.clear();
    }

    /// Whether the listen is over: enough rounds seen, or the window spent.
    #[must_use]
    pub fn done(&self, now_ms: u64) -> bool {
        self.rounds.len() >= self.needed() || now_ms >= self.until_ms
    }

    /// Counts an authentic proposal's round.
    pub fn count_round(&mut self, round: u64) {
        if self.rounds.len() < self.needed() {
            self.rounds.insert(round);
        }
    }

    /// Distinct rounds to see, as a length: a count above `usize::MAX` is never
    /// reached either way.
    fn needed(&self) -> usize {
        usize::try_from(self.listen.rounds).unwrap_or(usize::MAX)
    }

    fn known(&self, round: u64, author: ValidatorId, digest: &Digest) -> bool {
        self.signed.get(&(round, author)) == Some(digest)
    }

    /// Classifies `bytes`, a gossiped frame. Unverified: see [`Seen`].
    #[must_use]
    pub fn classify(&self, bytes: &[u8]) -> Seen {
        if bytes.first() == Some(&ATTEST_FRAME) {
            return match Attestation::decode(bytes) {
                Ok(a)
                    if Some(a.validator) == self.me
                        && a.epoch == self.epoch
                        && a.height > self.above_height =>
                {
                    Seen::Sighting(format!(
                        "an attestation of height {} by validator {} (this node started at {})",
                        a.height, a.validator, self.above_height
                    ))
                }
                _ => Seen::Nothing,
            };
        }
        let Ok(envelope) = Envelope::decode(bytes) else {
            return Seen::Nothing;
        };
        if envelope.epoch != self.epoch {
            return Seen::Nothing;
        }
        let Some(me) = self.me else {
            // Not in this epoch's committee: nothing to sight, rounds still count.
            return match envelope.message {
                Message::Propose { vertex, .. } => self.new_round(vertex.round),
                _ => Seen::Nothing,
            };
        };
        match &envelope.message {
            Message::Propose { vertex, .. } if vertex.author == me => {
                if self.known(vertex.round, me, &vertex.digest()) {
                    Seen::Nothing
                } else {
                    Seen::Sighting(format!(
                        "a proposal for round {} by validator {me} that its safety log does \
                         not hold",
                        vertex.round
                    ))
                }
            }
            Message::Propose { vertex, .. } => self.new_round(vertex.round),
            Message::Vote {
                digest,
                round,
                voter,
                ..
            } if *voter == me && !self.known(*round, envelope.to, digest) => {
                Seen::Sighting(format!(
                    "a vote in round {round} for validator {} by validator {me} that its safety \
                     log does not hold",
                    envelope.to
                ))
            }
            Message::Cert(c)
                if c.votes.contains(&me)
                    && !self.known(c.vertex.round, c.vertex.author, &c.digest()) =>
            {
                Seen::Sighting(format!(
                    "a certificate for round {} of validator {} carrying a signature by \
                     validator {me} that its safety log does not hold",
                    c.vertex.round, c.vertex.author
                ))
            }
            _ => Seen::Nothing,
        }
    }

    fn new_round(&self, round: u64) -> Seen {
        if self.rounds.contains(&round) || self.rounds.len() >= self.needed() {
            Seen::Nothing
        } else {
            Seen::Round(round)
        }
    }
}

/// The slots a safety log says this validator signed. A vote is recorded
/// addressed to the author of the vertex it is for.
fn index(own: &[Envelope]) -> BTreeMap<(u64, ValidatorId), Digest> {
    own.iter()
        .filter_map(|e| match &e.message {
            Message::Propose { vertex, .. } => {
                Some(((vertex.round, vertex.author), vertex.digest()))
            }
            Message::Vote { digest, round, .. } => Some(((*round, e.to), *digest)),
            Message::Cert(_) | Message::Fetch(_) => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use crate::consensus::bft::wire::BROADCAST;
    use maya_dag_bft::{Certificate, Vertex};

    const ME: ValidatorId = 2;

    fn vertex(round: u64, author: ValidatorId, stamp: u64) -> Vertex {
        Vertex {
            epoch: 0,
            round,
            author,
            timestamp_ms: stamp,
            parents: Vec::new(),
            batch: Vec::new(),
        }
    }

    fn propose(v: Vertex) -> Envelope {
        Envelope {
            epoch: 0,
            from: v.author,
            to: BROADCAST,
            message: Message::Propose {
                vertex: v,
                signature: vec![1],
            },
        }
    }

    fn vote(round: u64, to: ValidatorId, digest: Digest) -> Envelope {
        Envelope {
            epoch: 0,
            from: ME,
            to,
            message: Message::Vote {
                digest,
                round,
                voter: ME,
                signature: vec![1],
            },
        }
    }

    fn attestation(height: u64, validator: ValidatorId) -> Vec<u8> {
        Attestation {
            epoch: 0,
            height,
            block: [9; 32],
            validator,
            signature: vec![0; crate::crypto::validator_keys::SIGNATURE_LENGTH],
        }
        .encode()
    }

    /// The log of a validator that proposed rounds 1 and 2 and voted for
    /// validator 0's vertex of round 1.
    fn logged() -> Vec<Envelope> {
        vec![
            propose(vertex(1, ME, 10)),
            vote(1, 0, vertex(1, 0, 10).digest()),
            propose(vertex(2, ME, 20)),
        ]
    }

    fn watch() -> Watch {
        Watch::new(Listen::DEFAULT, 0, Some(ME), &logged(), 5, 1_000)
    }

    fn sighted(w: &Watch, frame: &[u8]) -> bool {
        matches!(w.classify(frame), Seen::Sighting(_))
    }

    #[test]
    fn duplicate_instance_equivocation_self_slash_own_frames_the_log_lacks_are_sighted() {
        let w = watch();
        // A proposal for a round this log never signed: a twin's.
        assert!(sighted(&w, &propose(vertex(3, ME, 30)).encode()));
        // The same round as a logged one, another vertex: a twin's equivocation.
        assert!(sighted(&w, &propose(vertex(2, ME, 21)).encode()));
        // A vote this log never cast, and one for another digest in a cast slot.
        assert!(sighted(&w, &vote(2, 0, [7; 32]).encode()));
        assert!(sighted(&w, &vote(1, 0, [7; 32]).encode()));
        // A certificate carrying this key's signature over a slot it never signed.
        let cert = Certificate {
            vertex: vertex(4, 1, 40),
            votes: vec![0, 1, ME],
            signatures: vec![vec![1]; 3],
        };
        let frame = Envelope {
            epoch: 0,
            from: 1,
            to: BROADCAST,
            message: Message::Cert(cert),
        };
        assert!(sighted(&w, &frame.encode()));
        // An attestation by this key above the height this process started at.
        assert!(sighted(&w, &attestation(6, ME)));
    }

    #[test]
    fn this_processs_own_earlier_frames_and_other_validators_are_not_sighted() {
        let w = watch();
        // Echoes of what the log holds, as a peer may re-send them.
        for e in logged() {
            assert_eq!(w.classify(&e.encode()), Seen::Nothing, "{e:?}");
        }
        let cert = Certificate {
            vertex: vertex(1, 0, 10),
            votes: vec![0, 1, ME],
            signatures: vec![vec![1]; 3],
        };
        let frame = Envelope {
            epoch: 0,
            from: 0,
            to: BROADCAST,
            message: Message::Cert(cert),
        };
        assert_eq!(w.classify(&frame.encode()), Seen::Nothing);
        // Attestations at or below the start, or by another validator.
        assert_eq!(w.classify(&attestation(5, ME)), Seen::Nothing);
        assert_eq!(w.classify(&attestation(9, 1)), Seen::Nothing);
        // Another epoch's frames are another log's business.
        let mut other = propose(vertex(9, ME, 90));
        other.epoch = 1;
        assert_eq!(w.classify(&other.encode()), Seen::Nothing);
        // Garbage is nothing, not an alarm.
        assert_eq!(w.classify(&[0xFF, 1, 2]), Seen::Nothing);
    }

    #[test]
    fn the_listen_ends_after_enough_distinct_rounds_or_the_window() {
        let mut w = Watch::new(
            Listen {
                rounds: 2,
                window_ms: 500,
            },
            0,
            Some(ME),
            &[],
            0,
            1_000,
        );
        assert!(!w.done(1_000));
        let other = |round| propose(vertex(round, 0, round)).encode();
        assert_eq!(w.classify(&other(7)), Seen::Round(7));
        w.count_round(7);
        // The same round again counts once.
        assert_eq!(w.classify(&other(7)), Seen::Nothing);
        assert!(!w.done(1_100));
        w.count_round(8);
        assert!(w.done(1_100));
        // Or the window alone, for a committee that restarts all at once.
        let idle = Watch::new(
            Listen {
                rounds: 2,
                window_ms: 500,
            },
            0,
            Some(ME),
            &[],
            0,
            1_000,
        );
        assert!(!idle.done(1_499));
        assert!(idle.done(1_500));
        assert!(!Listen::OFF.enabled());
        assert!(Listen::DEFAULT.enabled());
    }

    #[test]
    fn rearming_for_a_new_epoch_compares_with_that_epochs_log() {
        let mut w = watch();
        w.rearm(1, Some(0), &[]);
        assert_eq!(w.epoch(), 1);
        let mut frame = propose(vertex(1, 0, 10));
        frame.epoch = 1;
        frame.message = Message::Propose {
            vertex: Vertex {
                epoch: 1,
                ..vertex(1, 0, 10)
            },
            signature: vec![1],
        };
        assert!(sighted(&w, &frame.encode()), "now validator 0, log empty");
    }

    #[test]
    fn duplicate_instance_equivocation_self_slash_a_second_lock_on_one_directory_is_refused() {
        let root = tempfile::TempDir::new().unwrap();
        let dir = root.path().join("bft");
        let first = InstanceLock::acquire(&dir).unwrap();
        assert!(first.path().ends_with(INSTANCE_LOCK));
        // A second handle conflicts like a second process: on Unix `flock`
        // locks per open file description, on Windows `LockFileEx` per handle.
        let Err(err) = InstanceLock::acquire(&dir) else {
            panic!("a second instance locked a held directory");
        };
        assert!(
            matches!(err, NodeError::DuplicateInstance(ref m) if m.contains("equivocation")),
            "{err}"
        );
        drop(first);
        // Released with its holder, so a restart after a crash just works.
        InstanceLock::acquire(&dir).unwrap();
    }
}
