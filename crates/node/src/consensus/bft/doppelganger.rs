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
//!   After the listen the watch stays on (`go_live`), fed every frame this
//!   process signs, so a twin whose listen overlapped this one's is seen at
//!   its first signed frame and this process stops signing too.
//!
//! Neither changes what any other node accepts: both decide only whether
//! *this* node signs. Two honest nodes with different settings here agree on
//! every block.

use std::collections::BTreeMap;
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
    /// New certified rounds to observe before the listen may end early.
    /// Zero turns the listen off.
    pub rounds: u64,
    /// Shortest the listen lasts, in milliseconds, however many rounds are
    /// seen. Rounds can be replayed by anyone on the gossip network; time
    /// cannot, so this is the part of the listen nobody else can shorten.
    pub floor_ms: u64,
    /// Longest the listen lasts, in milliseconds, however few rounds were
    /// seen. Zero turns the listen off.
    pub window_ms: u64,
    /// Up to this many milliseconds, drawn at random per listen, are added to
    /// the floor, to the window, and to the moment the last round needed was
    /// seen. Two instances that start together (a shared power loss, one
    /// epoch boundary seating both) then usually end their listens at
    /// different times, and the later one sees the earlier sign. Two draws
    /// that land within one round of each other still end together, and the
    /// live watch is then what stops them, after about one round each.
    pub jitter_ms: u64,
}

impl Listen {
    /// Eight certified rounds after at least five seconds, or fifteen seconds,
    /// each plus up to five seconds of jitter. Five seconds is ten of the
    /// node's re-broadcast intervals (500 ms at the default one-second anchor
    /// timeout), so a twin on a stalled or lagging network re-sends its
    /// pending proposal several times inside even the shortest listen. Eight
    /// live rounds are eight rounds in which a running twin signs too. The
    /// window is an upper bound because every seat restarting at once sees no
    /// rounds at all, and a listen that waited for rounds would wait for ever.
    pub const DEFAULT: Self = Self {
        rounds: 8,
        floor_ms: 5_000,
        window_ms: 15_000,
        jitter_ms: 5_000,
    };

    /// No listen: sign at once, as before ADR-182.
    pub const OFF: Self = Self {
        rounds: 0,
        floor_ms: 0,
        window_ms: 0,
        jitter_ms: 0,
    };

    /// Whether a listen runs at all.
    #[must_use]
    pub const fn enabled(&self) -> bool {
        self.rounds > 0 && self.window_ms > 0
    }

    /// This listen under the no-second-restore rule: it ends only on
    /// certified rounds, never on the window, and it cannot be turned off.
    ///
    /// The window is what lets a committee that restarts all at once sign
    /// again, and it is also how an instance that heard nothing signs anyway.
    /// A node starting after a long halt, or from an old backup, is the case
    /// where that matters most: the original may still be running somewhere,
    /// and a window that ran out proves nothing about it. New certified rounds
    /// in which this key signed nothing do: they show a committee moving on
    /// without any other instance of it. When nothing can be certified
    /// without this seat (every seat restored at once), the operator states
    /// per key that this is the only copy (`--sole-instance`).
    #[must_use]
    pub const fn proving_sole(self) -> Self {
        Self {
            rounds: if self.rounds == 0 {
                Self::DEFAULT.rounds
            } else {
                self.rounds
            },
            window_ms: u64::MAX,
            ..self
        }
    }

    /// Whether this listen ends only on certified rounds
    /// ([`Listen::proving_sole`]).
    #[must_use]
    pub const fn proves_sole(&self) -> bool {
        self.window_ms == u64::MAX
    }

    /// This listen's jitter from `random`, a uniformly random `u64`: a value
    /// in `0..=jitter_ms`. The modulo bias is below 2^-40 for any jitter a
    /// person would configure, and nothing outside this node depends on it.
    #[must_use]
    pub const fn jitter_from(&self, random: u64) -> u64 {
        match self.jitter_ms.checked_add(1) {
            Some(span) => random % span,
            None => random,
        }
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
    /// A certificate for a round above every round known when the listen
    /// started and every round counted since. A certificate carries a quorum
    /// of signatures, so one Byzantine member cannot make one up, and a
    /// replayed one names a round this node already knows.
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
    /// signed: its own proposals (author = itself) and its votes. Live, the
    /// slots this process signs are added as it signs them.
    signed: BTreeMap<(u64, ValidatorId), Digest>,
    /// The chain height when the listen started. This process attested
    /// nothing above it, so an attestation from this key above it is a twin's.
    above_height: u64,
    /// Attestations this process made since it went live, by height, in
    /// `epoch`. Kept for as long as the epoch is: an attestation of this
    /// epoch is public, and any peer can re-publish it at any time (gossip
    /// ids are author and sequence number, never the data), so forgetting
    /// one this process made would let a replay of it read as a twin's.
    attested: BTreeMap<u64, [u8; 32]>,
    /// The highest round counted, starting at the highest round this node
    /// knew when the listen started. Only a certificate above it counts.
    last_round: u64,
    /// New certified rounds counted, at most `listen.rounds`.
    counted: u64,
    /// When the last round needed was counted, in ms. The listen may end
    /// on rounds only `jitter_ms` after it: rounds arrive at the same moment
    /// for two instances that started together, so without this the jitter
    /// would separate their floors and windows but not their round endings.
    rounds_met_ms: Option<u64>,
    /// This listen's jitter, from [`Start::jitter_ms`].
    jitter_ms: u64,
    /// `(floor, window)` deadlines in ms. `None` while this key is outside
    /// the committee: such a listen proves nothing (a twin outside the
    /// committee does not sign either), so it starts when the key is seated.
    clock: Option<(u64, u64)>,
    /// Past the listen: the process signs, and its own frames are added to
    /// `signed` as it does. No rounds are counted.
    live: bool,
}

/// Where a listen starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Start {
    /// The epoch whose safety log the watch compares with.
    pub epoch: u64,
    /// This key's index in that epoch's committee, if it has one.
    pub me: Option<ValidatorId>,
    /// The chain height when the listen started.
    pub above_height: u64,
    /// The highest round this node knew of when the listen started.
    pub frontier: u64,
    /// Now, in ms.
    pub now_ms: u64,
    /// This listen's jitter, from [`Listen::jitter_from`].
    pub jitter_ms: u64,
}

impl Watch {
    /// Starts a listen at `start` against a safety log holding `own`.
    #[must_use]
    pub fn new(listen: Listen, start: Start, own: &[Envelope]) -> Self {
        let mut watch = Self {
            listen,
            epoch: start.epoch,
            me: start.me,
            signed: index(own),
            above_height: start.above_height,
            attested: BTreeMap::new(),
            last_round: start.frontier.max(highest_round(own)),
            counted: 0,
            rounds_met_ms: None,
            jitter_ms: 0,
            clock: None,
            live: false,
        };
        watch.start_clock(start.now_ms, start.jitter_ms);
        watch
    }

    fn start_clock(&mut self, now_ms: u64, jitter_ms: u64) {
        self.jitter_ms = jitter_ms;
        self.clock = self.me.map(|_| {
            let at = now_ms.saturating_add(jitter_ms);
            (
                at.saturating_add(self.listen.floor_ms),
                at.saturating_add(self.listen.window_ms),
            )
        });
    }

    /// The epoch whose log this watch compares against.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The listen's settings.
    #[must_use]
    pub fn listen(&self) -> Listen {
        self.listen
    }

    /// Moves the watch to a new epoch, whose committee may place this key at
    /// another index and whose log is a different file. Rounds are counted
    /// afresh above `start.frontier`. The deadlines carry over while the key
    /// stays seated: the listen is about this process, not the epoch. A key
    /// that enters the committee here starts its listen here, so a listen
    /// spent outside the committee never lets it sign unheard.
    ///
    /// The attestations this process made are kept while the epoch stays
    /// the same (a driver replaced within an epoch, `adopt_live_watch`), and
    /// dropped when it changes: an attestation names its epoch, so the old
    /// epoch's can never match a frame this watch would act on.
    pub fn rearm(&mut self, start: Start, own: &[Envelope]) {
        let seated = self.me.is_some();
        if start.epoch != self.epoch {
            self.attested.clear();
        }
        self.epoch = start.epoch;
        self.me = start.me;
        self.signed = index(own);
        self.last_round = start.frontier.max(highest_round(own));
        self.counted = 0;
        self.rounds_met_ms = None;
        if !seated || self.me.is_none() {
            self.start_clock(start.now_ms, start.jitter_ms);
        }
    }

    /// Whether the listen is over: the floor passed, and either enough
    /// rounds were seen (and this listen's jitter has passed since the last
    /// of them) or the window is spent. Never while the key is outside the
    /// committee. A listen under [`Listen::proving_sole`] has a window that
    /// saturates at `u64::MAX` ms and so never runs out.
    #[must_use]
    pub fn done(&self, now_ms: u64) -> bool {
        let rounds_done = self
            .rounds_met_ms
            .is_some_and(|met| now_ms >= met.saturating_add(self.jitter_ms));
        self.clock
            .is_some_and(|(floor, until)| now_ms >= floor && (rounds_done || now_ms >= until))
    }

    /// Counts an authentic certificate's round, seen at `now_ms`, if it is
    /// above every round known or counted so far.
    pub fn count_round(&mut self, round: u64, now_ms: u64) {
        if round > self.last_round && self.counted < self.listen.rounds {
            self.last_round = round;
            self.counted += 1;
            if self.counted >= self.listen.rounds {
                self.rounds_met_ms = Some(now_ms);
            }
        }
    }

    /// Ends the listen: from here the watch checks the network against what
    /// this process signs, which is `own` (its safety log as it stands after
    /// booting with the key) plus every [`Watch::note_own`] and
    /// [`Watch::note_attestation`] from now on. Attestations already noted
    /// are kept (see [`Watch::rearm`]); a watch that was only listening has
    /// none, because a listening driver attests nothing.
    pub fn go_live(&mut self, own: &[Envelope]) {
        self.live = true;
        self.signed = index(own);
    }

    /// Whether the listen is over and the watch checks a signing process.
    #[must_use]
    pub fn is_live(&self) -> bool {
        self.live
    }

    /// Records a proposal or vote this process just made durable, before it
    /// is sent: its echo must not read as a twin's.
    pub fn note_own(&mut self, envelope: &Envelope) {
        if let Some((slot, digest)) = slot_of(envelope) {
            self.signed.insert(slot, digest);
        }
    }

    /// Records an attestation this process made, before it is sent.
    pub fn note_attestation(&mut self, height: u64, block: [u8; 32]) {
        self.attested.insert(height, block);
    }

    fn known(&self, round: u64, author: ValidatorId, digest: &Digest) -> bool {
        self.signed.get(&(round, author)) == Some(digest)
    }

    /// Classifies `bytes`, a gossiped frame. Unverified: see [`Seen`].
    #[must_use]
    pub fn classify(&self, bytes: &[u8]) -> Seen {
        // Outside the committee there is nothing to sight, and rounds do not
        // count toward a listen that has not started.
        let Some(me) = self.me else {
            return Seen::Nothing;
        };
        if bytes.first() == Some(&ATTEST_FRAME) {
            return match Attestation::decode(bytes) {
                Ok(a)
                    if a.validator == me
                        && a.epoch == self.epoch
                        && a.height > self.above_height
                        && self.attested.get(&a.height) != Some(&a.block) =>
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
        // A proposal or certificate is signed, and verified (`check_frame`),
        // at its vertex's epoch, not the envelope's. Committee indices and
        // keys often carry over between epochs, so a previous epoch's frame
        // re-wrapped in this epoch's envelope verifies as authentic, and it
        // is in no log this watch holds. Old certificates are public: without
        // this, any gossip peer could replay one and stop every validator
        // that is listening or live from signing. The engine ignores such a
        // frame; so does the watch.
        let vertex_epoch = match &envelope.message {
            Message::Propose { vertex, .. } => Some(vertex.epoch),
            Message::Cert(c) => Some(c.vertex.epoch),
            Message::Vote { .. } | Message::Fetch(_) => None,
        };
        if vertex_epoch.is_some_and(|e| e != self.epoch) {
            return Seen::Nothing;
        }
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
            // Proposals do not count: one member alone can sign proposals
            // for any rounds it likes. A certificate needs a quorum.
            Message::Cert(c) => self.new_round(c.vertex.round),
            _ => Seen::Nothing,
        }
    }

    fn new_round(&self, round: u64) -> Seen {
        if self.live || round <= self.last_round || self.counted >= self.listen.rounds {
            Seen::Nothing
        } else {
            Seen::Round(round)
        }
    }
}

/// The slot a proposal or vote signs, with the digest signed. A vote is
/// recorded addressed to the author of the vertex it is for.
fn slot_of(envelope: &Envelope) -> Option<((u64, ValidatorId), Digest)> {
    match &envelope.message {
        Message::Propose { vertex, .. } => Some(((vertex.round, vertex.author), vertex.digest())),
        Message::Vote { digest, round, .. } => Some(((*round, envelope.to), *digest)),
        Message::Cert(_) | Message::Fetch(_) => None,
    }
}

/// The slots a safety log says this validator signed.
fn index(own: &[Envelope]) -> BTreeMap<(u64, ValidatorId), Digest> {
    own.iter().filter_map(slot_of).collect()
}

/// The highest round a safety log signed in: this node knew of at least that
/// round before the listen began, so a certificate at or below it is old news.
fn highest_round(own: &[Envelope]) -> u64 {
    own.iter()
        .filter_map(slot_of)
        .map(|((round, _), _)| round)
        .max()
        .unwrap_or(0)
}

#[cfg(test)]
mod tests;
