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
    /// both the floor and the window. Two instances that start together (a
    /// shared power loss, one epoch boundary seating both) then end their
    /// listens at different times, and the later one sees the earlier sign.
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
    /// Attestations this process made since it went live, by height.
    attested: BTreeMap<u64, [u8; 32]>,
    /// The highest round counted, starting at the highest round this node
    /// knew when the listen started. Only a certificate above it counts.
    last_round: u64,
    /// New certified rounds counted, at most `listen.rounds`.
    counted: u64,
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
            clock: None,
            live: false,
        };
        watch.start_clock(start.now_ms, start.jitter_ms);
        watch
    }

    fn start_clock(&mut self, now_ms: u64, jitter_ms: u64) {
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
    pub fn rearm(&mut self, start: Start, own: &[Envelope]) {
        let seated = self.me.is_some();
        self.epoch = start.epoch;
        self.me = start.me;
        self.signed = index(own);
        self.attested.clear();
        self.last_round = start.frontier.max(highest_round(own));
        self.counted = 0;
        if !seated || self.me.is_none() {
            self.start_clock(start.now_ms, start.jitter_ms);
        }
    }

    /// Whether the listen is over: the floor passed, and either enough
    /// rounds were seen or the window is spent. Never while the key is
    /// outside the committee.
    #[must_use]
    pub fn done(&self, now_ms: u64) -> bool {
        self.clock.is_some_and(|(floor, until)| {
            now_ms >= floor && (self.counted >= self.listen.rounds || now_ms >= until)
        })
    }

    /// Counts an authentic certificate's round, if it is above every round
    /// known or counted so far.
    pub fn count_round(&mut self, round: u64) {
        if round > self.last_round && self.counted < self.listen.rounds {
            self.last_round = round;
            self.counted += 1;
        }
    }

    /// Ends the listen: from here the watch checks the network against what
    /// this process signs, which is `own` (its safety log as it stands after
    /// booting with the key) plus every [`Watch::note_own`] and
    /// [`Watch::note_attestation`] from now on.
    pub fn go_live(&mut self, own: &[Envelope]) {
        self.live = true;
        self.signed = index(own);
        self.attested.clear();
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

    fn start(me: Option<ValidatorId>, frontier: u64) -> Start {
        Start {
            epoch: 0,
            me,
            above_height: 5,
            frontier,
            now_ms: 1_000,
            jitter_ms: 0,
        }
    }

    fn watch() -> Watch {
        Watch::new(Listen::DEFAULT, start(Some(ME), 0), &logged())
    }

    /// Two certified rounds after a 300 ms floor, or a 500 ms window.
    const SHORT: Listen = Listen {
        rounds: 2,
        floor_ms: 300,
        window_ms: 500,
        jitter_ms: 0,
    };

    fn cert_frame(round: u64, author: ValidatorId) -> Vec<u8> {
        Envelope {
            epoch: 0,
            from: author,
            to: BROADCAST,
            message: Message::Cert(Certificate {
                vertex: vertex(round, author, round),
                votes: vec![0, 1, 3],
                signatures: vec![vec![1]; 3],
            }),
        }
        .encode()
    }

    /// Feeds `frame` as the driver does once it verified: counts a round.
    fn feed(w: &mut Watch, frame: &[u8]) {
        if let Seen::Round(round) = w.classify(frame) {
            w.count_round(round);
        }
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
    fn the_listen_ends_after_the_floor_and_enough_new_certified_rounds_or_the_window() {
        let mut w = Watch::new(SHORT, start(Some(ME), 6), &[]);
        assert!(!w.done(1_000));
        assert_eq!(w.classify(&cert_frame(7, 0)), Seen::Round(7));
        feed(&mut w, &cert_frame(7, 0));
        // The same round again, from another author, counts once.
        assert_eq!(w.classify(&cert_frame(7, 1)), Seen::Nothing);
        feed(&mut w, &cert_frame(8, 1));
        // Enough rounds, but rounds cannot cut the floor short.
        assert!(!w.done(1_299));
        assert!(w.done(1_300));
        // Or the window alone, for a committee that restarts all at once.
        let idle = Watch::new(SHORT, start(Some(ME), 0), &[]);
        assert!(!idle.done(1_499));
        assert!(idle.done(1_500));
        assert!(!Listen::OFF.enabled());
        assert!(Listen::DEFAULT.enabled());
    }

    #[test]
    fn duplicate_instance_equivocation_self_slash_replayed_or_single_author_rounds_do_not_end_the_listen()
     {
        // The node knew round 20 when it started listening.
        let mut w = Watch::new(SHORT, start(Some(ME), 20), &[]);
        // Old certificates replayed from gossip history: all at or below it.
        for round in 13..=20 {
            assert_eq!(w.classify(&cert_frame(round, 0)), Seen::Nothing, "{round}");
            feed(&mut w, &cert_frame(round, 0));
        }
        // One member's signed proposals for any rounds it likes count for nothing.
        for round in 21..=40 {
            assert_eq!(
                w.classify(&propose(vertex(round, 1, round)).encode()),
                Seen::Nothing
            );
        }
        assert!(!w.done(1_499), "replays or proposals ended the listen");
        // A new round, then one below it: counted rounds only go up.
        feed(&mut w, &cert_frame(25, 0));
        assert_eq!(w.classify(&cert_frame(24, 1)), Seen::Nothing);
        assert!(!w.done(1_499));
        // A log that signed up to round 30 knows round 30 too.
        let w = Watch::new(SHORT, start(Some(ME), 0), &[propose(vertex(30, ME, 1))]);
        assert_eq!(w.classify(&cert_frame(30, 0)), Seen::Nothing);
        assert_eq!(w.classify(&cert_frame(31, 0)), Seen::Round(31));
    }

    #[test]
    fn duplicate_instance_equivocation_self_slash_no_listen_runs_outside_the_committee() {
        // A jailed or not-yet-seated key: nothing to sight, no clock.
        let mut w = Watch::new(SHORT, start(None, 0), &[]);
        for round in 1..=10 {
            assert_eq!(w.classify(&cert_frame(round, 0)), Seen::Nothing);
        }
        assert!(!w.done(1_000_000), "a listen outside the committee ended");
        // Seated at a later epoch: the listen starts there, from scratch.
        let seated = |now_ms| Start {
            epoch: 1,
            me: Some(ME),
            above_height: 5,
            frontier: 0,
            now_ms,
            jitter_ms: 50,
        };
        w.rearm(seated(9_000), &[]);
        assert!(!w.done(9_549));
        assert!(
            w.done(9_550),
            "the window, 500 ms plus 50 ms of jitter, from 9,000"
        );
        // Seated in both epochs: the deadlines carry over.
        let mut w = Watch::new(SHORT, start(Some(ME), 0), &[]);
        w.rearm(seated(9_000), &[]);
        assert!(w.done(1_500));
    }

    #[test]
    fn duplicate_instance_equivocation_self_slash_a_live_watch_sights_a_twin_but_not_its_own_frames()
     {
        let mut w = watch();
        w.go_live(&logged());
        assert!(w.is_live());
        // What this process signs from now on, noted before it is sent.
        let mine = propose(vertex(3, ME, 30));
        w.note_own(&mine);
        let voted = vote(3, 0, vertex(3, 0, 30).digest());
        w.note_own(&voted);
        w.note_attestation(6, [9; 32]);
        assert_eq!(w.classify(&mine.encode()), Seen::Nothing);
        assert_eq!(w.classify(&voted.encode()), Seen::Nothing);
        assert_eq!(w.classify(&attestation(6, ME)), Seen::Nothing);
        // A twin signing beside it: another vertex, the next round, another block.
        assert!(sighted(&w, &propose(vertex(3, ME, 31)).encode()));
        assert!(sighted(&w, &propose(vertex(4, ME, 40)).encode()));
        assert!(sighted(&w, &attestation(7, ME)));
        // Live, nothing counts as a round.
        assert_eq!(w.classify(&cert_frame(50, 0)), Seen::Nothing);
    }

    #[test]
    fn jitter_stays_within_its_bound() {
        assert_eq!(Listen::OFF.jitter_from(u64::MAX), 0);
        assert!(Listen::DEFAULT.jitter_from(u64::MAX) <= Listen::DEFAULT.jitter_ms);
        let wide = Listen {
            jitter_ms: u64::MAX,
            ..Listen::DEFAULT
        };
        assert_eq!(wide.jitter_from(7), 7);
    }

    #[test]
    fn rearming_for_a_new_epoch_compares_with_that_epochs_log() {
        let mut w = watch();
        w.rearm(
            Start {
                epoch: 1,
                me: Some(0),
                ..start(Some(0), 0)
            },
            &[],
        );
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
