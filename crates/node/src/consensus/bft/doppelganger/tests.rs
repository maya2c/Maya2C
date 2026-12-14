//! Unit tests for the duplicate-instance guard (ADR-182), kept beside it.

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

/// Feeds `frame` as the driver does once it verified, at 1,000 ms (the
/// listens below start then): counts a round.
fn feed(w: &mut Watch, frame: &[u8]) {
    feed_at(w, frame, 1_000);
}

fn feed_at(w: &mut Watch, frame: &[u8], now_ms: u64) {
    if let Seen::Round(round) = w.classify(frame) {
        w.count_round(round, now_ms);
    }
}

/// `envelope` with its vertex moved to epoch `vertex_epoch` and the
/// envelope to `envelope_epoch`: a frame signed in one epoch, re-wrapped
/// for another.
fn rewrapped(mut envelope: Envelope, envelope_epoch: u64, vertex_epoch: u64) -> Vec<u8> {
    envelope.epoch = envelope_epoch;
    match &mut envelope.message {
        Message::Propose { vertex, .. } => vertex.epoch = vertex_epoch,
        Message::Cert(c) => c.vertex.epoch = vertex_epoch,
        Message::Vote { .. } | Message::Fetch(_) => {}
    }
    envelope.encode()
}

fn at_epoch_1(listen: Listen, frontier: u64) -> Watch {
    Watch::new(
        listen,
        Start {
            epoch: 1,
            ..start(Some(ME), frontier)
        },
        &[],
    )
}

#[test]
fn duplicate_instance_equivocation_self_slash_a_previous_epochs_frame_rewrapped_is_not_a_sighting()
{
    let w = at_epoch_1(Listen::DEFAULT, 0);
    // Signed by this key in epoch 0, in an epoch-1 envelope: the
    // signature still verifies at the vertex's epoch, so only the epoch
    // check keeps it from reading as a twin.
    let proposal = rewrapped(propose(vertex(3, ME, 30)), 1, 0);
    assert_eq!(w.classify(&proposal), Seen::Nothing);
    let cert = Envelope::decode(&cert_frame(4, 1)).unwrap();
    let mut carrying_me = cert.clone();
    if let Message::Cert(c) = &mut carrying_me.message {
        c.votes = vec![0, 1, ME];
    }
    assert_eq!(
        w.classify(&rewrapped(carrying_me.clone(), 1, 0)),
        Seen::Nothing
    );
    // Nor does an old certificate count as a new round.
    assert_eq!(w.classify(&rewrapped(cert.clone(), 1, 0)), Seen::Nothing);
    // The same frames signed in epoch 1 are what the watch is for.
    assert!(sighted(&w, &rewrapped(propose(vertex(3, ME, 30)), 1, 1)));
    assert!(sighted(&w, &rewrapped(carrying_me, 1, 1)));
    assert_eq!(w.classify(&rewrapped(cert, 1, 1)), Seen::Round(4));
    // Live, the same holds.
    let mut live = at_epoch_1(Listen::DEFAULT, 0);
    live.go_live(&[]);
    assert_eq!(live.classify(&proposal), Seen::Nothing);
}

#[test]
fn the_jitter_also_separates_listens_that_end_on_rounds() {
    let listen = Listen {
        rounds: 2,
        floor_ms: 300,
        window_ms: 60_000,
        jitter_ms: 1_000,
    };
    let with_jitter = |jitter_ms| {
        Watch::new(
            listen,
            Start {
                jitter_ms,
                ..start(Some(ME), 0)
            },
            &[],
        )
    };
    let (mut early, mut late) = (with_jitter(0), with_jitter(400));
    // Both see the same certificates at the same moments, well past
    // both floors.
    for w in [&mut early, &mut late] {
        feed_at(w, &cert_frame(1, 0), 1_900);
        feed_at(w, &cert_frame(2, 0), 2_000);
    }
    assert!(early.done(2_000));
    assert!(!late.done(2_399), "rounds ended both listens together");
    assert!(late.done(2_400));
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
fn duplicate_instance_equivocation_self_slash_a_live_watch_sights_a_twin_but_not_its_own_frames() {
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

/// ADR-182 review (round 2): the follower's certificate replay replaces the
/// signing driver and re-arms its live watch in the same epoch. Any peer can
/// re-publish an attestation this process made before the replay, so the
/// watch must still know it as its own; forgetting it stopped a rescued
/// validator at the first replay. A new epoch drops them: an attestation names
/// its epoch, so the old ones can never match.
#[test]
fn duplicate_instance_equivocation_self_slash_rearming_in_the_same_epoch_keeps_own_attestations() {
    let mut w = watch();
    w.go_live(&logged());
    w.note_attestation(6, [9; 32]);
    w.rearm(start(Some(ME), 0), &logged());
    w.go_live(&logged());
    assert_eq!(
        w.classify(&attestation(6, ME)),
        Seen::Nothing,
        "a replay of this process's own attestation read as a twin's"
    );
    // Still a twin's: another block at that height, or a height never attested.
    let mut other = Attestation::decode(&attestation(6, ME)).unwrap();
    other.block = [8; 32];
    assert!(sighted(&w, &other.encode()));
    assert!(sighted(&w, &attestation(7, ME)));

    // A new epoch starts with none: its attestations are new.
    w.rearm(
        Start {
            epoch: 1,
            ..start(Some(ME), 0)
        },
        &[],
    );
    w.go_live(&[]);
    let mut next = Attestation::decode(&attestation(6, ME)).unwrap();
    next.epoch = 1;
    assert!(sighted(&w, &next.encode()));
}

/// The no-second-restore rule: a listen proving this is the only instance
/// ends on new certified rounds and never on the window, and turning the
/// listen off does not turn this one off.
#[test]
fn duplicate_instance_equivocation_self_slash_a_restored_copy_signs_only_after_rounds_prove_it_alone()
 {
    let proving = SHORT.proving_sole();
    assert!(proving.proves_sole() && proving.enabled());
    assert!(!SHORT.proves_sole() && !Listen::DEFAULT.proves_sole());
    assert_eq!((proving.rounds, proving.floor_ms), (2, 300));
    // Heard nothing: the window an ordinary listen ends on does not end it.
    let idle = Watch::new(proving, start(Some(ME), 0), &[]);
    assert!(Watch::new(SHORT, start(Some(ME), 0), &[]).done(1_500));
    assert!(!idle.done(1_500));
    assert!(
        !idle.done(u64::MAX - 1),
        "the window ended a proving listen"
    );
    // Old or one-author rounds still prove nothing.
    let mut w = Watch::new(proving, start(Some(ME), 20), &[]);
    feed(&mut w, &cert_frame(20, 0));
    feed(&mut w, &propose(vertex(21, 1, 21)).encode());
    assert!(!w.done(1_000_000));
    // Two new certified rounds without this key: proven, after the floor.
    feed(&mut w, &cert_frame(21, 0));
    assert!(!w.done(1_000_000));
    feed(&mut w, &cert_frame(22, 1));
    assert!(!w.done(1_299));
    assert!(w.done(1_300));
    // A twin signing in those rounds is a sighting, as in any listen.
    let w = Watch::new(proving, start(Some(ME), 20), &[]);
    assert!(sighted(&w, &propose(vertex(21, ME, 21)).encode()));
    // `--doppelganger-rounds 0` cannot switch a proving listen off.
    let off = Listen::OFF.proving_sole();
    assert!(off.enabled());
    assert_eq!(off.rounds, Listen::DEFAULT.rounds);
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
