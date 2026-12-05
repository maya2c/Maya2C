//! The signer across staking epochs (review of #693, Eric 2026-11-30,
//! option (a) "sign the epoch").
//!
//! DAG rounds restart at 0 in every epoch. Before this change the signer's
//! records were keyed by `(round, author)` for the validator's life, so at
//! the first epoch switch round 1 fell below the previous epoch's floor and
//! every remote-signer validator stopped signing. Now the epoch is signed
//! and the records are kept per epoch, with a window of epochs around the
//! current one.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use maya_crypto_pq::suite::{MasterSeed, validator};
use maya_signer::backend::KeystoreBackend;
use maya_signer::protection::{
    DbError, KEEP_PAST_EPOCHS, Kind, MAX_EPOCHS_AHEAD, RETAIN_ROUNDS, Refusal, SlashingDb,
};
use maya_signer::service::{Request, Response, Service, signed_message};
use tempfile::TempDir;

fn service(dir: &TempDir) -> Service<KeystoreBackend> {
    Service::new(
        KeystoreBackend::new(&MasterSeed::from_bytes([7; 32])),
        SlashingDb::open(&dir.path().join("protection.jsonl")).unwrap(),
    )
    .with_attestations(SlashingDb::open(&dir.path().join("attestations.jsonl")).unwrap())
}

fn req(kind: Kind, epoch: u64, round: u64, author: u16, tag: &[u8]) -> Request {
    Request {
        kind,
        epoch,
        round,
        author,
        digest: *blake3::hash(tag).as_bytes(),
    }
}

fn signed(r: &Response) -> bool {
    matches!(r, Response::Signed(_))
}

fn refusal(db: &mut SlashingDb, kind: Kind, epoch: u64, round: u64, tag: u8) -> Refusal {
    match db.approve(kind, epoch, round, 0, [tag; 32]) {
        Err(DbError::Refused(r)) => r,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[test]
fn the_next_epoch_signs_from_round_one_again() {
    // The CRITICAL finding: round r in epoch e, then round r (or lower) in
    // epoch e + 1. Both must sign, as proposals and as votes.
    let dir = TempDir::new().unwrap();
    let mut s = service(&dir);
    // Deep enough into epoch 4 that its floor is above round 2, which is
    // what refused the next epoch's first rounds before.
    let rounds = [1, 2, 900, 1_800, 2_700];
    for round in rounds {
        assert!(signed(&s.handle(&req(
            Kind::Vertex,
            4,
            round,
            0,
            &round.to_le_bytes()
        ))));
        assert!(signed(&s.handle(&req(
            Kind::Vote,
            4,
            round,
            2,
            b"theirs e4"
        ))));
    }
    assert_eq!(s.db().floor(Kind::Vote, 4), 2_700 - RETAIN_ROUNDS);
    for round in [1, 2, 900] {
        assert!(
            signed(&s.handle(&req(Kind::Vertex, 5, round, 0, b"e5"))),
            "proposal round {round} of the next epoch"
        );
        assert!(
            signed(&s.handle(&req(Kind::Vote, 5, round, 2, b"theirs e5"))),
            "vote round {round} of the next epoch"
        );
    }
}

#[test]
fn a_conflicting_signature_for_one_epoch_round_and_author_is_refused() {
    let dir = TempDir::new().unwrap();
    let mut s = service(&dir);
    assert!(signed(&s.handle(&req(Kind::Vote, 2, 9, 3, b"A"))));
    assert!(!signed(&s.handle(&req(Kind::Vote, 2, 9, 3, b"B"))));
    assert!(!signed(&s.handle(&req(Kind::Vertex, 2, 9, 3, b"B"))));
    // An idempotent retry still signs; the same round in another epoch is
    // another slot.
    assert!(signed(&s.handle(&req(Kind::Vote, 2, 9, 3, b"A"))));
    assert!(signed(&s.handle(&req(Kind::Vote, 3, 9, 3, b"B"))));
    // Still refused after a restart.
    drop(s);
    let mut s = service(&dir);
    assert!(!signed(&s.handle(&req(Kind::Vote, 2, 9, 3, b"C"))));
    assert!(!signed(&s.handle(&req(Kind::Vote, 3, 9, 3, b"C"))));
}

#[test]
fn an_epoch_too_far_ahead_is_refused() {
    let dir = TempDir::new().unwrap();
    let mut db = SlashingDb::open(&dir.path().join("p.jsonl")).unwrap();
    db.approve(Kind::Vote, 10, 1, 0, [1; 32]).unwrap();
    let far = 10 + MAX_EPOCHS_AHEAD + 1;
    assert_eq!(
        refusal(&mut db, Kind::Vote, far, 1, 2),
        Refusal::EpochAhead {
            epoch: far,
            current: 10
        }
    );
    assert_eq!(
        refusal(&mut db, Kind::Vertex, u64::MAX, 1, 2),
        Refusal::EpochAhead {
            epoch: u64::MAX,
            current: 10
        }
    );
    // The refusal moved nothing: the current epoch still signs.
    assert_eq!(db.current_epoch(), Some(10));
    db.approve(Kind::Vote, 10, 2, 0, [3; 32]).unwrap();
}

#[test]
fn a_signature_over_one_epoch_does_not_verify_under_another() {
    let dir = TempDir::new().unwrap();
    let mut s = service(&dir);
    let at_7 = req(Kind::Vote, 7, 3, 1, b"vertex");
    let Response::Signed(sig) = s.handle(&at_7) else {
        panic!("signed");
    };
    let public: &[u8; validator::PUBLIC_KEY_LEN] = s.public_key().try_into().unwrap();
    let sig: &[u8; validator::SIGNATURE_LEN] = sig.as_slice().try_into().unwrap();
    assert!(validator::verify(public, &signed_message(&at_7), sig));
    for epoch in [6, 8] {
        let other = Request {
            epoch,
            ..at_7.clone()
        };
        assert!(
            !validator::verify(public, &signed_message(&other), sig),
            "a signature for epoch 7 verified for epoch {epoch}"
        );
    }
}

#[test]
fn the_previous_epoch_stays_protected_and_older_ones_are_retired() {
    // Late votes of the epoch just ended are still signed, and still refuse
    // a conflict; an epoch further back is never signed again, because its
    // records are gone.
    let dir = TempDir::new().unwrap();
    let mut db = SlashingDb::open(&dir.path().join("p.jsonl")).unwrap();
    db.approve(Kind::Vote, 1, 50, 2, [1; 32]).unwrap();
    db.approve(Kind::Vote, 2, 50, 2, [1; 32]).unwrap();
    db.approve(Kind::Vote, 3, 1, 2, [1; 32]).unwrap();
    // Epoch 2 is the previous one: kept, signs, refuses a conflict.
    db.approve(Kind::Vote, 2, 51, 2, [2; 32]).unwrap();
    assert!(matches!(
        db.approve(Kind::Vote, 2, 50, 2, [9; 32]),
        Err(DbError::Refused(Refusal::Conflict { .. }))
    ));
    // Epoch 1 is retired: refused for any digest, even the one it signed.
    assert_eq!(KEEP_PAST_EPOCHS, 1);
    for tag in [1, 9] {
        assert_eq!(
            refusal(&mut db, Kind::Vote, 1, 50, tag),
            Refusal::EpochRetired {
                epoch: 1,
                oldest: 2
            }
        );
    }
}

#[test]
fn the_proposal_watermark_is_per_epoch() {
    let dir = TempDir::new().unwrap();
    let mut db = SlashingDb::open(&dir.path().join("p.jsonl")).unwrap();
    db.approve(Kind::Vertex, 1, 40, 0, [1; 32]).unwrap();
    db.approve(Kind::Vertex, 2, 1, 0, [2; 32]).unwrap();
    assert_eq!(db.watermark(Kind::Vertex, 1), Some(40));
    assert_eq!(db.watermark(Kind::Vertex, 2), Some(1));
    assert!(matches!(
        refusal(&mut db, Kind::Vertex, 1, 39, 3),
        Refusal::BelowWatermark { epoch: 1, .. }
    ));
    assert!(matches!(
        refusal(&mut db, Kind::Vertex, 2, 1, 3),
        Refusal::Conflict { epoch: 2, .. }
    ));
}

#[test]
fn catching_up_after_downtime() {
    // The catch-up rule: an honest node moves one epoch at a time, and may
    // skip one (MAX_EPOCHS_AHEAD = 2). Past that the signer will not move on a
    // node's word, because a compromised node could use it to retire the real
    // epoch; the operator opens the chain's epoch, which only moves forward.
    assert_eq!(MAX_EPOCHS_AHEAD, 2);
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("p.jsonl");
    let mut db = SlashingDb::open(&path).unwrap();
    db.approve(Kind::Vertex, 3, 900, 0, [1; 32]).unwrap();
    // Back after sitting out epoch 4: epoch 5 signs, from round 1.
    db.approve(Kind::Vertex, 5, 1, 0, [2; 32]).unwrap();
    // Back after epochs 6 to 8 went by without it: refused.
    assert_eq!(
        refusal(&mut db, Kind::Vertex, 9, 1, 3),
        Refusal::EpochAhead {
            epoch: 9,
            current: 5
        }
    );
    // The operator opens epoch 9 (signer stopped; here a reopen).
    drop(db);
    let mut db = SlashingDb::open(&path).unwrap();
    assert!(db.open_epoch(9).unwrap());
    assert!(!db.open_epoch(4).unwrap(), "never backwards");
    assert!(!db.open_epoch(9).unwrap(), "already there");
    // It survives a restart, and the node resumes mid-epoch.
    drop(db);
    let mut db = SlashingDb::open(&path).unwrap();
    assert_eq!(db.current_epoch(), Some(9));
    db.approve(Kind::Vertex, 9, 2_500, 0, [4; 32]).unwrap();
    db.approve(Kind::Vote, 8, 7, 1, [4; 32]).unwrap();
    // Everything before the previous epoch is retired.
    assert!(matches!(
        refusal(&mut db, Kind::Vertex, 5, 2, 5),
        Refusal::EpochRetired { epoch: 5, .. }
    ));
}

#[test]
fn a_compromised_node_walking_the_epoch_forward_cannot_reopen_a_slot() {
    // A node can push the signer forward one bound at a time. That retires
    // the real epoch (a liveness loss the operator undoes by moving to the
    // chain's epoch), but every slot it signed stays filled or refused.
    let dir = TempDir::new().unwrap();
    let mut s = service(&dir);
    assert!(signed(&s.handle(&req(Kind::Vertex, 1, 5, 0, b"honest"))));
    assert!(signed(&s.handle(&req(Kind::Vote, 3, 1, 0, b"walk"))));
    assert!(signed(&s.handle(&req(Kind::Vote, 5, 1, 0, b"walk"))));
    for epoch in [1, 3] {
        assert!(
            !signed(&s.handle(&req(Kind::Vertex, epoch, 5, 0, b"equivocation"))),
            "epoch {epoch}"
        );
    }
    // The walked-to slots are filled too: a second digest there is refused.
    assert!(!signed(&s.handle(&req(Kind::Vote, 5, 1, 0, b"other"))));
}

#[test]
fn attestations_keep_one_slot_per_height_across_epochs() {
    // Heights never restart, so attestations have no epoch window: one
    // block per height whatever epoch a request names, and a request naming
    // a far epoch neither fails nor moves the DAG's epoch.
    let dir = TempDir::new().unwrap();
    let mut s = service(&dir);
    assert!(signed(&s.handle(&req(Kind::Attestation, 4, 100, 2, b"B1"))));
    assert!(!signed(&s.handle(&req(
        Kind::Attestation,
        5,
        100,
        2,
        b"B2"
    ))));
    assert!(signed(&s.handle(&req(
        Kind::Attestation,
        40,
        101,
        2,
        b"B3"
    ))));
    assert!(signed(&s.handle(&req(Kind::Vote, 4, 1, 0, b"vote"))));
}

#[test]
fn a_protection_file_without_epochs_is_refused() {
    // A file from before 2026-11-30: its records cannot be placed in an
    // epoch, and guessing could forget a filled slot, so the signer refuses
    // to start on it.
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("p.jsonl");
    std::fs::write(
        &path,
        format!(
            "{{\"kind\":\"vote\",\"round\":1,\"author\":0,\"root\":\"{}\"}}\n",
            "11".repeat(32)
        ),
    )
    .unwrap();
    let err = SlashingDb::open(&path).unwrap_err();
    assert!(matches!(err, DbError::Format(_)), "{err}");
}
