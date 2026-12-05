//! ADR-033: a validator key held by the remote signer, as the node uses it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use custom_l1_node::core::ChainTag;
use std::net::TcpListener;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use custom_l1_node::consensus::bft::auth::MlDsaAuthenticator;
use custom_l1_node::consensus::bft::remote::{RemoteSigner, ValidatorKey};
use custom_l1_node::crypto::validator_keys::VerifyingKey;
use maya_crypto_pq::suite::MasterSeed;
use maya_dag_bft::{Authenticator, SignContext, SignKind};
use maya_signer::backend::{KeystoreBackend, SignerBackend};
use maya_signer::channel::{self, Identity};
use maya_signer::protection::SlashingDb;
use maya_signer::service::{Request, Service};

mod common;

const DEADLINE: Duration = Duration::from_secs(5);

/// The chain every vote in these tests is bound to (HIGH-4).
const TAG: ChainTag = ChainTag([0x5a; 32]);

fn seed(b: u8) -> MasterSeed {
    MasterSeed::from_bytes([b; 32])
}

/// A signer serving one connection on a loopback port, as `maya2c-signer
/// serve` does. Returns its address, the validator public key it holds and
/// its channel public key.
fn spawn_signer(
    dir: &tempfile::TempDir,
    node: &Identity,
) -> (std::net::SocketAddr, VerifyingKey, Vec<u8>, JoinHandle<()>) {
    let backend = KeystoreBackend::new(&seed(7));
    let public = VerifyingKey::from_bytes(backend.public_key().try_into().unwrap()).unwrap();
    let identity = Identity::from_seed(&seed(2));
    let pin = identity.public_key().to_vec();
    let allowed = vec![node.public_key().to_vec()];
    let db = SlashingDb::open(&dir.path().join("protection.jsonl")).unwrap();
    let attestations = SlashingDb::open(&dir.path().join("attestations.jsonl")).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let mut service = Service::new(backend, db).with_attestations(attestations);
        let (stream, _) = listener.accept().unwrap();
        let mut ch = channel::server(stream, &identity, &allowed).unwrap();
        while let Ok(frame) = ch.recv() {
            let req: Request = serde_json::from_slice(&frame).unwrap();
            ch.send(&serde_json::to_vec(&service.handle(&req)).unwrap())
                .unwrap();
        }
    });
    (addr, public, pin, handle)
}

fn vote(round: u64, author: u16) -> SignContext {
    vote_in(0, round, author)
}

fn vote_in(epoch: u64, round: u64, author: u16) -> SignContext {
    SignContext {
        kind: SignKind::Vote,
        epoch,
        round,
        author,
    }
}

#[test]
fn a_remote_signature_verifies_under_the_nodes_unchanged_verifier() {
    let dir = tempfile::tempdir().unwrap();
    let node = Identity::from_seed(&seed(1));
    let (addr, public, pin, _signer) = spawn_signer(&dir, &node);
    let remote = RemoteSigner::connect(addr, node, pin, public.clone(), DEADLINE).unwrap();

    // The validator is member 1 of a two-key committee; the other key is
    // unrelated, so a signature under the wrong index must fail.
    let other = VerifyingKey::from_bytes(
        KeystoreBackend::new(&seed(9))
            .public_key()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    let committee: Arc<[VerifyingKey]> = vec![other, public].into();
    let auth = MlDsaAuthenticator::validator(
        ValidatorKey::Remote(Arc::new(remote)),
        Arc::clone(&committee),
        TAG,
    );
    let observer = MlDsaAuthenticator::observer(committee, TAG);

    let digest = [5u8; 32];
    let sig = auth.sign(vote(3, 0), &digest);
    assert!(!sig.is_empty(), "the signer signed");
    assert!(
        observer.verify(1, 0, 3, 0, &digest, &sig),
        "every validator accepts it"
    );
    assert!(
        !observer.verify(0, 0, 3, 0, &digest, &sig),
        "under the right key only"
    );
    assert!(
        !observer.verify(1, 0, 3, 0, &[6u8; 32], &sig),
        "for this digest only"
    );
    // CT-05: the slot the signer approved is the slot the signature fills.
    assert!(
        !observer.verify(1, 0, 4, 0, &digest, &sig),
        "for this round only"
    );
    assert!(
        !observer.verify(1, 0, 3, 1, &digest, &sig),
        "for this author only"
    );
    assert!(
        !observer.verify(1, 1, 3, 0, &digest, &sig),
        "for this epoch only"
    );
}

#[test]
fn a_remote_signer_keeps_signing_across_an_epoch_switch() {
    // Review of #693 (CRITICAL, decided 2026-11-30): rounds restart at 0 in
    // every epoch. Signing deep into epoch 0 and then round 1 of epoch 1
    // used to be refused below the floor, and the validator stopped voting.
    let dir = tempfile::tempdir().unwrap();
    let node = Identity::from_seed(&seed(1));
    let (addr, public, pin, _signer) = spawn_signer(&dir, &node);
    let committee: Arc<[VerifyingKey]> = vec![public.clone()].into();
    let remote = RemoteSigner::connect(addr, node, pin, public, DEADLINE).unwrap();
    let auth = MlDsaAuthenticator::validator(
        ValidatorKey::Remote(Arc::new(remote)),
        Arc::clone(&committee),
        TAG,
    );
    let observer = MlDsaAuthenticator::observer(committee, TAG);
    for round in [1, 900, 1_800, 2_700] {
        assert!(!auth.sign(vote_in(0, round, 0), &[1; 32]).is_empty());
    }
    // Both under epoch 0's floor (1,700), which used to refuse them. Within
    // an epoch the signer still bounds how far one request may jump.
    for round in [1, 2] {
        let digest = [2; 32];
        let sig = auth.sign(vote_in(1, round, 0), &digest);
        assert!(!sig.is_empty(), "epoch 1, round {round} signed");
        assert!(observer.verify(0, 1, round, 0, &digest, &sig));
        assert!(
            !observer.verify(0, 0, round, 0, &digest, &sig),
            "an epoch 1 vote is no epoch 0 vote"
        );
    }
    // The slot is (epoch, round, author): a conflict in epoch 1 is refused,
    // and an epoch far ahead of the signer's is refused.
    assert!(auth.sign(vote_in(1, 1, 0), &[3; 32]).is_empty());
    assert!(auth.sign(vote_in(4, 1, 0), &[3; 32]).is_empty());
}

#[test]
fn the_signers_refusal_is_a_missing_vote_and_other_authors_still_sign() {
    let dir = tempfile::tempdir().unwrap();
    let node = Identity::from_seed(&seed(1));
    let (addr, public, pin, _signer) = spawn_signer(&dir, &node);
    let committee: Arc<[VerifyingKey]> = vec![public.clone()].into();
    let remote = RemoteSigner::connect(addr, node, pin, public, DEADLINE).unwrap();
    let auth =
        MlDsaAuthenticator::validator(ValidatorKey::Remote(Arc::new(remote)), committee, TAG);

    assert!(!auth.sign(vote(4, 2), &[1; 32]).is_empty());
    // A conflicting vote for the same (round, author): refused, so empty.
    assert!(auth.sign(vote(4, 2), &[2; 32]).is_empty());
    // The refusal did not break the channel: another author, same round.
    assert!(!auth.sign(vote(4, 3), &[2; 32]).is_empty());
}

#[test]
fn a_signer_that_is_not_the_pinned_one_is_refused_at_startup() {
    let dir = tempfile::tempdir().unwrap();
    let node = Identity::from_seed(&seed(1));
    let (addr, public, _pin, _signer) = spawn_signer(&dir, &node);
    let wrong_pin = Identity::from_seed(&seed(4)).public_key().to_vec();
    assert!(RemoteSigner::connect(addr, node, wrong_pin, public, DEADLINE).is_err());
}

#[test]
fn a_signer_holding_another_key_costs_votes_not_garbage() {
    let dir = tempfile::tempdir().unwrap();
    let node = Identity::from_seed(&seed(1));
    let (addr, _public, pin, _signer) = spawn_signer(&dir, &node);
    // The node is told the validator key is one the signer does not hold.
    let claimed = VerifyingKey::from_bytes(
        KeystoreBackend::new(&seed(9))
            .public_key()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    let remote = RemoteSigner::connect(addr, node, pin, claimed.clone(), DEADLINE).unwrap();
    let auth = MlDsaAuthenticator::validator(
        ValidatorKey::Remote(Arc::new(remote)),
        vec![claimed].into(),
        TAG,
    );
    assert!(auth.sign(vote(1, 0), &[9; 32]).is_empty());
}

#[test]
fn a_remote_attestation_verifies_and_a_second_block_at_its_height_is_refused() {
    use custom_l1_node::consensus::bft::attest::Attestation;
    use custom_l1_node::consensus::rules::RULES_DIGEST_GENESIS as RULES;
    use custom_l1_node::core::ChainTag;

    // ADR-038: the node asks the signer, not a key file, and the signer's own
    // record stops a second block at one height.
    let dir = tempfile::tempdir().unwrap();
    let node = Identity::from_seed(&seed(1));
    let (addr, public, pin, _signer) = spawn_signer(&dir, &node);
    let committee = vec![public.clone()];
    let key = ValidatorKey::Remote(Arc::new(
        RemoteSigner::connect(addr, node, pin, public, DEADLINE).unwrap(),
    ));
    let chain = ChainTag::from_genesis([3; 32]);

    let signature = key
        .sign_attestation(0, &chain, 0, 42, &[9; 32], &RULES)
        .expect("first attestation at height 42");
    Attestation {
        epoch: 0,
        height: 42,
        block: [9; 32],
        rules_digest: RULES,
        validator: 0,
        signature,
    }
    .verify(&chain, &committee)
    .expect("the signer signed exactly the attestation bytes");

    assert!(
        key.sign_attestation(0, &chain, 0, 42, &[8; 32], &RULES)
            .is_none()
    );
    // The same block under other rules is a second statement at one height:
    // the signer's record refuses it too (hook X12).
    assert!(
        key.sign_attestation(0, &chain, 0, 42, &[9; 32], &[0xEE; 32])
            .is_none()
    );
    assert!(
        key.sign_attestation(0, &chain, 0, 43, &[8; 32], &RULES)
            .is_some()
    );
}
