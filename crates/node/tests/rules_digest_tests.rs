//! Hook X12: a checkpoint names the rules its quorum signed under (CON-23,
//! CON-24, ADR-160).
//!
//! Each test builds attestations with the node's own signing code and drives
//! the public collector, checkpoint and RPC types, so a pass means the frame,
//! the signed bytes and the quorum rule agree with each other.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use custom_l1_node::consensus::bft::attest::{
    Attestation, Checkpoint, CheckpointBook, Collected, Collector,
};
use custom_l1_node::consensus::bft::{BftDriver, BftSetup};
use custom_l1_node::consensus::chain::ChainConfig;
use custom_l1_node::consensus::rules::{RULES_DIGEST_GENESIS, rules_digest_at};
use custom_l1_node::core::ChainTag;
use custom_l1_node::core::block::{Block, BlockHeader};
use custom_l1_node::crypto::pow::target_from_leading_zero_bits;
use custom_l1_node::crypto::validator_keys::{SigningKey, VerifyingKey, signing_key_from_seed};
use custom_l1_node::rpc::types::CheckpointInfo;
use custom_l1_node::state::db::StateDB;
use maya_dag_bft::Params;
use tempfile::TempDir;

mod common;

const CHAIN: ChainTag = ChainTag::from_genesis([0x3C; 32]);
/// What a validator built with patched constants would sign instead.
const PATCHED: [u8; 32] = [0xEE; 32];
const HEIGHT: u64 = 12;
const BLOCK: [u8; 32] = [0x21; 32];

fn committee(n: u8) -> (Vec<SigningKey>, Vec<VerifyingKey>) {
    let signing: Vec<SigningKey> = (1..=n)
        .map(|i| signing_key_from_seed(&[i; 32]).unwrap())
        .collect();
    let verifying = signing.iter().map(SigningKey::verifying_key).collect();
    (signing, verifying)
}

fn attest(signing: &[SigningKey], v: u16, rules: [u8; 32]) -> Attestation {
    Attestation::sign(&signing[usize::from(v)], v, &CHAIN, 0, HEIGHT, BLOCK, rules).unwrap()
}

#[test]
fn a_validator_running_patched_rules_does_not_count_and_is_named() {
    let (signing, keys) = committee(4);
    let ours = rules_digest_at(HEIGHT);
    let mut collector = Collector::for_epoch(0);
    for v in 0..2 {
        collector
            .add(attest(&signing, v, ours), &CHAIN, &keys, None)
            .unwrap();
    }
    let patched = attest(&signing, 3, PATCHED);
    let notice = patched
        .foreign_rules(&ours)
        .expect("a patched validator is named");
    assert!(notice.contains("validator 3"), "{notice}");
    assert!(notice.contains("eeeeeeee"), "{notice}");
    // It verifies (the signature is honest about its rules) but is held
    // under its own digest: two plus one other is no quorum of four.
    assert_eq!(
        collector.add(patched, &CHAIN, &keys, None).unwrap(),
        Collected::Counted
    );
    assert!(collector.newest().is_none());
    let Collected::Checkpoint(c) = collector
        .add(attest(&signing, 2, ours), &CHAIN, &keys, None)
        .unwrap()
    else {
        panic!("three under the rules in force are a quorum of four");
    };
    assert_eq!(c.rules_digest, ours);
    assert_eq!(c.signatures.keys().copied().collect::<Vec<_>>(), [0, 1, 2]);
    c.verify(&CHAIN, &keys, None).unwrap();
    c.check_rules().unwrap();
}

#[test]
fn a_checkpoint_with_mixed_digests_is_refused() {
    let (signing, keys) = committee(4);
    let mut signatures = BTreeMap::new();
    for v in 0..3u16 {
        signatures.insert(v, attest(&signing, v, RULES_DIGEST_GENESIS).signature);
    }
    let mut c = Checkpoint {
        epoch: 0,
        height: HEIGHT,
        block: BLOCK,
        rules_digest: RULES_DIGEST_GENESIS,
        signatures,
    };
    c.verify(&CHAIN, &keys, None).unwrap();
    // A fourth signature under other rules makes the set mixed: refused, even
    // though three honest signatures alone were a quorum.
    c.signatures
        .insert(3, attest(&signing, 3, PATCHED).signature);
    assert!(c.verify(&CHAIN, &keys, None).is_err());
    // Relabelling the checkpoint to the other digest refuses the honest three.
    c.rules_digest = PATCHED;
    assert!(c.verify(&CHAIN, &keys, None).is_err());
}

#[test]
fn a_full_node_refuses_to_import_on_a_checkpoint_under_other_rules() {
    let (signing, keys) = committee(4);
    let mut c = Checkpoint {
        epoch: 0,
        height: HEIGHT,
        block: BLOCK,
        rules_digest: PATCHED,
        signatures: BTreeMap::new(),
    };
    for v in 0..3u16 {
        c.signatures
            .insert(v, attest(&signing, v, PATCHED).signature);
    }
    // A valid quorum, but under rules this binary does not run.
    c.verify(&CHAIN, &keys, None).unwrap();
    let err = c.check_rules().unwrap_err().to_string();
    assert!(err.contains("eeeeeeee"), "{err}");
    assert!(err.contains(&format!("height {HEIGHT}")), "{err}");
}

#[test]
fn the_rpc_checkpoint_carries_the_digest_and_refuses_a_short_one() {
    let (signing, keys) = committee(4);
    let mut c = Checkpoint {
        epoch: 0,
        height: HEIGHT,
        block: BLOCK,
        rules_digest: RULES_DIGEST_GENESIS,
        signatures: BTreeMap::new(),
    };
    for v in 0..3u16 {
        c.signatures
            .insert(v, attest(&signing, v, RULES_DIGEST_GENESIS).signature);
    }
    let info = CheckpointInfo::from(&c);
    assert_eq!(info.rules_digest, hex::encode(RULES_DIGEST_GENESIS));
    let back = info.checkpoint().unwrap();
    assert_eq!(back, c);
    back.verify(&CHAIN, &keys, None).unwrap();
    let short = CheckpointInfo {
        rules_digest: "00".repeat(31),
        ..info
    };
    assert!(short.checkpoint().is_err());
}

#[test]
fn the_frame_carries_the_digest_and_a_frame_without_it_is_refused() {
    let (signing, _) = committee(1);
    let frame = attest(&signing, 0, PATCHED).encode();
    // kind, epoch, height, block, then the rules digest.
    assert_eq!(&frame[49..81], &PATCHED);
    assert_eq!(Attestation::decode(&frame).unwrap().rules_digest, PATCHED);
    // The pre-X12 layout, 32 bytes shorter, is not an attestation frame.
    let mut old = frame[..49].to_vec();
    old.extend_from_slice(&frame[81..]);
    assert!(Attestation::decode(&old).is_err());
}

#[test]
fn a_quorum_under_patched_rules_is_never_this_nodes_checkpoint() {
    // Three of four sign under other rules: a quorum, but this node neither
    // keeps it as its checkpoint nor lets the book serve it, which its own
    // catch-up would refuse.
    let (signing, keys) = committee(4);
    let mut collector = Collector::for_epoch(0);
    for v in 0..2 {
        assert_eq!(
            collector
                .add(attest(&signing, v, PATCHED), &CHAIN, &keys, None)
                .unwrap(),
            Collected::Counted
        );
    }
    assert!(matches!(
        collector
            .add(attest(&signing, 2, PATCHED), &CHAIN, &keys, None)
            .unwrap(),
        Collected::ForeignQuorum { rules_digest, .. } if rules_digest == PATCHED
    ));
    assert!(collector.newest().is_none());

    let mut signatures = BTreeMap::new();
    for v in 0..3u16 {
        signatures.insert(v, attest(&signing, v, PATCHED).signature);
    }
    let foreign = Checkpoint {
        epoch: 0,
        height: HEIGHT,
        block: BLOCK,
        rules_digest: PATCHED,
        signatures,
    };
    foreign.verify(&CHAIN, &keys, None).unwrap();
    let mut book = CheckpointBook::default();
    book.offer(&foreign);
    assert!(book.newest().is_none());
    assert!(book.of_epoch(0).is_none());
}

/// A genesis for the driver test; its id is the chain tag attesters sign.
fn genesis() -> Block {
    Block::new(
        BlockHeader {
            version: 0,
            prev_hash: [0; 32],
            state_root: [0; 32],
            timestamp: 1_000_000,
            nonce: 0,
            difficulty_target: target_from_leading_zero_bits(0),
            tx_root: [0; 32],
        },
        Vec::new(),
    )
}

#[test]
fn the_driver_names_a_validator_under_other_rules_and_never_adopts_their_quorum() {
    let root = TempDir::new().unwrap();
    let (signing, keys) = committee(4);
    let setup = BftSetup {
        epoch: 0,
        committee: keys.into(),
        signer: None,
        params: Params::default(),
    };
    let state = Arc::new(StateDB::open(root.path().join("state")).unwrap());
    let mut chain = common::open_chain(state, genesis(), ChainConfig::dag_bft()).unwrap();
    let (mut driver, _) = BftDriver::open(&setup, &root.path().join("bft"), &mut chain, 0).unwrap();
    let tag = ChainTag::from_genesis(chain.genesis());
    let frame = |v: u16| {
        Attestation::sign(&signing[usize::from(v)], v, &tag, 0, 1, BLOCK, PATCHED)
            .unwrap()
            .encode()
    };

    let first = driver.on_frame(&mut chain, 1, &frame(0)).unwrap();
    assert!(
        first
            .notices
            .iter()
            .any(|n| n.contains("validator 0") && n.contains("eeeeeeee")),
        "the log names the validator and its rules: {:?}",
        first.notices
    );
    let replay = driver.on_frame(&mut chain, 2, &frame(0)).unwrap();
    assert!(
        !replay.notices.iter().any(|n| n.contains("validator 0")),
        "a replayed frame is not said twice: {:?}",
        replay.notices
    );
    driver.on_frame(&mut chain, 3, &frame(1)).unwrap();
    let third = driver.on_frame(&mut chain, 4, &frame(2)).unwrap();
    assert!(
        third
            .notices
            .iter()
            .any(|n| n.contains("a quorum of epoch 0 attested height 1 under rules eeeeeeee")),
        "{:?}",
        third.notices
    );
    assert!(
        driver.checkpoint().is_none(),
        "a quorum under other rules is not this node's checkpoint"
    );
}

#[test]
fn a_forged_attestation_under_other_rules_is_never_named() {
    // The notice comes only after the signature verifies, so a stranger
    // cannot fill an operator's log with a validator's name.
    let root = TempDir::new().unwrap();
    let (_, keys) = committee(4);
    let setup = BftSetup {
        epoch: 0,
        committee: keys.into(),
        signer: None,
        params: Params::default(),
    };
    let state = Arc::new(StateDB::open(root.path().join("state")).unwrap());
    let mut chain = common::open_chain(state, genesis(), ChainConfig::dag_bft()).unwrap();
    let (mut driver, _) = BftDriver::open(&setup, &root.path().join("bft"), &mut chain, 0).unwrap();
    let (outsider, _) = committee(5);
    let tag = ChainTag::from_genesis(chain.genesis());
    // Validator 1's slot, signed with a key that is not validator 1's.
    let forged = Attestation::sign(&outsider[4], 1, &tag, 0, 1, BLOCK, PATCHED).unwrap();
    let step = driver.on_frame(&mut chain, 1, &forged.encode()).unwrap();
    assert!(step.notices.is_empty(), "{:?}", step.notices);
}
