//! Hook X12: a checkpoint names the rules its quorum signed under (CON-23,
//! CON-24, ADR-160).
//!
//! Each test builds attestations with the node's own signing code and drives
//! the public collector, checkpoint and RPC types, so a pass means the frame,
//! the signed bytes and the quorum rule agree with each other.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use custom_l1_node::consensus::bft::attest::{Attestation, Checkpoint, Collected, Collector};
use custom_l1_node::consensus::rules::{RULES_DIGEST_GENESIS, rules_digest_at};
use custom_l1_node::core::ChainTag;
use custom_l1_node::crypto::validator_keys::{SigningKey, VerifyingKey, signing_key_from_seed};
use custom_l1_node::rpc::types::CheckpointInfo;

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
