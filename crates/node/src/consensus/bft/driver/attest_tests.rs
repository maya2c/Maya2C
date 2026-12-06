//! The driver's half of the attestation safety rules, through a real
//! [`BftDriver`] and its [`SafetyStore`]: a restarted validator never signs a
//! second block at an attested height, nothing is signed that `attest.log`
//! does not hold first, and a far-ahead attestation from a peer cannot erase
//! the evidence of a double sign below the tip.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use super::{ATTEST_AHEAD, ATTEST_FRAME, Attestation, BftDriver, BftSetup, Step};
use crate::consensus::bft::builder::seal;
use crate::consensus::bft::store::{ATTEST_LOG, SafetyStore};
use crate::consensus::chain::{Chain, ChainConfig};
use crate::core::ChainTag;
use crate::core::block::{Block, BlockHeader};
use crate::crypto::pow::target_from_leading_zero_bits;
use crate::crypto::validator_keys::{SigningKey, VerifyingKey, signing_key_from_seed};
use crate::state::db::StateDB;
use maya_dag_bft::Params;
use tempfile::TempDir;

const VALIDATORS: u8 = 4;
const BLOCK_A: [u8; 32] = [0xA1; 32];
const BLOCK_B: [u8; 32] = [0xB2; 32];

fn keys() -> (Vec<Arc<SigningKey>>, Arc<[VerifyingKey]>) {
    let keys: Vec<Arc<SigningKey>> = (1..=VALIDATORS)
        .map(|i| Arc::new(signing_key_from_seed(&[i; 32]).unwrap()))
        .collect();
    let committee = keys.iter().map(|k| k.verifying_key()).collect();
    (keys, committee)
}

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

/// A chain of `height` empty blocks, each sealed for an anchor of epoch 0.
fn chain_at(root: &TempDir, height: u64) -> Chain {
    let state = Arc::new(StateDB::open(root.path().join("state")).unwrap());
    let mut chain = Chain::open(state, genesis(), ChainConfig::dag_bft()).unwrap();
    for h in 1..=height {
        let block = chain
            .candidate_block_sealed(1_000_000 + h, Vec::new(), seal(0, 2 * h))
            .unwrap();
        chain.insert_block(block).unwrap();
    }
    assert_eq!(chain.height(), height);
    chain
}

/// Validator 0's driver, booted over an `attest.log` that already holds
/// `logged`: what a restart reads back.
fn validator_zero(root: &TempDir, chain: &mut Chain, logged: Option<(u64, [u8; 32])>) -> BftDriver {
    let bft_dir = root.path().join("bft");
    if let Some((height, block)) = logged {
        let (mut store, _) = SafetyStore::open(&bft_dir, 0).unwrap();
        store.record_attestation(height, &block).unwrap();
    }
    let (signing, committee) = keys();
    let setup = BftSetup {
        epoch: 0,
        committee,
        signer: Some(Arc::clone(&signing[0]).into()),
        params: Params::default(),
    };
    BftDriver::open(&setup, &bft_dir, chain, 0).unwrap().0
}

fn attest_log_len(root: &TempDir) -> u64 {
    std::fs::metadata(root.path().join("bft").join("epoch-0").join(ATTEST_LOG))
        .unwrap()
        .len()
}

fn attestation_frames(step: &Step) -> usize {
    step.frames
        .iter()
        .filter(|f| f.first() == Some(&ATTEST_FRAME))
        .count()
}

#[test]
fn nothing_at_stake_a_restart_with_a_logged_block_refuses_a_different_one_there() {
    let root = TempDir::new().unwrap();
    let mut chain = chain_at(&root, 0);
    let mut driver = validator_zero(&root, &mut chain, Some((0, BLOCK_A)));
    let mut step = Step::default();
    driver.attest(&chain, BLOCK_B, &mut step);
    assert_eq!(attestation_frames(&step), 0, "a second block at height 0");
    assert!(
        step.notices.iter().any(|n| n.contains("not attesting")),
        "{:?}",
        step.notices
    );
}

#[test]
fn nothing_at_stake_a_restart_attests_its_logged_block_again_without_a_second_record() {
    let root = TempDir::new().unwrap();
    let mut chain = chain_at(&root, 0);
    let mut driver = validator_zero(&root, &mut chain, Some((0, BLOCK_A)));
    let before = attest_log_len(&root);
    let mut step = Step::default();
    driver.attest(&chain, BLOCK_A, &mut step);
    assert_eq!(attestation_frames(&step), 1);
    assert_eq!(attest_log_len(&root), before, "already on disk");
}

#[test]
fn nothing_at_stake_a_restart_never_attests_below_its_logged_height() {
    let root = TempDir::new().unwrap();
    let mut chain = chain_at(&root, 0);
    let mut driver = validator_zero(&root, &mut chain, Some((3, BLOCK_A)));
    let mut step = Step::default();
    driver.attest(&chain, BLOCK_A, &mut step);
    assert_eq!(attestation_frames(&step), 0, "height 0 is below 3");
}

#[test]
fn nothing_at_stake_an_attestation_the_log_did_not_take_is_never_signed() {
    let root = TempDir::new().unwrap();
    let mut chain = chain_at(&root, 0);
    let mut driver = validator_zero(&root, &mut chain, None);
    driver.store.fail_attestation_writes();
    let mut step = Step::default();
    driver.attest(&chain, BLOCK_A, &mut step);
    assert_eq!(attestation_frames(&step), 0, "record before sign");
    assert!(
        step.notices.iter().any(|n| n.contains("not recorded")),
        "{:?}",
        step.notices
    );
    assert_eq!(driver.attested, None, "nothing claimed that is not on disk");
}

#[test]
fn nothing_at_stake_a_peer_attesting_far_ahead_cannot_erase_evidence_below_the_tip() {
    // Tip 20, checkpoint at 19. A committee member attests BLOCK_A at 18,
    // signs a junk block at the highest height the driver lets in (84), then
    // BLOCK_B at 18. Pruning against the far-ahead height (84 - 64 = 20)
    // dropped its first attestation at 18, and the second came back as no
    // evidence. The double sign is at 18, not at the checkpointed 19: a
    // second block at 19 pairs with the checkpoint's own signatures whatever
    // the collector still holds, so it could not show the pruning bug.
    let root = TempDir::new().unwrap();
    let mut chain = chain_at(&root, 20);
    let mut driver = validator_zero(&root, &mut chain, None);
    let (signing, _) = keys();
    let tag = ChainTag::from_genesis(chain.genesis());
    let frame = |v: u16, height: u64, block: [u8; 32]| {
        Attestation::sign(&signing[usize::from(v)], v, &tag, 0, height, block)
            .unwrap()
            .encode()
    };
    driver
        .on_frame(&mut chain, 0, &frame(1, 18, BLOCK_A))
        .unwrap();
    for v in 1..=3 {
        driver
            .on_frame(&mut chain, 0, &frame(v, 19, BLOCK_A))
            .unwrap();
    }
    assert_eq!(driver.checkpoint().map(|c| c.height), Some(19));
    let ahead = chain.height() + ATTEST_AHEAD;
    driver
        .on_frame(&mut chain, 0, &frame(1, ahead, BLOCK_B))
        .unwrap();
    let step = driver
        .on_frame(&mut chain, 0, &frame(1, 18, BLOCK_B))
        .unwrap();
    assert!(
        step.notices
            .iter()
            .any(|n| n.contains("attested two blocks at height 18")),
        "{:?}",
        step.notices
    );
}
