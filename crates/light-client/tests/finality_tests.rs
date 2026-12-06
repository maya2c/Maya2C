//! Finality light client: quorum checkpoints, committee handoffs, trusted period (ADR-089).
//!
//! Checkpoints are signed with the node's own attestation code, and every
//! committee handoff is proven against a state root computed by a real
//! `StateDB`. A pass here means the node's prover and this client agree.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use custom_l1_node::consensus::bft::attest::{Attestation, Checkpoint};
use custom_l1_node::core::{BlockHeader, ChainTag};
use custom_l1_node::crypto::validator_keys::{SigningKey, VerifyingKey, signing_key_from_seed};
use custom_l1_node::state::committee_votes::CommitteeVotes;
use custom_l1_node::state::merkle::{account_leaf, merkle_path, merkle_root, verify_path};
use custom_l1_node::state::proof::StateLayer;
use custom_l1_node::state::staking::encode_key_value;
use custom_l1_node::state::staking::{
    STATE_KEY, committee_record, committee_weights_record, decode_committee, encode_committee,
    key_record, validator_id,
};
use custom_l1_node::state::{Account, Address, StateDB};
use maya_light_client::LightClientError;
use maya_light_client::finality::{EpochHandoff, FinalityClient, TrustAnchor, TrustPolicy};
use maya_light_client::record::{RecordProof, record_leaf};
use tempfile::TempDir;

const CHAIN: ChainTag = ChainTag::from_genesis([0x5A; 32]);
const OTHER_CHAIN: ChainTag = ChainTag::from_genesis([0xA5; 32]);
const WINDOW: u64 = 1_000;
const UNBONDING: u64 = 10_000;
const ACCOUNT: Address = [0x42; 32];

fn members(seeds: std::ops::RangeInclusive<u8>) -> (Vec<SigningKey>, Vec<VerifyingKey>) {
    let signing: Vec<SigningKey> = seeds
        .map(|i| signing_key_from_seed(&[i; 32]).unwrap())
        .collect();
    let verifying = signing.iter().map(SigningKey::verifying_key).collect();
    (signing, verifying)
}

fn policy() -> TrustPolicy {
    TrustPolicy::new(WINDOW, UNBONDING).unwrap()
}

/// An anchor whose committee, on a weighted chain, has one validator per
/// operator, so every voter holds a seat.
fn anchor(committee: Vec<VerifyingKey>, weights: Option<Vec<u64>>) -> TrustAnchor {
    anchor_with(committee, weights.map(CommitteeVotes::every_voter_seated))
}

fn anchor_with(committee: Vec<VerifyingKey>, votes: Option<CommitteeVotes>) -> TrustAnchor {
    TrustAnchor {
        epoch: 0,
        height: 0,
        block: [0; 32],
        committee,
        votes,
    }
}

fn header(state_root: [u8; 32], stamp: u64) -> BlockHeader {
    BlockHeader {
        version: 0,
        prev_hash: [0; 32],
        state_root,
        timestamp: 1_756_252_800 + stamp,
        nonce: 0,
        difficulty_target: [0xFF; 32],
        tx_root: [0; 32],
    }
}

/// A checkpoint at `height` on `header`'s block, signed by `signers` (indices).
fn checkpoint(
    signing: &[SigningKey],
    chain: &ChainTag,
    epoch: u64,
    height: u64,
    block: [u8; 32],
    signers: &[u16],
) -> Checkpoint {
    let signatures = signers
        .iter()
        .map(|&v| {
            let att = Attestation::sign(&signing[usize::from(v)], v, chain, epoch, height, block)
                .unwrap();
            (v, att.signature)
        })
        .collect();
    Checkpoint {
        epoch,
        height,
        block,
        signatures,
    }
}

// ---------------------------------------------------------------------------
// quorum and checkpoint rules (no state)
// ---------------------------------------------------------------------------

#[test]
fn a_quorum_of_the_trusted_committee_is_accepted_and_advances_the_height() {
    let (signing, verifying) = members(1..=7);
    let mut client = FinalityClient::new(CHAIN, policy(), anchor(verifying, None)).unwrap();
    let h = header([1; 32], 10);
    // Seven members tolerate two faults, so the quorum is five.
    let cp = checkpoint(&signing, &CHAIN, 0, 10, h.id(), &[0, 1, 2, 3, 4]);
    client.accept_checkpoint(&cp, &h, 10).unwrap();
    assert_eq!(client.height(), 10);
}

#[test]
fn a_checkpoint_short_of_quorum_is_refused_and_moves_nothing() {
    let (signing, verifying) = members(1..=7);
    let mut client = FinalityClient::new(CHAIN, policy(), anchor(verifying, None)).unwrap();
    let h = header([1; 32], 10);
    let cp = checkpoint(&signing, &CHAIN, 0, 10, h.id(), &[0, 1, 2, 3]);
    assert!(matches!(
        client.accept_checkpoint(&cp, &h, 10),
        Err(LightClientError::CheckpointRejected(_))
    ));
    assert_eq!(
        client.height(),
        0,
        "a refused checkpoint must not move the client"
    );
}

#[test]
fn a_forged_signature_inside_an_otherwise_full_quorum_is_refused() {
    let (signing, verifying) = members(1..=7);
    let mut client = FinalityClient::new(CHAIN, policy(), anchor(verifying, None)).unwrap();
    let h = header([1; 32], 10);
    let mut cp = checkpoint(&signing, &CHAIN, 0, 10, h.id(), &[0, 1, 2, 3, 4]);
    cp.signatures.get_mut(&2).unwrap()[0] ^= 1;
    assert!(matches!(
        client.accept_checkpoint(&cp, &h, 10),
        Err(LightClientError::CheckpointRejected(_))
    ));
}

#[test]
fn a_copied_signature_under_a_second_index_does_not_count_twice() {
    let (signing, verifying) = members(1..=7);
    let mut client = FinalityClient::new(CHAIN, policy(), anchor(verifying, None)).unwrap();
    let h = header([1; 32], 10);
    // Four real signers, plus member 0's signature replayed under index 4.
    // Head count would reach the quorum of five; the replayed signature does
    // not verify under member 4's key, so it is refused.
    let mut cp = checkpoint(&signing, &CHAIN, 0, 10, h.id(), &[0, 1, 2, 3]);
    let replay = cp.signatures[&0].clone();
    cp.signatures.insert(4, replay);
    assert!(matches!(
        client.accept_checkpoint(&cp, &h, 10),
        Err(LightClientError::CheckpointRejected(_))
    ));
}

#[test]
fn cheap_seats_make_a_head_quorum_but_never_a_stake_quorum() {
    // ADR-040 part 2: three seats of stake 1 against one seat of stake 10.
    let (signing, verifying) = members(1..=4);
    let cheap = [0u16, 1, 2];
    let h = header([1; 32], 10);
    let cp = checkpoint(&signing, &CHAIN, 0, 10, h.id(), &cheap);

    let mut heads = FinalityClient::new(CHAIN, policy(), anchor(verifying.clone(), None)).unwrap();
    heads.accept_checkpoint(&cp, &h, 10).unwrap();

    let mut stake =
        FinalityClient::new(CHAIN, policy(), anchor(verifying, Some(vec![1, 1, 1, 10]))).unwrap();
    assert!(matches!(
        stake.accept_checkpoint(&cp, &h, 10),
        Err(LightClientError::CheckpointRejected(_))
    ));
}

#[test]
fn stake_on_a_few_seats_is_never_a_checkpoint_quorum() {
    // ADR-040 amendment 2026-11-24, the dual quorum: four addresses of ten
    // hold 80% of the stake. The light client refuses their checkpoint,
    // because four seats are short of the seven a quorum needs, and accepts
    // one that three more seats complete.
    let (signing, verifying) = members(1..=10);
    let weights = vec![200, 200, 200, 200, 34, 33, 33, 33, 33, 34];
    let h = header([1; 32], 10);
    let mut client =
        FinalityClient::new(CHAIN, policy(), anchor(verifying, Some(weights))).unwrap();
    let heavy = checkpoint(&signing, &CHAIN, 0, 10, h.id(), &[0, 1, 2, 3]);
    assert!(matches!(
        client.accept_checkpoint(&heavy, &h, 10),
        Err(LightClientError::CheckpointRejected(_))
    ));
    assert_eq!(client.height(), 0, "a refused checkpoint moved the client");
    let full = checkpoint(&signing, &CHAIN, 0, 10, h.id(), &[0, 1, 2, 3, 4, 5, 6]);
    client.accept_checkpoint(&full, &h, 10).unwrap();
    assert_eq!(client.height(), 10);
}

#[test]
fn a_checkpoint_from_another_epoch_is_refused() {
    let (signing, verifying) = members(1..=4);
    let mut client = FinalityClient::new(CHAIN, policy(), anchor(verifying, None)).unwrap();
    let h = header([1; 32], 10);
    let cp = checkpoint(&signing, &CHAIN, 1, 10, h.id(), &[0, 1, 2]);
    assert_eq!(
        client.accept_checkpoint(&cp, &h, 10),
        Err(LightClientError::WrongEpoch {
            expected: 0,
            got: 1
        })
    );
}

#[test]
fn a_quorum_signed_for_another_chain_is_refused() {
    let (signing, verifying) = members(1..=4);
    let mut client = FinalityClient::new(CHAIN, policy(), anchor(verifying, None)).unwrap();
    let h = header([1; 32], 10);
    let cp = checkpoint(&signing, &OTHER_CHAIN, 0, 10, h.id(), &[0, 1, 2]);
    assert!(matches!(
        client.accept_checkpoint(&cp, &h, 10),
        Err(LightClientError::CheckpointRejected(_))
    ));
}

#[test]
fn a_header_that_does_not_hash_to_the_checkpoint_block_is_refused() {
    let (signing, verifying) = members(1..=4);
    let mut client = FinalityClient::new(CHAIN, policy(), anchor(verifying, None)).unwrap();
    let signed = header([1; 32], 10);
    let offered = header([2; 32], 10);
    let cp = checkpoint(&signing, &CHAIN, 0, 10, signed.id(), &[0, 1, 2]);
    assert_eq!(
        client.accept_checkpoint(&cp, &offered, 10),
        Err(LightClientError::HeaderMismatch(10))
    );
}

#[test]
fn a_checkpoint_older_than_the_trusted_period_is_refused() {
    let (signing, verifying) = members(1..=4);
    let mut client = FinalityClient::new(CHAIN, policy(), anchor(verifying, None)).unwrap();
    let now = 5_000;
    let old = header([1; 32], 1);
    let cp_old = checkpoint(&signing, &CHAIN, 0, 3_000, old.id(), &[0, 1, 2]);
    assert_eq!(
        client.accept_checkpoint(&cp_old, &old, now),
        Err(LightClientError::StaleCheckpoint {
            height: 3_000,
            floor: 4_000
        })
    );
    let fresh = header([1; 32], 2);
    let cp_fresh = checkpoint(&signing, &CHAIN, 0, 4_500, fresh.id(), &[0, 1, 2]);
    client.accept_checkpoint(&cp_fresh, &fresh, now).unwrap();
}

#[test]
fn a_checkpoint_below_one_already_accepted_is_refused() {
    let (signing, verifying) = members(1..=4);
    let mut client = FinalityClient::new(CHAIN, policy(), anchor(verifying, None)).unwrap();
    let h10 = header([1; 32], 10);
    client
        .accept_checkpoint(
            &checkpoint(&signing, &CHAIN, 0, 10, h10.id(), &[0, 1, 2]),
            &h10,
            10,
        )
        .unwrap();
    let h9 = header([3; 32], 9);
    let rollback = checkpoint(&signing, &CHAIN, 0, 9, h9.id(), &[0, 1, 2]);
    assert_eq!(
        client.accept_checkpoint(&rollback, &h9, 10),
        Err(LightClientError::StaleCheckpoint {
            height: 9,
            floor: 10
        })
    );
}

#[test]
fn a_trusted_period_must_be_positive_and_shorter_than_unbonding() {
    assert!(TrustPolicy::new(0, UNBONDING).is_err());
    assert!(TrustPolicy::new(UNBONDING, UNBONDING).is_err());
    assert!(TrustPolicy::new(UNBONDING + 1, UNBONDING).is_err());
    assert!(TrustPolicy::new(UNBONDING - 1, UNBONDING).is_ok());
}

#[test]
fn decision_23_the_launch_trusted_period_is_one_epoch_short_of_833() {
    // Owner decision 2026-11-30 #23: 833-epoch unbonding at launch. Evidence
    // of epoch e lands through e + 832 (STK-21), so a client trusts 832 epochs.
    let launch = TrustPolicy::launch(3_600).unwrap();
    assert_eq!(launch.trusting_period(), 832 * 3_600);
    assert_eq!(
        launch,
        TrustPolicy::for_unbonding(
            custom_l1_node::genesis::StakingRules::LAUNCH_UNBONDING_EPOCHS,
            3_600
        )
        .unwrap()
    );
    // One epoch of unbonding leaves nothing to trust; a zero epoch or an
    // overflowing product is refused rather than wrapped.
    assert!(TrustPolicy::for_unbonding(1, 3_600).is_err());
    assert!(TrustPolicy::for_unbonding(833, 0).is_err());
    assert!(TrustPolicy::for_unbonding(u64::MAX, 2).is_err());
}

// ---------------------------------------------------------------------------
// committee rotation against real state
// ---------------------------------------------------------------------------

/// A node's staking records, written as the node writes them, in a real
/// `StateDB`. `records` mirrors the `k:` layer so proofs can be built.
struct Node {
    db: StateDB,
    records: BTreeMap<Vec<u8>, Vec<u8>>,
    _dir: TempDir,
}

impl Node {
    fn new() -> Self {
        let dir = TempDir::new().expect("temp dir");
        let db = StateDB::open(dir.path()).expect("open");
        db.bind_chain(CHAIN).expect("bind");
        db.put_account(
            &ACCOUNT,
            &Account {
                balance: 1_000u64.into(),
                nonce: 0,
            },
        )
        .expect("fund");
        let mut node = Self {
            db,
            records: BTreeMap::new(),
            _dir: dir,
        };
        node.put(STATE_KEY.to_vec(), vec![0xC0; 16]);
        node
    }

    fn put(&mut self, key: Vec<u8>, value: Vec<u8>) {
        self.db.raw_put_for_test(&key, &value).expect("write");
        self.records.insert(key, value);
    }

    /// What the node writes when `epoch` begins: its committee, its keys and,
    /// on a weighted chain, its votes (`staking_exec.rs`, epoch boundary),
    /// here with one validator per operator, so every voter holds a seat.
    fn commit_epoch(&mut self, epoch: u64, keys: &[VerifyingKey], weights: Option<&[u64]>) {
        let votes = weights.map(|w| CommitteeVotes::every_voter_seated(w.to_vec()));
        self.commit_epoch_with(epoch, keys, votes.as_ref());
    }

    fn commit_epoch_with(
        &mut self,
        epoch: u64,
        keys: &[VerifyingKey],
        votes: Option<&CommitteeVotes>,
    ) {
        let ids: Vec<[u8; 32]> = keys.iter().map(|k| validator_id(&k.to_bytes())).collect();
        self.put(committee_record(epoch), encode_committee(&ids));
        for (id, key) in ids.iter().zip(keys) {
            self.put(key_record(id), encode_key_value(&key.to_bytes()));
        }
        if let Some(v) = votes {
            self.put(committee_weights_record(epoch), v.encode());
        }
    }

    /// A header committing to the node's current state.
    fn header(&self, stamp: u64) -> BlockHeader {
        header(self.db.state_root().expect("root"), stamp)
    }

    fn prove(&self, key: &[u8]) -> RecordProof {
        let index = self
            .records
            .keys()
            .position(|k| k == key)
            .expect("record exists");
        let leaves: Vec<[u8; 32]> = self
            .records
            .iter()
            .map(|(k, v)| record_leaf(k, v))
            .collect();
        RecordProof {
            key: key.to_vec(),
            value: self.records[key].clone(),
            path: merkle_path(&leaves, index).expect("path"),
        }
    }

    /// The handoff to `next`, proven against the state as it stands now.
    fn handoff(&self, header: BlockHeader, checkpoint: Checkpoint, next: u64) -> EpochHandoff {
        let proof = self
            .db
            .account_proof(&ACCOUNT)
            .expect("proof")
            .expect("account");
        let accounts_root = verify_path(&account_leaf(&ACCOUNT, &proof.account), &proof.path);
        let ids = decode_committee(&self.records[&committee_record(next)]).expect("ids");
        let votes_key = committee_weights_record(next);
        EpochHandoff {
            checkpoint,
            header,
            accounts_root,
            layers: proof.layers,
            committee: self.prove(&committee_record(next)),
            votes: self
                .records
                .contains_key(&votes_key)
                .then(|| self.prove(&votes_key)),
            keys: ids.iter().map(|id| self.prove(&key_record(id))).collect(),
        }
    }
}

#[test]
fn the_ported_leaf_reproduces_the_node_staking_root() {
    // The light client re-derives each record's leaf; the node computed the
    // staking layer root in its own state root. They must agree.
    let (_, keys) = members(11..=13);
    let mut node = Node::new();
    node.commit_epoch(1, &keys, None);
    let proof = node.db.account_proof(&ACCOUNT).unwrap().unwrap();
    let staking = proof
        .layers
        .iter()
        .find(|d| d.layer == StateLayer::Staking)
        .expect("staking layer present");
    let leaves: Vec<[u8; 32]> = node
        .records
        .iter()
        .map(|(k, v)| record_leaf(k, v))
        .collect();
    assert_eq!(merkle_root(&leaves), staking.root);
}

/// Epoch 0 (four members) hands off to epoch 1 (five), which hands off to
/// epoch 2 (three). Returns the client's two handoffs, ready to replay.
fn three_epoch_chain() -> (FinalityClient, EpochHandoff, EpochHandoff, Vec<SigningKey>) {
    let (signing0, keys0) = members(1..=4);
    let (signing1, keys1) = members(11..=15);
    let (_, keys2) = members(21..=23);
    let mut node = Node::new();

    node.commit_epoch(1, &keys1, None);
    let h1 = node.header(10);
    let cp1 = checkpoint(&signing0, &CHAIN, 0, 10, h1.id(), &[0, 1, 2]);
    let ho1 = node.handoff(h1, cp1, 1);

    node.commit_epoch(2, &keys2, None);
    let h2 = node.header(20);
    let cp2 = checkpoint(&signing1, &CHAIN, 1, 20, h2.id(), &[0, 1, 2, 3]);
    let ho2 = node.handoff(h2, cp2, 2);

    let client = FinalityClient::new(CHAIN, policy(), anchor(keys0, None)).unwrap();
    (client, ho1, ho2, signing0)
}

#[test]
fn committee_rotation_follows_three_epochs_from_genesis() {
    let (mut client, ho1, ho2, _) = three_epoch_chain();
    client.advance(&ho1, 10).unwrap();
    assert_eq!((client.epoch(), client.committee().len()), (1, 5));
    client.advance(&ho2, 20).unwrap();
    assert_eq!((client.epoch(), client.committee().len()), (2, 3));
}

#[test]
fn a_handoff_signed_by_the_wrong_committee_is_refused() {
    let (mut client, mut ho1, _, _) = three_epoch_chain();
    // Re-sign the epoch-0 checkpoint with epoch-1 keys: a valid quorum of the
    // wrong committee must not move the trusted committee.
    let (signing1, _) = members(11..=15);
    ho1.checkpoint = checkpoint(&signing1, &CHAIN, 0, 10, ho1.header.id(), &[0, 1, 2, 3]);
    assert!(matches!(
        client.advance(&ho1, 10),
        Err(LightClientError::CheckpointRejected(_))
    ));
    assert_eq!(client.epoch(), 0);
}

#[test]
fn a_committee_record_altered_after_the_state_root_is_refused() {
    let (mut client, mut ho1, _, _) = three_epoch_chain();
    ho1.committee.value[8] ^= 1;
    assert!(matches!(
        client.advance(&ho1, 10),
        Err(LightClientError::RotationRejected(_))
    ));
}

#[test]
fn a_key_that_does_not_hash_to_its_validator_id_is_refused() {
    let (signing0, keys0) = members(1..=4);
    let (_, keys1) = members(11..=15);
    let mut node = Node::new();
    node.commit_epoch(1, &keys1, None);
    // The record under member 0's id now holds member 1's key.
    let id0 = validator_id(&keys1[0].to_bytes());
    node.put(key_record(&id0), encode_key_value(&keys1[1].to_bytes()));
    let h1 = node.header(10);
    let cp1 = checkpoint(&signing0, &CHAIN, 0, 10, h1.id(), &[0, 1, 2]);
    let ho1 = node.handoff(h1, cp1, 1);

    let mut client = FinalityClient::new(CHAIN, policy(), anchor(keys0, None)).unwrap();
    assert!(matches!(
        client.advance(&ho1, 10),
        Err(LightClientError::RotationRejected(_))
    ));
}

#[test]
fn a_handoff_whose_state_does_not_fold_to_the_header_root_is_refused() {
    let (mut client, mut ho1, _, _) = three_epoch_chain();
    ho1.accounts_root[0] ^= 1;
    assert!(matches!(
        client.advance(&ho1, 10),
        Err(LightClientError::RotationRejected(_))
    ));
}

/// `check_order` walks `LAYER_ORDER`; it listed `up:` before `sl:` while the
/// node folds `sl:` first, so a handoff from a state holding both was refused.
/// `sl:order-test` is not a key the chain writes (its one `sl:` key switches
/// the accounts to a sparse tree, which has no account proof); it is here to
/// put the layer in the fold.
#[test]
fn a_handoff_from_a_state_holding_stateless_and_upgrade_records_is_accepted() {
    let (signing0, keys0) = members(1..=4);
    let (_, keys1) = members(11..=15);
    let mut node = Node::new();
    node.commit_epoch(1, &keys1, None);
    node.db
        .raw_put_for_test(b"sl:order-test", b"x")
        .expect("sl record");
    node.db
        .raw_put_for_test(b"up:order-test", b"x")
        .expect("up record");
    let h1 = node.header(10);
    let cp1 = checkpoint(&signing0, &CHAIN, 0, 10, h1.id(), &[0, 1, 2]);
    let ho1 = node.handoff(h1, cp1, 1);
    let layers: Vec<StateLayer> = ho1.layers.iter().map(|d| d.layer).collect();
    assert!(
        layers.contains(&StateLayer::Stateless) && layers.contains(&StateLayer::UpgradeSchedule),
        "the handoff must carry both layers: {layers:?}"
    );

    let mut client = FinalityClient::new(CHAIN, policy(), anchor(keys0, None)).unwrap();
    client.advance(&ho1, 10).expect("the handoff is accepted");
    assert_eq!(client.epoch(), 1);
}

#[test]
fn a_handoff_naming_another_epoch_record_is_refused() {
    let (mut client, mut ho1, _, _) = three_epoch_chain();
    ho1.committee.key = committee_record(5);
    assert!(matches!(
        client.advance(&ho1, 10),
        Err(LightClientError::RotationRejected(_))
    ));
}

#[test]
fn a_weighted_chain_refuses_a_handoff_that_drops_its_weights() {
    let (signing0, keys0) = members(1..=4);
    let (_, keys1) = members(11..=15);
    let mut node = Node::new();
    node.commit_epoch(1, &keys1, Some(&[2, 2, 2, 2, 2]));
    let h1 = node.header(10);
    let cp1 = checkpoint(&signing0, &CHAIN, 0, 10, h1.id(), &[0, 1, 2, 3]);
    let mut ho1 = node.handoff(h1, cp1, 1);
    assert!(ho1.votes.is_some(), "the node wrote votes for epoch 1");
    ho1.votes = None;

    let weights0 = vec![1, 1, 1, 10];
    let mut client = FinalityClient::new(CHAIN, policy(), anchor(keys0, Some(weights0))).unwrap();
    assert!(matches!(
        client.advance(&ho1, 10),
        Err(LightClientError::RotationRejected(_))
    ));
}

#[test]
fn a_weighted_chain_rotates_with_the_weights_the_node_committed() {
    let (signing0, keys0) = members(1..=4);
    let (_, keys1) = members(11..=15);
    let mut node = Node::new();
    node.commit_epoch(1, &keys1, Some(&[2, 2, 2, 2, 2]));
    let h1 = node.header(10);
    let cp1 = checkpoint(&signing0, &CHAIN, 0, 10, h1.id(), &[0, 1, 2, 3]);
    let ho1 = node.handoff(h1, cp1, 1);

    let mut client =
        FinalityClient::new(CHAIN, policy(), anchor(keys0, Some(vec![1, 1, 1, 10]))).unwrap();
    client.advance(&ho1, 10).unwrap();
    assert_eq!(
        client.votes().map(CommitteeVotes::weights),
        Some(&[2, 2, 2, 2, 2][..])
    );
}

/// STK-24 through a rotation: the next committee's record seats one
/// validator of the operator that runs members 4, 5 and 6. A checkpoint that
/// has the weight but only three of the five seats is refused, though counted
/// per validator it had five of seven; one with four seats is accepted.
#[test]
fn a_rotated_committee_counts_the_seats_its_record_names() {
    let (signing0, keys0) = members(1..=4);
    let (signing1, keys1) = members(11..=17);
    let mut node = Node::new();
    let seats = vec![true, true, true, true, true, false, false];
    let votes = CommitteeVotes::new(vec![10; 7], seats).unwrap();
    node.commit_epoch_with(1, &keys1, Some(&votes));
    let h1 = node.header(10);
    let cp1 = checkpoint(&signing0, &CHAIN, 0, 10, h1.id(), &[0, 1, 2, 3]);
    let ho1 = node.handoff(h1, cp1, 1);
    let mut client =
        FinalityClient::new(CHAIN, policy(), anchor(keys0, Some(vec![1, 1, 1, 1]))).unwrap();
    client.advance(&ho1, 10).unwrap();
    assert_eq!(client.votes(), Some(&votes));

    let h = header([7; 32], 20);
    let one_operator = checkpoint(&signing1, &CHAIN, 1, 20, h.id(), &[2, 3, 4, 5, 6]);
    assert!(matches!(
        client.accept_checkpoint(&one_operator, &h, 20),
        Err(LightClientError::CheckpointRejected(_))
    ));
    let four_seats = checkpoint(&signing1, &CHAIN, 1, 20, h.id(), &[0, 1, 2, 3, 5]);
    client.accept_checkpoint(&four_seats, &h, 20).unwrap();
    assert_eq!(client.height(), 20);
}

/// Votes the engine would refuse (voters, none of them seated) are refused at
/// the rotation and in an anchor, never adopted and found out later.
#[test]
fn votes_with_no_seat_are_refused_at_the_rotation_and_in_an_anchor() {
    let (signing0, keys0) = members(1..=4);
    let (_, keys1) = members(11..=15);
    let mut node = Node::new();
    let unseated = CommitteeVotes::new(vec![2; 5], vec![false; 5]).unwrap();
    node.commit_epoch_with(1, &keys1, Some(&unseated));
    let h1 = node.header(10);
    let cp1 = checkpoint(&signing0, &CHAIN, 0, 10, h1.id(), &[0, 1, 2, 3]);
    let ho1 = node.handoff(h1, cp1, 1);
    let mut client =
        FinalityClient::new(CHAIN, policy(), anchor(keys0.clone(), Some(vec![1; 4]))).unwrap();
    assert!(matches!(
        client.advance(&ho1, 10),
        Err(LightClientError::RotationRejected(_))
    ));
    assert_eq!(client.epoch(), 0);
    let refused = CommitteeVotes::new(vec![1; 4], vec![false; 4]).unwrap();
    assert!(matches!(
        FinalityClient::new(CHAIN, policy(), anchor_with(keys0, Some(refused))),
        Err(LightClientError::TrustConfig(_))
    ));
}

/// A committee with no members has zero thresholds, so the empty set of
/// signatures would be a quorum of it and every later checkpoint would
/// verify. The rotation refuses it, weighted or not.
#[test]
fn an_empty_next_committee_is_refused_at_the_rotation() {
    let (signing0, keys0) = members(1..=4);
    for weighted in [false, true] {
        let mut node = Node::new();
        let none = CommitteeVotes::every_voter_seated(Vec::new());
        node.commit_epoch_with(1, &[], weighted.then_some(&none));
        let h1 = node.header(10);
        let cp1 = checkpoint(&signing0, &CHAIN, 0, 10, h1.id(), &[0, 1, 2, 3]);
        let ho1 = node.handoff(h1, cp1, 1);
        let weights = weighted.then(|| vec![1; 4]);
        let mut client =
            FinalityClient::new(CHAIN, policy(), anchor(keys0.clone(), weights)).unwrap();
        let err = client.advance(&ho1, 10).unwrap_err();
        assert!(
            matches!(&err, LightClientError::RotationRejected(r) if r.contains("empty")),
            "weighted {weighted}: {err:?}"
        );
        assert_eq!(client.epoch(), 0);
    }
}

// ---------------------------------------------------------------------------
// red team: replay, ordering, malformed rotations, refused-means-unchanged
// ---------------------------------------------------------------------------

/// What a refusal must leave untouched.
fn snapshot(
    c: &FinalityClient,
) -> (
    u64,
    u64,
    [u8; 32],
    Vec<VerifyingKey>,
    Option<CommitteeVotes>,
) {
    (
        c.epoch(),
        c.height(),
        c.block(),
        c.committee().to_vec(),
        c.votes().cloned(),
    )
}

fn assert_rotation_refused(client: &mut FinalityClient, handoff: &EpochHandoff, why: &str) {
    let before = snapshot(client);
    assert!(
        matches!(
            client.advance(handoff, handoff.checkpoint.height),
            Err(LightClientError::RotationRejected(_))
        ),
        "{why}"
    );
    assert_eq!(
        snapshot(client),
        before,
        "{why}: a refused handoff moved the client"
    );
}

#[test]
fn an_anchor_with_no_committee_or_mismatched_weights_is_refused() {
    let (_, keys) = members(1..=4);
    assert!(matches!(
        FinalityClient::new(CHAIN, policy(), anchor(vec![], None)),
        Err(LightClientError::TrustConfig(_))
    ));
    assert!(matches!(
        FinalityClient::new(CHAIN, policy(), anchor(keys, Some(vec![1, 1, 1]))),
        Err(LightClientError::TrustConfig(_))
    ));
}

#[test]
fn a_handoff_replayed_or_taken_out_of_order_is_refused() {
    let (mut client, ho1, ho2, _) = three_epoch_chain();
    // Epoch 1's handoff before epoch 0's: the checkpoint is not the trusted epoch's.
    assert!(matches!(
        client.advance(&ho2, 20),
        Err(LightClientError::WrongEpoch {
            expected: 0,
            got: 1
        })
    ));
    client.advance(&ho1, 10).unwrap();
    let after_one = snapshot(&client);
    // The same handoff again must not rotate a second time.
    assert!(matches!(
        client.advance(&ho1, 10),
        Err(LightClientError::WrongEpoch {
            expected: 1,
            got: 0
        })
    ));
    assert_eq!(snapshot(&client), after_one);
}

#[test]
fn the_old_committee_cannot_sign_once_it_has_handed_off() {
    let (mut client, ho1, _, signing0) = three_epoch_chain();
    client.advance(&ho1, 10).unwrap();
    // A full quorum of the epoch-0 committee, on a later block.
    let h = header([7; 32], 15);
    let stale_epoch = checkpoint(&signing0, &CHAIN, 0, 15, h.id(), &[0, 1, 2, 3]);
    assert!(matches!(
        client.accept_checkpoint(&stale_epoch, &h, 15),
        Err(LightClientError::WrongEpoch { .. })
    ));
    // The same signers claiming epoch 1 are not epoch 1's committee.
    let wrong_keys = checkpoint(&signing0, &CHAIN, 1, 15, h.id(), &[0, 1, 2, 3]);
    assert!(matches!(
        client.accept_checkpoint(&wrong_keys, &h, 15),
        Err(LightClientError::CheckpointRejected(_))
    ));
    assert_eq!(client.height(), 10);
}

#[test]
fn a_handoff_older_than_the_trusted_period_is_refused() {
    let (mut client, ho1, _, _) = three_epoch_chain();
    let now = ho1.checkpoint.height + WINDOW + 1;
    assert!(matches!(
        client.advance(&ho1, now),
        Err(LightClientError::StaleCheckpoint { height: 10, .. })
    ));
    assert_eq!(client.epoch(), 0);
}

#[test]
fn key_records_reordered_or_missing_are_refused() {
    let (mut client, ho1, _, _) = three_epoch_chain();
    let mut swapped = ho1.clone();
    swapped.keys.swap(0, 1);
    assert_rotation_refused(&mut client, &swapped, "keys out of committee order");
    let mut short = ho1.clone();
    short.keys.pop();
    assert_rotation_refused(&mut client, &short, "a member's key missing");
    let mut extra = ho1.clone();
    extra.keys.push(ho1.keys[0].clone());
    assert_rotation_refused(&mut client, &extra, "a key with no member");
    // The untouched handoff still goes through: the refusals were the edits.
    client.advance(&ho1, 10).unwrap();
}

#[test]
fn state_layers_repeated_or_reordered_are_refused() {
    let (mut client, ho1, _, _) = three_epoch_chain();
    assert!(!ho1.layers.is_empty());
    let mut repeated = ho1.clone();
    repeated.layers.push(*ho1.layers.last().unwrap());
    assert_rotation_refused(&mut client, &repeated, "a layer folded twice");
    if ho1.layers.len() > 1 {
        let mut reversed = ho1.clone();
        reversed.layers.reverse();
        assert_rotation_refused(&mut client, &reversed, "layers out of fold order");
    }
    let mut no_staking = ho1.clone();
    no_staking.layers.retain(|d| d.layer != StateLayer::Staking);
    assert_rotation_refused(&mut client, &no_staking, "no staking layer");
}

#[test]
fn a_committee_naming_one_validator_twice_is_refused() {
    let (signing0, keys0) = members(1..=4);
    let (_, keys1) = members(11..=15);
    let mut node = Node::new();
    node.commit_epoch(1, &keys1, None);
    // Committed under the state root, so only the client's own check stops it.
    let id = validator_id(&keys1[0].to_bytes());
    let other = validator_id(&keys1[1].to_bytes());
    node.put(committee_record(1), encode_committee(&[id, id, other]));
    let h1 = node.header(10);
    let cp1 = checkpoint(&signing0, &CHAIN, 0, 10, h1.id(), &[0, 1, 2]);
    let ho1 = node.handoff(h1, cp1, 1);
    let mut client = FinalityClient::new(CHAIN, policy(), anchor(keys0, None)).unwrap();
    assert_rotation_refused(&mut client, &ho1, "a duplicated member");
}

#[test]
fn weights_that_do_not_match_the_committee_or_the_chain_are_refused() {
    let (signing0, keys0) = members(1..=4);
    let (_, keys1) = members(11..=15);
    let weights0 = Some(vec![1, 1, 1, 10]);

    // Four weights for five members, committed under the state root.
    let mut node = Node::new();
    node.commit_epoch(1, &keys1, Some(&[2, 2, 2, 2]));
    let h1 = node.header(10);
    let cp1 = checkpoint(&signing0, &CHAIN, 0, 10, h1.id(), &[0, 1, 2, 3]);
    let ho1 = node.handoff(h1, cp1, 1);
    let mut client =
        FinalityClient::new(CHAIN, policy(), anchor(keys0.clone(), weights0.clone())).unwrap();
    assert_rotation_refused(&mut client, &ho1, "weights shorter than the committee");

    // An unweighted chain offered weights: the weighting is fixed at the anchor.
    let mut node = Node::new();
    node.commit_epoch(1, &keys1, Some(&[2, 2, 2, 2, 2]));
    let h1 = node.header(10);
    let cp1 = checkpoint(&signing0, &CHAIN, 0, 10, h1.id(), &[0, 1, 2]);
    let ho1 = node.handoff(h1, cp1, 1);
    let mut client = FinalityClient::new(CHAIN, policy(), anchor(keys0.clone(), None)).unwrap();
    assert_rotation_refused(
        &mut client,
        &ho1,
        "weights appearing on an unweighted chain",
    );

    // A weights record of another epoch, under the right root.
    node.commit_epoch(2, &keys1, Some(&[3, 3, 3, 3, 3]));
    let h1 = node.header(11);
    let cp1 = checkpoint(&signing0, &CHAIN, 0, 11, h1.id(), &[0, 1, 2, 3]);
    let mut ho1 = node.handoff(h1, cp1, 1);
    ho1.votes = Some(node.prove(&committee_weights_record(2)));
    let mut client = FinalityClient::new(CHAIN, policy(), anchor(keys0, weights0)).unwrap();
    assert_rotation_refused(&mut client, &ho1, "epoch 2's weights for epoch 1");
}
