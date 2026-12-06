//! Staking driving DAG-BFT (ADR-028), end to end through real chains.
//!
//! Five nodes; four are genesis validators bonded in genesis, the fifth holds
//! a validator key but no seat. It registers with a larger bond over a
//! staking transaction, and at the epoch boundary every node switches to the
//! committee the state chose — the newcomer first, by stake. Then evidence of
//! a genesis validator's double proposal tombstones it, and the committee after
//! the next boundary no longer contains it. No node is told any of this except
//! through blocks.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation
)]

use custom_l1_node::core::ChainTag;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;

use custom_l1_node::consensus::bft::attest::Attestation;
use custom_l1_node::consensus::bft::auth::MlDsaAuthenticator;
use custom_l1_node::consensus::bft::evidence;
use custom_l1_node::consensus::bft::{BROADCAST, BftDriver, BftSetup, Envelope, Step};
use custom_l1_node::consensus::chain::{Chain, ChainConfig};
use custom_l1_node::core::payload::TxKind;
use custom_l1_node::core::staking_payload::StakingAction;
use custom_l1_node::core::transaction::Transaction;
use custom_l1_node::crypto::hybrid::{HybridSigningKey, signing_key_from_seed};
use custom_l1_node::crypto::validator_keys::{self as keys, SigningKey, VerifyingKey};
use custom_l1_node::genesis::{
    Allocation, BftGenesis, GenesisBond, GenesisConfig, MIN_VALUE_BEARING_VALIDATORS,
    StakingGenesis, StakingRules,
};
use custom_l1_node::state::committee_votes::CommitteeVotes;
use custom_l1_node::state::db::StateDB;
use custom_l1_node::state::staking::validator_id;
use maya_dag_bft::{Authenticator, Message, Params, Vertex};
use tempfile::TempDir;

mod common;

const GENESIS_VALIDATORS: usize = 4;
const NODES: usize = 5;
const EPOCH_BLOCKS: u64 = 6;

fn operator() -> HybridSigningKey {
    signing_key_from_seed(&[0x42; 32]).unwrap()
}

fn validator_key(i: usize) -> Arc<SigningKey> {
    Arc::new(keys::signing_key_from_seed(&[u8::try_from(i).unwrap() + 1; 32]).unwrap())
}

fn genesis() -> GenesisConfig {
    genesis_with(false)
}

/// The payout address genesis validator `i` bonds from. Each genesis
/// validator is its own operator, so on a stake-weighted chain each holds its
/// own seat (STK-24); registrations after genesis come from `operator()`.
fn genesis_operator(i: usize) -> String {
    hex::encode([0xB0 + u8::try_from(i).unwrap(); 32])
}

fn genesis_with(stake_weighted: bool) -> GenesisConfig {
    let bonds: Vec<(usize, String, u64)> = (0..GENESIS_VALIDATORS)
        .map(|i| (i, genesis_operator(i), 10_000))
        .collect();
    genesis_of(stake_weighted, &bonds)
}

/// A genesis whose committee is `bonds`, in order: the validator key index,
/// the operator exactly as the file spells it, and the bond.
fn genesis_of(stake_weighted: bool, bonds: &[(usize, String, u64)]) -> GenesisConfig {
    let validators = bonds
        .iter()
        .map(|(i, _, _)| hex::encode(validator_key(*i).verifying_key().to_bytes()))
        .collect();
    let op = hex::encode(operator().address());
    GenesisConfig {
        format_freeze_height: 0,
        chain_id: "bft-staking-test".to_string(),
        timestamp: 1_000_000,
        difficulty_bits: 0,
        pow_limit_bits: 0,
        allocations: vec![Allocation {
            address: op.clone(),
            balance: primitive_types::U256::from(1_000_000),
        }],
        oracle: None,
        sealed: None,
        treasury: None,
        protocol_upgrades: Vec::new(),
        suite_deprecations: Vec::new(),
        security_council: None,
        shielded_activation_height: None,
        bft: Some(BftGenesis {
            validators,
            anchor_timeout_ms: 1_000,
            batch_size: 100,
            round_interval_ms: 0,
            fees: None,
            mining: None,
            staking: Some(StakingGenesis {
                single_operator: None,
                epoch_blocks: EPOCH_BLOCKS,
                bonds: bonds
                    .iter()
                    .map(|(_, operator, bond)| GenesisBond {
                        operator: operator.clone(),
                        bond: primitive_types::U256::from(*bond),
                        commission_bps: 0,
                    })
                    .collect(),
                min_self_bond: primitive_types::U256::from(1_000),
                max_validators: 100,
                min_delegation: primitive_types::U256::from(10),
                stake_weighted,
                rules: None,
            }),
        }),
    }
}

struct Member {
    driver: BftDriver,
    chain: Chain,
}

struct Mesh {
    root: TempDir,
    members: Vec<Member>,
    queue: VecDeque<(usize, Vec<u8>)>,
    now: u64,
    equivocations: Vec<maya_dag_bft::Equivocation>,
}

impl Mesh {
    fn new() -> Self {
        Self::with(false)
    }

    fn with(stake_weighted: bool) -> Self {
        Self::from_config(&genesis_with(stake_weighted))
    }

    /// Every one of the `NODES` keys running, member `i` signing with
    /// `validator_key(i)`.
    fn from_config(config: &GenesisConfig) -> Self {
        let keys: Vec<usize> = (0..NODES).collect();
        Self::running(config, &keys)
    }

    /// One node per entry of `keys`, member `j` signing with
    /// `validator_key(keys[j])`; a genesis validator whose key is not listed
    /// never comes online.
    fn running(config: &GenesisConfig, keys: &[usize]) -> Self {
        let root = TempDir::new().unwrap();
        let committee: Arc<[VerifyingKey]> = config
            .bft
            .as_ref()
            .unwrap()
            .verifying_keys()
            .unwrap()
            .into();
        let mut members = Vec::new();
        let mut opening = Vec::new();
        for (i, key) in keys.iter().enumerate() {
            let state_dir: PathBuf = root.path().join(format!("state-{i}"));
            let state = Arc::new(StateDB::open(&state_dir).unwrap());
            config.seed_state(&state).unwrap();
            let mut chain = common::open_chain(
                state,
                config.genesis_block().unwrap(),
                ChainConfig::without_pow_verification(),
            )
            .unwrap();
            let setup = BftSetup {
                epoch: 0,
                committee: Arc::clone(&committee),
                signer: Some(validator_key(*key).into()),
                // Paced, so one pump is about one round and an epoch boundary
                // cannot be overshot by eight epochs between two assertions.
                params: Params {
                    batch_size: 100,
                    min_round_interval_ms: 200,
                    ..Params::default()
                },
            };
            let (driver, step) =
                BftDriver::open(&setup, &root.path().join(format!("bft-{i}")), &mut chain, 0)
                    .unwrap();
            opening.push((i, step));
            members.push(Member { driver, chain });
        }
        let mut mesh = Self {
            root,
            members,
            queue: VecDeque::new(),
            now: 0,
            equivocations: Vec::new(),
        };
        for (i, step) in opening {
            mesh.absorb(i, step);
        }
        mesh
    }

    fn absorb(&mut self, from: usize, step: Step) {
        self.equivocations.extend(step.equivocations);
        self.queue
            .extend(step.frames.into_iter().map(|f| (from, f)));
    }

    fn pump(&mut self, budget: usize) {
        for _ in 0..budget {
            let Some((from, frame)) = self.queue.pop_front() else {
                return;
            };
            for i in 0..self.members.len() {
                if i == from {
                    continue;
                }
                let m = &mut self.members[i];
                let step = m.driver.on_frame(&mut m.chain, self.now, &frame).unwrap();
                self.absorb(i, step);
            }
        }
    }

    fn tick(&mut self) {
        for i in 0..self.members.len() {
            let m = &mut self.members[i];
            let step = m.driver.on_tick(&mut m.chain, self.now).unwrap();
            self.absorb(i, step);
        }
    }

    fn run_until(&mut self, done: impl Fn(&Self) -> bool) {
        for _ in 0..600 {
            if done(self) {
                return;
            }
            self.now += 250;
            self.tick();
            self.pump(3_000);
        }
    }

    fn submit(&mut self, tx: &Transaction) {
        for m in &mut self.members {
            m.driver.submit(tx);
        }
    }

    /// Stops member `i` for good: it sends and receives nothing more, and
    /// nothing it already queued is delivered.
    fn go_offline(&mut self, i: usize) {
        self.members.remove(i);
        self.queue = self
            .queue
            .drain(..)
            .filter(|(from, _)| *from != i)
            .map(|(from, frame)| (if from > i { from - 1 } else { from }, frame))
            .collect();
    }

    fn all_in_epoch(&self, epoch: u64) -> bool {
        self.members.iter().all(|m| m.driver.epoch() >= epoch)
    }

    fn agree(&self) {
        let common = self.members.iter().map(|m| m.chain.height()).min().unwrap();
        let ids: Vec<_> = self
            .members
            .iter()
            .map(|m| m.chain.active_chain().unwrap()[usize::try_from(common).unwrap()])
            .collect();
        assert!(
            ids.iter().all(|id| *id == ids[0]),
            "chains diverge at {common}"
        );
    }

    fn committee(&self, i: usize) -> Vec<[u8; 32]> {
        self.members[i]
            .chain
            .state()
            .committed_staking()
            .unwrap()
            .unwrap()
            .staking
            .active
    }
}

fn staking_tx(action: StakingAction, nonce: u64) -> Transaction {
    let mut tx = Transaction::new(vec![], vec![], nonce);
    tx.kind = TxKind::Staking(Box::new(action));
    tx.sign(&operator(), &common::test_chain()).unwrap();
    tx
}

fn register(i: usize, bond: u64, nonce: u64) -> Transaction {
    let key = validator_key(i);
    let possession = key
        .sign(&StakingAction::possession_message(&operator().address()))
        .unwrap();
    staking_tx(
        StakingAction::Register {
            key: Box::new(key.verifying_key().to_bytes()),
            bond: primitive_types::U256::from(bond),
            commission_bps: 0,
            possession: Box::new(possession),
        },
        nonce,
    )
}

fn double_proposal(i: usize, committee: &Arc<[VerifyingKey]>, tag: ChainTag) -> StakingAction {
    let auth = MlDsaAuthenticator::validator(validator_key(i), Arc::clone(committee), tag);
    // Each vertex carries a full batch (`Params::max_batch_bytes`, 4 MiB):
    // the report must still fit one transaction and still slash (NEW-1).
    let signed = |stamp: u64| {
        let vertex = Vertex {
            epoch: 0,
            round: 7,
            author: u16::try_from(i).unwrap(),
            timestamp_ms: stamp,
            parents: vec![],
            batch: vec![vec![u8::try_from(stamp).unwrap(); 1024 * 1024 - 64]; 4],
        };
        let signature = auth.sign(
            maya_dag_bft::SignContext {
                kind: maya_dag_bft::SignKind::Proposal,
                epoch: vertex.epoch,
                round: vertex.round,
                author: vertex.author,
            },
            &vertex.digest(),
        );
        (vertex.header(), signature)
    };
    let ((first, first_signature), (second, second_signature)) = (signed(1), signed(2));
    evidence::report(&maya_dag_bft::Equivocation {
        first,
        first_signature,
        second,
        second_signature,
    })
}

/// Two attestations by committee member `i` of epoch 0 at one height, to the
/// blocks `[first; 32]` and `[second; 32]`, signed with `key`.
fn double_attestation(
    key: &SigningKey,
    i: usize,
    tag: ChainTag,
    first: u8,
    second: u8,
) -> StakingAction {
    let sign = |block: u8| {
        Attestation::sign(key, u16::try_from(i).unwrap(), &tag, 0, 5, [block; 32])
            .unwrap()
            .encode()
    };
    StakingAction::ReportEquivocation {
        first: sign(first),
        second: sign(second),
    }
}

/// CON-05 (Eric 2026-11-24): an attestation double-sign, two signatures by
/// one member on two blocks at one height, is slashed and tombstoned at the
/// proposal double-sign's rate. A pair that agrees on the block, or one
/// signed by another key, slashes nobody.
#[test]
fn an_attestation_double_sign_is_slashed_at_the_proposal_rate() {
    let mut mesh = Mesh::new();
    // A fifth seat, so the tombstone leaves the set at the next boundary
    // rather than being held by the committee floor (CON-07).
    mesh.submit(&register(4, 20_000, 0));
    mesh.run_until(|m| m.all_in_epoch(1));
    assert!(mesh.all_in_epoch(1), "no epoch boundary reached");
    let tag = ChainTag::from_genesis(mesh.members[0].chain.genesis());
    let offender = validator_id(&validator_key(3).verifying_key().to_bytes());
    let retired = |m: &Mesh| {
        m.members.iter().all(|x| {
            x.chain
                .state()
                .committed_staking()
                .unwrap()
                .is_some_and(|r| r.staking.retired.contains(&offender))
        })
    };

    // Not evidence: one block twice, and a pair whose signer is not member 3.
    mesh.submit(&staking_tx(
        double_attestation(&validator_key(3), 3, tag, 1, 1),
        1,
    ));
    mesh.submit(&staking_tx(
        double_attestation(&validator_key(2), 3, tag, 1, 2),
        1,
    ));
    let h = mesh.members[0].chain.height();
    mesh.run_until(|m| m.members.iter().all(|x| x.chain.height() >= h + 4));
    assert!(
        !retired(&mesh),
        "a pair that is not a double-sign slashed someone"
    );

    mesh.submit(&staking_tx(
        double_attestation(&validator_key(3), 3, tag, 1, 2),
        1,
    ));
    mesh.run_until(retired);
    assert!(retired(&mesh), "attestation evidence never landed");
    mesh.agree();
    let record = mesh.members[0]
        .chain
        .state()
        .committed_staking()
        .unwrap()
        .unwrap();
    assert_eq!(
        record.staking.validators[&offender].self_bond,
        maya_ledger_math::Amount::from_u64(5_000),
        "the proposal rate: half the bond burned"
    );
    mesh.run_until(|m| m.all_in_epoch(2));
    assert!(!mesh.committee(0).contains(&offender), "still seated");
}

#[test]
fn a_registration_joins_the_committee_and_evidence_removes_an_equivocator() {
    let mut mesh = Mesh::new();
    let genesis_committee = mesh.committee(0);
    assert_eq!(genesis_committee.len(), GENESIS_VALIDATORS);

    // A newcomer registers with twice the genesis bond.
    mesh.submit(&register(4, 20_000, 0));
    mesh.run_until(|m| m.all_in_epoch(1));
    assert!(mesh.all_in_epoch(1), "no epoch boundary reached");
    mesh.agree();
    let committee = mesh.committee(0);
    let newcomer = validator_id(&validator_key(4).verifying_key().to_bytes());
    assert_eq!(committee.len(), NODES);
    assert_eq!(
        committee[0], newcomer,
        "the largest stake leads the committee"
    );
    for i in 0..NODES {
        assert_eq!(
            mesh.committee(i),
            committee,
            "node {i} chose another committee"
        );
    }

    // Epoch 1 runs with the new committee: blocks keep coming.
    let h = mesh.members[0].chain.height();
    mesh.run_until(|m| m.members.iter().all(|x| x.chain.height() >= h + 3));
    mesh.agree();

    // Evidence that genesis validator 3 signed two epoch-0 vertices for one slot.
    let keys0: Arc<[VerifyingKey]> = genesis().bft.unwrap().verifying_keys().unwrap().into();
    let tag = ChainTag::from_genesis(mesh.members[0].chain.genesis());
    mesh.submit(&staking_tx(double_proposal(3, &keys0, tag), 1));
    mesh.run_until(|m| m.all_in_epoch(2));
    assert!(mesh.all_in_epoch(2));
    mesh.agree();
    // Entering epoch 2 removed epoch 0's logs and kept epoch 1's: on disk, a
    // validator holds this epoch and the previous one, never the whole past.
    for i in 0..NODES {
        let logs = mesh.root.path().join(format!("bft-{i}"));
        assert!(!logs.join("epoch-0").exists(), "node {i} kept epoch 0");
        assert!(logs.join("epoch-1").exists() && logs.join("epoch-2").exists());
    }
    let offender = validator_id(&validator_key(3).verifying_key().to_bytes());
    let record = mesh.members[0]
        .chain
        .state()
        .committed_staking()
        .unwrap()
        .unwrap();
    assert!(
        !record.staking.active.contains(&offender),
        "tombstoned validator still seated"
    );
    assert!(record.staking.retired.contains(&offender));
    assert_eq!(
        record.staking.validators[&offender].self_bond,
        maya_ledger_math::Amount::from_u64(5_000),
        "half the bond burned"
    );
    let h = mesh.members[0].chain.height();
    mesh.run_until(|m| m.members.iter().all(|x| x.chain.height() >= h + 3));
    mesh.agree();
}

fn staked(mesh: &Mesh) -> maya_staking::Staking {
    mesh.members[0]
        .chain
        .state()
        .committed_staking()
        .unwrap()
        .unwrap()
        .staking
}

/// STK-21 (Eric 2026-11-24, third round 4), through consensus: double-sign
/// evidence is admissible for the whole unbonding period and no longer. With
/// a two-epoch period, validator 3 signs twice in epoch 0 and unbonds its
/// whole bond in that same epoch; evidence filed in epoch 1, the last before
/// its funds are released, still burns half of them. Evidence of epoch 0
/// filed in epoch 2 against validator 2, which never left, is refused.
#[test]
fn evidence_reaches_an_unbonded_validator_until_the_unbonding_period_ends() {
    let mut config = genesis();
    let staking = config.bft.as_mut().unwrap().staking.as_mut().unwrap();
    staking.rules = Some(StakingRules {
        unbonding_epochs: 2,
        ..StakingRules::DEVNET
    });
    // Validator 3 bonds from the funded operator, which unbonds it below;
    // each other genesis validator keeps its own operator (STK-24).
    staking.bonds[3].operator = hex::encode(operator().address());
    let mut mesh = Mesh::from_config(&config);
    let keys0: Arc<[VerifyingKey]> = config
        .bft
        .as_ref()
        .unwrap()
        .verifying_keys()
        .unwrap()
        .into();
    let tag = ChainTag::from_genesis(mesh.members[0].chain.genesis());
    let offender = validator_id(&validator_key(3).verifying_key().to_bytes());
    let bystander = validator_id(&validator_key(2).verifying_key().to_bytes());

    // A fifth seat first, so the whole-bond exit starts at once (CON-07).
    mesh.submit(&register(4, 20_000, 0));
    mesh.submit(&staking_tx(
        StakingAction::Unbond {
            validator: offender,
            amount: primitive_types::U256::from(10_000),
        },
        1,
    ));
    let unbonding = |m: &Mesh| {
        staked(m)
            .unbonding
            .iter()
            .filter(|u| u.validator == offender)
            .map(|u| u.amount)
            .collect::<Vec<_>>()
    };
    mesh.run_until(|m| !unbonding(m).is_empty());
    assert_eq!(
        staked(&mesh).epoch,
        0,
        "the exit must start in the offence epoch"
    );
    assert_eq!(
        unbonding(&mesh),
        vec![maya_ledger_math::Amount::from_u64(10_000)]
    );

    mesh.run_until(|m| m.all_in_epoch(1));
    assert!(mesh.all_in_epoch(1), "no epoch boundary reached");
    mesh.submit(&staking_tx(double_proposal(3, &keys0, tag), 2));
    let retired = |m: &Mesh, who: [u8; 32]| staked(m).retired.contains(&who);
    mesh.run_until(|m| retired(m, offender));
    let record = staked(&mesh);
    assert!(record.retired.contains(&offender), "evidence never landed");
    assert_eq!(record.epoch, 1, "landed in the last epoch of the period");
    assert_eq!(
        unbonding(&mesh),
        vec![maya_ledger_math::Amount::from_u64(5_000)],
        "the unbonding funds lost the double-sign share"
    );
    // The same age by attestation (CON-05): validator 1's two epoch-0
    // attestations, filed in epoch 1 = U − 1 epochs after them, land.
    let witness = validator_id(&validator_key(1).verifying_key().to_bytes());
    mesh.submit(&staking_tx(
        double_attestation(&validator_key(1), 1, tag, 1, 2),
        3,
    ));
    mesh.run_until(|m| retired(m, witness));
    let record = staked(&mesh);
    assert!(
        record.retired.contains(&witness),
        "attestation evidence of age U - 1 never landed"
    );
    assert_eq!(record.epoch, 1, "landed in the last epoch of the period");

    mesh.run_until(|m| m.all_in_epoch(2));
    assert!(mesh.all_in_epoch(2));
    assert!(
        unbonding(&mesh).is_empty(),
        "the rest was released at the boundary"
    );
    // Age U = 2, by proposal and by attestation. A refused transaction is
    // not included, so both carry the next nonce.
    mesh.submit(&staking_tx(double_proposal(2, &keys0, tag), 4));
    mesh.submit(&staking_tx(
        double_attestation(&validator_key(2), 2, tag, 1, 2),
        4,
    ));
    let h = mesh.members[0].chain.height();
    mesh.run_until(|m| m.members.iter().all(|x| x.chain.height() >= h + 4));
    assert!(
        mesh.members.iter().all(|x| x.chain.height() >= h + 4),
        "the chain stopped, so the refusal below proves nothing"
    );
    assert_eq!(
        staked(&mesh).epoch,
        2,
        "the evidence must have been offered at age U exactly"
    );
    assert!(
        !retired(&mesh, bystander),
        "evidence older than the unbonding period slashed someone"
    );
    mesh.agree();
}

/// STK-22 (Eric 2026-11-24, third round 5), through consensus: four seats,
/// one double-signs, and the floor holds its seat into the next epoch with
/// weight zero. The three others carry every quorum and blocks keep coming.
#[test]
fn a_held_tombstone_votes_with_zero_weight_and_the_chain_runs_on() {
    let mut mesh = Mesh::with(true);
    let keys0: Arc<[VerifyingKey]> = genesis().bft.unwrap().verifying_keys().unwrap().into();
    let tag = ChainTag::from_genesis(mesh.members[0].chain.genesis());
    let offender = validator_id(&validator_key(3).verifying_key().to_bytes());
    mesh.submit(&staking_tx(double_proposal(3, &keys0, tag), 0));
    mesh.run_until(|m| m.all_in_epoch(1));
    assert!(mesh.all_in_epoch(1), "no epoch boundary reached");
    let record = staked(&mesh);
    assert!(record.retired.contains(&offender), "evidence never landed");
    assert_eq!(
        record.active.len(),
        GENESIS_VALIDATORS,
        "the floor holds four seats"
    );
    let state = mesh.members[0].chain.state();
    let members = state.committee_ids(record.epoch).unwrap().unwrap();
    let votes = state.committee_votes(record.epoch).unwrap().unwrap();
    let held = members.iter().position(|id| *id == offender).expect("held");
    for (i, (w, seat)) in votes.weights().iter().zip(votes.seats()).enumerate() {
        assert_eq!(*w == 0, i == held, "votes {votes:?}, held member {held}");
        assert_eq!(*seat, i != held, "a held tombstone holds no seat (STK-24)");
    }
    let h = mesh.members[0].chain.height();
    mesh.run_until(|m| m.members.iter().all(|x| x.chain.height() >= h + 4));
    assert!(
        mesh.members.iter().all(|x| x.chain.height() >= h + 4),
        "the three voters stopped carrying the chain"
    );
    mesh.agree();
}

/// STK-14 and STK-22, the price of the hold: with a held tombstone at weight
/// zero the three voters are the whole quorum, so one of them offline stops
/// the chain although the tombstone is online and signing. It stops until
/// the voter returns, and a stopped chain lands no `Register` to replace it.
#[test]
fn one_voter_offline_beside_a_held_tombstone_halts_the_chain() {
    let mut mesh = Mesh::with(true);
    let keys0: Arc<[VerifyingKey]> = genesis().bft.unwrap().verifying_keys().unwrap().into();
    let tag = ChainTag::from_genesis(mesh.members[0].chain.genesis());
    let offender = validator_id(&validator_key(3).verifying_key().to_bytes());
    mesh.submit(&staking_tx(double_proposal(3, &keys0, tag), 0));
    mesh.run_until(|m| m.all_in_epoch(1));
    assert!(mesh.all_in_epoch(1), "no epoch boundary reached");
    let record = staked(&mesh);
    assert!(record.retired.contains(&offender), "evidence never landed");
    assert_eq!(
        record.active.len(),
        GENESIS_VALIDATORS,
        "the floor holds four seats"
    );
    // Member 3, the tombstone, stays online; member 0, a voter, goes.
    mesh.go_offline(0);
    let h = mesh.members.iter().map(|m| m.chain.height()).max().unwrap();
    mesh.run_until(|m| m.members.iter().any(|x| x.chain.height() >= h + 4));
    assert!(
        mesh.members.iter().all(|x| x.chain.height() < h + 4),
        "two voters and a zero-weight tombstone carried the chain"
    );
}

/// Incident-response rehearsal (Master Prompt 16 §5), timed in engine time.
///
/// A validator key is stolen and the thief signs a second proposal for a
/// round the real validator already proposed in. The rehearsal follows
/// `docs/runbooks/` incident flow end to end through consensus: honest nodes
/// detect it, anyone turns the detection into evidence, the chain tombstones
/// the key and burns half its bond, and the operator rejoins under a fresh key
/// at the next epoch — without the chain stopping at any step.
#[test]
fn incident_rehearsal_a_stolen_key_is_detected_slashed_and_replaced() {
    let mut mesh = Mesh::new();
    mesh.run_until(|m| m.members.iter().all(|x| x.chain.height() >= 3));
    let keys0: Arc<[VerifyingKey]> = genesis().bft.unwrap().verifying_keys().unwrap().into();
    let t_steal = mesh.now;

    // The thief's conflicting proposal for validator 2's current round.
    let round = mesh.members[2].driver.round().max(1);
    let thief = MlDsaAuthenticator::validator(
        validator_key(2),
        Arc::clone(&keys0),
        ChainTag::from_genesis(mesh.members[0].chain.genesis()),
    );
    let forged = Vertex {
        epoch: 0,
        round,
        author: 2,
        timestamp_ms: 424_242,
        parents: vec![],
        batch: vec![],
    };
    let signature = thief.sign(
        maya_dag_bft::SignContext {
            kind: maya_dag_bft::SignKind::Proposal,
            epoch: forged.epoch,
            round: forged.round,
            author: forged.author,
        },
        &forged.digest(),
    );
    let frame = Envelope {
        epoch: 0,
        from: 2,
        to: BROADCAST,
        message: Message::Propose {
            vertex: forged,
            signature,
        },
    }
    .encode();
    mesh.queue.push_back((2, frame));
    mesh.run_until(|m| !m.equivocations.is_empty());
    assert!(
        !mesh.equivocations.is_empty(),
        "no honest node noticed the double proposal"
    );
    let t_detect = mesh.now;

    // Response: whoever saw it files the evidence — here, the operator.
    let evidence = mesh.equivocations[0].clone();
    // Through the file an operator would hand to `l1-wallet report-equivocation`.
    let filed = custom_l1_node::consensus::bft::evidence::from_text(
        &custom_l1_node::consensus::bft::evidence::to_text(&evidence),
    )
    .unwrap();
    mesh.submit(&staking_tx(filed, 0));
    let offender = validator_id(&validator_key(2).verifying_key().to_bytes());
    let retired = |m: &Mesh| {
        m.members.iter().all(|x| {
            x.chain
                .state()
                .committed_staking()
                .unwrap()
                .is_some_and(|r| r.staking.retired.contains(&offender))
        })
    };
    mesh.run_until(retired);
    assert!(retired(&mesh), "evidence never landed");
    let t_slashed = mesh.now;

    // Recovery: a fresh key, registered with a fresh bond, seated next epoch.
    mesh.submit(&register(4, 10_000, 1));
    let fresh = validator_id(&validator_key(4).verifying_key().to_bytes());
    let seated = |m: &Mesh| {
        m.members.iter().all(|x| {
            let r = x.chain.state().committed_staking().unwrap().unwrap();
            r.staking.active.contains(&fresh) && !r.staking.active.contains(&offender)
        })
    };
    mesh.run_until(seated);
    assert!(
        seated(&mesh),
        "the replacement key never joined the committee"
    );
    let t_rejoined = mesh.now;
    let h = mesh.members[0].chain.height();
    mesh.run_until(|m| m.members.iter().all(|x| x.chain.height() >= h + 3));
    mesh.agree();
    println!(
        "incident rehearsal (engine time): detected {} ms after the stolen key signed; tombstoned {} ms after detection; replacement seated {} ms after that; chain kept finalizing throughout (height {} and agreeing)",
        t_detect - t_steal,
        t_slashed - t_detect,
        t_rejoined - t_slashed,
        mesh.members[0].chain.height()
    );
}

/// The funded account absent seat `k` registers from. Each is its own
/// operator: the attacker STK-23 is for names a fresh address per seat, and
/// seats under one address would be one seat on a weighted chain (STK-24).
fn registrant(k: usize) -> HybridSigningKey {
    signing_key_from_seed(&[0x60 + u8::try_from(k).unwrap(); 32]).unwrap()
}

/// A genesis of `bonds` that also funds the three `registrant`s.
fn genesis_funding_registrants(
    stake_weighted: bool,
    bonds: &[(usize, String, u64)],
) -> GenesisConfig {
    let mut config = genesis_of(stake_weighted, bonds);
    config.allocations.extend((0..3).map(|k| Allocation {
        address: hex::encode(registrant(k).address()),
        balance: primitive_types::U256::from(10_000),
    }));
    config
}

/// Validator `i` registered with `bond` by `from`, as its first transaction.
fn register_from(from: &HybridSigningKey, i: usize, bond: u64) -> Transaction {
    let key = validator_key(i);
    let possession = key
        .sign(&StakingAction::possession_message(&from.address()))
        .unwrap();
    let mut tx = Transaction::new(vec![], vec![], 0);
    tx.kind = TxKind::Staking(Box::new(StakingAction::Register {
        key: Box::new(key.verifying_key().to_bytes()),
        bond: primitive_types::U256::from(bond),
        commission_bps: 0,
        possession: Box::new(possession),
    }));
    tx.sign(from, &common::test_chain()).unwrap();
    tx
}

/// Registers seats that never come online: the committee-capture attack of
/// ADR-039. Keys 5, 6 and 7 belong to no running node, and each registers
/// from its own funded address.
fn register_absent_seats(mesh: &mut Mesh) {
    for (k, i) in (5..8).enumerate() {
        mesh.submit(&register_from(&registrant(k), i, 1_000));
    }
}

/// The capture attack against the dual quorum (CON-20), and STK-23's answer.
/// Without the entry limit all three absent seats join at the first
/// boundary: four answering seats of seven are short of the five a quorum
/// needs, so the chain halts before the boundary that would jail them, on a
/// stake-weighted chain as on an equal-weight one. With it one joins per
/// epoch, is jailed at the next boundary, and the chain goes on throughout.
///
/// `one_operator`: every genesis validator bonds from one address, as
/// `cargo xtask localnet`, `bft-devnet` and the stagenet do (dual-quorum
/// review 2026-11-29, finding 1). Counted one seat per operator with no
/// floor that committee was one seat, `entry_limit(1)` = 3 let all three in
/// at the first boundary, and the chain halted on both weightings; the seat
/// floor keeps its four validators four seats.
fn absent_seats_join_one_per_epoch_and_the_chain_goes_on(stake_weighted: bool, one_operator: bool) {
    let shared = hex::encode(operator().address());
    let bonds: Vec<(usize, String, u64)> = (0..GENESIS_VALIDATORS)
        .map(|i| {
            let operator = if one_operator {
                shared.clone()
            } else {
                genesis_operator(i)
            };
            (i, operator, 10_000)
        })
        .collect();
    let nodes: Vec<usize> = (0..NODES).collect();
    let mut mesh = Mesh::running(&genesis_funding_registrants(stake_weighted, &bonds), &nodes);
    register_absent_seats(&mut mesh);
    let keys: Vec<[u8; 32]> = (5..8)
        .map(|i| validator_id(&validator_key(i).verifying_key().to_bytes()))
        .collect();
    let absent = |m: &Mesh| m.committee(0).iter().filter(|v| keys.contains(v)).count();
    for epoch in 1..=2 {
        mesh.run_until(|m| m.all_in_epoch(epoch));
        assert!(mesh.all_in_epoch(epoch), "no boundary into epoch {epoch}");
        assert_eq!(mesh.committee(0).len(), 5, "epoch {epoch}");
        assert_eq!(absent(&mesh), 1, "epoch {epoch}: one absent seat joined");
        if stake_weighted {
            // The seats frozen for the running epoch leave the four answering
            // validators a seat quorum without the absent one.
            let state = mesh.members[0].chain.state();
            let now = mesh.members[0].driver.epoch();
            let ids = state.committee_ids(now).unwrap().unwrap();
            let votes = state.committee_votes(now).unwrap().unwrap();
            let n = votes.seats().iter().filter(|s| **s).count();
            let answering = ids
                .iter()
                .zip(votes.seats())
                .filter(|(id, seat)| **seat && !keys.contains(id))
                .count();
            assert!(
                answering >= n - (n - 1) / 3,
                "epoch {epoch}: {answering} answering seats of {n}"
            );
        }
        let h = mesh.members[0].chain.height();
        mesh.run_until(|m| m.members.iter().all(|x| x.chain.height() >= h + 3));
        assert!(
            mesh.members.iter().all(|x| x.chain.height() >= h + 3),
            "epoch {epoch}: the chain stopped with one absent seat of five"
        );
    }
    mesh.agree();
}

#[test]
fn absent_cheap_seats_join_one_per_epoch_so_an_equal_weight_chain_goes_on() {
    // Was `absent_cheap_seats_halt_a_one_seat_one_vote_chain`: the halt
    // ADR-039 described, closed for both weightings by STK-23.
    absent_seats_join_one_per_epoch_and_the_chain_goes_on(false, false);
}

#[test]
fn absent_cheap_seats_join_one_per_epoch_so_a_weighted_chain_goes_on() {
    // Was `absent_cheap_seats_past_a_third_of_the_seats_halt_a_weighted_chain_too`,
    // which asserted the halt (dual-quorum review 2026-11-25, issue 1).
    absent_seats_join_one_per_epoch_and_the_chain_goes_on(true, false);
}

#[test]
fn absent_cheap_seats_join_one_per_epoch_beside_a_one_operator_equal_weight_genesis() {
    // The `cargo xtask localnet` and `bft-devnet` shape.
    absent_seats_join_one_per_epoch_and_the_chain_goes_on(false, true);
}

#[test]
fn absent_cheap_seats_join_one_per_epoch_beside_a_one_operator_weighted_genesis() {
    // The stagenet shape.
    absent_seats_join_one_per_epoch_and_the_chain_goes_on(true, true);
}

/// Owner decision 2026-11-30 #22 on the chain (STK-23, strict): refill slots
/// go only to newcomers with proven liveness, and no newcomer has it (only
/// members attest). A committee of one seat once admitted
/// `entry_limit(1)` = 3 newcomers at its first boundary, so three that never
/// came online held three of four seats; now one newcomer takes the growth
/// slot and the two refill slots stay empty. Keys 5, 6 and 7 belong to no
/// running node. A newcomer that is live cannot be told apart here: the
/// chain has no liveness record for validators outside the committee.
#[test]
fn a_never_online_newcomer_takes_no_refill_slot_on_the_chain() {
    let config = genesis_funding_registrants(true, &[(0, genesis_operator(0), 10_000)]);
    let mut mesh = Mesh::running(&config, &[0]);
    register_absent_seats(&mut mesh);
    let keys: Vec<[u8; 32]> = (5..8)
        .map(|i| validator_id(&validator_key(i).verifying_key().to_bytes()))
        .collect();
    mesh.run_until(|m| m.all_in_epoch(1));
    assert!(mesh.all_in_epoch(1), "no boundary into epoch 1");
    let committee = mesh.committee(0);
    let joined = committee.iter().filter(|v| keys.contains(v)).count();
    assert_eq!(
        (committee.len(), joined),
        (2, 1),
        "one growth slot, no refill slot: {committee:?}"
    );
}

#[test]
fn an_absent_cheap_seat_within_a_third_of_the_seats_cannot_halt_a_weighted_chain() {
    // Normal finality under the dual quorum: one absent seat of five is
    // within f = 1, so the four online validators carry both thresholds
    // and the chain goes on.
    let mut mesh = Mesh::with(true);
    mesh.submit(&register(5, 1_000, 0));
    mesh.run_until(|m| m.all_in_epoch(1));
    assert!(mesh.all_in_epoch(1), "no epoch boundary reached");
    assert_eq!(mesh.committee(0).len(), 5);
    let h = mesh.members[0].chain.height();
    mesh.run_until(|m| m.members.iter().all(|x| x.chain.height() >= h + 3));
    assert!(
        mesh.members.iter().all(|x| x.chain.height() >= h + 3),
        "the weighted chain stopped"
    );
    mesh.agree();
}

#[test]
fn stake_weighting_is_part_of_the_genesis_id() {
    // Two operators who disagree about weighting disagree about block zero.
    assert_ne!(
        genesis_with(false).chain_id_commitment(),
        genesis_with(true).chain_id_commitment()
    );
}

/// Eric 2026-11-24: slashing, jail, unbonding, downtime and commission are
/// written in the genesis and hashed into its id, so two operators who
/// disagree about a penalty disagree about block zero. Writing them out at
/// the devnet values still commits to them.
#[test]
fn the_staking_rules_are_part_of_the_genesis_id_and_are_the_rules_run() {
    fn rules(config: &mut GenesisConfig) -> &mut Option<StakingRules> {
        &mut config.bft.as_mut().unwrap().staking.as_mut().unwrap().rules
    }
    let plain = genesis_with(true);
    let mut written = genesis_with(true);
    *rules(&mut written) = Some(StakingRules::DEVNET);
    assert_ne!(plain.chain_id_commitment(), written.chain_id_commitment());
    let mut harsher = written.clone();
    *rules(&mut harsher) = Some(StakingRules {
        downtime_slash_bps: 200,
        ..StakingRules::DEVNET
    });
    assert_ne!(written.chain_id_commitment(), harsher.chain_id_commitment());
    let params = harsher.bft.unwrap().staking.unwrap().params();
    assert_eq!(params.downtime_slash_bps, 200);
    assert_eq!(
        params.min_self_bond,
        maya_ledger_math::Amount::from_u64(1_000)
    );
}

/// C4 and C5 (Eric 2026-11-24): the node refuses a genesis with more
/// validators than `max_validators`, and a value-bearing one with fewer than
/// seven, without written staking rules, or bonded by fewer than five
/// distinct operators (CON-06), whatever tool wrote the file. Since owner
/// decision 2026-11-30 #3 (STK-25) one operator is the exception, before the
/// format-freeze height and only when the genesis names it.
#[test]
fn the_loader_refuses_a_committee_outside_its_bounds() {
    let mut over = genesis();
    over.bft
        .as_mut()
        .unwrap()
        .staking
        .as_mut()
        .unwrap()
        .max_validators = 3;
    let err = over.validate().unwrap_err().to_string();
    assert!(err.contains("max_validators"), "{err}");

    let mut mainnet = genesis();
    mainnet.chain_id = "maya-mainnet".to_string();
    let err = mainnet.validate().unwrap_err().to_string();
    assert!(err.contains("format_freeze_height"), "CON-22: {err}");
    mainnet.format_freeze_height = 1_000;
    let err = mainnet.validate().unwrap_err().to_string();
    assert!(err.contains("at least 7"), "{err}");

    let op = hex::encode(operator().address());
    let bft = mainnet.bft.as_mut().unwrap();
    for i in GENESIS_VALIDATORS..MIN_VALUE_BEARING_VALIDATORS {
        bft.validators
            .push(hex::encode(validator_key(i).verifying_key().to_bytes()));
        bft.staking.as_mut().unwrap().bonds.push(GenesisBond {
            operator: op.clone(),
            bond: primitive_types::U256::from(10_000),
            commission_bps: 0,
        });
    }
    let err = mainnet.validate().unwrap_err().to_string();
    assert!(err.contains("bft.staking.rules"), "{err}");
    mainnet
        .bft
        .as_mut()
        .unwrap()
        .staking
        .as_mut()
        .unwrap()
        .rules = Some(StakingRules::DEVNET);
    // CON-06: the cap returns weights unchanged below five operators, so a
    // value-bearing genesis must name five. Addresses are compared decoded:
    // the genesis's fourth operator spelled with `0x` and in upper case is
    // still that operator, so these seven seats have four operators.
    let mut four = mainnet.clone();
    let bonds = &mut four.bft.as_mut().unwrap().staking.as_mut().unwrap().bonds;
    for bond in &mut bonds[GENESIS_VALIDATORS..] {
        bond.operator = genesis_operator(3);
    }
    bonds[GENESIS_VALIDATORS].operator = format!("0x{}", genesis_operator(3).to_uppercase());
    let err = four.validate().unwrap_err().to_string();
    assert!(err.contains("at least 5 distinct"), "{err}");
    // The four genesis operators and `operator()` are five.
    mainnet
        .validate()
        .expect("seven seats, five operators and written rules");
    // Seven seats under one operator: the genesis must name it, before the
    // freeze height only (owner decision 2026-11-30 #3, STK-25).
    let mut single = mainnet.clone();
    let staking = single.bft.as_mut().unwrap().staking.as_mut().unwrap();
    for bond in &mut staking.bonds {
        bond.operator = op.clone();
    }
    let err = single.validate().unwrap_err().to_string();
    assert!(err.contains("bft.staking.single_operator"), "{err}");
    single
        .bft
        .as_mut()
        .unwrap()
        .staking
        .as_mut()
        .unwrap()
        .single_operator = Some(op.clone());
    single
        .validate()
        .expect("one operator named, before the freeze height");
    single.format_freeze_height = 0;
    let err = single.validate().unwrap_err().to_string();
    assert!(err.contains("format_freeze_height"), "{err}");

    // STK-24: on a stake-weighted chain the seven are seven seats, at most one
    // per operator. The three validators added above share `operator()`.
    let mut weighted = mainnet.clone();
    let staking = weighted.bft.as_mut().unwrap().staking.as_mut().unwrap();
    staking.stake_weighted = true;
    let err = weighted.validate().unwrap_err().to_string();
    assert!(err.contains("hold 5"), "{err}");
    // An operator spelled with `0x` and in upper case is still that operator.
    let bonds = &mut weighted
        .bft
        .as_mut()
        .unwrap()
        .staking
        .as_mut()
        .unwrap()
        .bonds;
    bonds[4].operator = format!("0x{}", genesis_operator(0).to_uppercase());
    bonds[5].operator = genesis_operator(5);
    bonds[6].operator = genesis_operator(6);
    let err = weighted.validate().unwrap_err().to_string();
    assert!(err.contains("hold 6"), "{err}");
    weighted
        .bft
        .as_mut()
        .unwrap()
        .staking
        .as_mut()
        .unwrap()
        .bonds[4]
        .operator = genesis_operator(4);
    weighted.validate().expect("seven operators, seven seats");
    // A testnet keeps its four seats and its defaults.
    genesis().validate().expect("a testnet genesis");
}

/// STK-17 and STK-25 together (owner decision 2026-11-30 #3): a
/// stake-weighted value-bearing genesis run by one disclosed operator before
/// the format-freeze height is accepted, although the seat floor gives its
/// seven validators four seats, not the seven STK-24 counts. Undisclosed, the
/// same genesis is refused and told to name its operator; and the launch
/// phase still has to be named. Before the waiver the disclosed genesis was
/// refused with "operators hold 4".
#[test]
fn a_disclosed_one_operator_weighted_launch_is_not_refused_for_its_seats() {
    let mut single = genesis();
    single.chain_id = "maya-mainnet".to_string();
    single.format_freeze_height = 1_000;
    let op = hex::encode(operator().address());
    let bft = single.bft.as_mut().unwrap();
    for i in GENESIS_VALIDATORS..MIN_VALUE_BEARING_VALIDATORS {
        bft.validators
            .push(hex::encode(validator_key(i).verifying_key().to_bytes()));
        bft.staking.as_mut().unwrap().bonds.push(GenesisBond {
            operator: op.clone(),
            bond: primitive_types::U256::from(10_000),
            commission_bps: 0,
        });
    }
    let staking = bft.staking.as_mut().unwrap();
    staking.rules = Some(StakingRules::DEVNET);
    staking.stake_weighted = true;
    for bond in &mut staking.bonds {
        bond.operator = op.clone();
    }

    let err = single.validate().unwrap_err().to_string();
    assert!(err.contains("must name it"), "undisclosed: {err}");

    single
        .bft
        .as_mut()
        .unwrap()
        .staking
        .as_mut()
        .unwrap()
        .single_operator = Some(format!("0x{}", op.to_uppercase()));
    single
        .validate()
        .expect("one disclosed operator, before the freeze height, in any spelling");

    // Six validators are still too few: the waiver is of seats, not of C5.
    let mut six = single.clone();
    let bft = six.bft.as_mut().unwrap();
    bft.validators.pop();
    bft.staking.as_mut().unwrap().bonds.pop();
    let err = six.validate().unwrap_err().to_string();
    assert!(err.contains("at least 7"), "{err}");

    // No launch phase, no exception.
    single.format_freeze_height = 0;
    let err = single.validate().unwrap_err().to_string();
    assert!(err.contains("format_freeze_height"), "{err}");
}

#[test]
fn a_weighted_node_restarts_after_a_mid_epoch_tombstone_and_keeps_weights() {
    // Review of #77: a tombstone shrinks `active` mid-epoch while the epoch's
    // weights stay frozen at its boundary. A node rebuilding its committee
    // then must take keys and weights from the same snapshot, or it refuses
    // to start and its checkpoints stop.
    let mut mesh = Mesh::with(true);
    // A fifth seat: at four the committee floor holds a tombstone's seat
    // (CON-07), and this test is about the one that leaves mid-epoch.
    mesh.submit(&register(4, 10_000, 0));
    mesh.run_until(|m| m.all_in_epoch(1));
    assert!(mesh.all_in_epoch(1), "no epoch boundary reached");
    let keys0: Arc<[VerifyingKey]> = genesis().bft.unwrap().verifying_keys().unwrap().into();
    let tag = ChainTag::from_genesis(mesh.members[0].chain.genesis());
    mesh.submit(&staking_tx(double_proposal(3, &keys0, tag), 1));
    let offender = validator_id(&validator_key(3).verifying_key().to_bytes());
    mesh.run_until(|m| !m.committee(0).contains(&offender));
    assert!(!mesh.committee(0).contains(&offender), "no tombstone");
    let epoch = mesh.members[0].driver.epoch();
    let votes = mesh.members[0]
        .chain
        .state()
        .committee_votes(epoch)
        .unwrap()
        .expect("votes for the running epoch");
    assert_eq!(votes.len(), NODES, "votes frozen at the boundary");

    // A restart in the middle of that epoch.
    let setup = BftSetup {
        epoch: 0,
        committee: Arc::clone(&keys0),
        signer: None,
        params: Params::default(),
    };
    let restart = mesh.root.path().join("bft-restart");
    let member = &mut mesh.members[0];
    let (driver, _) = BftDriver::open(&setup, &restart, &mut member.chain, mesh.now)
        .expect("a mid-epoch restart after a tombstone");
    assert_eq!(driver.epoch(), epoch);
    assert_eq!(driver.committee().len(), votes.len());
    assert_eq!(driver.votes().as_deref(), Some(&votes));

    // The weighting survives several boundaries, the tombstone's included.
    mesh.run_until(|m| m.all_in_epoch(epoch + 3));
    assert!(mesh.all_in_epoch(epoch + 3), "the weighted chain stopped");
    mesh.agree();
    let state = mesh.members[0].chain.state();
    let now = mesh.members[0].driver.epoch();
    let ids = state.committee_ids(now).unwrap().unwrap();
    let votes = state.committee_votes(now).unwrap().unwrap();
    assert_eq!(ids.len(), votes.len());
    assert!(!ids.contains(&offender));
}

#[test]
fn a_tombstone_held_by_the_floor_has_zero_weight_in_the_recorded_committee() {
    // STK-22 / CON-20, on the chain and not only in `Committee`: four seats
    // and one equivocator. The floor holds the tombstoned seat (CON-07), and
    // the weights the chain records for that epoch give it zero, so the
    // three voters carry every quorum beside it.
    let mut mesh = Mesh::with(true);
    mesh.run_until(|m| m.all_in_epoch(1));
    assert!(mesh.all_in_epoch(1), "no epoch boundary reached");
    let keys0: Arc<[VerifyingKey]> = genesis().bft.unwrap().verifying_keys().unwrap().into();
    let tag = ChainTag::from_genesis(mesh.members[0].chain.genesis());
    // The funded operator's first transaction here, so nonce 0: sent with
    // nonce 1 (as first written) the evidence never landed, nothing was
    // tombstoned, and the check below read an ordinary member's weight.
    mesh.submit(&staking_tx(double_proposal(3, &keys0, tag), 0));
    let offender = validator_id(&validator_key(3).verifying_key().to_bytes());
    let retired = |m: &Mesh| {
        m.members.iter().all(|x| {
            x.chain
                .state()
                .committed_staking()
                .unwrap()
                .is_some_and(|r| r.staking.retired.contains(&offender))
        })
    };
    mesh.run_until(retired);
    assert!(retired(&mesh), "the evidence never landed");
    // The weights that hold the tombstone are the next boundary's.
    let landed = mesh.members[0].driver.epoch();
    mesh.run_until(|m| m.all_in_epoch(landed + 1));
    assert!(
        mesh.all_in_epoch(landed + 1),
        "no epoch boundary after the tombstone"
    );
    mesh.agree();

    let state = mesh.members[0].chain.state();
    let epoch = mesh.members[0].driver.epoch();
    let ids = state.committee_ids(epoch).unwrap().unwrap();
    let votes = state.committee_votes(epoch).unwrap().unwrap();
    assert_eq!(ids.len(), votes.len());
    let held = ids
        .iter()
        .position(|id| *id == offender)
        .expect("the floor holds the tombstoned seat at four seats");
    assert_eq!(votes.weights()[held], 0, "a held tombstone has no say");
    assert!(!votes.seats()[held], "and holds no seat (STK-24)");
    for (i, (w, seat)) in votes.weights().iter().zip(votes.seats()).enumerate() {
        if i != held {
            assert!(*w > 0 && *seat, "voter {i} keeps its weight and its seat");
        }
    }
    // The quorum the engine computes from these votes: the three voters
    // together are one, and the held seat beside any two of them is not.
    let committee = votes.committee().expect("a voter remains");
    let voters: Vec<maya_dag_bft::ValidatorId> = (0..votes.len())
        .filter(|i| *i != held)
        .map(|i| i as maya_dag_bft::ValidatorId)
        .collect();
    assert!(
        committee.is_quorum(voters.iter().copied()),
        "all three voters"
    );
    let mut beside_held = voters[..2].to_vec();
    beside_held.push(held as maya_dag_bft::ValidatorId);
    assert!(
        !committee.is_quorum(beside_held),
        "a held seat adds no weight and no seat to two voters"
    );
}

/// A peer's checkpoints and blocks, as a catching-up node sees them: the
/// book a running node keeps (closing and live checkpoints, by epoch).
struct PeerBook<'a> {
    book: custom_l1_node::consensus::bft::attest::CheckpointBook,
    chain: &'a Chain,
}

impl custom_l1_node::consensus::bft::catchup::CheckpointSource for PeerBook<'_> {
    fn checkpoint(
        &self,
    ) -> custom_l1_node::error::Result<Option<custom_l1_node::consensus::bft::attest::Checkpoint>>
    {
        Ok(self.book.newest().cloned())
    }

    fn checkpoint_of(
        &self,
        epoch: u64,
    ) -> custom_l1_node::error::Result<Option<custom_l1_node::consensus::bft::attest::Checkpoint>>
    {
        Ok(self.book.of_epoch(epoch).cloned())
    }

    fn block(
        &self,
        height: u64,
    ) -> custom_l1_node::error::Result<custom_l1_node::core::block::Block> {
        let state = self.chain.state();
        let id = state.canonical_id(height)?.expect("peer holds the height");
        Ok(state.load_block(&id)?.expect("peer holds the body"))
    }

    fn tip_height(&self) -> custom_l1_node::error::Result<u64> {
        Ok(self.chain.height())
    }
}

#[test]
fn a_node_catches_up_by_checkpoints_across_a_boundary_that_shrinks_the_committee() {
    // Pre-audit S-011 (attacknet round 8): the boundary into epoch 2 jails the
    // absent seat, so five seats become four. A node that slept through it
    // must cross by checkpoints alone: epoch 1's final checkpoint against
    // epoch 1's committee, then epoch 2's against the four. One absent seat,
    // not the three of round 8: STK-23 seats one newcomer per epoch, so three
    // registrations would leave five seats at the boundary, not four.
    let mut mesh = Mesh::with(true);
    mesh.submit(&register(5, 1_000, 0));
    let mut book = custom_l1_node::consensus::bft::attest::CheckpointBook::default();
    for _ in 0..600 {
        if mesh.all_in_epoch(2) && book.newest().is_some_and(|c| c.epoch >= 2) {
            break;
        }
        mesh.now += 250;
        mesh.tick();
        mesh.pump(3_000);
        let d = &mesh.members[0].driver;
        for c in [d.closing_checkpoint(), d.checkpoint()]
            .into_iter()
            .flatten()
        {
            book.offer(c);
        }
    }
    assert!(mesh.all_in_epoch(2), "no second boundary");
    assert_eq!(
        mesh.committee(0).len(),
        4,
        "the absent seats were not jailed"
    );
    let target = book.newest().expect("an epoch-2 checkpoint").height;

    let config = genesis_with(true);
    let state = Arc::new(StateDB::open(mesh.root.path().join("state-sleeper")).unwrap());
    config.seed_state(&state).unwrap();
    let mut sleeper = common::open_chain(
        state,
        config.genesis_block().unwrap(),
        ChainConfig::without_pow_verification(),
    )
    .unwrap();
    let source = PeerBook {
        book,
        chain: &mesh.members[0].chain,
    };
    for _ in 0..8 {
        let (committee, votes) = BftDriver::staked_committee(&sleeper).unwrap().unwrap();
        let n = custom_l1_node::consensus::bft::catchup::catch_up(
            &mut sleeper,
            &source,
            &committee,
            votes.as_deref(),
        )
        .unwrap();
        if n == 0 {
            break;
        }
    }
    assert!(
        sleeper.height() >= target,
        "stuck at {} below the attested {target}",
        sleeper.height()
    );
}

/// `get_supply` once summed account balances only, so it reported a staked
/// genesis 4 x 10,000 short of the total supply genesis declares (found by
/// `cargo xtask ceremony-rehearsal`, 2026-11-08).
#[test]
fn get_supply_counts_what_staking_holds() {
    let root = TempDir::new().unwrap();
    let config = genesis();
    let state = Arc::new(StateDB::open(root.path()).unwrap());
    config.seed_state(&state).unwrap();
    let chain = common::open_chain(
        state,
        config.genesis_block().unwrap(),
        ChainConfig::without_pow_verification(),
    )
    .unwrap();
    let chain = Arc::new(std::sync::Mutex::new(chain));

    let report = custom_l1_node::rpc::market::supply(&chain).unwrap();

    let expected = config.total_supply().unwrap();
    assert_eq!(
        expected,
        primitive_types::U256::from(1_000_000 + 4 * 10_000)
    );
    assert_eq!(report.total, expected);
    assert_eq!(report.circulating, expected);
}

/// Dual-quorum review 2026-11-25, issue 2: stake above the 20% operator cap
/// carries no weight, so it costs its owner nothing to spend it on extra
/// seats. The PR's own example (80% of the capped weight on 4 of 10 seats)
/// plus eleven minimum-bond seats on eleven fresh payout addresses was an
/// attacker-only quorum after one boundary: 15 of 21 seats, 811 of 675
/// needed weight. Grouping seats by operator would not see it (every address
/// is new); STK-23 lets the seats in at `entry_limit` per epoch, each one
/// online through a boundary, and this measures how many epochs that takes.
#[test]
fn cheap_seats_added_to_capped_stake_reach_no_quorum_in_one_epoch() {
    use maya_staking::{Amount, Participation, Staking};
    // DEVNET: min_self_bond 1,000, max_validators 100 (free seats).
    let mut s = Staking::new(maya_staking::Params::DEVNET).unwrap();
    let key = |n: u8| [n; 32];
    let payout = |n: u8| [0xC0 ^ n; 32];
    // Honest: six seats at 33,334 (200,004 in all). Attacker: four seats at
    // 10^7 each, capped to 20% apiece, so 80% of the weight.
    for n in 1..=6 {
        s.register(payout(n), key(n), Amount::from_u64(33_334), 0)
            .unwrap();
    }
    for n in 7..=10 {
        s.register(payout(n), key(n), Amount::from_u64(10_000_000), 0)
            .unwrap();
    }
    s.active = (1..=10).map(key).collect();
    for n in 20..31 {
        s.register(payout(n), key(n), Amount::from_u64(1_000), 0)
            .unwrap();
    }
    let attacker = |id: &[u8; 32]| id[0] >= 7;
    let mut epochs = 0;
    let quorum_after = loop {
        // Everyone online: the attacker's seats behave until they have enough.
        let authored = s.active.iter().map(|v| (*v, 10)).collect();
        s.end_epoch(
            &Participation {
                rounds: 10,
                expected: s.active.iter().map(|v| (*v, 10)).collect(),
                authored,
                proven_live: Some(std::collections::BTreeSet::new()),
            },
            Amount::ZERO,
        )
        .unwrap();
        epochs += 1;
        let committee = CommitteeVotes::of_committee(&s, &s.active)
            .committee()
            .unwrap();
        let theirs = (0..committee.size()).filter(|i| attacker(&s.active[usize::from(*i)]));
        if committee.is_quorum(theirs) {
            break epochs;
        }
        assert!(epochs < 50, "the attacker never reached a quorum");
    };
    println!(
        "dual quorum + STK-23 measured: capped stake plus minimum-bond seats reached an attacker-only quorum after {quorum_after} epochs ({} seats)",
        s.active.len()
    );
    assert!(
        quorum_after > 1,
        "one boundary of cheap seats gave an attacker-only quorum"
    );
}

// ---------------------------------------------------------------------------
// STK-24 (Eric 2026-11-28, seat rule (c)): an operator holds one seat in the
// dual quorum's seat measure however many validators it registers.
// ---------------------------------------------------------------------------

/// The key of every validator in `keys`, for matching committee ids.
fn ids_of(keys: impl IntoIterator<Item = usize>) -> Vec<[u8; 32]> {
    keys.into_iter()
        .map(|i| validator_id(&validator_key(i).verifying_key().to_bytes()))
        .collect()
}

/// The cheap-seat halt (dual-quorum review, high finding 1) at genesis, where
/// STK-23 does not apply: four operators online at 10,000 each and three
/// minimum-bond validators of one more operator that never come online. The
/// file writes that operator's address three ways (lowercase, `0x` with upper
/// case, upper case), and the node decodes one operator. Counted one seat per
/// validator, the absent three are three of seven seats, past `f_n` = 2, and no
/// block is ever finalized: the chain halts before the boundary that would
/// jail them. Counted per operator they are one seat of five, within `f_n` = 1:
/// the chain finalizes, and the boundary jails them.
#[test]
fn absent_validators_of_one_operator_cannot_halt_a_weighted_chain() {
    let attacker = "ab".repeat(32);
    let spellings = [
        attacker.clone(),
        format!("0x{}", attacker.to_uppercase()),
        attacker.to_uppercase(),
    ];
    let mut bonds: Vec<(usize, String, u64)> =
        (0..4).map(|i| (i, genesis_operator(i), 10_000)).collect();
    for (key, spelling) in (5..8).zip(spellings) {
        bonds.push((key, spelling, 1_000));
    }
    let mut mesh = Mesh::running(&genesis_of(true, &bonds), &[0, 1, 2, 3]);

    let votes = mesh.members[0]
        .chain
        .state()
        .committee_votes(0)
        .unwrap()
        .expect("a weighted genesis records its votes");
    assert_eq!(
        votes.seats(),
        [true, true, true, true, true, false, false],
        "one operator in three spellings holds one seat"
    );
    let online: [maya_dag_bft::ValidatorId; 4] = [0, 1, 2, 3];
    let per_validator = CommitteeVotes::every_voter_seated(votes.weights().to_vec());
    assert!(
        !per_validator.committee().unwrap().is_quorum(online),
        "counted per validator the four online operators are no quorum"
    );
    assert!(votes.committee().unwrap().is_quorum(online));

    mesh.run_until(|m| m.members.iter().all(|x| x.chain.height() >= 3));
    assert!(
        mesh.members.iter().all(|x| x.chain.height() >= 3),
        "three absent validators of one operator halted the chain"
    );
    // Two boundaries, so each absent validator has led a slot it missed
    // before the one that jails it.
    mesh.run_until(|m| m.all_in_epoch(2));
    assert!(mesh.all_in_epoch(2), "no second epoch boundary reached");
    let absent = ids_of(5..8);
    assert!(
        mesh.committee(0).iter().all(|v| !absent.contains(v)),
        "the boundaries jail the absent validators"
    );
    mesh.agree();
}

/// The split-stake attack with cheap seats (dual-quorum review, high finding
/// 2), run as a chain. The attacker holds stake on four operator addresses,
/// each cut to the 20% cap (80% of the weight), and one more validator at the
/// minimum bond under the first of them; the two honest operators are
/// offline. Counted per validator the attacker's five are five of seven
/// seats, a quorum by both measures, and it finalizes alone. Counted per
/// operator they are four seats of six, one short of n − `f_n` = 5: nothing is
/// finalized without an honest operator.
#[test]
fn cheap_validators_under_capped_operators_cannot_finalize_alone() {
    let attacker_operator = |n: usize| hex::encode([0xA0 + u8::try_from(n).unwrap(); 32]);
    let mut bonds: Vec<(usize, String, u64)> =
        (0..4).map(|i| (i, attacker_operator(i), 100_000)).collect();
    bonds.push((4, attacker_operator(0), 1_000));
    bonds.push((5, genesis_operator(5), 1_000));
    bonds.push((6, genesis_operator(6), 1_000));
    let config = genesis_of(true, &bonds);
    let mut mesh = Mesh::running(&config, &[0, 1, 2, 3, 4]);

    let votes = mesh.members[0]
        .chain
        .state()
        .committee_votes(0)
        .unwrap()
        .unwrap();
    assert_eq!(
        votes.seats(),
        [true, true, true, true, false, true, true],
        "the cheap validator shares its operator's seat"
    );
    let theirs: [maya_dag_bft::ValidatorId; 5] = [0, 1, 2, 3, 4];
    let committee = votes.committee().unwrap();
    assert!(
        committee.weight_of(theirs) >= committee.quorum(),
        "the attacker holds a weight quorum"
    );
    assert!(
        CommitteeVotes::every_voter_seated(votes.weights().to_vec())
            .committee()
            .unwrap()
            .is_quorum(theirs),
        "counted per validator it is a quorum by both measures"
    );
    assert!(!committee.is_quorum(theirs));

    for _ in 0..200 {
        mesh.now += 250;
        mesh.tick();
        mesh.pump(3_000);
    }
    assert!(
        mesh.members.iter().all(|m| m.chain.height() == 0),
        "the attacker finalized without an honest operator"
    );

    // With the honest operators online the same committee finalizes.
    let mut all = Mesh::running(&config, &[0, 1, 2, 3, 4, 5, 6]);
    all.run_until(|m| m.members.iter().all(|x| x.chain.height() >= 3));
    assert!(
        all.members.iter().all(|x| x.chain.height() >= 3),
        "the full committee stopped"
    );
    all.agree();
}

/// A committee whose validators all bond from one operator (the stagenet's
/// and attacknet's shape). Rule (c) alone gave it one seat, the first
/// validator, and with that one offline the other three, all the rest of the
/// weight, finalized nothing. The seat floor (STK-24, dual-quorum review
/// 2026-11-29) seats its four voters, so it goes on without any one of them,
/// as it did counted per validator.
#[test]
fn a_single_operator_committee_goes_on_without_one_validator() {
    let one = genesis_operator(0);
    let bonds: Vec<(usize, String, u64)> = (0..4).map(|i| (i, one.clone(), 10_000)).collect();
    let config = genesis_of(true, &bonds);
    let mut mesh = Mesh::running(&config, &[1, 2, 3]);
    let votes = mesh.members[0]
        .chain
        .state()
        .committee_votes(0)
        .unwrap()
        .unwrap();
    assert_eq!(votes.seats(), [true; 4]);
    let rest: [maya_dag_bft::ValidatorId; 3] = [1, 2, 3];
    assert!(votes.committee().unwrap().is_quorum(rest));
    mesh.run_until(|m| m.members.iter().all(|x| x.chain.height() >= 3));
    assert!(
        mesh.members.iter().all(|x| x.chain.height() >= 3),
        "three of one operator's four validators stopped without the fourth"
    );
    mesh.agree();
}

/// One epoch of `s` in which the members `online` accepts lead and commit
/// all their slots and the others miss theirs, after checking that the
/// online members are a quorum of the votes the node freezes for the epoch
/// (weights and seats, CON-20): an epoch they cannot finalize never reaches
/// its boundary.
fn finalized_epoch(s: &mut maya_staking::Staking, online: impl Fn(&[u8; 32]) -> bool, what: &str) {
    let committee = CommitteeVotes::of_committee(s, &s.active)
        .committee()
        .unwrap();
    let up: Vec<maya_dag_bft::ValidatorId> = (0..committee.size())
        .filter(|i| online(&s.active[usize::from(*i)]))
        .collect();
    assert!(
        committee.is_quorum(up),
        "{what}: the members online are no quorum, so the boundary is never reached"
    );
    let authored = s
        .active
        .iter()
        .map(|v| (*v, if online(v) { 10 } else { 0 }))
        .collect();
    let expected = s.active.iter().map(|v| (*v, 10)).collect();
    s.end_epoch(
        &maya_staking::Participation {
            rounds: 10,
            expected,
            authored,
            proven_live: Some(std::collections::BTreeSet::new()),
        },
        maya_staking::Amount::ZERO,
    )
    .unwrap();
}

/// Whether the committee `s` froze still has a quorum with any one of its
/// seated members offline: the one fault S-033's floor exists to keep.
fn survives_any_one_seat_offline(s: &maya_staking::Staking) -> bool {
    let votes = CommitteeVotes::of_committee(s, &s.active);
    let committee = votes.committee().unwrap();
    (0..committee.size())
        .filter(|i| votes.seats()[usize::from(*i)])
        .all(|out| committee.is_quorum((0..committee.size()).filter(|i| *i != out)))
}

/// Dual-quorum review 2026-11-29, finding 1, with the node's weights and the
/// engine's quorum: four validators of one operator and three minimum-bond
/// newcomers under fresh addresses that never come online. Without the seat
/// floor all three entered at the first boundary and the four were one seat
/// of four, no quorum: the halt was permanent.
#[test]
fn absent_newcomers_beside_one_operator_never_stop_a_quorum() {
    use maya_staking::{Amount, Params, Staking};
    let key = |n: u8| [n; 32];
    let payout = |n: u8| [0xD0 ^ n; 32];
    let mut s = Staking::new(Params::DEVNET).unwrap();
    for n in 1..=4 {
        s.register(payout(1), key(n), Amount::from_u64(10_000), 0)
            .unwrap();
    }
    s.active = (1..=4).map(key).collect();
    for n in 20..23 {
        s.register(payout(n), key(n), Amount::from_u64(1_000), 0)
            .unwrap();
    }
    for epoch in 0..5 {
        finalized_epoch(&mut s, |v| v[0] <= 4, &format!("epoch {epoch}"));
    }
    assert!(
        (20..23).all(|n| s.validators[&key(n)].self_bond < Amount::from_u64(1_000)),
        "every absent newcomer was jailed and slashed"
    );
}

/// Finding 2, by exits: seven operators, one running four of ten validators.
/// The six others leave with their whole bonds (the floor keeps four
/// validators, so every exit starts), then three absent newcomers register
/// under fresh addresses. Without the seat floor the four left were one seat
/// and the newcomers stopped every quorum.
#[test]
fn exits_down_to_one_operator_leave_a_live_committee() {
    use maya_staking::{Amount, Params, Staking};
    let key = |n: u8| [n; 32];
    let payout = |n: u8| [0xD0 ^ n; 32];
    let mut s = Staking::new(Params::DEVNET).unwrap();
    for n in 1..=10 {
        let operator = if n <= 4 { payout(1) } else { payout(n) };
        s.register(operator, key(n), Amount::from_u64(10_000), 0)
            .unwrap();
    }
    s.active = (1..=10).map(key).collect();
    for n in 5..=10 {
        s.unbond(payout(n), key(n), Amount::from_u64(10_000))
            .unwrap();
    }
    finalized_epoch(&mut s, |_| true, "the epoch of the exits");
    assert_eq!(s.active.len(), 4);
    assert!(survives_any_one_seat_offline(&s), "four of one operator");
    for n in 20..23 {
        s.register(payout(n), key(n), Amount::from_u64(1_000), 0)
            .unwrap();
    }
    for epoch in 0..5 {
        finalized_epoch(&mut s, |v| v[0] <= 4, &format!("epoch {epoch}"));
    }
}

/// Finding 2, by downtime, at mainnet bonds (exactly `min_self_bond`, so a
/// downtime slash leaves a jailed validator ineligible for good): each epoch
/// as many seated single-validator operators go offline as the seats
/// tolerate, so every boundary is reached, and S-033 jails them while four
/// validators stay eligible. Without the seat floor that left six members
/// on three seats, `f_n` = 0, halted for good by any one more failure.
#[test]
fn downtime_jailing_leaves_a_committee_that_survives_one_seat_offline() {
    use maya_staking::{Params, Staking};
    let key = |n: u8| [n; 32];
    let payout = |n: u8| [0xD0 ^ n; 32];
    let mut s = Staking::new(Params::DEVNET).unwrap();
    for n in 1..=10 {
        let operator = if n <= 4 { payout(1) } else { payout(n) };
        s.register(operator, key(n), Params::DEVNET.min_self_bond, 0)
            .unwrap();
    }
    s.active = (1..=10).map(key).collect();
    for epoch in 0..8 {
        let votes = CommitteeVotes::of_committee(&s, &s.active);
        let n = votes.seats().iter().filter(|seat| **seat).count();
        let absent: Vec<[u8; 32]> = s
            .active
            .iter()
            .zip(votes.seats())
            .filter(|(v, seat)| **seat && v[0] >= 5)
            .map(|(v, _)| *v)
            .take((n - 1) / 3)
            .collect();
        finalized_epoch(&mut s, |v| !absent.contains(v), &format!("epoch {epoch}"));
        assert!(
            survives_any_one_seat_offline(&s),
            "epoch {epoch}: {} members, and one more seat offline halts them",
            s.active.len()
        );
    }
}
