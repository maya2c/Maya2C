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
    Allocation, BftGenesis, GenesisBond, GenesisConfig, MIN_CONTROL_NOTICE_SECS,
    MIN_VALUE_BEARING_VALIDATORS, StakingGenesis, StakingRules,
};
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

fn genesis_with(stake_weighted: bool) -> GenesisConfig {
    let validators = (0..GENESIS_VALIDATORS)
        .map(|i| hex::encode(validator_key(i).verifying_key().to_bytes()))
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
                opening_time: None,
                epoch_blocks: EPOCH_BLOCKS,
                bonds: (0..GENESIS_VALIDATORS)
                    .map(|_| GenesisBond {
                        operator: op.clone(),
                        bond: primitive_types::U256::from(10_000),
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
        Self::of(&genesis_with(stake_weighted), 0)
    }

    /// A mesh on `config` whose engine clock starts at `now` milliseconds.
    fn of(config: &GenesisConfig, now: u64) -> Self {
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
        for i in 0..NODES {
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
                signer: Some(validator_key(i).into()),
                // Paced, so one pump is about one round and an epoch boundary
                // cannot be overshot by eight epochs between two assertions.
                params: Params {
                    batch_size: 100,
                    min_round_interval_ms: 200,
                    ..Params::default()
                },
            };
            let (driver, step) = BftDriver::open(
                &setup,
                &root.path().join(format!("bft-{i}")),
                &mut chain,
                now,
            )
            .unwrap();
            opening.push((i, step));
            members.push(Member { driver, chain });
        }
        let mut mesh = Self {
            root,
            members,
            queue: VecDeque::new(),
            now,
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

    // A newcomer registers with twice the genesis bond. The churn cap
    // (ADR-185) lets 1/8 of the committee's stake in per boundary, so it
    // is seated with 5,000 at the first and leads from the second
    // (5,000 + 45,000 / 8 = 10,625 > 10,000).
    mesh.submit(&register(4, 20_000, 0));
    mesh.run_until(|m| m.all_in_epoch(2));
    assert!(mesh.all_in_epoch(2), "no epoch boundary reached");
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

    // Epoch 2 runs with the new committee: blocks keep coming.
    let h = mesh.members[0].chain.height();
    mesh.run_until(|m| m.members.iter().all(|x| x.chain.height() >= h + 3));
    mesh.agree();

    // Evidence that genesis validator 3 signed two epoch-0 vertices for one slot.
    let keys0: Arc<[VerifyingKey]> = genesis().bft.unwrap().verifying_keys().unwrap().into();
    let tag = ChainTag::from_genesis(mesh.members[0].chain.genesis());
    mesh.submit(&staking_tx(double_proposal(3, &keys0, tag), 1));
    mesh.run_until(|m| m.all_in_epoch(3));
    assert!(mesh.all_in_epoch(3));
    mesh.agree();
    // Entering epoch 3 removed epoch 1's logs and kept epoch 2's: on disk, a
    // validator holds this epoch and the previous one, never the whole past.
    for i in 0..NODES {
        let logs = mesh.root.path().join(format!("bft-{i}"));
        assert!(!logs.join("epoch-1").exists(), "node {i} kept epoch 1");
        assert!(logs.join("epoch-2").exists() && logs.join("epoch-3").exists());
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

/// Registers seats that never come online: the committee-capture attack of
/// ADR-039. Keys 5, 6 and 7 belong to no running node.
fn register_absent_seats(mesh: &mut Mesh) {
    for (nonce, i) in (5..8).enumerate() {
        mesh.submit(&register(i, 1_000, u64::try_from(nonce).unwrap()));
    }
}

#[test]
fn absent_cheap_seats_halt_a_one_seat_one_vote_chain() {
    // The control for the test below. Four validators at 10,000 each; three
    // seats bought at the 1,000 minimum never answer. Seven seats need five
    // votes, four answer, and nothing more is ever committed.
    let mut mesh = Mesh::with(false);
    register_absent_seats(&mut mesh);
    mesh.run_until(|m| m.all_in_epoch(1));
    assert!(mesh.all_in_epoch(1), "no epoch boundary reached");
    assert_eq!(mesh.committee(0).len(), 7);
    let h = mesh.members[0].chain.height();
    mesh.run_until(|m| m.members[0].chain.height() >= h + 3);
    assert!(
        mesh.members[0].chain.height() < h + 3,
        "an equal-weight chain kept going without a quorum"
    );
}

#[test]
fn absent_cheap_seats_cannot_halt_a_stake_weighted_chain() {
    // ADR-040 part 2: the same attack against a genesis with stake_weighted.
    // The four online validators hold 40,000 of 43,000 stake. The per-seat
    // cap (ADR-185, STK-16) cuts each to 3,000, a fifth of the 15,000 left,
    // so they hold 12,000 of 15,000 weight, still a quorum: the chain goes on
    // and the cheap seats only cost anchor timeouts until the boundary jails
    // them.
    let mut mesh = Mesh::with(true);
    register_absent_seats(&mut mesh);
    mesh.run_until(|m| m.all_in_epoch(1));
    assert!(mesh.all_in_epoch(1), "no epoch boundary reached");
    assert_eq!(mesh.committee(0).len(), 7);
    let weights = mesh.members[0]
        .chain
        .state()
        .committee_weights(1)
        .unwrap()
        .expect("a stake-weighted chain records each epoch's weights");
    let mut sorted = weights.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, [1_000, 1_000, 1_000, 3_000, 3_000, 3_000, 3_000]);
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

/// The staking section of a genesis that has one.
fn staking_of(g: &mut GenesisConfig) -> &mut StakingGenesis {
    g.bft.as_mut().unwrap().staking.as_mut().unwrap()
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
    // ADR-185: the devnet's zero minimum stake age lets bought stake vote at
    // the next boundary; a value-bearing chain makes it wait 72 hours.
    let err = mainnet.validate().unwrap_err().to_string();
    assert!(err.contains("min_stake_age_secs is 0"), "{err}");
    staking_of(&mut mainnet).rules = Some(StakingRules {
        min_stake_age_secs: MIN_CONTROL_NOTICE_SECS,
        ..StakingRules::DEVNET
    });
    // And it names when registration opens, at least 72 hours out.
    let err = mainnet.validate().unwrap_err().to_string();
    assert!(err.contains("bft.staking.opening_time"), "{err}");
    let earliest = mainnet.timestamp + MIN_CONTROL_NOTICE_SECS;
    staking_of(&mut mainnet).opening_time = Some(earliest - 1);
    let err = mainnet.validate().unwrap_err().to_string();
    assert!(err.contains("less than 259200 s"), "{err}");
    let before = mainnet.chain_id_commitment();
    staking_of(&mut mainnet).opening_time = Some(earliest);
    assert_ne!(
        mainnet.chain_id_commitment(),
        before,
        "the opening time is part of the genesis id"
    );
    // Seven seats under one operator: the CON-06 cap returns weights
    // unchanged below five operators, so the genesis must name five, or name
    // the one operator before the freeze height (STK-25).
    let err = mainnet.validate().unwrap_err().to_string();
    assert!(err.contains("bft.staking.single_operator"), "{err}");
    let mut disclosed = mainnet.clone();
    disclosed
        .bft
        .as_mut()
        .unwrap()
        .staking
        .as_mut()
        .unwrap()
        .single_operator = Some(op.clone());
    disclosed
        .validate()
        .expect("one operator named, before the freeze height");
    disclosed.format_freeze_height = 0;
    let err = disclosed.validate().unwrap_err().to_string();
    assert!(err.contains("format_freeze_height"), "{err}");

    // Addresses are compared decoded: one address spelled with `0x` and in
    // upper case is still one operator, so four distinct are refused.
    let distinct = |i: usize| hex::encode([u8::try_from(i).unwrap() + 1; 32]);
    let bonds = &mut mainnet
        .bft
        .as_mut()
        .unwrap()
        .staking
        .as_mut()
        .unwrap()
        .bonds;
    for (i, bond) in bonds.iter_mut().enumerate() {
        bond.operator = distinct(i.min(3));
    }
    bonds[4].operator = format!("0x{}", distinct(3).to_ascii_uppercase());
    let err = mainnet.validate().unwrap_err().to_string();
    assert!(err.contains("at least 5 distinct"), "{err}");

    mainnet
        .bft
        .as_mut()
        .unwrap()
        .staking
        .as_mut()
        .unwrap()
        .bonds[4]
        .operator = distinct(4);
    mainnet
        .validate()
        .expect("seven seats, five operators and written rules");
    // A testnet keeps its four seats, its one operator and its defaults.
    genesis().validate().expect("a testnet genesis");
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
    let weights = mesh.members[0]
        .chain
        .state()
        .committee_weights(epoch)
        .unwrap()
        .expect("weights for the running epoch");
    assert_eq!(weights.len(), NODES, "weights frozen at the boundary");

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
    assert_eq!(driver.committee().len(), weights.len());
    assert_eq!(driver.weights().as_deref(), Some(weights.as_slice()));

    // The weighting survives several boundaries, the tombstone's included.
    mesh.run_until(|m| m.all_in_epoch(epoch + 3));
    assert!(mesh.all_in_epoch(epoch + 3), "the weighted chain stopped");
    mesh.agree();
    let state = mesh.members[0].chain.state();
    let now = mesh.members[0].driver.epoch();
    let ids = state.committee_ids(now).unwrap().unwrap();
    let weights = state.committee_weights(now).unwrap().unwrap();
    assert_eq!(ids.len(), weights.len());
    assert!(!ids.contains(&offender));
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
    // three absent seats, so seven seats become four. A node that slept
    // through it must cross by checkpoints alone: epoch 1's final checkpoint
    // against epoch 1's committee, then epoch 2's against the four.
    let mut mesh = Mesh::with(true);
    register_absent_seats(&mut mesh);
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
        let (committee, weights) = BftDriver::staked_committee(&sleeper).unwrap().unwrap();
        let n = custom_l1_node::consensus::bft::catchup::catch_up(
            &mut sleeper,
            &source,
            &committee,
            weights.as_deref(),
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

/// STK-26 and STK-21 through running nodes, so the node wiring of the
/// bootstrap rules is pinned and not only the staking crate: the genesis
/// loader writes the opening time and the minimum stake age into the record
/// and starts the clock at the genesis timestamp; every block moves the clock
/// to its header time; a `Register` before the opening is refused; one after
/// it waits in `entering` and stays out of the committee until its age has
/// passed. Losing either line of the wiring would launch a chain with
/// registration open and no churn cap, or with registration never opening.
#[test]
fn registration_waits_for_the_opening_and_new_stake_for_its_age() {
    const HOUR: u64 = 3_600;
    let mut config = genesis();
    let t0 = config.timestamp;
    let opening = t0 + HOUR;
    staking_of(&mut config).opening_time = Some(opening);
    staking_of(&mut config).rules = Some(StakingRules {
        min_stake_age_secs: HOUR,
        ..StakingRules::DEVNET
    });
    config.validate().unwrap();
    // A minute after genesis, so a block's certified time is above `t0`.
    let mut mesh = Mesh::of(&config, (t0 + 60) * 1_000);

    // (a) The genesis record carries both values, clock at the genesis time.
    let genesis_record = record(&mesh);
    assert_eq!(genesis_record.staking.params.opening_time, opening);
    assert_eq!(genesis_record.staking.params.min_stake_age_secs, HOUR);
    assert_eq!(
        genesis_record.staking.clock, t0,
        "the clock starts at genesis"
    );
    assert_eq!(
        genesis_record.encode()[0],
        5,
        "a record with churn state is v5"
    );

    a_first_block_delegation_waits_its_age(&mut mesh, t0 + HOUR);

    // (b) + (c) Before the opening: every node ordered the Register and
    // dropped it, and the clock follows the tip's certified time.
    let newcomer = validator_id(&validator_key(4).verifying_key().to_bytes());
    let early = register(4, 20_000, 1);
    mesh.submit(&early);
    mesh.run_until(|m| {
        m.members
            .iter()
            .all(|x| x.chain.height() >= 3 && !x.driver.is_queued(&early.txid()))
    });
    mesh.agree();
    assert!(mesh.members.iter().all(|x| x.chain.height() >= 3));
    let chain = &mesh.members[0].chain;
    let tip_time = chain.get(&chain.tip()).unwrap().header.timestamp;
    let now = record(&mesh);
    assert!(tip_time > t0 && tip_time < opening, "tip time {tip_time}");
    assert_eq!(now.staking.clock, tip_time, "the clock is the tip's time");
    assert_eq!(now.encode()[0], 5);
    assert!(
        !now.staking.validators.contains_key(&newcomer),
        "Register before the opening time was accepted"
    );

    // (d) Past the opening a Register (nonce 1 again: the first consumed
    // nothing) is accepted, once a block whose certified time is past it has
    // moved the clock, and waits in `entering`.
    mesh.now = (opening + 60) * 1_000;
    mesh.run_until(|m| {
        m.members.iter().all(|x| {
            x.chain
                .state()
                .committed_staking()
                .unwrap()
                .unwrap()
                .staking
                .clock
                >= opening
        })
    });
    mesh.submit(&register(4, 15_000, 1));
    mesh.run_until(|m| record(m).staking.validators.contains_key(&newcomer));
    let now = record(&mesh);
    assert!(
        now.staking.validators.contains_key(&newcomer),
        "never registered"
    );
    assert!(now.staking.clock >= opening);
    let entry = now
        .staking
        .entering
        .iter()
        .find(|e| e.validator == newcomer)
        .copied()
        .expect("a new bond waits in entering");
    assert_eq!(entry.amount, maya_ledger_math::Amount::from_u64(15_000));
    assert!(entry.ready_time >= now.staking.clock + HOUR);

    // Two boundaries inside its age: still out of the committee.
    let epoch = mesh.members[0].driver.epoch();
    mesh.run_until(|m| m.all_in_epoch(epoch + 2));
    assert!(mesh.all_in_epoch(epoch + 2), "no epoch boundary reached");
    mesh.agree();
    assert!(record(&mesh).staking.clock < entry.ready_time);
    assert!(
        !mesh.committee(0).contains(&newcomer),
        "stake younger than min_stake_age_secs was seated"
    );

    // Once its age has passed it enters, within the churn budget, at the
    // next boundary, and every node seats it. A day on, so the budget is a
    // full day's share (40,000 x 24 / 833 = 1,152): the 500 delegation ahead
    // of it in the queue takes 500 and the rest is the newcomer's.
    mesh.now = (entry.ready_time + 86_400) * 1_000;
    let epoch = mesh.members[0].driver.epoch();
    mesh.run_until(|m| m.all_in_epoch(epoch + 2));
    assert!(mesh.all_in_epoch(epoch + 2), "no epoch boundary reached");
    mesh.agree();
    let committee = mesh.committee(0);
    assert!(committee.contains(&newcomer), "aged stake never entered");
    for i in 0..NODES {
        assert_eq!(
            mesh.committee(i),
            committee,
            "node {i} chose another committee"
        );
    }
}

/// Node 0's committed staking record.
fn record(mesh: &Mesh) -> custom_l1_node::state::staking::StakingRecord {
    mesh.members[0]
        .chain
        .state()
        .committed_staking()
        .unwrap()
        .unwrap()
}

/// D6 at the node: a delegation in the first blocks waits its whole age from
/// the genesis time, so at the first boundary the validator still votes its
/// genesis bond. With the clock left at 0 its ready time would be 1970 plus
/// the age, and part of it would vote at once.
fn a_first_block_delegation_waits_its_age(mesh: &mut Mesh, earliest_ready: u64) {
    let first = validator_id(&validator_key(0).verifying_key().to_bytes());
    mesh.submit(&staking_tx(
        StakingAction::Delegate {
            validator: first,
            amount: primitive_types::U256::from(500),
        },
        0,
    ));
    mesh.run_until(|m| m.all_in_epoch(1) && !record(m).staking.entering.is_empty());
    assert!(mesh.all_in_epoch(1), "no epoch boundary reached");
    let now = record(mesh);
    assert_eq!(now.staking.epoch, 1);
    assert_eq!(
        now.staking.voting_stake(&first),
        maya_ledger_math::Amount::from_u64(10_000),
        "a block-1 delegation voted before min_stake_age_secs"
    );
    assert_eq!(now.staking.entering.len(), 1);
    assert!(now.staking.entering[0].ready_time >= earliest_ready);
}
