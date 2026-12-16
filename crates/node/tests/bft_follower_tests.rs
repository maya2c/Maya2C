//! Restarted validators catch up by certificate replay across an epoch boundary,
//! and a hostile peer cannot make them accept a shorter or forged history
//! (ADR-052, which supersedes the checkpoint follower of ADR-038 for this case).
//!
//! The 2026-10-18 incident on maya-testnet-1: two validators came back behind
//! and followed. Followers switch epochs only by importing the boundary block,
//! and a checkpoint needs `n - f` attesters they are not, so the chain halted at
//! the next epoch boundary. These tests pin that restarted validators replay
//! their way through, that the chain keeps advancing, and that forged, gapped,
//! truncated or stalling evidence is refused.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use custom_l1_node::core::ChainTag;
use std::cell::Cell;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use custom_l1_node::consensus::bft::attest::{Attestation, Checkpoint};
use custom_l1_node::consensus::bft::auth::MlDsaAuthenticator;
use custom_l1_node::consensus::bft::certsync::{self, CertSource, PAGE, PageLimits};
use custom_l1_node::consensus::bft::store::for_each_certificate;
use custom_l1_node::consensus::bft::store::{CertPage, read_certificate_page};
use custom_l1_node::consensus::bft::tripwire;
use custom_l1_node::consensus::bft::wire::{
    BROADCAST, Envelope, decode_certificate, encode_certificate,
};
use custom_l1_node::consensus::bft::{BftDriver, BftSetup, Step};
use custom_l1_node::consensus::chain::{Chain, ChainConfig};
use custom_l1_node::consensus::halt::{self, HaltReason};
use custom_l1_node::crypto::hybrid::{HybridSigningKey, signing_key_from_seed};
use custom_l1_node::crypto::validator_keys::{self as keys, SigningKey, VerifyingKey};
use custom_l1_node::genesis::{Allocation, BftGenesis, GenesisBond, GenesisConfig, StakingGenesis};
use custom_l1_node::network::FrameCheck;
use custom_l1_node::state::db::StateDB;
use custom_l1_node::state::staking::validator_id;
use maya_dag_bft::{Authenticator, Certificate, Message, Params, SignContext, SignKind};
use tempfile::TempDir;

mod common;

const VALIDATORS: usize = 4;
const EPOCH_BLOCKS: u64 = 6;

fn operator() -> HybridSigningKey {
    signing_key_from_seed(&[0x42; 32]).unwrap()
}

fn validator_key(i: usize) -> Arc<SigningKey> {
    Arc::new(keys::signing_key_from_seed(&[u8::try_from(i).unwrap() + 1; 32]).unwrap())
}

/// The test bond: ten times `MIN_SELF_BOND`, so a 1% downtime slash leaves it
/// eligible. Mainnet bonds exactly the minimum (`xtask genesis-check`).
const BOND: u64 = 10_000;
const MIN_SELF_BOND: u64 = 1_000;

fn genesis_config(bond: u64) -> GenesisConfig {
    let validators = (0..VALIDATORS)
        .map(|i| hex::encode(validator_key(i).verifying_key().to_bytes()))
        .collect();
    let op = hex::encode(operator().address());
    GenesisConfig {
        format_freeze_height: 0,
        chain_id: "bft-follower-test".to_string(),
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
                bonds: (0..VALIDATORS)
                    .map(|_| GenesisBond {
                        operator: op.clone(),
                        bond: primitive_types::U256::from(bond),
                        commission_bps: 0,
                    })
                    .collect(),
                min_self_bond: primitive_types::U256::from(MIN_SELF_BOND),
                max_validators: 100,
                min_delegation: primitive_types::U256::from(10),
                stake_weighted: false,
                rules: None,
            }),
        }),
    }
}

struct Member {
    driver: Option<BftDriver>,
    chain: Chain,
    state_dir: PathBuf,
    bft_dir: PathBuf,
}

struct Mesh {
    root: TempDir,
    config: GenesisConfig,
    setups: Vec<BftSetup>,
    members: Vec<Member>,
    queue: VecDeque<(usize, Vec<u8>)>,
    now: u64,
    equivocations: usize,
}

fn open_chain(config: &GenesisConfig, state_dir: &PathBuf) -> Chain {
    let state = Arc::new(StateDB::open(state_dir).unwrap());
    common::open_chain(
        state,
        config.genesis_block().unwrap(),
        ChainConfig::without_pow_verification(),
    )
    .unwrap()
}

impl Mesh {
    fn new() -> Self {
        Self::with_bond(BOND)
    }

    fn with_bond(bond: u64) -> Self {
        let root = TempDir::new().unwrap();
        let config = genesis_config(bond);
        let committee: Arc<[VerifyingKey]> = config
            .bft
            .as_ref()
            .unwrap()
            .verifying_keys()
            .unwrap()
            .into();
        let params = Params {
            batch_size: 100,
            min_round_interval_ms: 200,
            ..Params::default()
        };
        let mut setups = Vec::new();
        let mut members = Vec::new();
        let mut opening = Vec::new();
        for i in 0..VALIDATORS {
            let state_dir = root.path().join(format!("state-{i}"));
            let bft_dir = root.path().join(format!("bft-{i}"));
            let setup = BftSetup {
                epoch: 0,
                committee: Arc::clone(&committee),
                signer: Some(validator_key(i).into()),
                params,
            };
            let state = Arc::new(StateDB::open(&state_dir).unwrap());
            config.seed_state(&state).unwrap();
            let mut chain = common::open_chain(
                state,
                config.genesis_block().unwrap(),
                ChainConfig::without_pow_verification(),
            )
            .unwrap();
            let (driver, step) = BftDriver::open(&setup, &bft_dir, &mut chain, 0).unwrap();
            opening.push((i, step));
            members.push(Member {
                driver: Some(driver),
                chain,
                state_dir,
                bft_dir,
            });
            setups.push(setup);
        }
        let mut mesh = Self {
            root,
            config,
            setups,
            members,
            queue: VecDeque::new(),
            now: 0,
            equivocations: 0,
        };
        for (i, step) in opening {
            mesh.absorb(i, step);
        }
        mesh
    }

    fn absorb(&mut self, from: usize, step: Step) {
        self.equivocations += step.equivocations.len();
        self.queue
            .extend(step.frames.into_iter().map(|f| (from, f)));
    }

    fn tick(&mut self) {
        for i in 0..self.members.len() {
            let m = &mut self.members[i];
            let Some(driver) = m.driver.as_mut() else {
                continue;
            };
            let step = driver.on_tick(&mut m.chain, self.now).unwrap();
            self.absorb(i, step);
        }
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
                let Some(driver) = m.driver.as_mut() else {
                    continue;
                };
                let step = driver.on_frame(&mut m.chain, self.now, &frame).unwrap();
                self.absorb(i, step);
            }
        }
    }

    /// Reopens member `i`'s chain from its disk, releasing the old handle
    /// first, as a restart would.
    fn reopen_chain(&mut self, i: usize) {
        let scratch = self.root.path().join(format!("scratch-{i}"));
        self.members[i].chain = open_chain(&self.config, &scratch);
        let state_dir = self.members[i].state_dir.clone();
        self.members[i].chain = open_chain(&self.config, &state_dir);
    }

    /// Member `from`'s logs and checkpoints, as a catch-up source.
    fn peer_log(&self, from: usize) -> PeerLog {
        let driver = self.members[from].driver.as_ref().unwrap();
        let checkpoints = [driver.closing_checkpoint(), driver.checkpoint()]
            .into_iter()
            .flatten()
            .cloned()
            .collect();
        PeerLog {
            dir: self.members[from].bft_dir.clone(),
            epoch: driver.epoch(),
            checkpoints,
            limits: PAGE,
        }
    }

    /// Restarts member `i` the way an operator does with `--catch-up-from`:
    /// certificate replay from member `from` (ADR-052), then the engine. No
    /// checkpoint follower and no follower mode.
    fn restart_from_certificates(&mut self, i: usize, from: usize) {
        self.reopen_chain(i);
        let source = self.peer_log(from);
        self.restart_from(i, &source, PAGE).unwrap();
    }

    /// Replays member `i` from `source`, with `limits`, and installs its engine.
    fn restart_from(
        &mut self,
        i: usize,
        source: &impl CertSource,
        limits: PageLimits,
    ) -> custom_l1_node::error::Result<()> {
        let setup = &self.setups[i];
        let m = &mut self.members[i];
        let synced = certsync::sync(&mut m.chain, source, setup, &m.bft_dir, self.now, limits)?;
        m.driver = Some(synced.driver);
        self.absorb(i, synced.step);
        Ok(())
    }

    /// Runs `ticks` rounds of the clock without the usual stop condition.
    fn run_ticks(&mut self, ticks: u32) {
        for _ in 0..ticks {
            self.now += 250;
            self.tick();
            self.pump(3_000);
        }
    }

    fn run_until(&mut self, done: impl Fn(&Self) -> bool) {
        for _ in 0..800 {
            if done(self) {
                return;
            }
            self.now += 250;
            self.tick();
            self.pump(3_000);
        }
    }

    fn hold_out(&mut self, i: usize) {
        self.members[i].driver = None;
    }

    fn height(&self, i: usize) -> u64 {
        self.members[i].chain.height()
    }

    fn epoch(&self, i: usize) -> Option<u64> {
        self.members[i].driver.as_ref().map(BftDriver::epoch)
    }

    /// Every live member's block at the lowest common height has one id.
    fn agree(&self) {
        let common = self.members.iter().map(|m| m.chain.height()).min().unwrap();
        let at = |m: &Member| m.chain.active_chain().unwrap()[usize::try_from(common).unwrap()];
        let first = at(&self.members[0]);
        for (i, m) in self.members.iter().enumerate() {
            assert_eq!(
                at(m),
                first,
                "member {i} built a different block at {common}"
            );
        }
    }
}

#[test]
fn two_restarted_validators_replay_their_way_across_an_epoch_boundary() {
    let mut mesh = Mesh::new();
    mesh.run_until(|m| m.height(0) >= 3);

    // Member 2 is down while the chain advances, then restarts by replay.
    mesh.hold_out(2);
    mesh.run_until(|m| m.height(0) >= 9);
    mesh.restart_from_certificates(2, 0);

    // Member 3 does the same while 2 is back: two restarted, two builders.
    mesh.hold_out(3);
    mesh.run_until(|m| m.height(0) >= 15);
    mesh.restart_from_certificates(3, 0);

    let before: Vec<u64> = (0..VALIDATORS).map(|i| mesh.height(i)).collect();
    let target = mesh.height(0) + 12;
    mesh.run_until(|m| m.height(0) >= target);

    let after: Vec<u64> = (0..VALIDATORS).map(|i| mesh.height(i)).collect();
    for i in 0..VALIDATORS {
        assert!(
            after[i] > before[i],
            "member {i} stopped at {} (was {}); network at {}",
            after[i],
            before[i],
            mesh.height(0)
        );
    }
    // Twelve blocks is two epochs: the chain crossed at least one boundary.
    for i in 0..VALIDATORS {
        assert!(
            mesh.epoch(i).is_some_and(|e| e >= 2),
            "member {i} is not in epoch 2: {:?}",
            mesh.epoch(i)
        );
    }
    mesh.agree();
    assert_eq!(mesh.equivocations, 0);
}

/// Member `i`'s own certificates in `epoch`, counted from its log.
fn logged(mesh: &Mesh, i: usize, epoch: u64) -> usize {
    let mut count = 0;
    custom_l1_node::consensus::bft::store::for_each_certificate(
        &mesh.members[i].bft_dir,
        epoch,
        |_| {
            count += 1;
            Ok(())
        },
    )
    .unwrap();
    count
}

/// A certificate frame reached certs.log before the engine had checked a
/// single signature (security review, 2026-10-28): the first frame for a
/// (round, author) slot took the slot's log entry, so a forgery could keep
/// the real certificate out of the restart log, and a peer could grow the
/// log at will. The log now holds only what the engine verified and inserted.
#[test]
fn a_forged_certificate_frame_never_reaches_the_log() {
    let mut mesh = Mesh::new();
    mesh.run_until(|m| m.height(0) >= 3);
    let epoch = mesh.epoch(2).expect("member 2 runs");
    let mut real = None;
    for_each_certificate(&mesh.members[0].bft_dir, epoch, |c| {
        real.get_or_insert(c);
        Ok(())
    })
    .unwrap();
    let mut forged = real.expect("member 0 logged a certificate");
    // A slot far ahead, so nothing honest ever fills it, with signatures of
    // the right count and the wrong bytes.
    forged.vertex.round += 1_000;
    forged.vertex.author = 1;
    for s in &mut forged.signatures {
        for b in s.iter_mut() {
            *b ^= 0xA5;
        }
    }
    let slot = (forged.vertex.round, forged.vertex.author);
    let frame = Envelope {
        epoch,
        from: 1,
        to: BROADCAST,
        message: Message::Cert(forged),
    }
    .encode();
    let m = &mut mesh.members[2];
    let driver = m.driver.as_mut().expect("member 2 runs");
    driver.on_frame(&mut m.chain, mesh.now, &frame).unwrap();
    for_each_certificate(&mesh.members[2].bft_dir, epoch, |c| {
        assert_ne!(
            (c.vertex.round, c.vertex.author),
            slot,
            "the forgery was logged"
        );
        Ok(())
    })
    .unwrap();
}

#[test]
fn forged_or_insufficient_evidence_is_refused_and_nothing_is_logged() {
    let mut mesh = Mesh::new();
    mesh.run_until(|m| m.height(0) >= 6);
    mesh.hold_out(2);
    mesh.run_until(|m| m.height(0) >= 9);
    for forgery in [Forgery::BadSignature, Forgery::FewVotes] {
        mesh.reopen_chain(2);
        assert_eq!(mesh.epoch(0), Some(1), "the peer is in epoch 1");
        let before = logged(&mesh, 2, 1);
        let source = Forging {
            honest: mesh.peer_log(0),
            forgery,
        };
        let Err(refused) = mesh.restart_from(2, &source, PAGE) else {
            panic!("forged evidence must be refused");
        };
        assert!(
            refused.to_string().contains("refused"),
            "{forgery:?}: {refused}"
        );
        assert_eq!(logged(&mesh, 2, 1), before, "{forgery:?} reached the log");
        assert_eq!(
            halt::read(&mesh.members[2].bft_dir).unwrap(),
            None,
            "{forgery:?} halted the node (ADR-184)"
        );
    }
}

#[test]
fn one_follower_plus_a_crashed_validator_halts_then_recovers_when_the_crashed_one_returns() {
    let mut mesh = Mesh::new();
    mesh.run_until(|m| m.height(0) >= 4);
    // Member 3 has crashed and member 2 is catching up: two of four voting.
    mesh.hold_out(3);
    mesh.hold_out(2);
    mesh.run_ticks(20);
    let halted = mesh.height(0);
    mesh.run_ticks(60);
    assert_eq!(
        mesh.height(0),
        halted,
        "two of four must not advance the chain"
    );

    // The crashed validator returns: three voting, the quorum is back.
    mesh.restart_from_certificates(3, 0);
    mesh.run_until(|m| m.height(0) >= halted + 3);
    assert!(
        mesh.height(0) >= halted + 3,
        "the quorum did not restore progress"
    );

    // The follower catches up by replay and rejoins.
    mesh.restart_from_certificates(2, 0);
    let target = mesh.height(0) + 6;
    mesh.run_until(|m| m.height(0) >= target);
    for i in 0..VALIDATORS {
        assert!(
            mesh.height(i) + 3 >= target,
            "member {i} at {}",
            mesh.height(i)
        );
    }
    mesh.agree();
    assert_eq!(mesh.equivocations, 0);
}

/// Pre-audit S-033, in-process with the shape of attacknet attack 7
/// (`reports/attacknet/2026-10-29-2.md`): member 3 is down for all of epoch 0,
/// then member 2 fails. Jailing member 3 at the boundary would leave three
/// seats, and the second failure would halt them for good: the healthy
/// member 3 could return only at an epoch boundary the halted chain never
/// reaches. The committee floor (ADR-070) keeps member 3 judged down,
/// unpaid and seated, so restarting it ends the halt. It is slashed only if
/// the slash leaves it at or above `min_self_bond` (amendment 2026-11-21).
fn the_floor_kept_validator_ends_the_halt(bond: u64) {
    let mut mesh = Mesh::with_bond(bond);
    mesh.hold_out(3);
    mesh.run_until(|m| m.epoch(0).is_some_and(|e| e >= 1));
    assert!(mesh.epoch(0).is_some_and(|e| e >= 1), "no epoch boundary");
    let record = mesh.members[0]
        .chain
        .state()
        .committed_staking()
        .unwrap()
        .unwrap()
        .staking;
    let down = validator_id(&validator_key(3).verifying_key().to_bytes());
    // Judged down: the 1% downtime slash (`Params::DEVNET`, which mainnet
    // keeps) burned exactly bond / 100, unless that would take a kept
    // validator below the minimum. At mainnet bonds the bond is unchanged, so
    // only the ten-times-minimum run proves the validator was judged down.
    let slashed = bond - bond / 100;
    let expected = if slashed >= MIN_SELF_BOND {
        slashed
    } else {
        bond
    };
    assert_eq!(
        record.validators[&down].self_bond,
        maya_ledger_math::Amount::from_u64(expected),
        "the down validator was not judged down, so the floor was never tested"
    );
    assert_eq!(record.active.len(), VALIDATORS, "jailed below the floor");
    assert!(record.active.contains(&down), "jailed below the floor");

    mesh.hold_out(2);
    mesh.run_ticks(20);
    let halted = mesh.height(0);
    mesh.run_ticks(60);
    assert_eq!(mesh.height(0), halted, "two of four must not advance");

    mesh.restart_from_certificates(3, 0);
    mesh.run_until(|m| m.height(0) >= halted + 3);
    assert!(
        mesh.height(0) >= halted + 3,
        "the floor-kept validator came back and the chain stayed halted"
    );
    assert_eq!(mesh.equivocations, 0);
}

#[test]
fn a_validator_kept_by_the_committee_floor_ends_the_halt_when_it_restarts() {
    the_floor_kept_validator_ends_the_halt(BOND);
}

/// The same scenario at mainnet bonds: every seat bonds exactly
/// `min_self_bond` (`xtask genesis-check`). Before the ADR-070 amendment
/// 2026-11-21 the slash dropped the down validator below the minimum, so it was
/// ineligible and jailed whatever the floor said, and the boundary seated three.
#[test]
fn at_mainnet_bonds_the_committee_floor_ends_the_halt_when_it_restarts() {
    the_floor_kept_validator_ends_the_halt(MIN_SELF_BOND);
}

#[test]
fn a_peer_that_ends_an_epoch_early_is_refused_by_the_attested_end() {
    let mut mesh = Mesh::new();
    mesh.run_until(|m| m.height(0) >= 3);
    mesh.hold_out(2);
    mesh.run_until(|m| m.height(0) >= 8);
    mesh.reopen_chain(2);
    assert!(logged(&mesh, 0, 0) > 1, "the peer must still hold epoch 0");
    // Serves one certificate of epoch 0, then says the epoch is over.
    let honest = mesh.peer_log(0);
    let source = Truncating {
        checkpoints: honest.checkpoints.clone(),
        honest,
        keep: 1,
        only_epoch: None,
    };
    let Err(refused) = mesh.restart_from(2, &source, PAGE) else {
        panic!("a truncated epoch must be refused");
    };
    assert!(refused.to_string().contains("refused"), "{refused}");
}

#[test]
fn a_peer_that_skips_a_certificate_is_refused_by_the_attested_end() {
    let mut mesh = Mesh::new();
    mesh.run_until(|m| m.height(0) >= 3);
    mesh.hold_out(2);
    mesh.run_until(|m| m.height(0) >= 8);
    mesh.reopen_chain(2);
    // Member 2 already holds epoch 0 from before its outage, which would hide
    // a gap. Its epoch-0 certificate log is removed so the fetch must bring
    // every certificate, and the peer leaves the first one out.
    std::fs::remove_file(mesh.members[2].bft_dir.join("epoch-0").join("certs.log")).unwrap();
    // A certificate nothing references leaves the history unchanged, and the
    // attested end is right to accept that. Skip one that a later certificate
    // names as a parent: its child then waits forever, and the replay stops.
    let mut logged_certs = Vec::new();
    custom_l1_node::consensus::bft::store::for_each_certificate(&mesh.members[0].bft_dir, 0, |c| {
        logged_certs.push(c);
        Ok(())
    })
    .unwrap();
    let named: std::collections::HashSet<_> = logged_certs
        .iter()
        .flat_map(|c| c.vertex.parents.iter().copied())
        .collect();
    let skip = logged_certs
        .iter()
        .position(|c| named.contains(&c.digest()))
        .unwrap_or_else(|| {
            let rounds: Vec<u64> = logged_certs.iter().map(|c| c.vertex.round).collect();
            let parents: Vec<usize> = logged_certs
                .iter()
                .map(|c| c.vertex.parents.len())
                .collect();
            panic!(
                "no parent among {} certs: rounds {rounds:?} parents {parents:?} named {}",
                logged_certs.len(),
                named.len()
            )
        });
    let source = Skipping {
        honest: mesh.peer_log(0),
        skip,
    };
    let Err(refused) = mesh.restart_from(2, &source, PAGE) else {
        panic!("a gapped epoch must be refused");
    };
    assert!(refused.to_string().contains("refused"), "{refused}");
}

#[test]
fn a_peer_that_stalls_the_fetch_is_refused_not_looped_on() {
    let mut mesh = Mesh::new();
    mesh.run_until(|m| m.height(0) >= 6);
    mesh.hold_out(2);
    mesh.run_until(|m| m.height(0) >= 9);
    mesh.reopen_chain(2);
    let source = Stalling {
        honest: mesh.peer_log(0),
        calls: Cell::new(0),
    };
    let Err(refused) = mesh.restart_from(2, &source, PAGE) else {
        panic!("a stalled fetch must be refused");
    };
    // A page that repeats its records with an end that does not add up is
    // refused by the end check, before the no-progress check.
    assert!(refused.to_string().contains("does not match"), "{refused}");
}

#[test]
fn paging_runs_to_the_end_with_tiny_pages_and_stays_idempotent() {
    let mut mesh = Mesh::new();
    mesh.run_until(|m| m.height(0) >= 3);
    mesh.hold_out(2);
    mesh.run_until(|m| m.height(0) >= 8);
    mesh.reopen_chain(2);
    // One record per page (the byte budget admits only the first record), so
    // every certificate arrives on its own page.
    let tiny = PageLimits {
        records: 2,
        encoded_bytes: 1,
    };
    let source = mesh.peer_log(0);
    mesh.restart_from(2, &source, tiny).unwrap();
    for epoch in 0..=1 {
        assert_eq!(
            logged(&mesh, 2, epoch),
            logged(&mesh, 0, epoch),
            "epoch {epoch}"
        );
    }
    let (height, tip) = (mesh.height(2), mesh.members[2].chain.tip());

    // A second catch-up from the same peer writes nothing and changes nothing.
    mesh.reopen_chain(2);
    let before = logged(&mesh, 2, 1);
    mesh.restart_from(2, &source, PAGE).unwrap();
    assert_eq!(logged(&mesh, 2, 1), before, "a repeat wrote certificates");
    assert_eq!(mesh.height(2), height);
    assert_eq!(mesh.members[2].chain.tip(), tip);
}

/// A peer's logs and checkpoints as a catch-up source, in process.
struct PeerLog {
    dir: PathBuf,
    epoch: u64,
    checkpoints: Vec<Checkpoint>,
    limits: PageLimits,
}

impl CertSource for PeerLog {
    fn current_epoch(&self) -> custom_l1_node::error::Result<u64> {
        Ok(self.epoch)
    }

    fn page(
        &self,
        epoch: u64,
        offset: u64,
        max_records: usize,
    ) -> custom_l1_node::error::Result<CertPage> {
        read_certificate_page(
            &self.dir,
            epoch,
            offset,
            max_records.min(self.limits.records),
            self.limits.encoded_bytes,
        )
    }

    fn checkpoint_of(&self, epoch: u64) -> custom_l1_node::error::Result<Option<Checkpoint>> {
        Ok(self
            .checkpoints
            .iter()
            .filter(|c| c.epoch == epoch)
            .max_by_key(|c| c.height)
            .cloned())
    }
}

/// How a peer lies about the first certificate it serves.
#[derive(Clone, Copy, Debug)]
enum Forgery {
    BadSignature,
    FewVotes,
}

/// A peer that forges the first certificate of each page.
struct Forging {
    honest: PeerLog,
    forgery: Forgery,
}

impl CertSource for Forging {
    fn current_epoch(&self) -> custom_l1_node::error::Result<u64> {
        self.honest.current_epoch()
    }

    fn page(
        &self,
        epoch: u64,
        offset: u64,
        max_records: usize,
    ) -> custom_l1_node::error::Result<CertPage> {
        let mut page = self.honest.page(epoch, offset, max_records)?;
        if let Some(first) = page.records.first_mut() {
            let mut c = decode_certificate(first)?;
            match self.forgery {
                Forgery::BadSignature => c.signatures[0][0] ^= 0xff,
                Forgery::FewVotes => {
                    c.votes.pop();
                    c.signatures.pop();
                }
            }
            *first = encode_certificate(&c);
        }
        Ok(page)
    }

    fn checkpoint_of(&self, epoch: u64) -> custom_l1_node::error::Result<Option<Checkpoint>> {
        self.honest.checkpoint_of(epoch)
    }
}

/// Serves only the first `keep` records of the first page of `only_epoch` (of
/// every epoch when `None`), then says the epoch is over. Every page it sends is
/// well formed, and the checkpoints it offers are its own, so only the attested
/// end can tell.
struct Truncating {
    honest: PeerLog,
    keep: usize,
    only_epoch: Option<u64>,
    checkpoints: Vec<Checkpoint>,
}

impl CertSource for Truncating {
    fn current_epoch(&self) -> custom_l1_node::error::Result<u64> {
        self.honest.current_epoch()
    }

    fn page(
        &self,
        epoch: u64,
        offset: u64,
        max_records: usize,
    ) -> custom_l1_node::error::Result<CertPage> {
        if offset != 0 {
            return Ok(CertPage {
                records: Vec::new(),
                next: offset,
                done: true,
            });
        }
        let mut page = self.honest.page(epoch, 0, max_records)?;
        if self.only_epoch.is_some_and(|e| e != epoch) {
            return Ok(page);
        }
        page.records.truncate(self.keep);
        page.next = page
            .records
            .iter()
            .fold(0_u64, |at, r| at + 8 + u64::try_from(r.len()).unwrap());
        page.done = true;
        Ok(page)
    }

    fn checkpoint_of(&self, epoch: u64) -> custom_l1_node::error::Result<Option<Checkpoint>> {
        Ok(self
            .checkpoints
            .iter()
            .filter(|c| c.epoch == epoch)
            .max_by_key(|c| c.height)
            .cloned())
    }
}

/// Leaves record `skip` out of the first page and recomputes the page's end, so
/// the page is internally consistent: only the attested end can tell.
struct Skipping {
    honest: PeerLog,
    skip: usize,
}

impl CertSource for Skipping {
    fn current_epoch(&self) -> custom_l1_node::error::Result<u64> {
        self.honest.current_epoch()
    }

    fn page(
        &self,
        epoch: u64,
        offset: u64,
        max_records: usize,
    ) -> custom_l1_node::error::Result<CertPage> {
        let mut page = self.honest.page(epoch, offset, max_records)?;
        if offset == 0 && self.skip < page.records.len() {
            page.records.remove(self.skip);
            page.next = page
                .records
                .iter()
                .fold(0_u64, |at, r| at + 8 + u64::try_from(r.len()).unwrap());
        }
        Ok(page)
    }

    fn checkpoint_of(&self, epoch: u64) -> custom_l1_node::error::Result<Option<Checkpoint>> {
        self.honest.checkpoint_of(epoch)
    }
}

/// Every certificate in `dir`'s epoch-`epoch` log, in log order.
fn logged_certs(dir: &Path, epoch: u64) -> Vec<Certificate> {
    let mut certs = Vec::new();
    for_each_certificate(dir, epoch, |c| {
        certs.push(c);
        Ok(())
    })
    .unwrap();
    certs
}

/// The encoded copies of one slot in `dir`'s epoch-`epoch` log.
fn slot_copies(dir: &Path, epoch: u64, slot: (u64, u16)) -> Vec<Vec<u8>> {
    logged_certs(dir, epoch)
        .iter()
        .filter(|c| (c.vertex.round, c.vertex.author) == slot)
        .map(encode_certificate)
        .collect()
}

/// A fresh observer that holds nothing: the node that catches up from scratch.
fn observer(mesh: &Mesh) -> (TempDir, Chain, BftSetup) {
    let dir = TempDir::new().unwrap();
    let state = Arc::new(StateDB::open(dir.path().join("state")).unwrap());
    mesh.config.seed_state(&state).unwrap();
    let chain = common::open_chain(
        state,
        mesh.config.genesis_block().unwrap(),
        ChainConfig::without_pow_verification(),
    )
    .unwrap();
    let setup = BftSetup {
        epoch: 0,
        committee: Arc::clone(&mesh.setups[0].committee),
        signer: None,
        params: mesh.setups[0].params,
    };
    (dir, chain, setup)
}

/// `c` with a later timestamp and votes re-signed by the real validator keys:
/// a different vertex for the same slot, every signature valid.
fn resigned(c: &Certificate, mesh: &Mesh) -> Certificate {
    let mut alt = c.clone();
    alt.vertex.timestamp_ms += 1;
    let digest = alt.digest();
    let (epoch, round, author) = (alt.vertex.epoch, alt.vertex.round, alt.vertex.author);
    let committee = Arc::clone(&mesh.setups[0].committee);
    alt.signatures = alt
        .votes
        .iter()
        .map(|&voter| {
            MlDsaAuthenticator::validator(
                validator_key(usize::from(voter)),
                Arc::clone(&committee),
                ChainTag::from_genesis(mesh.members[0].chain.genesis()),
            )
            .sign(
                SignContext {
                    kind: SignKind::Vote,
                    epoch,
                    round,
                    author,
                },
                &digest,
            )
        })
        .collect();
    alt
}

#[test]
fn a_peer_that_serves_an_older_checkpoint_with_a_truncated_log_is_refused() {
    let mut mesh = Mesh::new();
    mesh.run_until(|m| m.height(0) >= 4);
    let older = mesh.members[0]
        .driver
        .as_ref()
        .unwrap()
        .checkpoint()
        .cloned()
        .expect("a checkpoint by height 4");
    mesh.run_until(|m| m.height(0) >= 8);
    let total = logged_certs(&mesh.members[0].bft_dir, 0).len();
    // Every truncation point, each with the peer's older valid checkpoint.
    let mut accepted = Vec::new();
    for keep in 0..=total {
        let (dir, mut chain, setup) = observer(&mesh);
        let source = Truncating {
            honest: mesh.peer_log(0),
            keep,
            only_epoch: None,
            checkpoints: vec![older.clone()],
        };
        if let Ok(synced) = certsync::sync(
            &mut chain,
            &source,
            &setup,
            &dir.path().join("bft"),
            0,
            PAGE,
        ) {
            accepted.push((keep, synced.crossed));
        }
    }
    assert!(
        accepted.is_empty(),
        "truncated logs with an older checkpoint were accepted as (keep, crossed): {accepted:?}"
    );
}

#[test]
fn a_checkpoint_newer_than_the_fetched_logs_does_not_refuse_the_head_epoch() {
    let mut mesh = Mesh::new();
    mesh.run_until(|m| m.height(0) >= 8);
    let honest = mesh.peer_log(0);
    let checkpoints = honest.checkpoints.clone();
    let head_checkpoint = checkpoints
        .iter()
        .filter(|c| c.epoch == 1)
        .map(|c| c.height)
        .max()
        .expect("the head epoch has a checkpoint");
    let (dir, mut chain, setup) = observer(&mesh);
    // Epoch 0 whole. Epoch 1, the head, is served for one record only, so the
    // replay stops short of the checkpoint the peer holds.
    let source = Truncating {
        honest,
        keep: 1,
        only_epoch: Some(1),
        checkpoints,
    };
    let synced = certsync::sync(
        &mut chain,
        &source,
        &setup,
        &dir.path().join("bft"),
        0,
        PAGE,
    )
    .expect("the head epoch may be ahead of the logs fetched so far");
    assert!(
        chain.height() < head_checkpoint,
        "the scenario needs the replay short of the checkpoint ({} vs {head_checkpoint})",
        chain.height()
    );
    assert_eq!(synced.crossed, 1, "the boundary was still crossed");
}

/// Serves the peer's page with record `index` replaced by `record`, the rest
/// untouched. The replacement is a valid certificate for the same slot.
struct Substituting {
    honest: PeerLog,
    index: usize,
    record: Vec<u8>,
}

impl CertSource for Substituting {
    fn current_epoch(&self) -> custom_l1_node::error::Result<u64> {
        self.honest.current_epoch()
    }

    fn page(
        &self,
        epoch: u64,
        offset: u64,
        max_records: usize,
    ) -> custom_l1_node::error::Result<CertPage> {
        let mut page = self.honest.page(epoch, offset, max_records)?;
        if epoch == 0 && offset == 0 && self.index < page.records.len() {
            page.records[self.index] = self.record.clone();
            page.next = page
                .records
                .iter()
                .fold(0_u64, |at, r| at + 8 + u64::try_from(r.len()).unwrap());
        }
        Ok(page)
    }

    fn checkpoint_of(&self, epoch: u64) -> custom_l1_node::error::Result<Option<Checkpoint>> {
        self.honest.checkpoint_of(epoch)
    }
}

/// ADR-184: a valid copy of a
/// logged slot with another vertex is two quorums for one slot. It used to be
/// counted and the sync carried on; now the node halts, keeps the evidence,
/// and stays halted across a restart until an operator clears the flag.
#[test]
fn conflicting_quorum_tripwire_a_valid_conflicting_copy_halts_the_sync_and_the_restart() {
    let mut mesh = Mesh::new();
    mesh.run_until(|m| m.height(0) >= 3);
    // Member 2 keeps its epoch-0 log from before its outage.
    mesh.hold_out(2);
    mesh.run_until(|m| m.height(0) >= 5);
    mesh.reopen_chain(2);
    let mine = logged_certs(&mesh.members[2].bft_dir, 0)[0].clone();
    let slot = (mine.vertex.round, mine.vertex.author);
    let peer = mesh.peer_log(0);
    let index = logged_certs(&peer.dir, 0)
        .iter()
        .position(|c| (c.vertex.round, c.vertex.author) == slot)
        .expect("the peer holds the slot");
    let alt = resigned(&mine, &mesh);
    assert_ne!(alt.digest(), mine.digest(), "another vertex for the slot");
    let before = slot_copies(&mesh.members[2].bft_dir, 0, slot);
    assert_eq!(before.len(), 1, "one copy of the slot to start with");

    let source = Substituting {
        honest: peer,
        index,
        record: encode_certificate(&alt),
    };
    let setup = mesh.setups[2].clone();
    let dir = mesh.members[2].bft_dir.clone();
    let height = mesh.height(2);
    let Err(refused) = certsync::sync(&mut mesh.members[2].chain, &source, &setup, &dir, 0, PAGE)
    else {
        panic!("a second quorum for a logged slot must end the sync");
    };
    assert!(refused.to_string().contains("halted"), "{refused}");
    let record = halt::read(&dir).unwrap().expect("the flag is on disk");
    assert_eq!(record.reason, HaltReason::ConflictingQuorum);
    let evidence = tripwire::load(&dir, &record).expect("the evidence is beside the flag");
    assert_eq!(
        evidence,
        tripwire::Evidence::Certificates(Box::new((mine, alt))),
        "the logged copy first, the conflicting one second"
    );
    assert_eq!(slot_copies(&dir, 0, slot), before, "the first copy stays");
    assert_eq!(mesh.height(2), height, "nothing was replayed");

    // A restart: the node opens halted, says so, gossips the evidence again,
    // and signs, builds and fetches nothing.
    mesh.reopen_chain(2);
    let m = &mut mesh.members[2];
    let (mut driver, opening) = BftDriver::open(&setup, &dir, &mut m.chain, 0).unwrap();
    assert!(driver.is_halted() && driver.status().halted);
    assert_eq!(
        opening.frames,
        vec![evidence.encode()],
        "only the evidence goes out"
    );
    assert!(opening.notices.iter().any(|n| n.contains("HALTED")));
    for now in [1_000, 60_000] {
        let step = driver.on_tick(&mut m.chain, now).unwrap();
        assert!(step.frames.is_empty() && step.blocks.is_empty());
    }
    assert_eq!(m.chain.height(), height, "a halted node builds nothing");
    assert!(
        certsync::sync(&mut m.chain, &source, &setup, &dir, 0, PAGE)
            .err()
            .is_some_and(|e| e.to_string().contains("halted")),
        "a halted node fetches nothing"
    );

    // Only the operator's clear lets it run again.
    drop(driver);
    assert!(halt::clear(&dir).unwrap().is_some());
    let (driver, _) = BftDriver::open(&setup, &dir, &mut m.chain, 0).unwrap();
    assert!(!driver.is_halted());
}

/// The last certificate member `i` logged in its current epoch: a slot its
/// engine still holds.
fn held_certificate(mesh: &Mesh, i: usize) -> Certificate {
    let epoch = mesh.epoch(i).expect("member runs");
    logged_certs(&mesh.members[i].bft_dir, epoch)
        .pop()
        .expect("a logged certificate")
}

fn cert_frame(c: Certificate, from: u16) -> Vec<u8> {
    Envelope {
        epoch: c.vertex.epoch,
        from,
        to: BROADCAST,
        message: Message::Cert(c),
    }
    .encode()
}

/// ADR-184, live path: a gossiped certificate for a slot the engine holds,
/// with another vertex and a valid quorum, halts the node at once; it sends
/// the pair instead of its own frames, and a peer that verifies the pair
/// halts too, whether or not it ever saw the second certificate.
#[test]
fn conflicting_quorum_tripwire_a_live_second_certificate_halts_and_the_evidence_spreads() {
    let mut mesh = Mesh::new();
    mesh.run_until(|m| m.height(0) >= 3);
    let held = held_certificate(&mesh, 2);
    let alt = resigned(&held, &mesh);
    let now = mesh.now;
    let m = &mut mesh.members[2];
    let driver = m.driver.as_mut().unwrap();
    let step = driver
        .on_frame(&mut m.chain, now, &cert_frame(alt.clone(), 0))
        .unwrap();
    assert!(driver.is_halted(), "two quorums for one slot halt the node");
    let evidence = tripwire::Evidence::Certificates(Box::new((held, alt)));
    let frame = evidence.encode();
    assert_eq!(
        step.frames,
        vec![frame.clone()],
        "only the evidence goes out"
    );
    assert!(halt::read(&m.bft_dir).unwrap().is_some(), "durably");

    let m3 = &mut mesh.members[3];
    let peer = m3.driver.as_mut().unwrap();
    assert_eq!(peer.check_frame(&frame), FrameCheck::Authentic, "relayed");
    let relayed = peer.on_frame(&mut m3.chain, now, &frame).unwrap();
    assert!(peer.is_halted(), "the peer halts on the proof");
    assert_eq!(relayed.frames, vec![frame], "and passes it on");
    assert!(halt::read(&m3.bft_dir).unwrap().is_some());
}

/// ADR-184: a forged second certificate or a forged pair halts nobody, so a
/// peer cannot turn the tripwire into a way to stop honest nodes.
#[test]
fn conflicting_quorum_tripwire_forged_evidence_halts_nobody() {
    let mut mesh = Mesh::new();
    mesh.run_until(|m| m.height(0) >= 3);
    let held = held_certificate(&mesh, 2);
    let mut forged = resigned(&held, &mesh);
    for s in &mut forged.signatures {
        s[0] ^= 0xA5;
    }
    // One vertex under other signatures is a re-signed copy, not a conflict.
    let mut same_vertex = held.clone();
    same_vertex.signatures.reverse();
    let now = mesh.now;
    let m = &mut mesh.members[2];
    let driver = m.driver.as_mut().unwrap();
    for frame in [cert_frame(forged.clone(), 0), cert_frame(same_vertex, 0)] {
        driver.on_frame(&mut m.chain, now, &frame).unwrap();
        assert!(!driver.is_halted());
    }
    let pair = tripwire::Evidence::Certificates(Box::new((held.clone(), forged))).encode();
    let one_vertex = tripwire::Evidence::Certificates(Box::new((held.clone(), held))).encode();
    for frame in [pair, one_vertex] {
        assert_eq!(driver.check_frame(&frame), FrameCheck::Forged);
        driver.on_frame(&mut m.chain, now, &frame).unwrap();
        assert!(!driver.is_halted());
    }
    assert_eq!(halt::read(&m.bft_dir).unwrap(), None, "no flag");
    // And the mesh carries on.
    let height = mesh.height(0);
    mesh.run_until(|m| m.height(0) > height + 2);
    assert!(mesh.height(0) > height + 2);
}

/// ADR-184, compact evidence: whoever holds the captured keys can author
/// vertices so large that the certificate pair exceeds the gossip bound. The
/// vote pair (the slot, both digests, both quorums) verifies on its own and
/// halts a peer that never saw either vertex; a forged one halts nobody.
#[test]
fn conflicting_quorum_tripwire_compact_evidence_halts_a_peer_and_forged_compact_evidence_does_not()
{
    let mut mesh = Mesh::new();
    mesh.run_until(|m| m.height(0) >= 3);
    let held = held_certificate(&mesh, 2);
    let alt = resigned(&held, &mesh);
    let pair = tripwire::Evidence::Certificates(Box::new((held, alt)));
    let Some(tripwire::Evidence::Votes(votes)) = pair.compact() else {
        panic!("a certificate pair compacts to votes");
    };

    let mut bad_signature = votes.clone();
    bad_signature.sides[1].signatures[0][0] ^= 0xA5;
    let mut other_slot = votes.clone();
    other_slot.round += 2;
    let mut short = votes.clone();
    short.sides[1].votes.truncate(1);
    short.sides[1].signatures.truncate(1);
    let mut repeated = votes.clone();
    repeated.sides[1].votes[1] = repeated.sides[1].votes[0];
    repeated.sides[1].signatures[1] = repeated.sides[1].signatures[0].clone();
    let mut one_digest = votes.clone();
    one_digest.sides[1] = one_digest.sides[0].clone();

    let now = mesh.now;
    let m = &mut mesh.members[3];
    let peer = m.driver.as_mut().unwrap();
    for forged in [bad_signature, other_slot, short, repeated, one_digest] {
        let frame = tripwire::Evidence::Votes(forged).encode();
        assert_eq!(peer.check_frame(&frame), FrameCheck::Forged);
        peer.on_frame(&mut m.chain, now, &frame).unwrap();
        assert!(!peer.is_halted(), "forged compact evidence halted a node");
    }
    assert_eq!(halt::read(&m.bft_dir).unwrap(), None, "no flag");

    let evidence = tripwire::Evidence::Votes(votes);
    let frame = evidence.encode();
    assert!(frame.len() < pair.encode().len(), "compact is smaller");
    assert_eq!(peer.check_frame(&frame), FrameCheck::Authentic, "relayed");
    let step = peer.on_frame(&mut m.chain, now, &frame).unwrap();
    assert!(peer.is_halted(), "two quorums for one slot halt the peer");
    assert_eq!(step.frames, vec![frame], "and it passes the proof on");
    assert_eq!(halted_with(&m.bft_dir), evidence);
}

/// ADR-184: a halted node gossips its evidence again on its ticks, once every
/// `EVIDENCE_REGOSSIP_MS`. The one publish at the halt, or at boot, can find
/// no peer to hear it, and the binary drops such a publish without a word.
#[test]
fn conflicting_quorum_tripwire_a_halted_node_gossips_its_evidence_again_on_a_fixed_interval() {
    let mut mesh = Mesh::new();
    mesh.run_until(|m| m.height(0) >= 3);
    let held = held_certificate(&mesh, 2);
    let alt = resigned(&held, &mesh);
    let now = mesh.now;
    let m = &mut mesh.members[2];
    let driver = m.driver.as_mut().unwrap();
    let step = driver
        .on_frame(&mut m.chain, now, &cert_frame(alt, 0))
        .unwrap();
    assert!(driver.is_halted());
    assert_eq!(step.frames.len(), 1, "the halt step sends the evidence");
    let frame = step.frames[0].clone();

    let interval = tripwire::EVIDENCE_REGOSSIP_MS;
    let first = now + 250;
    let mut tick_at = |at: u64| driver.on_tick(&mut m.chain, at).unwrap().frames;
    assert!(tick_at(first).is_empty(), "not again at once");
    assert!(tick_at(first + interval - 1).is_empty(), "not early");
    assert_eq!(tick_at(first + interval), vec![frame.clone()]);
    assert!(
        tick_at(first + interval + 250).is_empty(),
        "once per interval"
    );
    assert_eq!(tick_at(first + 2 * interval), vec![frame]);
}

/// A quorum checkpoint (three of four) of `block` at `height`, every
/// attestation validly signed.
fn signed_checkpoint(mesh: &Mesh, epoch: u64, height: u64, block: [u8; 32]) -> Checkpoint {
    let tag = ChainTag::from_genesis(mesh.members[0].chain.genesis());
    let signatures = (0..3u16)
        .map(|v| {
            let a = Attestation::sign(
                &validator_key(usize::from(v)),
                v,
                &tag,
                epoch,
                height,
                block,
            )
            .unwrap();
            (v, a.signature)
        })
        .collect();
    Checkpoint {
        epoch,
        height,
        block,
        signatures,
    }
}

/// The frame kind 2 carried in an earlier draft of ADR-184: one quorum
/// checkpoint, gossiped as evidence against any node whose block differs.
fn lone_checkpoint_frame(c: &Checkpoint) -> Vec<u8> {
    let mut frame = vec![tripwire::TRIPWIRE_FRAME, 1, 2];
    frame.extend_from_slice(&c.epoch.to_le_bytes());
    frame.extend_from_slice(&c.height.to_le_bytes());
    frame.extend_from_slice(&c.block);
    frame.extend_from_slice(&u16::try_from(c.signatures.len()).unwrap().to_le_bytes());
    for (index, signature) in &c.signatures {
        frame.extend_from_slice(&u32::from(*index).to_le_bytes());
        frame.extend_from_slice(&u16::try_from(signature.len()).unwrap().to_le_bytes());
        frame.extend_from_slice(signature);
    }
    frame
}

/// ADR-184 as amended (ER-32): one valid quorum checkpoint naming another
/// block than this node's own at that height is not evidence. It proves this
/// node's history differs from a quorum's, which a determinism bug or a
/// damaged data directory also produces, and the answer to that is a resync,
/// not a halt that outlives a restart. Its old frame is refused and not
/// relayed, and nothing reaches the disk.
#[test]
fn conflicting_quorum_tripwire_a_lone_checkpoint_of_another_block_halts_nobody() {
    let mut mesh = Mesh::new();
    mesh.run_until(|m| m.height(0) >= 3);
    let epoch = mesh.epoch(2).unwrap();
    let own = mesh.members[2].chain.tip();
    let height = mesh.height(2);
    let other = signed_checkpoint(&mesh, epoch, height, [0xEE; 32]);
    let agrees = signed_checkpoint(&mesh, epoch, height, own);
    let now = mesh.now;
    let m = &mut mesh.members[2];
    let driver = m.driver.as_mut().unwrap();
    for checkpoint in [other, agrees] {
        let frame = lone_checkpoint_frame(&checkpoint);
        assert_eq!(
            driver.check_frame(&frame),
            FrameCheck::Forged,
            "not relayed"
        );
        let step = driver.on_frame(&mut m.chain, now, &frame).unwrap();
        assert!(!driver.is_halted() && !driver.status().halted);
        assert!(step.frames.is_empty());
    }
    assert_eq!(halt::read(&m.bft_dir).unwrap(), None, "no flag");
    let height = mesh.height(0);
    mesh.run_until(|m| m.height(0) > height + 2);
    assert!(mesh.height(0) > height + 2, "and the mesh carries on");
}

/// The member's halt record and evidence, which must be on disk.
fn halted_with(dir: &Path) -> tripwire::Evidence {
    let record = halt::read(dir).unwrap().expect("the flag is on disk");
    assert_eq!(record.reason, HaltReason::ConflictingQuorum);
    tripwire::load(dir, &record).expect("the evidence is beside the flag")
}

/// Ticks and frames reach member `i` and it sends nothing: it is halted.
fn stays_silent(mesh: &mut Mesh, i: usize) {
    let height = mesh.height(i);
    for _ in 0..10 {
        mesh.now += 250;
        mesh.tick();
        assert!(
            mesh.queue.iter().all(|(from, _)| *from != i),
            "a halted member ticked out a frame"
        );
        let frames: Vec<Vec<u8>> = mesh.queue.iter().map(|(_, f)| f.clone()).collect();
        let now = mesh.now;
        let m = &mut mesh.members[i];
        let driver = m.driver.as_mut().unwrap();
        for frame in &frames {
            let step = driver.on_frame(&mut m.chain, now, frame).unwrap();
            assert!(step.frames.is_empty() && step.blocks.is_empty());
        }
        mesh.pump(3_000);
    }
    assert_eq!(mesh.height(i), height, "a halted member built");
}

/// ADR-184, live rescue: a follower's engine keeps running while the node
/// binary's rescue replays certificates beside it. A conflicting copy found
/// by that replay halts the node on disk; the running engine must adopt the
/// flag at once (`adopt_halt`, which the binary's rescue branch calls after a
/// failed replay), not at the next restart, and from then on send nothing
/// but the evidence.
#[test]
fn conflicting_quorum_tripwire_a_live_rescue_that_finds_a_conflict_halts_the_running_follower() {
    let mut mesh = Mesh::new();
    mesh.run_until(|m| m.height(0) >= 3);
    {
        let m = &mut mesh.members[2];
        m.driver.as_mut().unwrap().follow_attested(&m.chain);
    }
    let mine = logged_certs(&mesh.members[2].bft_dir, 0)[0].clone();
    let slot = (mine.vertex.round, mine.vertex.author);
    let peer = mesh.peer_log(0);
    let index = logged_certs(&peer.dir, 0)
        .iter()
        .position(|c| (c.vertex.round, c.vertex.author) == slot)
        .expect("the peer holds the slot");
    let alt = resigned(&mine, &mesh);
    let source = Substituting {
        honest: peer,
        index,
        record: encode_certificate(&alt),
    };

    // The rescue's replay, as the node binary runs it, beside the live engine.
    let setup = mesh.setups[2].clone();
    let m = &mut mesh.members[2];
    let (head, (keys, weights)) = certsync::head_epoch(&m.chain, &setup).unwrap();
    assert_eq!(head, 0);
    let tag = ChainTag::from_genesis(m.chain.genesis());
    let refused = certsync::fetch_epoch(
        &source,
        head,
        &keys,
        weights.as_deref(),
        &m.bft_dir,
        PAGE,
        tag,
    )
    .expect_err("a second quorum for a logged slot ends the fetch");
    assert!(refused.to_string().contains("halted"), "{refused}");
    let evidence = halted_with(&m.bft_dir);
    assert_eq!(
        evidence,
        tripwire::Evidence::Certificates(Box::new((mine, alt)))
    );

    let driver = m.driver.as_mut().unwrap();
    assert!(driver.is_follower() && !driver.is_halted());
    let step = driver
        .adopt_halt()
        .expect("the running engine adopts the flag");
    assert!(driver.is_halted() && driver.status().halted);
    assert_eq!(
        step.frames,
        vec![evidence.encode()],
        "only the evidence goes out"
    );
    assert!(step.notices.iter().any(|n| n.contains("HALTED")));
    assert!(driver.adopt_halt().is_none(), "adopted once");
    stays_silent(&mut mesh, 2);
}

/// Attestation frames of `block` at `height` from every validator but
/// `except`, each validly signed: what a captured quorum would gossip.
fn forged_attestations(
    mesh: &Mesh,
    epoch: u64,
    height: u64,
    block: [u8; 32],
    except: u16,
) -> Vec<Vec<u8>> {
    let tag = ChainTag::from_genesis(mesh.members[0].chain.genesis());
    (0..4u16)
        .filter(|v| *v != except)
        .map(|v| {
            Attestation::sign(
                &validator_key(usize::from(v)),
                v,
                &tag,
                epoch,
                height,
                block,
            )
            .unwrap()
            .encode()
        })
        .collect()
}

/// ADR-184 as amended (ER-32), on a builder: a quorum's checkpoint of
/// another block at a height this node has not built yet forms in its own
/// collector; the node then builds its own block there. One quorum against
/// one local history is a resync case, so the node does not halt, writes no
/// flag, gossips no evidence, and keeps building.
#[test]
fn conflicting_quorum_tripwire_a_checkpoint_of_another_block_does_not_halt_the_builder() {
    let mut mesh = Mesh::new();
    mesh.run_until(|m| m.height(0) >= 3);
    let epoch = mesh.epoch(2).unwrap();
    let next = mesh.height(2) + 1;
    assert!(
        next < EPOCH_BLOCKS,
        "the attestations stay inside one epoch"
    );
    let frames = forged_attestations(&mesh, epoch, next, [0xEE; 32], 2);
    let now = mesh.now;
    {
        let m = &mut mesh.members[2];
        let driver = m.driver.as_mut().unwrap();
        for frame in frames {
            let step = driver.on_frame(&mut m.chain, now, &frame).unwrap();
            assert!(step.frames.is_empty());
        }
        assert_eq!(
            driver.checkpoint().map(|c| (c.height, c.block)),
            Some((next, [0xEE; 32])),
            "the collector formed the other block's checkpoint"
        );
    }
    mesh.run_until(|m| m.height(2) >= next + 2);
    assert!(mesh.height(2) >= next + 2, "member 2 built past the height");
    let m = &mesh.members[2];
    let driver = m.driver.as_ref().unwrap();
    assert!(!driver.is_halted() && !driver.status().halted);
    assert_eq!(halt::read(&m.bft_dir).unwrap(), None, "no flag");
}

/// ADR-184 as amended (ER-32), on a follower: its blocks come from the follow
/// loop or a catch-up, outside the driver. A quorum checkpoint of another
/// block at the height it then imports does not halt it either.
#[test]
fn conflicting_quorum_tripwire_a_checkpoint_of_another_block_does_not_halt_the_follower() {
    let mut mesh = Mesh::new();
    mesh.run_until(|m| m.height(0) >= 3);
    {
        let m = &mut mesh.members[3];
        m.driver.as_mut().unwrap().follow_attested(&m.chain);
    }
    let epoch = mesh.epoch(3).unwrap();
    let next = mesh.height(3) + 1;
    assert!(next < EPOCH_BLOCKS, "the test stays inside one epoch");
    let frames = forged_attestations(&mesh, epoch, next, [0xEE; 32], 3);
    let now = mesh.now;
    {
        let m = &mut mesh.members[3];
        let driver = m.driver.as_mut().unwrap();
        for frame in frames {
            driver.on_frame(&mut m.chain, now, &frame).unwrap();
        }
        assert_eq!(
            driver.checkpoint().map(|c| (c.height, c.block)),
            Some((next, [0xEE; 32]))
        );
    }
    mesh.run_until(|m| m.height(0) > next);

    // The follow loop imports the network's block at that height.
    let id = mesh.members[0].chain.active_chain().unwrap()[usize::try_from(next).unwrap()];
    let block = mesh.members[0]
        .chain
        .state()
        .load_block(&id)
        .unwrap()
        .expect("the builder holds the body");
    let now = mesh.now + 250;
    let m = &mut mesh.members[3];
    custom_l1_node::consensus::bft::catchup::import(&mut m.chain, vec![block]).unwrap();
    let driver = m.driver.as_mut().unwrap();
    let step = driver.on_tick(&mut m.chain, now).unwrap();
    assert!(!driver.is_halted() && !driver.status().halted);
    assert!(
        step.frames
            .iter()
            .all(|f| f.first() != Some(&tripwire::TRIPWIRE_FRAME)),
        "no evidence goes out"
    );
    assert_eq!(halt::read(&m.bft_dir).unwrap(), None, "no flag");
}

/// Returns the same non-empty page forever, claiming it is not the last.
struct Stalling {
    honest: PeerLog,
    calls: Cell<u32>,
}

impl CertSource for Stalling {
    fn current_epoch(&self) -> custom_l1_node::error::Result<u64> {
        self.honest.current_epoch()
    }

    fn page(
        &self,
        epoch: u64,
        offset: u64,
        max_records: usize,
    ) -> custom_l1_node::error::Result<CertPage> {
        self.calls.set(self.calls.get() + 1);
        assert!(self.calls.get() < 1_000, "the fetch did not stop");
        let page = self.honest.page(epoch, offset, max_records)?;
        Ok(CertPage {
            records: page.records,
            next: offset,
            done: false,
        })
    }

    fn checkpoint_of(&self, epoch: u64) -> custom_l1_node::error::Result<Option<Checkpoint>> {
        self.honest.checkpoint_of(epoch)
    }
}

/// Attacknet 2026-10-30, attack 7: more than f seats following. Followers
/// vote but only builders attest, so no checkpoint of the epoch forms, and a
/// follower imports only to a checkpoint: it waits forever on signatures that
/// only it could have added. Replaying the head epoch's certificates, which
/// need no checkpoint, brings it back to building (`bft::Rescue`).
#[test]
fn followers_past_f_get_no_checkpoint_until_a_certificate_replay_rescues_them() {
    let mut mesh = Mesh::new();
    // Just past a boundary, so the stuck spell stays inside one epoch.
    mesh.run_until(|m| m.height(0) > EPOCH_BLOCKS);
    let stuck_at = mesh.height(0);
    let epoch = mesh.epoch(0).unwrap();
    for i in [2, 3] {
        let m = &mut mesh.members[i];
        m.driver.as_mut().unwrap().follow_attested(&m.chain);
    }
    let attested = |m: &Mesh| {
        m.members[0]
            .driver
            .as_ref()
            .unwrap()
            .checkpoint()
            .map(|c| c.height)
    };
    let checkpoint_before = attested(&mesh);
    mesh.run_until(|m| m.height(0) >= stuck_at + 3);
    assert_eq!(
        mesh.epoch(0),
        Some(epoch),
        "the test left the epoch it meant to stay in"
    );
    assert!(
        mesh.height(0) > stuck_at,
        "two builders and four voters stopped the chain"
    );
    for i in [2, 3] {
        assert_eq!(
            mesh.height(i),
            stuck_at,
            "follower {i} moved without a checkpoint"
        );
    }
    assert!(
        attested(&mesh) <= Some(stuck_at).max(checkpoint_before),
        "a checkpoint formed with only two of four attesting"
    );

    // The rescue, as the node binary runs it: fetch the head epoch's pages,
    // then replay them under the chain, and swap in the replayed engine.
    for i in [2, 3] {
        let source = mesh.peer_log(0);
        let setup = mesh.setups[i].clone();
        let now = mesh.now;
        let m = &mut mesh.members[i];
        let (head, (keys, weights)) = certsync::head_epoch(&m.chain, &setup).unwrap();
        assert_eq!(head, epoch);
        let tag = custom_l1_node::core::ChainTag::from_genesis(m.chain.genesis());
        certsync::fetch_epoch(
            &source,
            head,
            &keys,
            weights.as_deref(),
            &m.bft_dir,
            PAGE,
            tag,
        )
        .unwrap();
        let (driver, step) =
            certsync::head_replay(&mut m.chain, &source, &setup, &m.bft_dir, now, head).unwrap();
        assert!(!driver.is_follower());
        m.driver = Some(driver);
        mesh.absorb(i, step);
    }
    let target = mesh.height(0) + EPOCH_BLOCKS;
    mesh.run_until(|m| (0..VALIDATORS).all(|i| m.height(i) >= target));
    for i in 0..VALIDATORS {
        assert!(mesh.height(i) >= target, "member {i} at {}", mesh.height(i));
    }
    assert!(
        attested(&mesh) > Some(stuck_at + 3),
        "checkpoints did not come back once the followers built again"
    );
    mesh.agree();
    assert_eq!(mesh.equivocations, 0);
}

/// A rescue that raced an epoch boundary is refused before it replays
/// anything: a finished epoch needs its attested end.
#[test]
fn a_head_replay_for_an_epoch_the_peer_has_left_is_refused_and_changes_nothing() {
    let mut mesh = Mesh::new();
    mesh.run_until(|m| m.height(0) > EPOCH_BLOCKS);
    mesh.hold_out(3);
    let behind = mesh.height(3);
    let epoch = mesh.epoch(0).unwrap();
    mesh.run_until(|m| m.epoch(0).is_some_and(|e| e > epoch));
    let source = mesh.peer_log(0);
    let setup = mesh.setups[3].clone();
    let m = &mut mesh.members[3];
    let (mine, _) = certsync::head_epoch(&m.chain, &setup).unwrap();
    let refused = certsync::head_replay(&mut m.chain, &source, &setup, &m.bft_dir, 0, mine);
    assert!(refused.is_err(), "replayed an epoch the peer had finished");
    assert_eq!(m.chain.height(), behind, "a refused rescue moved the chain");
}
