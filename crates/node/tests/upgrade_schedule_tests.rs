//! The on-chain upgrade schedule (ADR-082): governance's `ScheduleUpgrade`, the
//! compiled lead it must clear, the ordering every entry must respect, and the
//! committed halt that follows from an entry.
//!
//! Heights here are the numbers a block would carry. Governance is driven at the
//! state level with arbitrary heights, as `governance_tests.rs` does, because a
//! scheduled upgrade's lead is 2.6 million blocks: no chain in a test reaches it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use custom_l1_node::consensus::chain::Chain;
use custom_l1_node::core::governance_payload::{ProposalSubmission, ScheduleUpgrade};
use custom_l1_node::core::{Block, BlockHeader, Transaction, TxKind};
use custom_l1_node::crypto::hybrid::{HybridSigningKey, generate_signing_key};
use custom_l1_node::crypto::pow::target_from_leading_zero_bits;
use custom_l1_node::crypto::suites::{SuiteSunsets, verification_policy};
use custom_l1_node::error::NodeError;
use custom_l1_node::genesis::GenesisConfig;
use custom_l1_node::governance::derive_proposal_id;
use custom_l1_node::state::constitution::ChainRule;
use custom_l1_node::state::upgrades::{ScheduleRequest, SunsetSpec};
use custom_l1_node::state::{Account, Address, BlockContext, StateDB};
use custom_l1_node::upgrade::{
    FeatureSet, ProtocolUpgrade, SUPPORTED_PROTOCOL_VERSION, refuse_unsupported,
};
use maya_crypto_pq::agility::MIN_MIGRATION_WINDOW;
use maya_crypto_pq::suite::SuiteId;
use maya_governance::limits::{
    MAX_SCHEDULE_HORIZON_BLOCKS, MIN_TIMELOCK_BLOCKS, MIN_UPGRADE_LEAD_BLOCKS, MIN_VOTING_BLOCKS,
};
use maya_governance::tally::Choice;
use tempfile::TempDir;

mod common;

const HOLDERS: usize = 2;
/// Each holder's spendable balance, in units of [`UNIT_EXP`].
const BALANCE: u64 = 10_000_000;
/// One balance or lock unit is 10^23 base units, a tenth of a coin: a passing
/// vote must clear ADR-180's absolute turnout floor of 100,000 coins.
const UNIT_EXP: usize = 23;
/// Blocks a proposal stays open before its timelock: voting plus timelock.
const PROPOSED_AT: u64 = 3;
const EXECUTABLE: u64 = PROPOSED_AT + MIN_VOTING_BLOCKS + MIN_TIMELOCK_BLOCKS;
/// The latest height a proposal opened at `PROPOSED_AT` can execute at.
const EXPIRES_AFTER: u64 = EXECUTABLE + maya_governance::limits::EXECUTION_GRACE_BLOCKS;
/// `EffectiveSchedule::admit` on a chain that carries no value (the halt
/// model); the value-bearing cases are in their own section below.
const DEVNET: ChainRule = ChainRule::DEVNET;

struct Fixture {
    db: StateDB,
    holders: Vec<HybridSigningKey>,
    _dir: TempDir,
}

fn signed(kind: TxKind, nonce: u64, key: &HybridSigningKey) -> Transaction {
    let mut tx = Transaction::with_kind(kind, nonce);
    tx.sign(key, &common::test_chain()).expect("sign");
    tx
}

fn block_of(transactions: Vec<Transaction>) -> Block {
    Block::new(
        BlockHeader {
            version: 0,
            prev_hash: [0u8; 32],
            state_root: [0u8; 32],
            timestamp: 1_756_252_800,
            nonce: 0,
            difficulty_target: target_from_leading_zero_bits(4),
            tx_root: [0; 32],
        },
        transactions,
    )
}

/// A chain that carries no value: the halt-at-activation model for every bit
/// (ADR-082 amendment 2026-11-12). Most tests here pin that model.
fn fixture() -> Fixture {
    fixture_on(false)
}

/// A chain that carries value: a bit outside the compiled allow-list is
/// refused when it is scheduled (owner decision 14, ADR-082 amendment
/// 2026-12-05).
fn value_bearing_fixture() -> Fixture {
    fixture_on(true)
}

fn fixture_on(value_bearing: bool) -> Fixture {
    let dir = TempDir::new().expect("temp dir");
    let db = StateDB::open(dir.path()).expect("open");
    common::bind(&db);
    db.bind_value_bearing(value_bearing)
        .expect("bind the admission rule");
    let holders: Vec<HybridSigningKey> = (0..HOLDERS)
        .map(|_| generate_signing_key().expect("key"))
        .collect();
    for holder in &holders {
        db.put_account(
            &holder.address(),
            &Account {
                balance: primitive_types::U256::from(BALANCE)
                    * primitive_types::U256::exp10(UNIT_EXP)
                    + primitive_types::U256::exp10(27),
                nonce: 0,
            },
        )
        .expect("fund");
    }
    Fixture {
        db,
        holders,
        _dir: dir,
    }
}

impl Fixture {
    fn address(&self, index: usize) -> Address {
        self.holders[index].address()
    }

    fn nonce_of(&self, index: usize) -> u64 {
        self.db
            .get_account(&self.address(index))
            .expect("account")
            .nonce
    }

    fn apply(&self, transactions: Vec<Transaction>, height: u64) -> Result<[u8; 32], NodeError> {
        self.db
            .apply_block(&block_of(transactions), BlockContext::at_height(height))
    }

    fn act(&self, index: usize, kind: TxKind, height: u64) -> Result<[u8; 32], NodeError> {
        let nonce = self.nonce_of(index);
        self.apply(vec![signed(kind, nonce, &self.holders[index])], height)
    }

    fn lock(&self, index: usize, amount: u64, unlock_height: u64, height: u64) {
        self.act(
            index,
            TxKind::LockStake(custom_l1_node::core::governance_payload::StakeLock {
                amount: primitive_types::U256::from(amount)
                    * primitive_types::U256::exp10(UNIT_EXP),
                unlock_height,
            }),
            height,
        )
        .expect("lock");
    }

    /// Opens a proposal from holder 0 carrying `upgrade` at `PROPOSED_AT`.
    fn propose(&self, upgrade: ScheduleUpgrade) -> Result<[u8; 32], NodeError> {
        let id = derive_proposal_id(&self.address(0), self.nonce_of(0));
        self.act(
            0,
            TxKind::Propose(Box::new(ProposalSubmission {
                voting_blocks: MIN_VOTING_BLOCKS,
                timelock_blocks: MIN_TIMELOCK_BLOCKS,
                changes: Vec::new(),
                upgrade: Some(upgrade),
            })),
            PROPOSED_AT,
        )?;
        Ok(id)
    }

    /// Two holders lock past execution and vote for `id`, then the block at
    /// the executable height settles it.
    fn pass(&self, id: [u8; 32]) {
        self.lock(0, 4_000_000, 200_000, 1);
        self.lock(1, 4_000_000, 200_000, 2);
        for index in 0..HOLDERS {
            self.act(
                index,
                TxKind::CastVote(custom_l1_node::core::governance_payload::Ballot {
                    proposal: id,
                    choice: Choice::For.tag(),
                }),
                10,
            )
            .expect("vote");
        }
        self.apply(Vec::new(), EXECUTABLE).expect("execute");
    }
}

fn upgrade(version: u32, activation_height: u64, features: u128) -> ScheduleUpgrade {
    ScheduleUpgrade {
        version,
        activation_height,
        features: FeatureSet(features),
        binary_hash: [0; 32],
        rules_digest: [0x72; 32],
        vectors_root: [0; 32],
        vectors_len: 0,
        shadow_blocks: 0,
        sunsets: Vec::new(),
    }
}

/// The earliest activation a proposal opened at `PROPOSED_AT` may name.
const FIRST_LEGAL_ACTIVATION: u64 = EXPIRES_AFTER + MIN_UPGRADE_LEAD_BLOCKS;

#[test]
fn a_passed_schedule_upgrade_is_written_and_activates_its_feature_at_its_height() {
    let f = fixture();
    let id = f
        .propose(upgrade(
            SUPPORTED_PROTOCOL_VERSION,
            FIRST_LEGAL_ACTIVATION,
            FeatureSet::DVP,
        ))
        .expect("a lead of exactly the minimum is accepted");
    f.pass(id);

    let schedule = f.db.effective_schedule().expect("schedule");
    assert_eq!(schedule.upgrades.entries().len(), 1);
    assert_eq!(schedule.features().dvp, FIRST_LEGAL_ACTIVATION);
    assert_eq!(schedule.features().iot, u64::MAX, "other features stay off");
    assert!(schedule.check_halt(FIRST_LEGAL_ACTIVATION).is_ok());
}

/// Invariant 34: the council lead is derived, not chosen, and the derivation is
/// the vault's longest delay plus the 30-day migration window at one block per
/// second. A change to either constant moves the lead, and this test is where a
/// reviewer sees it move (1,172,800 before the 1 block/s rescale).
#[test]
fn the_council_sunset_lead_is_the_vault_delay_plus_the_thirty_day_window() {
    use custom_l1_node::state::upgrades::COUNCIL_SUNSET_LEAD_BLOCKS;
    use custom_l1_node::state::vault::MAX_DELAY_BLOCKS;
    assert_eq!(MIN_MIGRATION_WINDOW, 2_592_000);
    assert_eq!(
        COUNCIL_SUNSET_LEAD_BLOCKS,
        MAX_DELAY_BLOCKS + MIN_MIGRATION_WINDOW
    );
    assert_eq!(COUNCIL_SUNSET_LEAD_BLOCKS, 3_592_000);
}

/// The shortest governance upgrade, counted from the height its proposal is
/// made: the voting floor, the timelock floor, the execution grace (the lead is
/// measured from the last height the proposal could execute at) and the upgrade
/// lead. The two tests either side of this one show `FIRST_LEGAL_ACTIVATION` is
/// the real boundary at `propose`; this one states it as a number, so a change
/// to any of the four constants shows up here in days. 2,713,600 blocks is about
/// 31.4 days at one block per second (2,693,440 before the 2026-12-05 windows).
/// A governance sunset is announced at its activation, so an emergency suite
/// sunset through governance adds at least `MIN_EMERGENCY_WINDOW` on top.
#[test]
fn the_shortest_governance_upgrade_from_proposal_is_pinned() {
    use maya_governance::limits::EXECUTION_GRACE_BLOCKS;
    assert_eq!(
        FIRST_LEGAL_ACTIVATION - PROPOSED_AT,
        MIN_VOTING_BLOCKS + MIN_TIMELOCK_BLOCKS + EXECUTION_GRACE_BLOCKS + MIN_UPGRADE_LEAD_BLOCKS
    );
    assert_eq!(FIRST_LEGAL_ACTIVATION - PROPOSED_AT, 2_713_600);
}

#[test]
fn a_schedule_upgrade_one_block_short_of_the_lead_is_refused_at_proposal() {
    let f = fixture();
    let short = upgrade(
        SUPPORTED_PROTOCOL_VERSION,
        FIRST_LEGAL_ACTIVATION - 1,
        FeatureSet::DVP,
    );
    assert!(f.propose(short).is_err(), "one block under the lead");
    assert!(
        f.db.effective_schedule()
            .unwrap()
            .upgrades
            .entries()
            .is_empty(),
        "a refused proposal writes nothing"
    );
}

#[test]
fn a_version_this_binary_lacks_halts_at_the_height_the_committed_entry_names() {
    // On an empty schedule the only admissible version is 2 (CON-28), which
    // this binary implements, so the binary that lacks it is modelled as one
    // implementing version 1 only. A genesis-seeded entry above this binary's
    // version halts the real binary: `upgrade_rehearsal.rs`.
    let f = fixture();
    let scheduled = 2;
    let older_binary = scheduled - 1;
    let id = f
        .propose(upgrade(scheduled, FIRST_LEGAL_ACTIVATION, 0))
        .expect("propose");
    f.pass(id);

    let schedule = f.db.effective_schedule().expect("schedule");
    let unsupported = schedule.upgrades.first_unsupported_by(older_binary);
    refuse_unsupported(unsupported, FIRST_LEGAL_ACTIVATION - 1)
        .expect("the block before the activation is the older binary's to judge");
    let halt = refuse_unsupported(unsupported, FIRST_LEGAL_ACTIVATION)
        .expect_err("the activation height is refused");
    assert!(
        matches!(halt, NodeError::UpgradeRequired { version, height, .. }
            if version == scheduled && height == FIRST_LEGAL_ACTIVATION),
        "{halt}"
    );
    schedule
        .check_halt(FIRST_LEGAL_ACTIVATION)
        .expect("this binary implements version 2 and does not halt");
}

#[test]
fn a_version_that_skips_one_is_refused_at_proposal_and_writes_nothing() {
    // CON-28 / ER-27: a jump, or the u32::MAX entry that would close the
    // schedule for good, never reaches a vote.
    let f = fixture();
    for version in [SUPPORTED_PROTOCOL_VERSION + 1, u32::MAX] {
        let refused = f
            .propose(upgrade(version, FIRST_LEGAL_ACTIVATION, 0))
            .expect_err("a version other than the next one");
        assert!(refused.to_string().contains("next version 2"), "{refused}");
    }
    assert!(
        f.db.effective_schedule()
            .unwrap()
            .upgrades
            .entries()
            .is_empty()
    );
}

#[test]
fn an_activation_past_the_horizon_from_the_first_execution_height_is_refused_at_proposal() {
    // CON-29: the proposal can execute from `EXECUTABLE`, and execution checks
    // the horizon from there. An activation inside the horizon from the last
    // execution height but past it from the first would pass the vote and then
    // expire, so the proposal is refused.
    let f = fixture();
    let past = EXECUTABLE + MAX_SCHEDULE_HORIZON_BLOCKS + 1;
    assert!(past <= EXPIRES_AFTER + MAX_SCHEDULE_HORIZON_BLOCKS);
    assert!(
        f.propose(upgrade(SUPPORTED_PROTOCOL_VERSION, past, 0))
            .is_err(),
        "one block past the horizon from the first execution height"
    );
    let id = f
        .propose(upgrade(
            SUPPORTED_PROTOCOL_VERSION,
            EXECUTABLE + MAX_SCHEDULE_HORIZON_BLOCKS,
            0,
        ))
        .expect("at the horizon from the first execution height");
    f.pass(id);
    assert_eq!(
        f.db.effective_schedule().unwrap().last_version_height,
        EXECUTABLE + MAX_SCHEDULE_HORIZON_BLOCKS,
        "executed at the first execution height, inside the horizon"
    );
}

#[test]
fn a_new_entry_must_lie_after_every_entry_already_written() {
    let f = fixture();
    let id = f
        .propose(upgrade(
            SUPPORTED_PROTOCOL_VERSION,
            FIRST_LEGAL_ACTIVATION,
            FeatureSet::DVP,
        ))
        .expect("propose");
    f.pass(id);

    let schedule = f.db.effective_schedule().expect("schedule");
    let later_version = ScheduleRequest {
        activation: FIRST_LEGAL_ACTIVATION + 1,
        version: Some(SUPPORTED_PROTOCOL_VERSION + 1),
        features: FeatureSet(FeatureSet::IOT),
        binary_hash: [0; 32],
        rules_digest: [0x72; 32],
        vectors_root: [0; 32],
        vectors_len: 0,
        shadow_blocks: 0,
        sunsets: Vec::new(),
    };
    // Admitted at the earliest height that clears the lead from `now`.
    let now = FIRST_LEGAL_ACTIVATION + 1 - MIN_UPGRADE_LEAD_BLOCKS;
    schedule
        .admit(
            &later_version,
            now,
            MIN_UPGRADE_LEAD_BLOCKS,
            SuiteId::MlDsa87,
            DEVNET,
        )
        .expect("a later height and version is admitted");

    let not_later = ScheduleRequest {
        activation: FIRST_LEGAL_ACTIVATION,
        ..later_version.clone()
    };
    assert!(
        schedule
            .admit(
                &not_later,
                now,
                MIN_UPGRADE_LEAD_BLOCKS,
                SuiteId::MlDsa87,
                DEVNET
            )
            .is_err()
    );
    let same_version = ScheduleRequest {
        version: Some(SUPPORTED_PROTOCOL_VERSION),
        ..later_version
    };
    assert!(
        schedule
            .admit(
                &same_version,
                now,
                MIN_UPGRADE_LEAD_BLOCKS,
                SuiteId::MlDsa87,
                DEVNET
            )
            .is_err()
    );
}

#[test]
fn a_schedule_entry_that_schedules_nothing_or_a_feature_on_a_sunset_is_refused() {
    let schedule = fixture().db.effective_schedule().expect("schedule");
    let nothing = ScheduleRequest {
        activation: FIRST_LEGAL_ACTIVATION,
        version: None,
        features: FeatureSet::default(),
        binary_hash: [0; 32],
        rules_digest: [0; 32],
        vectors_root: [0; 32],
        vectors_len: 0,
        shadow_blocks: 0,
        sunsets: Vec::new(),
    };
    assert!(
        schedule
            .admit(
                &nothing,
                1,
                MIN_UPGRADE_LEAD_BLOCKS,
                SuiteId::MlDsa87,
                DEVNET
            )
            .is_err()
    );
    let feature_without_version = ScheduleRequest {
        features: FeatureSet(FeatureSet::DVP),
        binary_hash: [0; 32],
        rules_digest: [0; 32],
        vectors_root: [0; 32],
        vectors_len: 0,
        shadow_blocks: 0,
        sunsets: vec![SunsetSpec {
            suite: SuiteId::MlDsa65.to_byte(),
            sunset_height: FIRST_LEGAL_ACTIVATION + MIN_MIGRATION_WINDOW,
            emergency: false,
        }],
        ..nothing
    };
    assert!(
        schedule
            .admit(
                &feature_without_version,
                1,
                MIN_UPGRADE_LEAD_BLOCKS,
                SuiteId::MlDsa87,
                DEVNET
            )
            .is_err()
    );
}

#[test]
fn work_claim_halts_this_binary_at_activation_until_its_adr_is_accepted() {
    // The compiled guard (`WORK_CLAIM_ADR_ACCEPTED` is false): bit 4 is
    // outside `FeatureSet::IMPLEMENTED`, so this binary never switches credit
    // on. On a chain that carries no value, following the zkML model (ADR-082
    // amendment 2026-11-12), a governance entry is admitted by every binary
    // and halts this one at its activation, so a later binary with an
    // Accepted ADR does not fork the chain at the vote. A value-bearing chain
    // refuses it at the proposal instead (the test after this one).
    let f = fixture();
    let id = f
        .propose(upgrade(
            SUPPORTED_PROTOCOL_VERSION,
            FIRST_LEGAL_ACTIVATION,
            FeatureSet::WORK_CLAIM | FeatureSet::DVP,
        ))
        .expect("admitted: refusing it would fork at the vote");
    f.pass(id);
    let schedule = f.db.effective_schedule().expect("schedule");
    assert_eq!(schedule.upgrades.entries().len(), 1, "the entry is written");
    schedule
        .check_halt(FIRST_LEGAL_ACTIVATION - 1)
        .expect("nothing changes before the activation");
    let halt = schedule
        .check_halt(FIRST_LEGAL_ACTIVATION)
        .expect_err("this binary halts at the activation");
    assert!(
        matches!(halt, NodeError::UpgradeRequired { height, .. } if height == FIRST_LEGAL_ACTIVATION),
        "{halt}"
    );
    assert!(
        halt.to_string()
            .contains(&format!("{:#x}", FeatureSet::WORK_CLAIM)),
        "the halt names the work-claim bit: {halt}"
    );
    assert_eq!(schedule.features().work_claim, u64::MAX);
    assert_eq!(
        schedule.features().dvp,
        u64::MAX,
        "nothing in the entry switches on"
    );

    let genesis = GenesisConfig {
        protocol_upgrades: vec![ProtocolUpgrade {
            features: FeatureSet(FeatureSet::WORK_CLAIM),
            ..ProtocolUpgrade::new(
                SUPPORTED_PROTOCOL_VERSION,
                FIRST_LEGAL_ACTIVATION,
                [0x72; 32],
            )
        }],
        ..genesis_named("work-claim-guard")
    };
    let refused = genesis
        .upgrade_schedule()
        .expect_err("a genesis naming work claim credit is refused at boot");
    assert!(
        refused
            .to_string()
            .contains(&format!("{:#x}", FeatureSet::WORK_CLAIM)),
        "{refused}"
    );
}

// ---------------------------------------------------------------------------
// the compiled allow-list on a value-bearing chain (owner decision 14,
// ADR-082 amendment 2026-12-05, CON-14)
// ---------------------------------------------------------------------------

/// A genesis with no allocations, upgrades or council, named `chain_id`.
fn genesis_named(chain_id: &str) -> GenesisConfig {
    GenesisConfig {
        chain_id: chain_id.to_string(),
        timestamp: 1_000_000,
        difficulty_bits: 0,
        pow_limit_bits: 0,
        allocations: Vec::new(),
        oracle: None,
        sealed: None,
        treasury: None,
        protocol_upgrades: Vec::new(),
        suite_deprecations: Vec::new(),
        security_council: None,
        shielded_activation_height: None,
        bft: None,
    }
}

#[test]
fn work_claim_is_refused_at_scheduling_on_a_value_bearing_chain_not_at_activation() {
    // The same entry the test above lets through to a halt is refused at the
    // proposal: one rule for every node at the vote, so a passed vote can
    // never stop a value-bearing chain.
    let f = value_bearing_fixture();
    let refused = f
        .propose(upgrade(
            SUPPORTED_PROTOCOL_VERSION,
            FIRST_LEGAL_ACTIVATION,
            FeatureSet::WORK_CLAIM,
        ))
        .expect_err("refused when it is scheduled");
    assert!(
        refused
            .to_string()
            .contains(&format!("{:#x}", FeatureSet::WORK_CLAIM)),
        "the refusal names the work-claim bit: {refused}"
    );
    let schedule = f.db.effective_schedule().expect("schedule");
    assert!(
        schedule.upgrades.entries().is_empty(),
        "a refused proposal writes nothing"
    );
    schedule
        .check_halt(u64::MAX)
        .expect("there is no entry left to halt at, at any height");
    assert_eq!(schedule.features().work_claim, u64::MAX);
}

#[test]
fn a_value_bearing_chain_refuses_every_bit_outside_the_allow_list_at_the_proposal() {
    // DVP and the RESEARCH bits are implemented but excluded (decision 13);
    // zkML and work claims are not implemented; the top bit is undefined.
    for bit in [
        FeatureSet::DVP,
        FeatureSet::IOT,
        FeatureSet::THREAT_INTEL,
        FeatureSet::STATELESS,
        FeatureSet::HTLC_LATTICE,
        FeatureSet::ZKML,
        FeatureSet::RWA_STRICT | FeatureSet::DVP,
        UNKNOWN_BIT,
    ] {
        let f = value_bearing_fixture();
        assert!(
            f.propose(upgrade(
                SUPPORTED_PROTOCOL_VERSION,
                FIRST_LEGAL_ACTIVATION,
                bit
            ))
            .is_err(),
            "bits {bit:#x} on a value-bearing chain"
        );
        let devnet = fixture();
        devnet
            .propose(upgrade(
                SUPPORTED_PROTOCOL_VERSION,
                FIRST_LEGAL_ACTIVATION,
                bit,
            ))
            .unwrap_or_else(|e| panic!("bits {bit:#x} on a devnet are admitted: {e}"));
    }
}

#[test]
fn execution_re_checks_the_allow_list_and_expires_a_passed_entry_it_refuses() {
    // The proposal-time check is not the only gate: execution runs the same
    // rule against the block that would write the entry. Seed a proposal the
    // devnet rule admitted, then run the vote and its execution on the same
    // state under the value-bearing rule. It must expire, never write.
    let f = fixture();
    let id = f
        .propose(upgrade(
            SUPPORTED_PROTOCOL_VERSION,
            FIRST_LEGAL_ACTIVATION,
            FeatureSet::WORK_CLAIM,
        ))
        .expect("admitted under the devnet rule");
    let Fixture {
        db,
        holders,
        _dir: dir,
    } = f;
    drop(db);
    let db = common::bound_state(dir.path());
    db.bind_value_bearing(true)
        .expect("a fresh handle takes the value-bearing rule");
    let g = Fixture {
        db,
        holders,
        _dir: dir,
    };
    g.pass(id);
    assert_eq!(
        g.db.proposal_state(&id),
        Some(maya_governance::proposal::ProposalState::Expired),
        "a passed entry outside the allow-list expires at execution"
    );
    let schedule = g.db.effective_schedule().expect("schedule");
    assert!(schedule.upgrades.entries().is_empty(), "nothing is written");
    schedule
        .check_halt(u64::MAX)
        .expect("no entry is left to halt at");
}

#[test]
fn a_value_bearing_chain_still_schedules_the_allow_list_and_a_later_version() {
    // Widening the list takes a new binary first: a version entry with no
    // new bit is admitted, and halts this binary at its height as before.
    let allowed = custom_l1_node::state::constitution::MAINNET_ALLOWED;
    assert_ne!(allowed, 0);
    let f = value_bearing_fixture();
    let id = f
        .propose(upgrade(
            SUPPORTED_PROTOCOL_VERSION,
            FIRST_LEGAL_ACTIVATION,
            allowed,
        ))
        .expect("the allow-list itself is admitted");
    f.pass(id);
    let schedule = f.db.effective_schedule().expect("schedule");
    assert_eq!(schedule.upgrades.entries().len(), 1);
    assert_eq!(schedule.features().rwa_strict, FIRST_LEGAL_ACTIVATION);
    schedule
        .check_halt(u64::MAX)
        .expect("an allowed entry never halts this binary");

    // The next version (CON-28) on the same chain, after the one just written.
    f.propose(upgrade(
        SUPPORTED_PROTOCOL_VERSION + 1,
        FIRST_LEGAL_ACTIVATION + 1,
        0,
    ))
    .expect("a later version with no new bit is admitted");
}

#[test]
fn a_mainnet_named_genesis_binds_its_state_as_value_bearing() {
    for (chain_id, value_bearing) in [
        ("maya-mainnet", true),
        ("Maya2C-Mainnet", true),
        ("work-claim-guard", false),
        ("maya-testnet-2", false),
    ] {
        let genesis = genesis_named(chain_id);
        let config = genesis.chain_config().expect("config");
        assert_eq!(config.value_bearing, value_bearing, "{chain_id}");

        let dir = TempDir::new().expect("temp dir");
        {
            let state = StateDB::open(dir.path()).expect("open");
            genesis.seed_state(&state).expect("seed");
        }
        let state = Arc::new(StateDB::open(dir.path()).expect("reopen"));
        let _chain = Chain::open(
            Arc::clone(&state),
            genesis.genesis_block().expect("genesis block"),
            config,
        )
        .expect("open");
        assert_eq!(state.chain_is_value_bearing(), value_bearing, "{chain_id}");
        assert!(
            state.bind_value_bearing(!value_bearing).is_err(),
            "one database never runs two admission rules"
        );
    }
}

// ---------------------------------------------------------------------------
// feature bits a later binary defines (ADR-082 amendment, invariant 34)
// ---------------------------------------------------------------------------

/// A bit no binary defines yet. The top of the 128-bit set, so bits claimed by
/// branches in flight (8, 9, ...) never make it known, and a record or codec
/// that kept only the low 64 bits would drop it.
const UNKNOWN_BIT: u128 = 1 << 127;

#[test]
fn a_proposal_with_an_unknown_feature_bit_is_accepted_and_its_entry_written() {
    // The genesis binary must not refuse the block that schedules a later
    // binary's feature: that would stall or fork the chain at the vote rather
    // than halt it at the activation.
    assert!(!FeatureSet(UNKNOWN_BIT).is_known());
    let f = fixture();
    let id = f
        .propose(upgrade(
            // The next version (CON-28); the unknown bit is what is under test.
            SUPPORTED_PROTOCOL_VERSION,
            FIRST_LEGAL_ACTIVATION,
            FeatureSet::DVP | UNKNOWN_BIT,
        ))
        .expect("the block carrying the proposal is accepted");
    f.pass(id);

    let schedule =
        f.db.effective_schedule()
            .expect("a stored entry with an unknown bit decodes");
    let entries = schedule.upgrades.entries();
    assert_eq!(entries.len(), 1, "the passed entry is written, not expired");
    assert!(entries[0].features.contains(UNKNOWN_BIT));
}

#[test]
fn an_unknown_bit_on_a_supported_version_halts_at_its_activation_and_not_before() {
    // The version alone is one this binary implements; the unknown bit makes
    // the entry unsupported all the same.
    let f = fixture();
    let id = f
        .propose(upgrade(
            SUPPORTED_PROTOCOL_VERSION,
            FIRST_LEGAL_ACTIVATION,
            FeatureSet::DVP | UNKNOWN_BIT,
        ))
        .expect("propose");
    f.pass(id);

    let schedule = f.db.effective_schedule().expect("schedule");
    schedule
        .check_halt(FIRST_LEGAL_ACTIVATION - 1)
        .expect("nothing changes before the activation");
    let halt = schedule
        .check_halt(FIRST_LEGAL_ACTIVATION)
        .expect_err("the activation height is refused");
    assert!(
        matches!(halt, NodeError::UpgradeRequired { version, height, .. }
            if version == SUPPORTED_PROTOCOL_VERSION && height == FIRST_LEGAL_ACTIVATION),
        "{halt}"
    );
    assert!(
        halt.to_string().contains(&format!("{UNKNOWN_BIT:#x}")),
        "the halt names the unknown bits: {halt}"
    );
    assert_eq!(
        schedule.features().dvp,
        u64::MAX,
        "an unsupported entry switches nothing on in this binary"
    );
}

#[test]
fn a_known_bit_entry_still_does_not_halt() {
    let f = fixture();
    let id = f
        .propose(upgrade(
            SUPPORTED_PROTOCOL_VERSION,
            FIRST_LEGAL_ACTIVATION,
            FeatureSet::IMPLEMENTED,
        ))
        .expect("propose");
    f.pass(id);
    let schedule = f.db.effective_schedule().expect("schedule");
    assert!(schedule.check_halt(u64::MAX).is_ok());
    assert_eq!(schedule.features().dvp, FIRST_LEGAL_ACTIVATION);
}

#[test]
fn a_sunset_only_entry_with_unknown_bits_is_still_refused() {
    let schedule = fixture().db.effective_schedule().expect("schedule");
    let request = ScheduleRequest {
        activation: FIRST_LEGAL_ACTIVATION,
        version: None,
        features: FeatureSet(UNKNOWN_BIT),
        binary_hash: [0; 32],
        rules_digest: [0; 32],
        vectors_root: [0; 32],
        vectors_len: 0,
        shadow_blocks: 0,
        sunsets: vec![SunsetSpec {
            suite: SuiteId::MlDsa65.to_byte(),
            sunset_height: FIRST_LEGAL_ACTIVATION + MIN_MIGRATION_WINDOW,
            emergency: false,
        }],
    };
    let refused = schedule
        .admit(
            &request,
            1,
            MIN_UPGRADE_LEAD_BLOCKS,
            SuiteId::MlDsa87,
            DEVNET,
        )
        .expect_err("a sunset-only entry cannot switch features on");
    assert!(refused.to_string().contains("sunset-only"), "{refused}");
}

// ---------------------------------------------------------------------------
// suite sunsets
// ---------------------------------------------------------------------------

#[test]
fn a_committed_sunset_refuses_its_suite_at_its_height_and_accepts_it_one_block_before() {
    let f = fixture();
    let sunset_height = FIRST_LEGAL_ACTIVATION + MIN_MIGRATION_WINDOW;
    let request = ScheduleUpgrade {
        version: SUPPORTED_PROTOCOL_VERSION,
        activation_height: FIRST_LEGAL_ACTIVATION,
        features: FeatureSet::default(),
        binary_hash: [0; 32],
        rules_digest: [0x72; 32],
        vectors_root: [0; 32],
        vectors_len: 0,
        shadow_blocks: 0,
        sunsets: vec![custom_l1_node::state::upgrades::SunsetSpec {
            suite: SuiteId::MlDsa65.to_byte(),
            sunset_height,
            emergency: false,
        }],
    };
    let id = f.propose(request).expect("propose a sunset");
    f.pass(id);

    let policy = verification_policy(&f.db.effective_schedule().unwrap().sunsets).unwrap();
    let admissible =
        |h| custom_l1_node::crypto::suites::check_admissible(&policy, SuiteId::MlDsa65, h).is_ok();
    assert!(admissible(sunset_height - 1), "accepted one block before");
    assert!(!admissible(sunset_height), "refused at its height");
    assert!(
        custom_l1_node::crypto::suites::check_admissible(&policy, SuiteId::MlDsa87, sunset_height)
            .is_ok(),
        "other suites are untouched"
    );
}

#[test]
fn an_unused_schedule_has_the_genesis_suite_policy_and_no_sunsets() {
    let schedule = fixture().db.effective_schedule().expect("schedule");
    assert_eq!(schedule.sunsets, SuiteSunsets::EMPTY);
    assert_eq!(
        (schedule.last_version_height, schedule.last_sunset_height),
        (0, 0)
    );
}
