//! The on-chain upgrade schedule (ADR-082): governance's `ScheduleUpgrade`, the
//! compiled lead it must clear, the ordering every entry must respect, and the
//! committed halt that follows from an entry.
//!
//! Heights here are the numbers a block would carry. Governance is driven at the
//! state level with arbitrary heights, as `governance_tests.rs` does, because a
//! scheduled upgrade's lead is 2.6 million blocks: no chain in a test reaches it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use custom_l1_node::core::governance_payload::{ProposalSubmission, ScheduleUpgrade};
use custom_l1_node::core::{Block, BlockHeader, Transaction, TxKind};
use custom_l1_node::crypto::hybrid::{HybridSigningKey, generate_signing_key};
use custom_l1_node::crypto::pow::target_from_leading_zero_bits;
use custom_l1_node::crypto::suites::{SuiteSunsets, verification_policy};
use custom_l1_node::error::NodeError;
use custom_l1_node::governance::derive_proposal_id;
use custom_l1_node::state::upgrades::{ScheduleRequest, SunsetSpec};
use custom_l1_node::state::{Account, Address, BlockContext, StateDB};
use custom_l1_node::upgrade::{FeatureSet, SUPPORTED_PROTOCOL_VERSION, refuse_unsupported};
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

fn fixture() -> Fixture {
    let dir = TempDir::new().expect("temp dir");
    let db = StateDB::open(dir.path()).expect("open");
    common::bind(&db);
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

fn upgrade(version: u32, activation_height: u64, features: u64) -> ScheduleUpgrade {
    ScheduleUpgrade {
        version,
        activation_height,
        features: FeatureSet(features),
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
        )
        .expect("a later height and version is admitted");

    let not_later = ScheduleRequest {
        activation: FIRST_LEGAL_ACTIVATION,
        ..later_version.clone()
    };
    assert!(
        schedule
            .admit(&not_later, now, MIN_UPGRADE_LEAD_BLOCKS, SuiteId::MlDsa87)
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
                SuiteId::MlDsa87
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
        sunsets: Vec::new(),
    };
    assert!(
        schedule
            .admit(&nothing, 1, MIN_UPGRADE_LEAD_BLOCKS, SuiteId::MlDsa87)
            .is_err()
    );
    let feature_without_version = ScheduleRequest {
        features: FeatureSet(FeatureSet::DVP),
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
                SuiteId::MlDsa87
            )
            .is_err()
    );
}

// ---------------------------------------------------------------------------
// feature bits a later binary defines (ADR-082 amendment, invariant 34)
// ---------------------------------------------------------------------------

/// A bit no binary defines yet. The top bit, so bits claimed by branches in
/// flight (8, 9, ...) never make it known.
const UNKNOWN_BIT: u64 = 1 << 63;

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
            FeatureSet::KNOWN & !FeatureSet::ZKML,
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
        sunsets: vec![SunsetSpec {
            suite: SuiteId::MlDsa65.to_byte(),
            sunset_height: FIRST_LEGAL_ACTIVATION + MIN_MIGRATION_WINDOW,
            emergency: false,
        }],
    };
    let refused = schedule
        .admit(&request, 1, MIN_UPGRADE_LEAD_BLOCKS, SuiteId::MlDsa87)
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

#[test]
fn after_a_lattice_break_an_emergency_retires_both_ml_dsa_suites_and_a_schedule_cannot() {
    // G13 through admission: with the pinned hybrid default, only an
    // emergency entry may take the last pure lattice suite. The hybrid keeps
    // demanding SLH-DSA, so accounts under it are not exposed by the break.
    let schedule = fixture().db.effective_schedule().expect("schedule");
    let retire_ml_dsa = |emergency| ScheduleRequest {
        activation: FIRST_LEGAL_ACTIVATION,
        version: None,
        features: FeatureSet::default(),
        sunsets: [SuiteId::MlDsa65, SuiteId::MlDsa87]
            .map(|suite| SunsetSpec {
                suite: suite.to_byte(),
                sunset_height: FIRST_LEGAL_ACTIVATION + MIN_MIGRATION_WINDOW,
                emergency,
            })
            .to_vec(),
    };
    let admit = |request: &ScheduleRequest, default| {
        schedule.admit(request, 1, MIN_UPGRADE_LEAD_BLOCKS, default)
    };
    let hybrid = SuiteId::HybridMlDsa65SlhDsa128s;
    assert!(admit(&retire_ml_dsa(true), hybrid).is_ok());
    assert!(admit(&retire_ml_dsa(false), hybrid).is_err());
    // The default itself is never retired, even by an emergency (CRY-8, CRY-9).
    let retire_hybrid = ScheduleRequest {
        sunsets: vec![SunsetSpec {
            suite: hybrid.to_byte(),
            sunset_height: FIRST_LEGAL_ACTIVATION + MIN_MIGRATION_WINDOW,
            emergency: true,
        }],
        ..retire_ml_dsa(true)
    };
    assert!(admit(&retire_hybrid, hybrid).is_err());
}
