//! Governance against real block execution.
//!
//! `crates/governance/src/` proves the state machine and the bounds in isolation.
//! These cover what it deliberately does not know about: stake that has to be
//! locked before it counts, a timelock measured in blocks the chain actually
//! produces, and a rule change that a later block is observed to execute under.
//!
//! Three of these are load-bearing rather than merely nice:
//!
//! - **A hostile majority must hit the compiled floors.** Governance that can
//!   vote away its own quorum or timelock has neither.
//! - **A vote must not be sellable.** Stake locked only to the close of voting
//!   would let a voter be gone before the decision binds anyone who stayed.
//! - **A parameter change must take effect, and only after the timelock.** The
//!   whole point of the subsystem is a rule that a later block reads
//!   differently, and the whole point of the timelock is that it does not
//!   happen sooner.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use custom_l1_node::core::governance_payload::{
    Ballot, ProposalSubmission, StakeLock, StakeUnlock, WorkClaim,
};
use custom_l1_node::core::{Block, BlockHeader, Transaction, TxKind};
use custom_l1_node::crypto::hybrid::{HybridSigningKey, generate_signing_key};
use custom_l1_node::crypto::pow::target_from_leading_zero_bits;
use custom_l1_node::error::NodeError;
use custom_l1_node::governance::{
    PendingParameter, derive_proposal_id, pending_parameter_key, proposal_key,
};
use custom_l1_node::state::invariant_guard::{BreakerRecord, Invariant, Module, guard_key};
use custom_l1_node::state::{Account, Address, BlockContext, StateDB};
use maya_governance::limits::{MIN_TIMELOCK_BLOCKS, MIN_UPGRADE_LEAD_BLOCKS, MIN_VOTING_BLOCKS};
use maya_governance::params::ParameterKey;
use maya_governance::proposal::ProposalState;
use maya_governance::tally::Choice;
use primitive_types::U256;
use tempfile::TempDir;

mod common;

// ---------------------------------------------------------------------------
// harness
// ---------------------------------------------------------------------------

const HOLDERS: usize = 3;
/// Each holder's spendable balance, in [`unit`]s.
const BALANCE: u64 = 10_000_000;

/// Base units in one unit of [`BALANCE`] and of every [`Fixture::lock`]
/// amount: a tenth of a coin at 24 decimals.
///
/// Coin-sized because ADR-180 compiles an absolute turnout floor of 100,000
/// coins. A vote these tests expect to pass locks millions of units, which has
/// to clear it; in raw base units it would be dust and could never pass.
fn unit() -> U256 {
    U256::exp10(23)
}

/// `amount` units in base units.
fn units(amount: u64) -> U256 {
    U256::from(amount) * unit()
}

struct Fixture {
    db: StateDB,
    holders: Vec<HybridSigningKey>,
    _dir: TempDir,
}

fn block_of(transactions: Vec<Transaction>) -> Block {
    Block::new(
        BlockHeader {
            version: 0,
            prev_hash: [0u8; 32],
            state_root: [0u8; 32],
            timestamp: 1_756_252_800,
            nonce: 0,
            // Four leading zero bits, so a work claim credits a small,
            // predictable number rather than a difficulty-dependent one.
            difficulty_target: target_from_leading_zero_bits(4),
            tx_root: [0; 32],
        },
        transactions,
    )
}

fn signed(kind: TxKind, nonce: u64, key: &HybridSigningKey) -> Transaction {
    let mut tx = Transaction::with_kind(kind, nonce);
    tx.sign(key, &common::test_chain()).expect("sign");
    tx
}

/// 1,000 coins at 24 decimals: more than any deposit these tests pay.
fn deposit_headroom() -> primitive_types::U256 {
    primitive_types::U256::exp10(27)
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
                // Plus headroom for the proposal deposit, which is whole coins.
                balance: units(BALANCE) + deposit_headroom(),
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

    /// A block from one holder, at their next nonce.
    fn act(&self, index: usize, kind: TxKind, height: u64) -> Result<[u8; 32], NodeError> {
        let nonce = self.nonce_of(index);
        self.apply(vec![signed(kind, nonce, &self.holders[index])], height)
    }

    /// [`Self::apply`] with work claims credited from genesis. Claims are
    /// refused at launch; these tests exercise the credit mechanism that is
    /// re-enabled once a claim is bound to a verified share.
    fn apply_with_claims(
        &self,
        transactions: Vec<Transaction>,
        height: u64,
    ) -> Result<[u8; 32], NodeError> {
        self.db.apply_block(
            &block_of(transactions),
            BlockContext::at_height(height).with_work_claim_activation(0),
        )
    }

    /// [`Self::act`] through [`Self::apply_with_claims`].
    fn act_with_claims(
        &self,
        index: usize,
        kind: TxKind,
        height: u64,
    ) -> Result<[u8; 32], NodeError> {
        let nonce = self.nonce_of(index);
        self.apply_with_claims(vec![signed(kind, nonce, &self.holders[index])], height)
    }

    /// Locks `amount` [`unit`]s for `index`, released at `unlock_height`.
    fn lock(&self, index: usize, amount: u64, unlock_height: u64, height: u64) {
        self.lock_base_units(index, units(amount), unlock_height, height);
    }

    /// Locks exactly `amount` base units for `index`.
    fn lock_base_units(&self, index: usize, amount: U256, unlock_height: u64, height: u64) {
        self.act(
            index,
            TxKind::LockStake(StakeLock {
                amount,
                unlock_height,
            }),
            height,
        )
        .expect("lock");
    }

    fn parameter(&self, key: ParameterKey) -> u64 {
        self.db
            .parameters()
            .expect("parameters")
            .get(key)
            .saturating_to_u64()
    }

    /// A parameter at full width: the deposit is 10 coins, 10^25 base units at
    /// 24 decimals, past `u64`.
    fn parameter_wide(&self, key: ParameterKey) -> primitive_types::U256 {
        let amount = self.db.parameters().expect("parameters").get(key);
        primitive_types::U256::from_little_endian(&amount.to_le_bytes())
    }

    fn state_of(&self, id: &[u8; 32]) -> ProposalState {
        self.db
            .proposal(id)
            .expect("read")
            .expect("proposal")
            .proposal
            .state
    }

    /// Opens a proposal from holder 0 changing one parameter, and returns its
    /// identifier and the height it becomes executable at.
    fn propose(&self, key: ParameterKey, value: u64, height: u64) -> ([u8; 32], u64) {
        self.propose_changes(&[(key, value)], height)
    }

    /// [`Self::propose`] with several changes in one proposal.
    fn propose_changes(&self, changes: &[(ParameterKey, u64)], height: u64) -> ([u8; 32], u64) {
        let nonce = self.nonce_of(0);
        let id = derive_proposal_id(&self.address(0), nonce);

        self.act(
            0,
            TxKind::Propose(Box::new(ProposalSubmission {
                voting_blocks: MIN_VOTING_BLOCKS,
                timelock_blocks: MIN_TIMELOCK_BLOCKS,
                upgrade: None,
                changes: changes
                    .iter()
                    .map(|(key, value)| (key.tag(), maya_dex::Amount::from_u64(*value)))
                    .collect(),
            })),
            height,
        )
        .expect("propose");

        let executable = self
            .db
            .proposal(&id)
            .expect("read")
            .expect("proposal")
            .proposal
            .schedule
            .executable_from;
        (id, executable)
    }

    fn vote(
        &self,
        index: usize,
        id: [u8; 32],
        choice: Choice,
        height: u64,
    ) -> Result<(), NodeError> {
        self.act(
            index,
            TxKind::CastVote(Ballot {
                proposal: id,
                choice: choice.tag(),
            }),
            height,
        )
        .map(|_| ())
    }
}

// ---------------------------------------------------------------------------
// stake and work
// ---------------------------------------------------------------------------

#[test]
fn locking_stake_moves_it_out_of_the_spendable_balance() {
    // Weight that could still be spent is weight that costs nothing to hold.
    let fixture = fixture();
    fixture.lock(0, 1_000, 5_000, 1);

    let account = fixture
        .db
        .get_account(&fixture.address(0))
        .expect("account");
    assert_eq!(account.balance, units(BALANCE - 1_000) + deposit_headroom());
    assert_eq!(
        fixture
            .db
            .stake_lock(&fixture.address(0))
            .expect("lock")
            .amount,
        units(1_000)
    );
    assert_eq!(
        fixture
            .db
            .voting_power(&fixture.address(0), 1)
            .expect("power"),
        units(1_000)
    );
}

#[test]
fn stake_cannot_be_withdrawn_before_its_height() {
    let fixture = fixture();
    fixture.lock(0, 1_000, 5_000, 1);

    assert!(matches!(
        fixture
            .act(
                0,
                TxKind::UnlockStake(StakeUnlock {
                    amount: units(1_000)
                }),
                4_999
            )
            .unwrap_err(),
        NodeError::StakeLocked { .. }
    ));

    fixture
        .act(
            0,
            TxKind::UnlockStake(StakeUnlock {
                amount: units(1_000),
            }),
            5_000,
        )
        .expect("unlock");
    assert_eq!(
        fixture
            .db
            .get_account(&fixture.address(0))
            .expect("account")
            .balance,
        units(BALANCE) + deposit_headroom()
    );
}

#[test]
fn locking_again_extends_the_release_and_never_shortens_it() {
    // Shortening would let a voter reduce their own commitment after voting,
    // which is the vote-then-sell attack with an extra step.
    let fixture = fixture();
    fixture.lock(0, 1_000, 9_000, 1);
    fixture.lock(0, 500, 2_000, 2);

    let lock = fixture.db.stake_lock(&fixture.address(0)).expect("lock");
    assert_eq!(lock.amount, units(1_500));
    assert_eq!(lock.unlock_height, 9_000, "the later height survived");
}

#[test]
fn a_work_claim_credits_the_address_the_miner_named() {
    // This chain has no coinbase and no miner field in the header, so before
    // the claim there was no on-chain record of who mined anything.
    let fixture = fixture();
    let beneficiary = fixture.address(1);

    fixture
        .act_with_claims(0, TxKind::ClaimWork(WorkClaim { beneficiary }), 1)
        .expect("claim");

    assert!(fixture.db.work_credit(&beneficiary, 1).expect("credit") > 0);
    // The sender is not the beneficiary unless it says so.
    assert_eq!(
        fixture
            .db
            .work_credit(&fixture.address(0), 1)
            .expect("credit"),
        0
    );
}

#[test]
fn a_work_claim_is_refused_at_every_height_at_launch_and_credits_nothing() {
    // Stake-only at launch (ADR-044): a claim names a beneficiary and no share,
    // so crediting it would sell voting weight for one fee per block.
    let fixture = fixture();
    let beneficiary = fixture.address(1);
    let claim = signed(
        TxKind::ClaimWork(WorkClaim { beneficiary }),
        fixture.nonce_of(0),
        &fixture.holders[0],
    );

    for height in [0, 1, 1_000_000] {
        let refused = fixture.db.apply_block(
            &block_of(vec![claim.clone()]),
            BlockContext::at_height(height),
        );
        assert!(
            matches!(refused, Err(NodeError::WorkClaimInactive { .. })),
            "a claim at height {height} must be refused"
        );
    }
    assert_eq!(
        fixture
            .db
            .work_credit(&beneficiary, 1_000_000)
            .expect("credit"),
        0
    );
}

#[test]
fn with_a_refused_claim_present_the_voting_weight_is_locked_stake_alone() {
    let fixture = fixture();
    let voter = fixture.address(0);
    fixture.lock(0, 1_000, 1_000_000, 1);

    let refused = fixture.act(1, TxKind::ClaimWork(WorkClaim { beneficiary: voter }), 2);
    assert!(matches!(refused, Err(NodeError::WorkClaimInactive { .. })));

    assert_eq!(
        fixture.db.voting_power(&voter, 2).expect("power"),
        units(1_000)
    );
}

#[test]
fn a_block_may_credit_its_work_only_once() {
    // A block represents one unit of work. A second claim would let a miner
    // mint voting weight out of a single proof of work.
    let fixture = fixture();
    let first = signed(
        TxKind::ClaimWork(WorkClaim {
            beneficiary: fixture.address(1),
        }),
        0,
        &fixture.holders[0],
    );
    let second = signed(
        TxKind::ClaimWork(WorkClaim {
            beneficiary: fixture.address(2),
        }),
        1,
        &fixture.holders[0],
    );

    assert!(matches!(
        fixture
            .apply_with_claims(vec![first, second], 1)
            .unwrap_err(),
        NodeError::DuplicateWorkClaim
    ));
}

#[test]
fn work_credit_decays_so_a_departed_miner_stops_governing() {
    use custom_l1_node::governance::WORK_HALF_LIFE_BLOCKS;

    let fixture = fixture();
    let beneficiary = fixture.address(1);
    fixture
        .act_with_claims(0, TxKind::ClaimWork(WorkClaim { beneficiary }), 1)
        .expect("claim");

    let fresh = fixture.db.work_credit(&beneficiary, 1).expect("credit");
    let aged = fixture
        .db
        .work_credit(&beneficiary, 1 + WORK_HALF_LIFE_BLOCKS)
        .expect("credit");

    assert_eq!(aged, fresh / 2);
}

// ---------------------------------------------------------------------------
// the compiled floors
// ---------------------------------------------------------------------------

#[test]
fn a_proposal_below_the_timelock_floor_is_refused() {
    // The floor is what stops a hostile majority removing the exit window.
    // It is not a parameter, so there is no transaction that reaches it.
    let fixture = fixture();
    let error = fixture
        .act(
            0,
            TxKind::Propose(Box::new(ProposalSubmission {
                voting_blocks: MIN_VOTING_BLOCKS,
                timelock_blocks: MIN_TIMELOCK_BLOCKS - 1,
                upgrade: None,
                changes: vec![(
                    ParameterKey::DexProtocolFeeBps.tag(),
                    maya_dex::Amount::from_u64(10),
                )],
            })),
            1,
        )
        .unwrap_err();

    assert!(matches!(error, NodeError::Governance { .. }));
}

#[test]
fn no_proposal_can_name_the_quorum_or_the_timelock() {
    // They appear in no `ParameterKey`, so the tags simply do not exist. A
    // proposal naming one is refused at decode of the key rather than at a
    // range check, which is the difference between "not permitted" and "not
    // representable".
    let fixture = fixture();
    for tag in [100u16, 200, u16::MAX] {
        let error = fixture
            .act(
                0,
                TxKind::Propose(Box::new(ProposalSubmission {
                    voting_blocks: MIN_VOTING_BLOCKS,
                    timelock_blocks: MIN_TIMELOCK_BLOCKS,
                    upgrade: None,
                    changes: vec![(tag, maya_dex::Amount::from_u64(1))],
                })),
                1,
            )
            .unwrap_err();
        assert!(matches!(error, NodeError::Governance { .. }));
    }
}

#[test]
fn a_proposal_outside_a_parameters_hard_range_is_refused() {
    // The protocol fee is capped at two percent. A captured governance can
    // reach the cap and no further.
    let fixture = fixture();
    let bounds = ParameterKey::DexProtocolFeeBps.bounds();

    assert!(matches!(
        fixture
            .act(
                0,
                TxKind::Propose(Box::new(ProposalSubmission {
                    voting_blocks: MIN_VOTING_BLOCKS,
                    timelock_blocks: MIN_TIMELOCK_BLOCKS,
                    upgrade: None,
                    changes: vec![(
                        ParameterKey::DexProtocolFeeBps.tag(),
                        bounds
                            .max
                            .checked_add(maya_dex::Amount::from_u64(1))
                            .unwrap(),
                    )],
                })),
                1,
            )
            .unwrap_err(),
        NodeError::Governance { .. }
    ));

    // And the ceiling itself is reachable.
    fixture
        .act(
            0,
            TxKind::Propose(Box::new(ProposalSubmission {
                voting_blocks: MIN_VOTING_BLOCKS,
                timelock_blocks: MIN_TIMELOCK_BLOCKS,
                upgrade: None,
                changes: vec![(ParameterKey::DexProtocolFeeBps.tag(), bounds.max)],
            })),
            1,
        )
        .expect("the ceiling is a permitted value");
}

// ---------------------------------------------------------------------------
// a full cycle
// ---------------------------------------------------------------------------

#[test]
fn a_proposal_that_passes_changes_a_rule_the_chain_then_reads_differently() {
    // The whole point of the subsystem, end to end: a value that is one thing
    // before a vote and another after it, with a timelock in between.
    let fixture = fixture();
    assert_eq!(fixture.parameter(ParameterKey::DexProtocolFeeBps), 0);

    // Two holders lock past the execution height, so their stake is committed
    // for longer than the decision takes.
    fixture.lock(0, 4_000_000, 200_000, 1);
    fixture.lock(1, 4_000_000, 200_000, 2);

    let (id, executable) = fixture.propose(ParameterKey::DexProtocolFeeBps, 25, 3);
    assert_eq!(fixture.state_of(&id), ProposalState::Voting);

    fixture.vote(0, id, Choice::For, 10).expect("vote");
    fixture.vote(1, id, Choice::For, 11).expect("vote");

    // Still open while voting runs.
    fixture.apply(vec![], 100).expect("empty block");
    assert_eq!(fixture.state_of(&id), ProposalState::Voting);

    // Voting closes: the proposal queues rather than executing. One block
    // *past* the closing height, because a vote arriving exactly at the close
    // is still accepted — finalizing there would cut off a valid vote.
    fixture
        .apply(vec![], executable - MIN_TIMELOCK_BLOCKS + 1)
        .expect("close");
    assert_eq!(fixture.state_of(&id), ProposalState::Queued);
    assert_eq!(
        fixture.parameter(ParameterKey::DexProtocolFeeBps),
        0,
        "queued is not executed"
    );

    // One block before the timelock elapses, still nothing.
    fixture.apply(vec![], executable - 1).expect("still queued");
    assert_eq!(fixture.parameter(ParameterKey::DexProtocolFeeBps), 0);

    // And then it lands.
    fixture.apply(vec![], executable).expect("execute");
    assert_eq!(fixture.state_of(&id), ProposalState::Executed);
    assert_eq!(fixture.parameter(ParameterKey::DexProtocolFeeBps), 25);
}

#[test]
fn a_proposal_that_misses_quorum_is_rejected_and_changes_nothing() {
    // The relative quorum on its own, above ADR-180's absolute floor: the
    // voter's 1,500,000 units (150,000 coins) clear the 100,000-coin floor, but
    // eligible weight is 19,500,000 units, so 10% of it is 1,950,000 and the
    // vote falls short of `MIN_QUORUM_BPS` alone. Below the floor this test
    // could not tell the two rules apart; the control proves it can.
    let voter_lock = 1_500_000;
    assert!(units(voter_lock) > turnout_floor());

    // Control: the same voter, with nobody else locked, is the whole
    // electorate and passes. So the floor is not what rejects the vote below.
    let control = fixture();
    control.lock(0, voter_lock, 200_000, 1);
    let (id, executable) = control.propose(ParameterKey::DexProtocolFeeBps, 25, 3);
    control.vote(0, id, Choice::For, 10).expect("vote");
    control.apply(vec![], executable).expect("settle");
    assert_eq!(control.state_of(&id), ProposalState::Executed);

    let fixture = fixture();
    fixture.lock(0, voter_lock, 200_000, 1);
    fixture.lock(1, 9_000_000, 200_000, 2);
    fixture.lock(2, 9_000_000, 200_000, 3);

    let (id, executable) = fixture.propose(ParameterKey::DexProtocolFeeBps, 25, 4);
    fixture.vote(0, id, Choice::For, 10).expect("vote");

    fixture.apply(vec![], executable).expect("settle");
    assert_eq!(fixture.state_of(&id), ProposalState::Rejected);
    assert_eq!(fixture.parameter(ParameterKey::DexProtocolFeeBps), 0);
}

/// ADR-180's absolute turnout floor, 100,000 coins, in base units. Written out
/// rather than read from the constant so the test pins the figure itself.
fn turnout_floor() -> U256 {
    U256::exp10(29)
}

#[test]
fn governance_turnout_floor_the_floor_here_is_the_compiled_one() {
    assert_eq!(
        turnout_floor(),
        U256::from_little_endian(&maya_governance::limits::MIN_QUORUM_WEIGHT.to_le_bytes())
    );
}

#[test]
fn governance_turnout_floor_a_sole_locker_below_the_floor_cannot_pass_anything() {
    // The dust-lock capture this narrows (it does not close low-turnout
    // capture; a holder of the full floor still passes alone, ADR-180): at
    // genesis nothing is locked, so the first address to lock anything is the
    // whole electorate, meets the relative quorum alone and votes itself any
    // parameter in eight minutes. Here the sole locker holds one base unit less
    // than the floor and votes for, with 100% turnout and 100% approval. It
    // must still be rejected.
    let fixture = fixture();
    fixture.lock_base_units(0, turnout_floor() - U256::one(), 200_000, 1);

    let (id, executable) = fixture.propose(ParameterKey::DexProtocolFeeBps, 25, 2);
    fixture.vote(0, id, Choice::For, 3).expect("vote");

    fixture.apply(vec![], executable).expect("settle");
    assert_eq!(fixture.state_of(&id), ProposalState::Rejected);
    assert_eq!(fixture.parameter(ParameterKey::DexProtocolFeeBps), 0);
}

#[test]
fn governance_turnout_floor_turnout_at_the_floor_passes() {
    // The boundary, from the other side: the floor is "at least", so a vote
    // whose turnout is exactly the floor counts. Without this the floor could
    // be off by one in the direction that makes governance unusable.
    let fixture = fixture();
    fixture.lock_base_units(0, turnout_floor(), 200_000, 1);

    let (id, executable) = fixture.propose(ParameterKey::DexProtocolFeeBps, 25, 2);
    fixture.vote(0, id, Choice::For, 3).expect("vote");

    fixture.apply(vec![], executable).expect("settle");
    assert_eq!(fixture.state_of(&id), ProposalState::Executed);
    assert_eq!(fixture.parameter(ParameterKey::DexProtocolFeeBps), 25);
}

#[test]
fn governance_turnout_floor_the_floor_counts_turnout_across_voters() {
    // Participating weight, not one voter's: two holders who each hold half the
    // floor reach it together, and one of them alone does not.
    let half = turnout_floor() / U256::from(2u8);

    let alone = fixture();
    alone.lock_base_units(0, half, 200_000, 1);
    alone.lock_base_units(1, half, 200_000, 2);
    let (id, executable) = alone.propose(ParameterKey::DexProtocolFeeBps, 25, 3);
    alone.vote(0, id, Choice::For, 4).expect("vote");
    alone.apply(vec![], executable).expect("settle");
    assert_eq!(alone.state_of(&id), ProposalState::Rejected);

    let together = fixture();
    together.lock_base_units(0, half, 200_000, 1);
    together.lock_base_units(1, half, 200_000, 2);
    let (id, executable) = together.propose(ParameterKey::DexProtocolFeeBps, 25, 3);
    together.vote(0, id, Choice::For, 4).expect("vote");
    together.vote(1, id, Choice::For, 5).expect("vote");
    together.apply(vec![], executable).expect("settle");
    assert_eq!(together.state_of(&id), ProposalState::Executed);
}

#[test]
fn governance_default_suite_a_single_family_default_cannot_be_proposed() {
    // A captured majority's cheapest crypto downgrade is the default suite
    // every new account is created under. Only a suite that needs two
    // independent signature families to forge may be voted in (ADR-180); the
    // compiled ML-DSA-87 default stays in force until such a vote passes.
    let fixture = fixture();
    fixture.lock(0, 4_000_000, 200_000, 1);
    for (height, suite) in (2u64..).zip([0x10u64, 0x11, 0x20, 0x21]) {
        let refused = fixture.act(
            0,
            TxKind::Propose(Box::new(ProposalSubmission {
                voting_blocks: MIN_VOTING_BLOCKS,
                timelock_blocks: MIN_TIMELOCK_BLOCKS,
                upgrade: None,
                changes: vec![(
                    ParameterKey::DefaultSignatureSuite.tag(),
                    maya_dex::Amount::from_u64(suite),
                )],
            })),
            height,
        );
        assert!(
            matches!(refused, Err(NodeError::SignatureSuite(_))),
            "suite {suite:#04x} must not be proposable as the default: {refused:?}"
        );
    }

    // The two-family hybrid is admitted, and once passed it is the default.
    let (id, executable) = fixture.propose(ParameterKey::DefaultSignatureSuite, 0x30, 10);
    fixture.vote(0, id, Choice::For, 11).expect("vote");
    fixture.apply(vec![], executable).expect("settle");
    assert_eq!(fixture.state_of(&id), ProposalState::Executed);
    assert_eq!(fixture.parameter(ParameterKey::DefaultSignatureSuite), 0x30);
}

#[test]
fn work_credit_held_by_those_who_stay_home_counts_in_the_quorum_denominator() {
    // Vote weight is locked stake plus work credit, so the electorate quorum is
    // measured against must be both. Measured against locked stake alone, one
    // miner's small credit meets quorum on a chain where a great deal more work
    // is held by miners who did not vote (audit H-2).
    //
    // Set at the boundary so that any work credit at all decides it, and above
    // ADR-180's absolute floor so the floor cannot: the voter locks exactly the
    // floor (1,000,000 units, 100,000 coins) and a non-voter locks nine times
    // that, so turnout is exactly 10% of the locked stake. A block's work
    // credit is far below the floor, which is why the voter's weight is stake
    // here rather than work; what matters is only that the non-voting work
    // lands in the denominator.
    let voter_lock = 1_000_000;
    assert_eq!(units(voter_lock), turnout_floor());
    let setup = |stay_home_miner: bool| {
        let fixture = fixture();
        fixture.lock(0, voter_lock, 200_000, 1);
        fixture.lock(1, voter_lock * 9, 200_000, 2);
        if stay_home_miner {
            // A miner earns work credit for twenty blocks and never votes.
            for height in 3..23 {
                fixture
                    .act_with_claims(
                        2,
                        TxKind::ClaimWork(WorkClaim {
                            beneficiary: fixture.address(2),
                        }),
                        height,
                    )
                    .expect("claim");
            }
            assert!(
                fixture
                    .db
                    .work_credit(&fixture.address(2), 23)
                    .expect("credit")
                    > 0
            );
        }
        let (id, executable) = fixture.propose(ParameterKey::DexProtocolFeeBps, 25, 23);
        fixture.vote(0, id, Choice::For, 24).expect("vote");
        fixture.apply(vec![], executable).expect("settle");
        (fixture, id)
    };

    // Control: locked stake alone, so the quorum is met exactly and the floor
    // is met exactly. It passes, so neither rule rejects the case below.
    let (control, id) = setup(false);
    assert_eq!(control.state_of(&id), ProposalState::Executed);

    // The same vote with the stay-home miner's credit in the denominator.
    let (fixture, id) = setup(true);
    assert_eq!(fixture.state_of(&id), ProposalState::Rejected);
    assert_eq!(fixture.parameter(ParameterKey::DexProtocolFeeBps), 0);
}

#[test]
fn a_proposal_voted_down_is_rejected_and_changes_nothing() {
    let fixture = fixture();
    fixture.lock(0, 3_000_000, 200_000, 1);
    fixture.lock(1, 4_000_000, 200_000, 2);

    let (id, executable) = fixture.propose(ParameterKey::DexProtocolFeeBps, 25, 3);
    fixture.vote(0, id, Choice::For, 10).expect("vote");
    fixture.vote(1, id, Choice::Against, 11).expect("vote");

    fixture.apply(vec![], executable).expect("settle");
    assert_eq!(fixture.state_of(&id), ProposalState::Rejected);
    assert_eq!(fixture.parameter(ParameterKey::DexProtocolFeeBps), 0);
}

#[test]
fn the_proposers_deposit_returns_when_the_proposal_settles() {
    // Anti-spam, not a barrier. Charging only for rejection would make
    // proposing an unpopular change expensive, which is backwards.
    let fixture = fixture();
    fixture.lock(0, 3_000_000, 200_000, 1);

    let deposit = fixture.parameter_wide(ParameterKey::GovernanceProposalDeposit);
    let before = fixture
        .db
        .get_account(&fixture.address(0))
        .expect("a")
        .balance;

    let (id, executable) = fixture.propose(ParameterKey::DexProtocolFeeBps, 25, 2);
    assert_eq!(
        fixture
            .db
            .get_account(&fixture.address(0))
            .expect("a")
            .balance,
        before - deposit
    );

    fixture.apply(vec![], executable).expect("settle");
    assert_eq!(fixture.state_of(&id), ProposalState::Rejected);
    assert_eq!(
        fixture
            .db
            .get_account(&fixture.address(0))
            .expect("a")
            .balance,
        before,
        "the deposit came back"
    );
}

// ---------------------------------------------------------------------------
// voting rules
// ---------------------------------------------------------------------------

#[test]
fn a_voter_whose_lock_expires_before_execution_is_refused() {
    // The vote-then-sell guard. Without it the cheapest way to decide
    // something is to acquire weight, vote, and be gone before the decision
    // binds anyone who stayed.
    let fixture = fixture();
    let (id, executable) = fixture.propose(ParameterKey::DexProtocolFeeBps, 25, 1);

    // Locked to one block short of the execution height.
    fixture.lock(1, 1_000_000, executable - 1, 2);

    assert!(matches!(
        fixture.vote(1, id, Choice::For, 3).unwrap_err(),
        NodeError::Governance { .. }
    ));

    // Locked past it, the same vote is accepted.
    fixture.lock(1, 1, executable, 4);
    fixture.vote(1, id, Choice::For, 5).expect("vote");
}

#[test]
fn an_address_may_vote_only_once_on_a_proposal() {
    let fixture = fixture();
    fixture.lock(0, 1_000_000, 200_000, 1);
    let (id, _) = fixture.propose(ParameterKey::DexProtocolFeeBps, 25, 2);

    fixture.vote(0, id, Choice::For, 3).expect("vote");
    assert!(matches!(
        fixture.vote(0, id, Choice::Against, 4).unwrap_err(),
        NodeError::Governance { .. }
    ));
}

#[test]
fn a_voter_with_no_weight_is_refused_rather_than_counted_as_zero() {
    // Counted as zero, a chain of empty votes would pad turnout toward a
    // quorum at no cost.
    let fixture = fixture();
    fixture.lock(0, 1_000_000, 200_000, 1);
    let (id, _) = fixture.propose(ParameterKey::DexProtocolFeeBps, 25, 2);

    assert!(matches!(
        fixture.vote(2, id, Choice::For, 3).unwrap_err(),
        NodeError::Governance { .. }
    ));
}

#[test]
fn a_vote_after_the_window_closes_is_refused() {
    let fixture = fixture();
    fixture.lock(0, 1_000_000, 200_000, 1);
    let (id, executable) = fixture.propose(ParameterKey::DexProtocolFeeBps, 25, 2);

    let closes = executable - MIN_TIMELOCK_BLOCKS;
    assert!(matches!(
        fixture.vote(0, id, Choice::For, closes + 1).unwrap_err(),
        NodeError::Governance { .. }
    ));
}

#[test]
fn only_the_proposer_may_withdraw_a_proposal() {
    let fixture = fixture();
    let (id, _) = fixture.propose(ParameterKey::DexProtocolFeeBps, 25, 1);

    assert!(matches!(
        fixture.act(1, TxKind::CancelProposal(id), 2).unwrap_err(),
        NodeError::NotProposer { .. }
    ));

    fixture
        .act(0, TxKind::CancelProposal(id), 3)
        .expect("cancel");
    assert_eq!(fixture.state_of(&id), ProposalState::Cancelled);
}

// ---------------------------------------------------------------------------
// the rule change actually binds
// ---------------------------------------------------------------------------

#[test]
fn a_governed_ceiling_is_read_from_state_rather_than_from_the_binary() {
    // The mechanism, checked on a second parameter so the test is about the
    // table rather than about one call site.
    let fixture = fixture();
    fixture.lock(0, 4_000_000, 200_000, 1);
    fixture.lock(1, 4_000_000, 200_000, 2);

    let default = fixture.parameter(ParameterKey::DexMaxOrdersPerBook);
    assert_eq!(
        default,
        ParameterKey::DexMaxOrdersPerBook
            .bounds()
            .default
            .saturating_to_u64()
    );

    let (id, executable) = fixture.propose(ParameterKey::DexMaxOrdersPerBook, 512, 3);
    fixture.vote(0, id, Choice::For, 10).expect("vote");
    fixture.vote(1, id, Choice::For, 11).expect("vote");
    fixture.apply(vec![], executable).expect("execute");

    assert_eq!(fixture.state_of(&id), ProposalState::Executed);
    // A validity rule binds a full upgrade lead after execution (ADR-082
    // amendment 2026-11-15); the end of the block before that height promotes it.
    fixture
        .apply(vec![], executable + MIN_UPGRADE_LEAD_BLOCKS - 1)
        .expect("promote");
    assert_eq!(fixture.parameter(ParameterKey::DexMaxOrdersPerBook), 512);
}

#[test]
fn a_later_passed_change_to_a_waiting_validity_rule_replaces_it() {
    // One change waits per key, so the record stays bounded by the key count
    // and the decision in force is the latest one.
    let fixture = fixture();
    fixture.lock(0, 4_000_000, 200_000, 1);
    fixture.lock(1, 4_000_000, 200_000, 2);
    let key = ParameterKey::DexMaxOrdersPerBook;
    let default = fixture.parameter(key);

    let (first, first_at) = fixture.propose(key, 512, 3);
    let (second, second_at) = fixture.propose(key, 256, 4);
    assert_eq!(second_at, first_at + 1);
    for (index, height) in [(0, 10), (1, 11)] {
        fixture
            .vote(index, first, Choice::For, height)
            .expect("vote");
    }
    for (index, height) in [(0, 12), (1, 13)] {
        fixture
            .vote(index, second, Choice::For, height)
            .expect("vote");
    }
    fixture.apply(vec![], first_at).expect("execute first");
    fixture.apply(vec![], second_at).expect("execute second");
    assert_eq!(fixture.state_of(&second), ProposalState::Executed);

    fixture
        .apply(vec![], first_at + MIN_UPGRADE_LEAD_BLOCKS - 1)
        .expect("the first change's promoting block");
    assert_eq!(
        fixture.parameter(key),
        default,
        "the first change was replaced"
    );
    fixture
        .apply(vec![], second_at + MIN_UPGRADE_LEAD_BLOCKS - 1)
        .expect("the second change's promoting block");
    assert_eq!(fixture.parameter(key), 256);
}

#[test]
fn a_block_validity_parameter_takes_effect_only_at_its_scheduled_height() {
    // A per-block ceiling decides which blocks are valid, so a passed change
    // to one waits a full upgrade lead after execution (ADR-082 amendment 2026-11-15)
    // and sits on chain under `g:pending:` until then. It is promoted at the
    // end of the block before its activation height, so the committed table a
    // builder reads at the tip is the one the activation block is judged by.
    let fixture = fixture();
    fixture.lock(0, 4_000_000, 200_000, 1);
    fixture.lock(1, 4_000_000, 200_000, 2);
    let key = ParameterKey::DexMaxOrdersPerBook;
    let default = fixture.parameter(key);

    let (id, executable) = fixture.propose(key, 512, 3);
    fixture.vote(0, id, Choice::For, 10).expect("vote");
    fixture.vote(1, id, Choice::For, 11).expect("vote");
    fixture.apply(vec![], executable).expect("execute");
    assert_eq!(fixture.state_of(&id), ProposalState::Executed);
    assert_eq!(
        fixture.parameter(key),
        default,
        "executed is not yet in force"
    );

    let activation = executable + MIN_UPGRADE_LEAD_BLOCKS;
    fixture
        .apply(vec![], activation - 2)
        .expect("two blocks before");
    assert_eq!(
        fixture.parameter(key),
        default,
        "the block before activation still runs under the old ceiling"
    );

    // The promoting block, journaled, so a reorg is seen to restore the
    // pending change and the record is seen to be under the state root.
    let root_before = fixture.db.state_root().expect("root");
    let block_id = [78u8; 32];
    let context = BlockContext::at_height(activation - 1);
    let mut block = block_of(vec![]);
    block.header.state_root = fixture.db.preview_root(&block, context).expect("preview");
    fixture
        .db
        .apply_block_journaled(&block, &block_id, context)
        .expect("promote");
    assert_eq!(
        fixture.db.uncovered_keys().expect("scan"),
        Vec::<Vec<u8>>::new(),
        "the pending record must be under the state root"
    );
    assert_eq!(
        fixture.parameter(key),
        512,
        "the activation block runs under the new ceiling"
    );

    fixture.db.revert_block(&block_id).expect("revert");
    assert_eq!(fixture.parameter(key), default);
    assert_eq!(fixture.db.state_root().expect("root"), root_before);
}

/// A call naming `gas_limit` to a contract that does not exist: GAS-1 is
/// checked before the code is read, so the error says which rule refused it.
fn call_nothing(gas_limit: u64) -> TxKind {
    TxKind::CallContract(custom_l1_node::core::payload::ContractCall {
        contract: [0x5a; 32],
        input: Vec::new(),
        gas_limit,
    })
}

#[test]
fn a_passed_block_gas_cap_binds_only_after_the_validity_rule_lead() {
    // GAS-5 with CON-17: `vm.max_block_gas` refuses calls and blocks, so a
    // passed change to it waits the full upgrade lead after execution, like
    // every other validity rule (ADR-142 amendment 4).
    let fixture = fixture();
    fixture.lock(0, 4_000_000, 4 * MIN_UPGRADE_LEAD_BLOCKS, 1);
    fixture.lock(1, 4_000_000, 4 * MIN_UPGRADE_LEAD_BLOCKS, 2);
    let key = ParameterKey::VmMaxBlockGas;
    let default = fixture.parameter(key);
    let lowered = 240_000_000;
    // Above the lowered cap, within the default one.
    let limit = 245_000_000;
    assert!(lowered < limit && limit <= default);

    let (id, executable) = fixture.propose(key, lowered, 3);
    fixture.vote(0, id, Choice::For, 10).expect("vote");
    fixture.vote(1, id, Choice::For, 11).expect("vote");
    fixture.apply(vec![], executable).expect("execute");
    assert_eq!(fixture.state_of(&id), ProposalState::Executed);

    let activation = executable + MIN_UPGRADE_LEAD_BLOCKS;
    for height in [executable + 1, activation - 1] {
        // Still the old cap: the call passes GAS-1 and fails on the contract.
        assert!(
            matches!(
                fixture.act(2, call_nothing(limit), height),
                Err(NodeError::UnknownContract(_))
            ),
            "height {height}"
        );
        if height == executable + 1 {
            assert_eq!(fixture.parameter(key), default, "executed is not in force");
        }
    }
    fixture
        .apply(vec![], activation - 1)
        .expect("the promoting block");
    assert_eq!(fixture.parameter(key), lowered);
    assert!(matches!(
        fixture.act(2, call_nothing(limit), activation),
        Err(NodeError::GasAboveCap { limit: named, .. }) if named == limit
    ));
}

#[test]
fn a_waiting_block_gas_cap_out_of_range_at_promotion_is_dropped() {
    // GAS-5: range-checked when proposed, at execution, and again at
    // promotion: a release that tightened the bound after the vote finds the
    // waiting value out of range and never applies it.
    let fixture = fixture();
    let key = ParameterKey::VmMaxBlockGas;
    let default = fixture.parameter(key);
    let over = key.bounds().max.saturating_to_u64() + 1;
    let root_before = fixture.db.state_root().expect("root");
    let stale = PendingParameter {
        activation: 7,
        value: maya_dex::Amount::from_u64(over),
    };
    fixture
        .db
        .raw_put_for_test(&pending_parameter_key(key.tag()), &stale.encode())
        .expect("stage");
    fixture
        .apply(vec![], 6)
        .expect("a stale value is dropped, not a block error");
    assert_eq!(fixture.parameter(key), default);
    assert_eq!(
        fixture.db.state_root().expect("root"),
        root_before,
        "the waiting record is deleted and no table is written"
    );
}

#[test]
fn a_replacement_executed_the_block_before_activation_keeps_the_old_value_out() {
    // The settle pass runs before the promotion pass in the same block, so a
    // replacement executing at activation - 1 overwrites the change due at
    // activation before it is promoted: the first value never binds, and the
    // second waits its own full lead.
    let fixture = fixture();
    let unlock = 4 * MIN_UPGRADE_LEAD_BLOCKS;
    fixture.lock(0, 4_000_000, unlock, 1);
    fixture.lock(1, 4_000_000, unlock, 2);
    let key = ParameterKey::DexMaxOrdersPerBook;
    let default = fixture.parameter(key);

    let (first, first_at) = fixture.propose(key, 512, 3);
    fixture.vote(0, first, Choice::For, 10).expect("vote");
    fixture.vote(1, first, Choice::For, 11).expect("vote");
    fixture.apply(vec![], first_at).expect("execute first");
    let activation = first_at + MIN_UPGRADE_LEAD_BLOCKS;

    // Submitted so that it becomes executable exactly at activation - 1.
    let submit = activation - 1 - (first_at - 3);
    let (second, second_at) = fixture.propose(key, 256, submit);
    assert_eq!(second_at, activation - 1);
    fixture
        .vote(0, second, Choice::For, submit + 1)
        .expect("vote");
    fixture
        .vote(1, second, Choice::For, submit + 2)
        .expect("vote");
    fixture
        .apply(vec![], second_at)
        .expect("execute the replacement at activation - 1");
    assert_eq!(fixture.state_of(&second), ProposalState::Executed);
    assert_eq!(
        fixture.parameter(key),
        default,
        "the replaced value never binds"
    );

    fixture
        .apply(vec![], activation)
        .expect("the old activation block");
    assert_eq!(fixture.parameter(key), default);
    fixture
        .apply(vec![], second_at + MIN_UPGRADE_LEAD_BLOCKS - 1)
        .expect("the replacement's promoting block");
    assert_eq!(fixture.parameter(key), 256);
}

#[test]
fn a_mixed_proposal_applies_its_price_at_once_and_waits_for_its_ceiling() {
    let fixture = fixture();
    fixture.lock(0, 4_000_000, 200_000, 1);
    fixture.lock(1, 4_000_000, 200_000, 2);
    let price = ParameterKey::DexProtocolFeeBps;
    let ceiling = ParameterKey::DexMaxOrdersPerBook;
    let default = fixture.parameter(ceiling);

    let (id, executable) = fixture.propose_changes(&[(price, 25), (ceiling, 512)], 3);
    fixture.vote(0, id, Choice::For, 10).expect("vote");
    fixture.vote(1, id, Choice::For, 11).expect("vote");
    fixture.apply(vec![], executable).expect("execute");
    assert_eq!(
        fixture.parameter(price),
        25,
        "a price is in force from E + 1"
    );
    assert_eq!(fixture.parameter(ceiling), default);

    fixture
        .apply(vec![], executable + MIN_UPGRADE_LEAD_BLOCKS - 2)
        .expect("two blocks before");
    assert_eq!(fixture.parameter(ceiling), default);
    fixture
        .apply(vec![], executable + MIN_UPGRADE_LEAD_BLOCKS - 1)
        .expect("promote");
    assert_eq!(fixture.parameter(ceiling), 512);
    assert_eq!(fixture.parameter(price), 25);
}

#[test]
fn a_waiting_change_is_under_the_state_root_and_one_out_of_range_is_dropped() {
    let fixture = fixture();
    let key = ParameterKey::DexMaxOrdersPerBook;
    let default = fixture.parameter(key);
    let root_before = fixture.db.state_root().expect("root");

    // Above the key's hard maximum: what a release that tightened the bound
    // after the vote would find waiting.
    let stale = PendingParameter {
        activation: 7,
        value: maya_dex::Amount::from_u64(u64::MAX),
    };
    fixture
        .db
        .raw_put_for_test(&pending_parameter_key(key.tag()), &stale.encode())
        .expect("stage");
    let root_waiting = fixture.db.state_root().expect("root");
    assert_ne!(
        root_waiting, root_before,
        "a waiting change moves the state root"
    );
    assert_eq!(
        fixture.db.uncovered_keys().expect("scan"),
        Vec::<Vec<u8>>::new(),
        "the waiting record must be under the state root"
    );

    fixture.apply(vec![], 5).expect("not yet due");
    assert_eq!(fixture.db.state_root().expect("root"), root_waiting);

    fixture
        .apply(vec![], 6)
        .expect("a stale value is dropped, not a block error");
    assert_eq!(fixture.parameter(key), default);
    assert_eq!(
        fixture.db.state_root().expect("root"),
        root_before,
        "the record is deleted and no table is written"
    );
}

#[test]
fn a_proposal_of_only_validity_rules_leaves_the_table_unwritten_until_promotion() {
    // Execution writes `g:params` only when a key that applies at once moved,
    // the rule the promotion pass follows: a table the vote did not change is
    // not materialised in state.
    let fixture = fixture();
    fixture.lock(0, 4_000_000, 200_000, 1);
    fixture.lock(1, 4_000_000, 200_000, 2);
    let (id, executable) = fixture.propose(ParameterKey::DexMaxOrdersPerBook, 512, 3);
    fixture.vote(0, id, Choice::For, 10).expect("vote");
    fixture.vote(1, id, Choice::For, 11).expect("vote");
    fixture.apply(vec![], executable).expect("execute");
    assert_eq!(fixture.state_of(&id), ProposalState::Executed);

    // Writing the default table moves the root only if none was stored.
    let root = fixture.db.state_root().expect("root");
    let defaults = fixture.db.parameters().expect("parameters").encode();
    fixture
        .db
        .raw_put_for_test(b"g:params", &defaults)
        .expect("stage");
    assert_ne!(
        fixture.db.state_root().expect("root"),
        root,
        "execution must not have written an unchanged table"
    );
}

#[test]
fn a_passed_change_out_of_range_at_execution_expires_instead_of_halting() {
    // A release can tighten a bound between the vote and execution. The block
    // must still apply, or the chain stops over a vote that passed.
    let fixture = fixture();
    fixture.lock(0, 4_000_000, 200_000, 1);
    fixture.lock(1, 4_000_000, 200_000, 2);
    let key = ParameterKey::DexProtocolFeeBps;
    let (id, executable) = fixture.propose(key, 25, 3);
    fixture.vote(0, id, Choice::For, 10).expect("vote");
    fixture.vote(1, id, Choice::For, 11).expect("vote");

    let mut record = fixture.db.proposal(&id).expect("read").expect("proposal");
    record.changes[0].1 = maya_dex::Amount::from_u64(u64::MAX);
    fixture
        .db
        .raw_put_for_test(&proposal_key(&id), &record.encode())
        .expect("stage");

    fixture
        .apply(vec![], executable)
        .expect("the block applies");
    assert_eq!(fixture.state_of(&id), ProposalState::Expired);
    assert_eq!(fixture.parameter(key), 0);
}

// ---------------------------------------------------------------------------
// reorgs and the state root
// ---------------------------------------------------------------------------

#[test]
fn reverting_a_block_restores_the_rules_it_changed() {
    // A parameter left at the abandoned chain's value is a rule nobody voted
    // for on the chain that survived.
    let fixture = fixture();
    fixture.lock(0, 4_000_000, 200_000, 1);
    fixture.lock(1, 4_000_000, 200_000, 2);

    let (id, executable) = fixture.propose(ParameterKey::DexProtocolFeeBps, 25, 3);
    fixture.vote(0, id, Choice::For, 10).expect("vote");
    fixture.vote(1, id, Choice::For, 11).expect("vote");

    let root_before = fixture.db.state_root().expect("root");
    let block_id = [77u8; 32];
    let context = BlockContext::at_height(executable);
    let mut block = block_of(vec![]);
    block.header.state_root = fixture.db.preview_root(&block, context).expect("preview");
    fixture
        .db
        .apply_block_journaled(&block, &block_id, context)
        .expect("execute");
    assert_eq!(
        fixture.db.uncovered_keys().expect("scan"),
        Vec::<Vec<u8>>::new(),
        "every stored key must be under the state root or declared local-only"
    );

    assert_eq!(fixture.parameter(ParameterKey::DexProtocolFeeBps), 25);

    fixture.db.revert_block(&block_id).expect("revert");

    assert_eq!(fixture.parameter(ParameterKey::DexProtocolFeeBps), 0);
    assert_eq!(fixture.state_of(&id), ProposalState::Voting);
    assert_eq!(fixture.db.state_root().expect("root"), root_before);
}

#[test]
fn a_chain_that_has_never_governed_has_the_state_root_it_always_had() {
    // The subsystem folds into the root only when there is something in it, so
    // adding governance does not change a chain that has not used it.
    let dir = TempDir::new().expect("temp dir");
    let db = StateDB::open(dir.path()).expect("open");
    common::bind(&db);
    let key = generate_signing_key().expect("key");
    let account = Account {
        balance: U256::from(1_000),
        nonce: 0,
    };
    db.put_account(&key.address(), &account).expect("fund");

    let expected = custom_l1_node::state::merkle_root(&[custom_l1_node::state::account_leaf(
        &key.address(),
        &account,
    )]);
    assert_eq!(db.state_root().expect("root"), expected);

    // And a block still applies: with no proposals, the end-of-block pass
    // writes nothing at all.
    db.apply_block(&block_of(vec![]), BlockContext::at_height(1))
        .expect("apply");
    assert_eq!(db.state_root().expect("root"), expected);
}

#[test]
fn every_parameter_reads_as_its_compiled_default_before_any_vote() {
    let fixture = fixture();
    let table = fixture.db.parameters().expect("parameters");
    for (key, value) in table.entries() {
        assert_eq!(value, key.bounds().default, "{}", key.label());
    }
}

// ---------------------------------------------------------------------------
// pauses (F-4, ADR-190 amendment 2026-12-15)
// ---------------------------------------------------------------------------

/// Plants a pause of `module` over `[from, until)`, as a council pause writes it.
fn pause(db: &StateDB, module: Module, from: u64, until: u64) {
    let record = BreakerRecord {
        module,
        invariant: Invariant::CouncilPause,
        tripped_at: from,
        until,
        paused_before: 0,
    };
    db.raw_put_for_test(&guard_key(module), &record.encode())
        .expect("plant pause");
}

#[test]
fn a_governance_pause_extends_the_vote_the_timelock_and_the_grace_by_its_length() {
    const PAUSED: u64 = 10;
    let fixture = fixture();
    fixture.lock(0, 4_000_000, 200_000, 1);
    fixture.lock(1, 4_000_000, 200_000, 2);
    let (id, old_executable) = fixture.propose(ParameterKey::DexProtocolFeeBps, 25, 3);
    let schedule = |f: &Fixture| f.db.proposal(&id).unwrap().unwrap().proposal.schedule;
    let before = schedule(&fixture);
    fixture.vote(0, id, Choice::For, 10).expect("vote");

    pause(&fixture.db, Module::Governance, 100, 100 + PAUSED);
    for height in 100..=100 + PAUSED {
        fixture.apply(vec![], height).expect("block");
    }
    let after = schedule(&fixture);
    assert_eq!(after.created, before.created);
    assert_eq!(after.voting_closes, before.voting_closes + PAUSED);
    assert_eq!(after.executable_from, before.executable_from + PAUSED);
    assert_eq!(after.expires_after, before.expires_after + PAUSED);

    // The pause refused ten blocks of voting and gave them back.
    fixture
        .vote(1, id, Choice::For, after.voting_closes)
        .expect("a vote inside the extended window");
    fixture
        .apply(vec![], after.voting_closes + 1)
        .expect("close");
    assert_eq!(fixture.state_of(&id), ProposalState::Queued);

    // The timelock did not run down during the pause.
    fixture
        .apply(vec![], old_executable)
        .expect("old timelock end");
    assert_eq!(fixture.parameter(ParameterKey::DexProtocolFeeBps), 0);
    fixture
        .apply(vec![], after.executable_from)
        .expect("execute");
    assert_eq!(fixture.state_of(&id), ProposalState::Executed);
    assert_eq!(fixture.parameter(ParameterKey::DexProtocolFeeBps), 25);
}

#[test]
fn a_governance_pause_halts_neither_mining_nor_stake_locks() {
    use custom_l1_node::core::mining_payload::MiningShare;
    let fixture = fixture();
    pause(&fixture.db, Module::Governance, 1, 1_000);

    // Refused at launch for its own reason, never by the breaker.
    let claim = fixture.act(
        0,
        TxKind::ClaimWork(WorkClaim {
            beneficiary: fixture.address(1),
        }),
        5,
    );
    assert!(
        matches!(claim, Err(NodeError::WorkClaimInactive { .. })),
        "{claim:?}"
    );
    let share = fixture.act(
        0,
        TxKind::MiningShare(MiningShare { epoch: 0, nonce: 0 }),
        6,
    );
    assert!(
        !matches!(share, Err(NodeError::ModuleHalted { .. })),
        "{share:?}"
    );
    fixture.lock(0, 1_000, 1_000_000, 7);

    let vote = fixture.act(
        0,
        TxKind::CastVote(Ballot {
            proposal: [0; 32],
            choice: Choice::For.tag(),
        }),
        8,
    );
    assert!(
        matches!(vote, Err(NodeError::ModuleHalted { .. })),
        "{vote:?}"
    );
}
