//! Governance windows counted in certified time as well as in blocks, and the
//! proposal storage fee (owner decisions 2026-11-30 #15 and #17, ADR-158).
//!
//! Every test here drives real blocks whose header timestamp is the certified
//! time, at a block rate other than the nominal one a second:
//!
//! - **Twice as fast.** Each window's height arrives at half its certified
//!   time. Counted in blocks alone, a two-hour vote closed after one hour; the
//!   time bound must hold it open, and the vote-then-sell guard must hold the
//!   voter's stake until the execution's certified time too.
//! - **Half as fast.** The certified time arrives first. The height bound must
//!   still hold the window open, so a slow or restarted chain never finds a
//!   window already over.
//!
//! The storage fee is the part of proposing that never returns: the deposit
//! comes back, the fee goes to the fee sink.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use custom_l1_node::core::governance_payload::{
    Ballot, ProposalSubmission, StakeLock, StakeUnlock,
};
use custom_l1_node::core::{Block, BlockHeader, Transaction, TxKind};
use custom_l1_node::crypto::hybrid::{HybridSigningKey, generate_signing_key};
use custom_l1_node::crypto::pow::target_from_leading_zero_bits;
use custom_l1_node::error::NodeError;
use custom_l1_node::governance::derive_proposal_id;
use custom_l1_node::state::shielded::FEE_SINK;
use custom_l1_node::state::{Account, Address, BlockContext, StateDB};
use maya_governance::limits::{MIN_TIMELOCK_BLOCKS, MIN_VOTING_BLOCKS};
use maya_governance::proposal::ProposalState;
use maya_governance::tally::Choice;
use primitive_types::U256;
use tempfile::TempDir;

mod common;

const HOLDERS: usize = 2;
const BALANCE: u64 = 10_000_000;
/// Certified time of height 0, in seconds.
const ORIGIN: u64 = 1_756_252_800;
/// Height every proposal here is opened at.
const OPENED: u64 = 4;
/// Height its vote closes at, inclusive.
const CLOSES: u64 = OPENED + MIN_VOTING_BLOCKS;
/// First height it may execute at.
const EXECUTABLE: u64 = CLOSES + MIN_TIMELOCK_BLOCKS;
/// Stake locked well past any window here.
const LONG_LOCK: u64 = 100 * EXECUTABLE;

/// Certified time at `height` when blocks come twice a second.
const fn fast(height: u64) -> u64 {
    ORIGIN + height / 2
}

/// Certified time at `height` when a block comes every two seconds.
const fn slow(height: u64) -> u64 {
    ORIGIN + height * 2
}

struct Fixture {
    db: StateDB,
    holders: Vec<HybridSigningKey>,
    clock: fn(u64) -> u64,
    _dir: TempDir,
}

fn signed(kind: TxKind, nonce: u64, key: &HybridSigningKey) -> Transaction {
    let mut tx = Transaction::with_kind(kind, nonce);
    tx.sign(key, &common::test_chain()).expect("sign");
    tx
}

fn fixture(clock: fn(u64) -> u64) -> Fixture {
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
                // Plus 1,000 coins at 24 decimals for the deposit and the fee.
                balance: U256::from(BALANCE) + U256::exp10(27),
                nonce: 0,
            },
        )
        .expect("fund");
    }
    Fixture {
        db,
        holders,
        clock,
        _dir: dir,
    }
}

impl Fixture {
    fn address(&self, index: usize) -> Address {
        self.holders[index].address()
    }

    fn balance(&self, address: &Address) -> U256 {
        self.db.get_account(address).expect("account").balance
    }

    /// Applies a block at `height`, stamped with the fixture's certified time.
    fn apply(&self, transactions: Vec<Transaction>, height: u64) -> Result<[u8; 32], NodeError> {
        let block = Block::new(
            BlockHeader {
                version: 0,
                prev_hash: [0u8; 32],
                state_root: [0u8; 32],
                timestamp: (self.clock)(height),
                nonce: 0,
                difficulty_target: target_from_leading_zero_bits(4),
                tx_root: [0; 32],
            },
            transactions,
        );
        self.db.apply_block(&block, BlockContext::at_height(height))
    }

    fn act(&self, index: usize, kind: TxKind, height: u64) -> Result<[u8; 32], NodeError> {
        let nonce = self
            .db
            .get_account(&self.address(index))
            .expect("account")
            .nonce;
        self.apply(vec![signed(kind, nonce, &self.holders[index])], height)
    }

    fn lock(&self, index: usize, unlock_height: u64, height: u64) {
        self.act(
            index,
            TxKind::LockStake(StakeLock {
                amount: U256::from(4_000_000),
                unlock_height,
            }),
            height,
        )
        .expect("lock");
    }

    fn propose(&self) -> [u8; 32] {
        let nonce = self.db.get_account(&self.address(0)).expect("a").nonce;
        self.act(
            0,
            TxKind::Propose(Box::new(ProposalSubmission {
                voting_blocks: MIN_VOTING_BLOCKS,
                timelock_blocks: MIN_TIMELOCK_BLOCKS,
                upgrade: None,
                changes: Vec::new(),
            })),
            OPENED,
        )
        .expect("propose");
        derive_proposal_id(&self.address(0), nonce)
    }

    fn vote(&self, index: usize, id: [u8; 32], height: u64) -> Result<[u8; 32], NodeError> {
        self.act(
            index,
            TxKind::CastVote(Ballot {
                proposal: id,
                choice: Choice::For.tag(),
            }),
            height,
        )
    }

    fn state_of(&self, id: &[u8; 32]) -> ProposalState {
        self.db
            .proposal(id)
            .expect("read")
            .expect("proposal")
            .proposal
            .state
    }
}

/// The first height whose certified time is past `seconds` after the opening
/// block's, on the fast clock.
fn fast_height_past(seconds: u64) -> u64 {
    let mut height = OPENED;
    while fast(height) <= fast(OPENED) + seconds {
        height += 1;
    }
    height
}

#[test]
fn a_vote_stays_open_for_its_certified_time_when_blocks_come_twice_as_fast() {
    let f = fixture(fast);
    f.lock(0, LONG_LOCK, 1);
    f.lock(1, LONG_LOCK, 2);
    let id = f.propose();

    // Past the vote's last height, at about half its certified length: under
    // a window counted in blocks alone this vote was already over.
    let late_by_height = CLOSES + 1;
    assert!(fast(late_by_height) - fast(OPENED) < MIN_VOTING_BLOCKS);
    f.vote(0, id, late_by_height)
        .expect("a vote inside the certified window is accepted past the last height");
    f.apply(Vec::new(), late_by_height + 1).expect("block");
    assert_eq!(
        f.state_of(&id),
        ProposalState::Voting,
        "the vote has not closed"
    );

    // The last block inside the certified window still takes a vote.
    let closes_by_time = fast_height_past(MIN_VOTING_BLOCKS);
    f.vote(1, id, closes_by_time - 1)
        .expect("a vote at the last certified second is accepted");
    assert_eq!(f.state_of(&id), ProposalState::Voting);

    // The first block past it closes the vote: two hours of certified time,
    // about 2 x MIN_VOTING_BLOCKS blocks at this rate.
    f.apply(Vec::new(), closes_by_time).expect("block");
    assert_eq!(f.state_of(&id), ProposalState::Queued);
    assert!(fast(closes_by_time) - fast(OPENED) > MIN_VOTING_BLOCKS);
}

#[test]
fn a_vote_still_runs_to_its_last_height_when_blocks_come_half_as_fast() {
    let f = fixture(slow);
    f.lock(0, LONG_LOCK, 1);
    f.lock(1, LONG_LOCK, 2);
    let id = f.propose();

    // Its certified time ran out long ago; its height has not.
    assert!(slow(CLOSES) - slow(OPENED) > MIN_VOTING_BLOCKS);
    f.vote(0, id, CLOSES)
        .expect("a vote at the last height is accepted");
    let refused = f.vote(1, id, CLOSES + 1);
    assert!(
        matches!(&refused, Err(NodeError::Governance { reason }) if reason.contains("voting closed")),
        "past both bounds the vote is over, got {refused:?}"
    );
    // The refused block applied nothing; an empty one at that height closes it.
    f.apply(Vec::new(), CLOSES + 1).expect("block");
    assert_eq!(f.state_of(&id), ProposalState::Queued);
}

#[test]
fn a_vote_holds_the_stake_until_the_execution_time_when_blocks_come_twice_as_fast() {
    let f = fixture(fast);
    // Locked exactly to the execution height, the least a vote accepts.
    f.lock(0, EXECUTABLE, 1);
    let id = f.propose();
    f.vote(0, id, OPENED + 1).expect("vote");

    let unlock = || {
        TxKind::UnlockStake(StakeUnlock {
            amount: U256::from(4_000_000),
        })
    };
    // At the execution height the certified time is still about half the
    // window short: withdrawing now would sell the vote before it binds.
    assert!(fast(EXECUTABLE) - fast(OPENED) < MIN_VOTING_BLOCKS + MIN_TIMELOCK_BLOCKS);
    let refused = f.act(0, unlock(), EXECUTABLE);
    assert!(
        refused.is_err(),
        "the stake is held until the execution's certified time, got {refused:?}"
    );

    let released = fast_height_past(MIN_VOTING_BLOCKS + MIN_TIMELOCK_BLOCKS);
    f.act(0, unlock(), released)
        .expect("released once the execution's certified time has come");
}

#[test]
fn the_storage_fee_is_not_refunded_when_the_proposal_is_cancelled() {
    let f = fixture(fast);
    let proposer = f.address(0);
    let before = f.balance(&proposer);
    let sink_before = f.balance(&FEE_SINK);

    let id = f.propose();
    f.act(0, TxKind::CancelProposal(id), OPENED + 1)
        .expect("cancel while open");
    assert_eq!(f.state_of(&id), ProposalState::Cancelled);

    // One coin at 24 decimals: `maya_governance::limits::PROPOSAL_STORAGE_FEE`.
    let fee = U256::exp10(24);
    assert_eq!(
        f.balance(&proposer),
        before - fee,
        "the deposit came back and the storage fee did not"
    );
    assert_eq!(
        f.balance(&FEE_SINK),
        sink_before + fee,
        "the fee is burned to the sink: supply is unchanged"
    );
}
