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
    Ballot, ProposalSubmission, ScheduleUpgrade, StakeLock, StakeUnlock,
};
use custom_l1_node::core::{Block, BlockHeader, Transaction, TxKind};
use custom_l1_node::crypto::hybrid::{HybridSigningKey, generate_signing_key};
use custom_l1_node::crypto::pow::target_from_leading_zero_bits;
use custom_l1_node::error::NodeError;
use custom_l1_node::governance::derive_proposal_id;
use custom_l1_node::state::shielded::FEE_SINK;
use custom_l1_node::state::{Account, Address, BlockContext, StateDB};
use custom_l1_node::upgrade::{FeatureSet, SUPPORTED_PROTOCOL_VERSION};
use maya_governance::limits::{
    MAX_VOTING_BLOCKS, MIN_TIMELOCK_BLOCKS, MIN_UPGRADE_LEAD_BLOCKS, MIN_VOTING_BLOCKS,
};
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

/// Certified time at `height` when blocks come three times a second.
const fn triple(height: u64) -> u64 {
    ORIGIN + height / 3
}

/// The first height whose certified time on the triple clock reaches `time`.
const fn triple_height_reaching(time: u64) -> u64 {
    (time - ORIGIN) * 3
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

    /// Opens a proposal from holder 0 at `OPENED` with the longest vote and the
    /// shortest timelock, scheduling `upgrade`.
    fn propose_long_upgrade(&self, upgrade: ScheduleUpgrade) -> Result<[u8; 32], NodeError> {
        let nonce = self.db.get_account(&self.address(0)).expect("a").nonce;
        self.act(
            0,
            TxKind::Propose(Box::new(ProposalSubmission {
                voting_blocks: MAX_VOTING_BLOCKS,
                timelock_blocks: MIN_TIMELOCK_BLOCKS,
                upgrade: Some(upgrade),
                changes: Vec::new(),
            })),
            OPENED,
        )?;
        Ok(derive_proposal_id(&self.address(0), nonce))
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
        matches!(&refused, Err(NodeError::Governance { reason })
            if reason.contains("held by a vote until certified time")),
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

/// Invariant 34 under a fast clock. With the longest vote and blocks three
/// times a second, the time bound holds the vote open to about 3 x
/// `MAX_VOTING_BLOCKS`, past `executable_from` (`OPENED + V + T`). A lead counted
/// from `executable_from` alone would admit an activation one block after the
/// predicted execution height, about 3 x `MIN_TIMELOCK_BLOCKS` blocks (four
/// hours) after the pass became public. The block that closes the vote counts
/// the lead from its own height. `activation` maps the predicted close and
/// execution heights to the activation proposed; this returns the proposal's
/// final state and the number of schedule entries written.
fn run_late_closing_upgrade(activation: impl Fn(u64, u64) -> u64) -> (ProposalState, usize) {
    let f = fixture(triple);
    let executable_from = OPENED + MAX_VOTING_BLOCKS + MIN_TIMELOCK_BLOCKS;
    f.lock(0, 4 * executable_from, 1);
    f.lock(1, 4 * executable_from, 2);

    // The opening block's time plus each window, one second a block.
    let voting_closes_at = triple(OPENED) + MAX_VOTING_BLOCKS;
    let executable_at = voting_closes_at + MIN_TIMELOCK_BLOCKS;
    let closes = triple_height_reaching(voting_closes_at + 1);
    let executes = triple_height_reaching(executable_at);
    assert!(
        closes > executable_from,
        "the time bound holds the close past executable_from"
    );

    let id = f
        .propose_long_upgrade(ScheduleUpgrade {
            version: SUPPORTED_PROTOCOL_VERSION,
            activation_height: activation(closes, executes),
            features: FeatureSet(FeatureSet::DVP),
            sunsets: Vec::new(),
        })
        .expect("admitted at proposal: the lead from executable_from holds");
    f.vote(0, id, OPENED + 1).expect("vote");
    f.vote(1, id, OPENED + 1).expect("vote");

    // The height bound has passed; the certified close has not.
    f.apply(Vec::new(), closes - 1).expect("block");
    assert_eq!(f.state_of(&id), ProposalState::Voting);
    f.apply(Vec::new(), closes).expect("block");
    f.apply(Vec::new(), executes).expect("block");
    let entries =
        f.db.effective_schedule()
            .expect("schedule")
            .upgrades
            .entries()
            .len();
    (f.state_of(&id), entries)
}

#[test]
fn an_upgrade_whose_vote_closes_late_under_a_fast_clock_cannot_shrink_the_lead() {
    // The reviewer's case: activation one block after the predicted execution.
    let (state, entries) = run_late_closing_upgrade(|_, executes| executes + 1);
    assert_eq!(
        state,
        ProposalState::Expired,
        "a lead counted from executable_from alone would have executed this"
    );
    assert_eq!(entries, 0, "no schedule entry is written");
}

#[test]
fn the_lead_from_the_block_that_closes_the_vote_is_exact_to_the_block() {
    let (state, entries) =
        run_late_closing_upgrade(|closes, _| closes + MIN_UPGRADE_LEAD_BLOCKS - 1);
    assert_eq!(state, ProposalState::Expired, "one block short of the lead");
    assert_eq!(entries, 0);

    let (state, entries) = run_late_closing_upgrade(|closes, _| closes + MIN_UPGRADE_LEAD_BLOCKS);
    assert_eq!(
        state,
        ProposalState::Executed,
        "exactly the lead from the close"
    );
    assert_eq!(entries, 1);
}

#[test]
fn a_proposer_cannot_withdraw_a_vote_whose_window_is_over() {
    let f = fixture(fast);
    f.lock(0, LONG_LOCK, 1);
    f.lock(1, LONG_LOCK, 2);
    let id = f.propose();
    f.vote(1, id, OPENED + 1).expect("vote");

    // Past both bounds, in the block before the end-of-block pass closes it.
    let closes_by_time = fast_height_past(MIN_VOTING_BLOCKS);
    let refused = f.act(0, TxKind::CancelProposal(id), closes_by_time);
    assert!(
        matches!(&refused, Err(NodeError::Governance { reason })
            if reason.contains("cancel after voting closed")),
        "a decided vote is not withdrawn, got {refused:?}"
    );
}

/// A one-vertex sub-DAG at `round` carrying `txs`, proposed at `seconds`.
fn sub_dag_at(round: u64, seconds: u64, txs: &[Transaction]) -> maya_dag_bft::SubDag {
    use maya_dag_bft::{Certificate, Vertex};
    let anchor = Certificate {
        vertex: Vertex {
            epoch: 0,
            round,
            author: 0,
            timestamp_ms: seconds * 1_000,
            parents: Vec::new(),
            batch: txs.iter().map(Transaction::to_bytes).collect(),
        },
        votes: Vec::new(),
        signatures: Vec::new(),
    };
    maya_dag_bft::SubDag {
        anchor: anchor.clone(),
        certificates: vec![anchor],
    }
}

/// Selection and import agree on a time-dependent transaction (ADR-158 §1).
/// The BFT builder judges an unlock against the certified time the block will
/// carry, the median of its sub-DAG, and import judges it against the header:
/// one second short of the hold the builder drops it and the block imports
/// empty; at the hold it keeps it and the block imports with it. A builder that
/// selected at time zero would drop it at both.
#[test]
fn the_bft_builder_and_import_agree_on_an_unlock_either_side_of_its_hold() {
    use custom_l1_node::consensus::bft::build_block;
    use custom_l1_node::consensus::chain::ChainConfig;
    use custom_l1_node::governance::{LockRecord, lock_key};
    use std::sync::Arc;

    const GENESIS_TIME: u64 = 1_000_000;
    const HOLD: u64 = GENESIS_TIME + 100;
    const LOCKED: u64 = 4_000_000;
    let dir = TempDir::new().unwrap();
    let state = Arc::new(StateDB::open(dir.path()).unwrap());
    let genesis = Block::new(
        BlockHeader {
            version: 0,
            prev_hash: [0u8; 32],
            state_root: [0u8; 32],
            timestamp: GENESIS_TIME,
            nonce: 0,
            difficulty_target: target_from_leading_zero_bits(0),
            tx_root: [0; 32],
        },
        Vec::new(),
    );
    let mut chain = common::open_chain(state, genesis, ChainConfig::dag_bft()).unwrap();
    let key = generate_signing_key().unwrap();
    let address = key.address();
    chain
        .state()
        .put_account(
            &address,
            &Account {
                balance: U256::from(BALANCE) + U256::exp10(27),
                nonce: 0,
            },
        )
        .unwrap();

    let mut round = 1;
    let mut seal = |chain: &mut custom_l1_node::consensus::chain::Chain,
                    seconds: u64,
                    txs: &[Transaction]|
     -> Block {
        let block = build_block(chain, &sub_dag_at(round, seconds, txs), 1).unwrap();
        round += 1;
        chain
            .insert_block(block.clone())
            .expect("the built block imports");
        block
    };

    // Height 1: lock until height 3.
    let lock = signed(
        TxKind::LockStake(StakeLock {
            amount: U256::from(LOCKED),
            unlock_height: 3,
        }),
        0,
        &key,
    );
    assert_eq!(
        seal(&mut chain, GENESIS_TIME + 1, &[lock])
            .transactions
            .len(),
        1
    );
    // A vote's hold, as `cast_vote` raises it: the amount and height stay.
    chain
        .state()
        .raw_put_for_test(
            &lock_key(&address),
            &LockRecord {
                amount: U256::from(LOCKED),
                unlock_height: 3,
                hold_until: HOLD,
            }
            .encode(),
        )
        .unwrap();
    seal(&mut chain, GENESIS_TIME + 2, &[]);
    seal(&mut chain, GENESIS_TIME + 3, &[]);

    let unlock = signed(
        TxKind::UnlockStake(StakeUnlock {
            amount: U256::from(LOCKED),
        }),
        1,
        &key,
    );
    // Height 4, past `unlock_height`, one second short of the hold.
    let early = seal(&mut chain, HOLD - 1, std::slice::from_ref(&unlock));
    assert_eq!(early.header.timestamp, HOLD - 1);
    assert!(early.transactions.is_empty(), "dropped short of the hold");
    assert_eq!(
        chain.state().stake_lock(&address).unwrap().amount,
        U256::from(LOCKED)
    );

    // Height 5, at the hold.
    let on_time = seal(&mut chain, HOLD, std::slice::from_ref(&unlock));
    assert_eq!(on_time.header.timestamp, HOLD);
    assert_eq!(on_time.transactions, vec![unlock], "kept at the hold");
    assert!(chain.state().stake_lock(&address).unwrap().amount.is_zero());
}
