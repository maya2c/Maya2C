//! The settlement index's per-height cap, through real transactions.
//!
//! The end-of-block pass settles only proposals due at its height (ADR-082
//! amendment 2026-11-13). The cap is what keeps "due at one height" small:
//! without it, 32 proposals a block for 17 days could all come due together.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use custom_l1_node::core::governance_payload::ProposalSubmission;
use custom_l1_node::core::{Block, BlockHeader, Transaction, TxKind};
use custom_l1_node::crypto::hybrid::{HybridSigningKey, generate_signing_key};
use custom_l1_node::crypto::pow::target_from_leading_zero_bits;
use custom_l1_node::error::NodeError;
use custom_l1_node::governance::derive_proposal_id;
use custom_l1_node::state::governance_exec::{
    MAX_GOVERNANCE_TX_PER_BLOCK, MAX_PROPOSALS_DUE_PER_HEIGHT,
};
use custom_l1_node::state::{Account, BlockContext, StateDB};
use maya_governance::limits::{MIN_TIMELOCK_BLOCKS, MIN_VOTING_BLOCKS};
use primitive_types::U256;
use tempfile::TempDir;

/// Long enough that every proposal below closes at one height from a
/// different opening height.
const VOTING: u64 = MIN_VOTING_BLOCKS + 10;

/// A block whose certified time is fixed. The cap tests below never let a
/// window run, so only the height index is exercised (decision 15's time
/// index has its own tests in `governance_time_tests`).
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

fn open() -> (StateDB, HybridSigningKey, TempDir) {
    let dir = TempDir::new().expect("temp dir");
    let db = StateDB::open(dir.path()).expect("open");
    common::bind(&db);
    let key = generate_signing_key().expect("key");
    // 10,000 coins at 24 decimals: every deposit below, with room to spare.
    db.put_account(
        &key.address(),
        &Account {
            balance: U256::exp10(28),
            nonce: 0,
        },
    )
    .expect("fund");
    (db, key, dir)
}

/// A proposal that changes nothing, opened at `height` so that its vote
/// closes at `VOTING + 1` whatever the height.
fn proposal(nonce: u64, height: u64, key: &HybridSigningKey) -> Transaction {
    scheduled(nonce, height, VOTING + 1, MIN_TIMELOCK_BLOCKS, key)
}

/// A proposal that changes nothing, opened at `height`, whose vote closes at
/// `closes` and whose timelock is `timelock` blocks.
fn scheduled(
    nonce: u64,
    height: u64,
    closes: u64,
    timelock: u64,
    key: &HybridSigningKey,
) -> Transaction {
    let mut tx = Transaction::with_kind(
        TxKind::Propose(Box::new(ProposalSubmission {
            voting_blocks: closes - height,
            timelock_blocks: timelock,
            upgrade: None,
            changes: Vec::new(),
        })),
        nonce,
    );
    tx.sign(key, &common::test_chain()).expect("sign");
    tx
}

fn signed(kind: TxKind, nonce: u64, key: &HybridSigningKey) -> Transaction {
    let mut tx = Transaction::with_kind(kind, nonce);
    tx.sign(key, &common::test_chain()).expect("sign");
    tx
}

/// Opens `count` copies of `proposal` (by nonce) over successive blocks from
/// `height`, at most a block's governance allowance per block. Returns the
/// next free nonce and height.
fn fill(
    db: &StateDB,
    count: u64,
    mut height: u64,
    proposal: impl Fn(u64, u64) -> Transaction,
) -> (u64, u64) {
    let per_block = MAX_GOVERNANCE_TX_PER_BLOCK as u64;
    let mut nonce = 0;
    while nonce < count {
        let take = per_block.min(count - nonce);
        let txs = (nonce..nonce + take).map(|n| proposal(n, height)).collect();
        db.apply_block(&block_of(txs), BlockContext::at_height(height))
            .unwrap_or_else(|e| panic!("proposal {nonce} at {height}: {e:?}"));
        nonce += take;
        height += 1;
    }
    (nonce, height)
}

fn refused_for_due(result: &Result<[u8; 32], NodeError>) -> bool {
    matches!(result, Err(NodeError::Governance { reason }) if reason.contains("due"))
}

/// Fills one height's due slots from successive blocks, then shows the next
/// proposal for that height refused and one for the following height taken.
#[test]
fn a_height_takes_at_most_the_capped_number_of_due_proposals() {
    let (db, key, _dir) = open();
    let per_block = MAX_GOVERNANCE_TX_PER_BLOCK as u64;
    let mut nonce = 0;
    let mut height = 1;
    while nonce < MAX_PROPOSALS_DUE_PER_HEIGHT as u64 {
        let count = per_block.min(MAX_PROPOSALS_DUE_PER_HEIGHT as u64 - nonce);
        let txs = (nonce..nonce + count)
            .map(|n| proposal(n, height, &key))
            .collect();
        db.apply_block(&block_of(txs), BlockContext::at_height(height))
            .expect("a proposal while the height has room");
        nonce += count;
        height += 1;
    }

    let refused = db.apply_block(
        &block_of(vec![proposal(nonce, height, &key)]),
        BlockContext::at_height(height),
    );
    assert!(
        matches!(&refused, Err(NodeError::Governance { reason }) if reason.contains("due")),
        "the cap must refuse the next proposal for a full height, got {refused:?}"
    );
    assert!(
        db.proposal(&derive_proposal_id(&key.address(), nonce))
            .expect("read")
            .is_none()
    );

    // One block later closes one height later: a free slot.
    db.apply_block(
        &block_of(vec![proposal(nonce, height - 1, &key)]),
        BlockContext::at_height(height),
    )
    .expect("the next height has room");
}

/// The cap counts the proposals the same block has already staged, not only
/// the committed ones: 63 committed and two more in one block is 65.
#[test]
fn the_cap_counts_proposals_staged_in_the_same_block() {
    let (db, key, _dir) = open();
    let cap = MAX_PROPOSALS_DUE_PER_HEIGHT as u64;
    let (nonce, height) = fill(&db, cap - 1, 1, |n, h| proposal(n, h, &key));

    let refused = db.apply_block(
        &block_of(vec![
            proposal(nonce, height, &key),
            proposal(nonce + 1, height, &key),
        ]),
        BlockContext::at_height(height),
    );
    assert!(
        refused_for_due(&refused),
        "a block taking the last slot twice must be refused, got {refused:?}"
    );

    db.apply_block(
        &block_of(vec![proposal(nonce, height, &key)]),
        BlockContext::at_height(height),
    )
    .expect("the last slot alone is free");
}

/// Proposals whose votes close at different heights but which all become
/// executable at one height fill that height: the cap holds for the
/// `executable_from` key on its own, not only when both keys coincide.
#[test]
fn the_cap_holds_for_the_execution_height_alone() {
    let (db, key, _dir) = open();
    let cap = MAX_PROPOSALS_DUE_PER_HEIGHT as u64;
    // Every vote closes at its own height; every timelock ends at `executable`.
    let executable = VOTING + 1 + cap + 1 + MIN_TIMELOCK_BLOCKS;
    let at = |n: u64, h: u64| {
        let closes = VOTING + 1 + n;
        scheduled(n, h, closes, executable - closes, &key)
    };
    let (nonce, height) = fill(&db, cap, 1, at);

    let refused = db.apply_block(
        &block_of(vec![at(nonce, height)]),
        BlockContext::at_height(height),
    );
    assert!(
        refused_for_due(&refused),
        "a full execution height must refuse the next proposal, got {refused:?}"
    );

    // The same vote close with a timelock one block longer is free.
    let closes = VOTING + 1 + nonce;
    db.apply_block(
        &block_of(vec![scheduled(
            nonce,
            height,
            closes,
            executable - closes + 1,
            &key,
        )]),
        BlockContext::at_height(height),
    )
    .expect("the next execution height has room");
}

/// Cancelling returns the deposit at once, so it must also give back the
/// slots: otherwise a full height can be held for fees alone.
#[test]
fn a_cancelled_proposal_frees_its_slots() {
    let (db, key, _dir) = open();
    let cap = MAX_PROPOSALS_DUE_PER_HEIGHT as u64;
    let (nonce, height) = fill(&db, cap, 1, |n, h| proposal(n, h, &key));
    let full = db.apply_block(
        &block_of(vec![proposal(nonce, height, &key)]),
        BlockContext::at_height(height),
    );
    assert!(refused_for_due(&full), "the height is full, got {full:?}");

    let cancel = TxKind::CancelProposal(derive_proposal_id(&key.address(), 0));
    db.apply_block(
        &block_of(vec![signed(cancel, nonce, &key)]),
        BlockContext::at_height(height),
    )
    .expect("the proposer cancels");

    db.apply_block(
        &block_of(vec![proposal(nonce + 1, height + 1, &key)]),
        BlockContext::at_height(height + 1),
    )
    .expect("the cancelled proposal's slot is free again");
}

/// Prints the wire size of a proposal and a cancellation, which is what the
/// fee is charged on. Run with `--ignored --nocapture`.
#[test]
#[ignore = "measurement: prints sizes"]
fn measure_governance_transaction_sizes() {
    let (_db, key, _dir) = open();
    let propose = proposal(0, 1, &key);
    let mut cancel = Transaction::with_kind(
        TxKind::CancelProposal(derive_proposal_id(&key.address(), 0)),
        1,
    );
    cancel.sign(&key, &common::test_chain()).expect("sign");
    println!(
        "governance tx bytes: propose={} cancel={}",
        propose.to_bytes().len(),
        cancel.to_bytes().len()
    );
}
