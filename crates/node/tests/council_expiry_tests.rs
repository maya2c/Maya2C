//! The security council's two clocks (owner decision 2026-11-30 #7, hook X16,
//! ADR-197): every action names the last height it may land at, and the
//! council itself acts only before its term ends, which only a governance vote
//! moves.
//!
//! The pause, resume and rotation rules themselves are in
//! `council_pause_tests.rs`; this file is about time.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use custom_l1_node::core::block::{Block, BlockHeader};
use custom_l1_node::core::council_payload::{CouncilAction, CouncilKind, council_digest};
use custom_l1_node::core::governance_payload::{Ballot, ProposalSubmission, StakeLock};
use custom_l1_node::core::payload::TxKind;
use custom_l1_node::core::transaction::Transaction;
use custom_l1_node::crypto::hybrid::{HybridSigningKey, signing_key_from_seed};
use custom_l1_node::crypto::keys::{self, SigningKey};
use custom_l1_node::crypto::pow::target_from_leading_zero_bits;
use custom_l1_node::genesis::{Allocation, CouncilGenesis, GenesisConfig};
use custom_l1_node::governance::derive_proposal_id;
use custom_l1_node::state::BlockContext;
use custom_l1_node::state::db::StateDB;
use custom_l1_node::state::invariant_guard::Module;
use maya_governance::limits::{
    MAX_COUNCIL_ACTION_TTL_BLOCKS, MAX_COUNCIL_TERM_BLOCKS, MIN_COUNCIL_TERM_BLOCKS,
    MIN_TIMELOCK_BLOCKS, MIN_UPGRADE_LEAD_BLOCKS, MIN_VOTING_BLOCKS,
};
use maya_governance::proposal::ProposalState;
use maya_governance::tally::Choice;
use primitive_types::U256;
use tempfile::TempDir;

mod common;

/// The genesis term these tests use unless they say otherwise: the floor.
const TERM: u64 = MIN_COUNCIL_TERM_BLOCKS;

fn user() -> HybridSigningKey {
    signing_key_from_seed(&[0x61; 32]).unwrap()
}

fn member(i: u8) -> SigningKey {
    keys::signing_key_from_seed(&[0x70 + i; 32]).unwrap()
}

fn members() -> Vec<[u8; keys::PUBLIC_KEY_LEN]> {
    (0..3)
        .map(|i| member(i).verifying_key().to_bytes())
        .collect()
}

/// One coin at 24 decimals.
fn coin() -> U256 {
    U256::exp10(24)
}

fn council_genesis(expires_at_height: u64) -> CouncilGenesis {
    CouncilGenesis {
        members: members().iter().map(hex::encode).collect(),
        threshold: 2,
        max_pause_blocks: 20,
        expires_at_height,
    }
}

fn config(council: Option<CouncilGenesis>) -> GenesisConfig {
    GenesisConfig {
        chain_id: "council-expiry".into(),
        timestamp: 1_000_000,
        difficulty_bits: 0,
        pow_limit_bits: 0,
        allocations: vec![Allocation {
            address: hex::encode(user().address()),
            // A million coins: enough to lock past the 100,000-coin turnout
            // floor (ADR-180) and pay a proposal deposit.
            balance: coin() * U256::from(1_000_000u64),
        }],
        oracle: None,
        sealed: None,
        treasury: None,
        protocol_upgrades: Vec::new(),
        suite_deprecations: Vec::new(),
        security_council: council,
        bft: None,
        shielded_activation_height: None,
    }
}

fn state(dir: &TempDir, council: Option<CouncilGenesis>) -> StateDB {
    let db = common::bound_state(dir.path());
    config(council).seed_state(&db).unwrap();
    db
}

fn at(db: &StateDB, height: u64, txs: Vec<Transaction>) -> Result<(), String> {
    let header = BlockHeader {
        version: 0,
        prev_hash: [0; 32],
        state_root: [0; 32],
        timestamp: 1_000_000 + height,
        nonce: 0,
        difficulty_target: target_from_leading_zero_bits(0),
        tx_root: [0; 32],
    };
    db.apply_block(&Block::new(header, txs), BlockContext::at_height(height))
        .map(|_| ())
        .map_err(|e| e.to_string())
}

fn user_nonce(db: &StateDB) -> u64 {
    db.get_account(&user().address()).unwrap().nonce
}

fn signed(db: &StateDB, kind: TxKind) -> Transaction {
    let mut tx = Transaction::new(vec![], vec![], user_nonce(db));
    tx.kind = kind;
    tx.sign(&user(), &common::test_chain()).unwrap();
    tx
}

const fn dex_pause() -> CouncilKind {
    CouncilKind::Pause {
        module: Module::Dex.tag(),
        blocks: 3,
    }
}

/// A council action members 0 and 1 approve, with this nonce and expiry.
fn action(db: &StateDB, kind: CouncilKind, nonce: u64, expires_at: u64) -> Transaction {
    let mut action = CouncilAction {
        kind,
        nonce,
        expires_at,
        approvals: vec![],
    };
    let message = action.signing_message(&common::test_chain(), &members());
    action.approvals = (0..2u8)
        .map(|i| (i, Box::new(member(i).sign(&message).unwrap())))
        .collect();
    signed(db, TxKind::Council(Box::new(action)))
}

// ---------------------------------------------------------------------------
// decision 7: the action's own expiry (CNL-8)
// ---------------------------------------------------------------------------

#[test]
fn a_council_action_lands_through_its_expiry_height_and_not_after() {
    let dir = TempDir::new().unwrap();
    let db = state(&dir, Some(council_genesis(TERM)));
    let late = action(&db, dex_pause(), 0, 10);
    let err = at(&db, 11, vec![late]).unwrap_err();
    assert!(err.contains("Expired"), "{err}");
    // Refused, so it spent nothing: the same approvals land at their height.
    at(&db, 10, vec![action(&db, dex_pause(), 0, 10)]).unwrap();
    let paused = db.stored_breaker(Module::Dex).unwrap().unwrap();
    assert_eq!((paused.tripped_at, paused.until), (10, 13));
}

#[test]
fn a_council_action_with_no_expiry_or_one_too_far_ahead_is_refused() {
    let dir = TempDir::new().unwrap();
    let db = state(&dir, Some(council_genesis(TERM)));
    let h = 100;
    let none = at(&db, h, vec![action(&db, dex_pause(), 0, 0)]).unwrap_err();
    assert!(none.contains("ExpiryMissing"), "{none}");
    let far = h + MAX_COUNCIL_ACTION_TTL_BLOCKS + 1;
    let too_far = at(&db, h, vec![action(&db, dex_pause(), 0, far)]).unwrap_err();
    assert!(too_far.contains("ExpiryTooFar"), "{too_far}");
    // The horizon is inclusive.
    at(
        &db,
        h,
        vec![action(
            &db,
            dex_pause(),
            0,
            h + MAX_COUNCIL_ACTION_TTL_BLOCKS,
        )],
    )
    .unwrap();
}

/// The expiry is in the signed bytes: approvals given for one deadline do not
/// carry an action re-labelled with a later one.
#[test]
fn an_expiry_moved_after_signing_breaks_every_approval() {
    let dir = TempDir::new().unwrap();
    let db = state(&dir, Some(council_genesis(TERM)));
    let mut tx = action(&db, dex_pause(), 0, 10);
    if let TxKind::Council(a) = &mut tx.kind {
        a.expires_at = 20;
    }
    tx.sign(&user(), &common::test_chain()).unwrap();
    let err = at(&db, 10, vec![tx]).unwrap_err();
    assert!(err.contains("0 valid approvals, 2 needed"), "{err}");
}

/// Approvals signed under the retired v3 message (domain v3, no expiry) do
/// not verify under v4, whatever expiry the carrier puts on the wire.
#[test]
fn an_approval_signed_under_the_retired_v3_layout_is_refused() {
    let dir = TempDir::new().unwrap();
    let db = state(&dir, Some(council_genesis(TERM)));
    let mut v3 = b"maya2c/security-council/v3".to_vec();
    v3.extend_from_slice(common::test_chain().as_bytes());
    v3.extend_from_slice(&council_digest(&members()));
    v3.extend_from_slice(&[0, Module::Dex.tag()]);
    v3.extend_from_slice(&3u64.to_le_bytes());
    v3.extend_from_slice(&0u64.to_le_bytes());
    let old = CouncilAction {
        kind: dex_pause(),
        nonce: 0,
        expires_at: 10,
        approvals: (0..2u8)
            .map(|i| (i, Box::new(member(i).sign(&v3).unwrap())))
            .collect(),
    };
    let err = at(&db, 10, vec![signed(&db, TxKind::Council(Box::new(old)))]).unwrap_err();
    assert!(err.contains("0 valid approvals, 2 needed"), "{err}");
}

// ---------------------------------------------------------------------------
// hook X16: the council's term (CNL-9)
// ---------------------------------------------------------------------------

#[test]
fn the_council_acts_before_its_term_ends_and_never_at_or_after_it() {
    let dir = TempDir::new().unwrap();
    let db = state(&dir, Some(council_genesis(TERM)));
    let err = at(&db, TERM, vec![action(&db, dex_pause(), 0, TERM)]).unwrap_err();
    assert!(err.contains("term ended"), "{err}");
    at(&db, TERM - 1, vec![action(&db, dex_pause(), 0, TERM - 1)]).unwrap();
    // Every kind of action is refused once the term has ended, a resume
    // included: nothing the council holds outlives the term.
    let resume = CouncilKind::Resume {
        module: Module::Dex.tag(),
    };
    let err = at(&db, TERM, vec![action(&db, resume, 1, TERM)]).unwrap_err();
    assert!(err.contains("term ended"), "{err}");
}

#[test]
fn a_genesis_council_term_outside_the_compiled_bounds_is_refused() {
    // Twice the governance lead (owner decision 2026-11-30).
    assert_eq!(MIN_COUNCIL_TERM_BLOCKS, 2 * MIN_UPGRADE_LEAD_BLOCKS);
    assert_eq!(MIN_COUNCIL_TERM_BLOCKS, 5_184_000);
    for accepted in [MIN_COUNCIL_TERM_BLOCKS, MAX_COUNCIL_TERM_BLOCKS] {
        council_genesis(accepted).record().unwrap();
    }
    for refused in [
        0,
        MIN_COUNCIL_TERM_BLOCKS - 1,
        MAX_COUNCIL_TERM_BLOCKS + 1,
        u64::MAX,
    ] {
        let err = council_genesis(refused).record().unwrap_err().to_string();
        assert!(err.contains("council term"), "{refused}: {err}");
    }
}

#[test]
fn the_term_is_committed_in_the_genesis_state_root() {
    let a = config(Some(council_genesis(TERM))).state_root().unwrap();
    let b = config(Some(council_genesis(TERM + 1)))
        .state_root()
        .unwrap();
    assert_ne!(a, b);
}

/// Locks enough stake for the user alone to carry a vote.
fn lock_for_vote(db: &StateDB, height: u64) {
    let tx = signed(
        db,
        TxKind::LockStake(StakeLock {
            amount: coin() * U256::from(200_000u64),
            unlock_height: 1_000_000,
        }),
    );
    at(db, height, vec![tx]).unwrap();
}

/// Opens a proposal that renews the council to `term`; returns its id and
/// the height it executes at.
fn propose_renewal(db: &StateDB, term: u64, height: u64) -> Result<([u8; 32], u64), String> {
    let id = derive_proposal_id(&user().address(), user_nonce(db));
    let tx = signed(
        db,
        TxKind::Propose(Box::new(ProposalSubmission {
            voting_blocks: MIN_VOTING_BLOCKS,
            timelock_blocks: MIN_TIMELOCK_BLOCKS,
            changes: vec![],
            upgrade: None,
            council_term: Some(term),
        })),
    );
    at(db, height, vec![tx])?;
    let executable = db
        .proposal(&id)
        .unwrap()
        .unwrap()
        .proposal
        .schedule
        .executable_from;
    Ok((id, executable))
}

fn vote_for(db: &StateDB, id: [u8; 32], height: u64) {
    let tx = signed(
        db,
        TxKind::CastVote(Ballot {
            proposal: id,
            choice: Choice::For.tag(),
        }),
    );
    at(db, height, vec![tx]).unwrap();
}

#[test]
fn a_governance_vote_renews_the_term_and_the_council_acts_again() {
    let dir = TempDir::new().unwrap();
    let db = state(&dir, Some(council_genesis(TERM)));
    lock_for_vote(&db, 1);
    // The executable height is 3 + voting + timelock; the new end clears
    // the floor from there.
    let executable = 3 + MIN_VOTING_BLOCKS + MIN_TIMELOCK_BLOCKS;
    let renewed = executable + MIN_COUNCIL_TERM_BLOCKS;
    let (id, at_height) = propose_renewal(&db, renewed, 3).unwrap();
    assert_eq!(at_height, executable);
    vote_for(&db, id, 10);
    at(&db, executable - 1, vec![]).unwrap();
    assert_eq!(
        db.committed_council(executable - 1)
            .unwrap()
            .unwrap()
            .expires_at_height,
        TERM,
        "nothing moves before the vote executes"
    );
    at(&db, executable, vec![]).unwrap();
    assert_eq!(
        db.proposal(&id).unwrap().unwrap().proposal.state,
        ProposalState::Executed
    );
    let council = db.committed_council(executable).unwrap().unwrap();
    assert_eq!(council.expires_at_height, renewed);
    // Only the term moved.
    assert_eq!((council.nonce, council.threshold), (0, 2));
    // At the old end the council acts again; at the new end it does not.
    at(&db, TERM, vec![action(&db, dex_pause(), 0, TERM)]).unwrap();
    let err = at(&db, renewed, vec![action(&db, dex_pause(), 1, renewed)]).unwrap_err();
    assert!(err.contains("term ended"), "{err}");
}

#[test]
fn a_renewal_outside_the_bounds_or_shortening_the_term_is_refused_at_proposal() {
    let dir = TempDir::new().unwrap();
    // The longest genesis term, so a renewal inside the bounds can still be
    // shorter than the term in force.
    let db = state(&dir, Some(council_genesis(MAX_COUNCIL_TERM_BLOCKS)));
    lock_for_vote(&db, 1);
    let executable = 3 + MIN_VOTING_BLOCKS + MIN_TIMELOCK_BLOCKS;
    for (term, why) in [
        (executable + MIN_COUNCIL_TERM_BLOCKS - 1, "council term"),
        (executable + MAX_COUNCIL_TERM_BLOCKS + 1, "council term"),
        (executable + MIN_COUNCIL_TERM_BLOCKS, "shorten"),
    ] {
        let err = propose_renewal(&db, term, 3).unwrap_err();
        assert!(err.contains(why), "{term}: {err}");
    }
    // Keeping the term in force is a renewal that moves nothing; allowed.
    propose_renewal(&db, MAX_COUNCIL_TERM_BLOCKS, 3).unwrap();
}

/// A renewal admitted when proposed but refused by the state it executes in
/// expires: it does not fail the block (a passed vote must not stop the
/// chain), and it does not move the term. Here an earlier renewal executes
/// first and lengthens the term past the later one, which would now shorten it.
#[test]
fn a_renewal_the_state_refuses_at_execution_expires_and_leaves_the_term() {
    let dir = TempDir::new().unwrap();
    let db = state(&dir, Some(council_genesis(TERM)));
    lock_for_vote(&db, 1);
    let first_at = 3 + MIN_VOTING_BLOCKS + MIN_TIMELOCK_BLOCKS;
    let long = first_at + MAX_COUNCIL_TERM_BLOCKS;
    let (first, executable) = propose_renewal(&db, long, 3).unwrap();
    assert_eq!(executable, first_at);
    let second_at = first_at + 1;
    let short = second_at + MIN_COUNCIL_TERM_BLOCKS;
    // Admitted at proposal: the term in force is still the genesis one.
    let (second, executable) = propose_renewal(&db, short, 4).unwrap();
    assert_eq!(executable, second_at);
    vote_for(&db, first, 10);
    vote_for(&db, second, 11);
    at(&db, first_at, vec![]).unwrap();
    assert_eq!(
        db.proposal(&first).unwrap().unwrap().proposal.state,
        ProposalState::Executed
    );
    // The refusal is a state the block records, not a block error.
    at(&db, second_at, vec![]).unwrap();
    assert_eq!(
        db.proposal(&second).unwrap().unwrap().proposal.state,
        ProposalState::Expired
    );
    assert_eq!(
        db.committed_council(second_at)
            .unwrap()
            .unwrap()
            .expires_at_height,
        long,
        "an expired renewal moves nothing"
    );
}

#[test]
fn a_renewal_on_a_chain_without_a_council_is_refused() {
    let dir = TempDir::new().unwrap();
    let db = state(&dir, None);
    lock_for_vote(&db, 1);
    let err = propose_renewal(&db, 10 * MIN_COUNCIL_TERM_BLOCKS, 3).unwrap_err();
    assert!(err.contains("no security council"), "{err}");
}

#[test]
fn a_renewal_round_trips_and_an_unknown_section_bit_does_not_decode() {
    use custom_l1_node::core::codec::ByteReader;
    let submission = ProposalSubmission {
        voting_blocks: MIN_VOTING_BLOCKS,
        timelock_blocks: MIN_TIMELOCK_BLOCKS,
        changes: vec![],
        upgrade: None,
        council_term: Some(7_000_000),
    };
    let mut buf = Vec::new();
    submission.encode_into(&mut buf);
    // voting(8) timelock(8) count(8), then the section mask: bit 1.
    assert_eq!(buf[24], 0b10);
    assert_eq!(&buf[25..], &7_000_000u64.to_le_bytes());
    let mut reader = ByteReader::new(&buf);
    assert_eq!(ProposalSubmission::decode(&mut reader).unwrap(), submission);
    reader.finish().unwrap();
    // Bits 0 and 1 are the only ones defined; 0 and 1 keep their old
    // meaning (no section, an upgrade), so older encodings are unchanged.
    for mask in [0b100, 0x80] {
        let mut bad = buf.clone();
        bad[24] = mask;
        assert!(ProposalSubmission::decode(&mut ByteReader::new(&bad)).is_err());
    }
}

// ---------------------------------------------------------------------------
// spec/tests/council.json: the refusal order (CNL-9, CNL-8, CNL-1)
// ---------------------------------------------------------------------------

/// A DEX pause with `approvals` real approvals, from members 0 upward.
fn action_with(db: &StateDB, nonce: u64, expires_at: u64, approvals: u8) -> Transaction {
    let mut action = CouncilAction {
        kind: dex_pause(),
        nonce,
        expires_at,
        approvals: vec![],
    };
    let message = action.signing_message(&common::test_chain(), &members());
    action.approvals = (0..approvals)
        .map(|i| (i, Box::new(member(i).sign(&message).unwrap())))
        .collect();
    signed(db, TxKind::Council(Box::new(action)))
}

/// The reference's name for the refusal the node gave.
fn refusal_name(err: &str) -> &'static str {
    if err.contains("term ended") {
        "TermEnded"
    } else if err.contains("ExpiryTooFar") {
        "ExpiryTooFar"
    } else if err.contains("ExpiryMissing") {
        "ExpiryMissing"
    } else if err.contains("Expired") {
        "Expired"
    } else if err.contains("nonce") {
        "StaleNonce"
    } else if err.contains("valid approvals") {
        "TooFewApprovals"
    } else {
        panic!("no reference name for: {err}")
    }
}

/// Every `council_admit` case from the reference, through `apply_block` on a
/// fresh genesis council (threshold 2 of 3, nonce 0, the case's term).
#[test]
fn the_refusal_order_matches_the_reference_vectors() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/tests/council.json");
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let num = |v: &serde_json::Value| v.as_str().unwrap().parse::<u64>().unwrap();
    let mut replayed = 0;
    for case in doc["cases"].as_array().unwrap() {
        if case["fn"] != "council_admit" {
            continue;
        }
        let id = case["id"].as_str().unwrap();
        // The node's constants are the ones the reference used.
        assert_eq!(
            num(&case["max_ahead"]),
            MAX_COUNCIL_ACTION_TTL_BLOCKS,
            "{id}"
        );
        assert_eq!(
            (num(&case["record_nonce"]), case["threshold"].as_u64()),
            (0, Some(2)),
            "{id}"
        );
        let dir = TempDir::new().unwrap();
        let db = state(&dir, Some(council_genesis(num(&case["term_end"]))));
        let tx = action_with(
            &db,
            num(&case["action_nonce"]),
            num(&case["expires_at"]),
            u8::try_from(case["valid_approvals"].as_u64().unwrap()).unwrap(),
        );
        let got = at(&db, num(&case["height"]), vec![tx]);
        match (&got, case["expect"]["result"].as_str().unwrap()) {
            (Ok(()), "ok") => {}
            (Err(e), "error") => assert_eq!(
                refusal_name(e),
                case["expect"]["error"].as_str().unwrap(),
                "{id}: {e}"
            ),
            _ => panic!("{id}: node gave {got:?}, reference {}", case["expect"]),
        }
        replayed += 1;
    }
    assert!(replayed > 0, "council.json: no council_admit cases");
}
