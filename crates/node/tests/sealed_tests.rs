//! The sealed mempool against real block execution.
//!
//! `crates/mev/tests/` proves the threshold cryptography. These cover everything the
//! cryptography deliberately does not know about: when an envelope may be
//! opened, who may contribute to opening it, what happens when nobody does,
//! and — the one that matters most — whether a revealed action that fails can
//! be used to void a block.
//!
//! Four of these are load-bearing rather than merely nice:
//!
//! - **An envelope cannot be opened in the block that included it.** That
//!   single inequality is the whole scheme; everything else is arithmetic.
//! - **A share is valid only in the reveal block.** Otherwise the plaintext
//!   appears while blocks are still being built against the ciphertext, and the
//!   advantage moves from the miner to the committee rather than going away.
//! - **A revealed action that fails must not fail the block.** A failing
//!   transaction fails its whole block on this chain, so the alternative hands
//!   anyone a censorship weapon costing one fee, aimed at a block chosen days
//!   in advance.
//! - **An expired envelope must move nothing.** A committee that goes dark
//!   must cost liveness, never safety.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use custom_l1_node::core::codec::ByteReader;
use custom_l1_node::core::dex_payload::{AssetRegistration, PoolCreation, SwapRequest};
use custom_l1_node::core::governance_payload::StakeLock;
use custom_l1_node::core::sealed_payload::{RevealShare, SealedEnvelope};
use custom_l1_node::core::{
    Block, BlockHeader, Transaction, TxKind, TxOutput, derive_envelope_id, envelope_aad,
};
use custom_l1_node::crypto::hybrid::{HybridSigningKey, generate_signing_key};
use custom_l1_node::crypto::pow::target_from_leading_zero_bits;
use custom_l1_node::error::NodeError;
use custom_l1_node::sealed::{
    CommitteeRecord, EnvelopeRecord, MAX_REVEAL_DELAY, MIN_REVEAL_DELAY, envelope_key, share_key,
};
use custom_l1_node::state::fees::{FEE_COLLECTOR, FEE_KEY, FeeRecord};
use custom_l1_node::state::{
    Account, Address, BlockContext, Direction, NATIVE_ASSET, StateDB, derive_asset_id,
    derive_pair_id,
};
use maya_mev::committee::{Committee, MemberSecret};
use maya_mev::seal;
use primitive_types::U256;
use tempfile::TempDir;

mod common;

// ---------------------------------------------------------------------------
// harness
// ---------------------------------------------------------------------------

/// Three of five: a committee that survives two absentees and needs no more
/// than a majority to act.
const THRESHOLD: u16 = 3;
const MEMBERS: u16 = 5;

struct Fixture {
    db: StateDB,
    committee: Committee,
    secrets: Vec<MemberSecret>,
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
            difficulty_target: target_from_leading_zero_bits(0),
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

/// A chain with a seeded committee and the given funded accounts.
fn fixture(funded: &[(Address, u64)]) -> Fixture {
    let dir = TempDir::new().expect("temp dir");
    let db = StateDB::open(dir.path()).expect("open");
    common::bind(&db);

    for (address, balance) in funded {
        db.put_account(
            address,
            &Account {
                balance: primitive_types::U256::from(*balance),
                nonce: 0,
            },
        )
        .expect("fund");
    }

    let (committee, secrets) = Committee::generate(THRESHOLD, MEMBERS).expect("committee");
    db.seed_sealed_committee(&CommitteeRecord::from_committee(&committee))
        .expect("seed");

    Fixture {
        db,
        committee,
        secrets,
        _dir: dir,
    }
}

impl Fixture {
    /// Wraps `kind` in an envelope from `sender`, opening at `reveal_height`.
    fn seal(
        &self,
        kind: &TxKind,
        sender: &HybridSigningKey,
        nonce: u64,
        reveal_height: u64,
    ) -> (Transaction, [u8; 32]) {
        let id = derive_envelope_id(&sender.address(), nonce);

        let mut plaintext = Vec::new();
        kind.encode_into(&mut plaintext);
        let payload = seal(
            &self.committee,
            &plaintext,
            &envelope_aad(&id, reveal_height),
        )
        .expect("seal");

        let envelope = SealedEnvelope {
            reveal_height,
            ciphertext: payload.encode(),
        };
        (signed(TxKind::Seal(Box::new(envelope)), nonce, sender), id)
    }

    /// Reveal-share transactions from the first `count` committee members.
    ///
    /// Each is a real transaction from a real account, because a committee
    /// member is an ordinary chain participant here — the committee is a
    /// cryptographic role, not a privileged transaction path.
    fn shares(
        &self,
        id: &[u8; 32],
        reveal_height: u64,
        count: usize,
        keepers: &[(HybridSigningKey, u64)],
    ) -> Vec<Transaction> {
        let ciphertext = self.stored_ciphertext(id, reveal_height);
        let payload = maya_mev::SealedPayload::decode(&ciphertext).expect("decode");

        self.secrets
            .iter()
            .take(count)
            .zip(keepers)
            .map(|(secret, (key, nonce))| {
                let share = secret.decryption_share(&payload).expect("share");
                signed(
                    TxKind::RevealShare(RevealShare {
                        envelope: *id,
                        member: share.index,
                        share: share.share.to_bytes(),
                        proof: share.proof.encode(),
                    }),
                    *nonce,
                    key,
                )
            })
            .collect()
    }

    /// The ciphertext chain state holds for a pending envelope.
    fn stored_ciphertext(&self, id: &[u8; 32], reveal_height: u64) -> Vec<u8> {
        self.db
            .pending_envelope(reveal_height, id)
            .expect("read")
            .expect("envelope is pending")
            .ciphertext
    }

    fn is_pending(&self, id: &[u8; 32], reveal_height: u64) -> bool {
        self.db
            .pending_envelope(reveal_height, id)
            .expect("read")
            .is_some()
    }

    fn balance(&self, address: &Address) -> u64 {
        u64::try_from(self.db.get_account(address).expect("account").balance).expect("fits u64")
    }

    fn apply(&self, transactions: Vec<Transaction>, height: u64) -> Result<(), NodeError> {
        self.db
            .apply_block(&block_of(transactions), BlockContext::at_height(height))
            .map(|_| ())
    }
}

/// Two committee members' own accounts, funded so they can pay for shares.
fn keepers(count: usize) -> Vec<(HybridSigningKey, u64)> {
    (0..count)
        .map(|_| (generate_signing_key().expect("key"), 0u64))
        .collect()
}

// ---------------------------------------------------------------------------
// the lifecycle
// ---------------------------------------------------------------------------

#[test]
fn an_envelope_executes_at_its_reveal_height_and_not_before() {
    let sender = generate_signing_key().expect("key");
    let address = sender.address();
    let keepers = keepers(3);

    let mut funded = vec![(address, 1_000_000u64)];
    funded.extend(keepers.iter().map(|(key, _)| (key.address(), 10_000u64)));
    let fixture = fixture(&funded);

    let locked = 250_000;
    let (envelope, id) = fixture.seal(
        &TxKind::LockStake(StakeLock {
            amount: primitive_types::U256::from(locked),
            unlock_height: 100_000,
        }),
        &sender,
        0,
        5,
    );

    fixture.apply(vec![envelope], 1).expect("include");
    // Included and ordered, and the action has not happened: the balance is
    // untouched, and nothing on chain says what the envelope contains.
    assert_eq!(fixture.balance(&address), 1_000_000);
    assert!(fixture.is_pending(&id, 5));

    // Nothing happens in the intervening blocks either.
    fixture.apply(vec![], 2).expect("quiet block");
    fixture.apply(vec![], 3).expect("quiet block");
    assert_eq!(fixture.balance(&address), 1_000_000);

    fixture
        .apply(fixture.shares(&id, 5, 3, &keepers), 5)
        .expect("reveal");

    assert_eq!(fixture.balance(&address), 1_000_000 - locked);
    assert_eq!(
        fixture.db.stake_lock(&address).expect("lock").amount,
        primitive_types::U256::from(locked)
    );
    assert!(
        !fixture.is_pending(&id, 5),
        "an opened envelope must be consumed, or it could be opened again"
    );
    assert_eq!(
        fixture.db.uncovered_keys().expect("scan"),
        Vec::<Vec<u8>>::new(),
        "every stored key must be under the state root or declared local-only"
    );
}

#[test]
fn an_envelope_nobody_opens_expires_and_moves_nothing() {
    let sender = generate_signing_key().expect("key");
    let address = sender.address();
    let fixture = fixture(&[(address, 1_000_000)]);

    let (envelope, id) = fixture.seal(
        &TxKind::LockStake(StakeLock {
            amount: primitive_types::U256::from(250_000),
            unlock_height: 100_000,
        }),
        &sender,
        0,
        4,
    );
    fixture.apply(vec![envelope], 1).expect("include");

    // The reveal block arrives with no shares in it. A committee that has gone
    // dark must cost liveness and never safety, so this is a block like any
    // other rather than an error.
    fixture.apply(vec![], 4).expect("reveal block");

    assert_eq!(fixture.balance(&address), 1_000_000);
    assert_eq!(
        fixture.db.stake_lock(&address).expect("lock").amount,
        primitive_types::U256::from(0)
    );
    assert!(
        !fixture.is_pending(&id, 4),
        "an expired envelope must be consumed, or it sits in state forever"
    );
}

#[test]
fn one_share_short_of_the_threshold_opens_nothing() {
    let sender = generate_signing_key().expect("key");
    let address = sender.address();
    let keepers = keepers(2);

    let mut funded = vec![(address, 1_000_000u64)];
    funded.extend(keepers.iter().map(|(key, _)| (key.address(), 10_000u64)));
    let fixture = fixture(&funded);

    let (envelope, id) = fixture.seal(
        &TxKind::LockStake(StakeLock {
            amount: primitive_types::U256::from(250_000),
            unlock_height: 100_000,
        }),
        &sender,
        0,
        4,
    );
    fixture.apply(vec![envelope], 1).expect("include");

    // Two of three. The shares are valid, they are accepted onto the chain, and
    // the envelope still expires — a threshold is a threshold.
    fixture
        .apply(fixture.shares(&id, 4, 2, &keepers), 4)
        .expect("reveal block");

    assert_eq!(fixture.balance(&address), 1_000_000);
    assert!(!fixture.is_pending(&id, 4));
}

// ---------------------------------------------------------------------------
// the inequality the scheme rests on
// ---------------------------------------------------------------------------

#[test]
fn an_envelope_cannot_be_opened_in_the_block_that_included_it() {
    let sender = generate_signing_key().expect("key");
    let fixture = fixture(&[(sender.address(), 1_000_000)]);

    // A reveal height equal to the including height would let the miner who
    // chose this block's contents read what they were ordering. There is no
    // configuration in which that is permitted.
    let (envelope, _) = fixture.seal(&TxKind::Transfer, &sender, 0, 1);

    let error = fixture.apply(vec![envelope], 1).expect_err("must refuse");
    assert!(
        matches!(error, NodeError::SealedRevealWindow { min, .. } if min == MIN_REVEAL_DELAY),
        "{error}"
    );
}

#[test]
fn an_envelope_cannot_be_opened_in_the_next_block_either() {
    let sender = generate_signing_key().expect("key");
    let fixture = fixture(&[(sender.address(), 1_000_000)]);

    // A delay of one leaves the committee no slack at all: it would have to see
    // the envelope in a committed block and land its shares in the very next
    // one. That is a race the committee usually loses, not a threshold scheme.
    let (envelope, _) = fixture.seal(&TxKind::Transfer, &sender, 0, 2);

    assert!(matches!(
        fixture.apply(vec![envelope], 1),
        Err(NodeError::SealedRevealWindow { .. })
    ));
}

#[test]
fn an_envelope_cannot_wait_forever() {
    let sender = generate_signing_key().expect("key");
    let fixture = fixture(&[(sender.address(), 1_000_000)]);

    let (too_far, _) = fixture.seal(&TxKind::Transfer, &sender, 0, 1 + MAX_REVEAL_DELAY + 1);
    assert!(matches!(
        fixture.apply(vec![too_far], 1),
        Err(NodeError::SealedRevealWindow { .. })
    ));

    // The boundary itself is legal. A ceiling that is off by one is a ceiling
    // nobody can describe.
    let (at_limit, _) = fixture.seal(&TxKind::Transfer, &sender, 0, 1 + MAX_REVEAL_DELAY);
    fixture
        .apply(vec![at_limit], 1)
        .expect("the limit is legal");
}

#[test]
fn a_share_submitted_before_the_reveal_height_is_refused() {
    let sender = generate_signing_key().expect("key");
    let keepers = keepers(3);

    let mut funded = vec![(sender.address(), 1_000_000u64)];
    funded.extend(keepers.iter().map(|(key, _)| (key.address(), 10_000u64)));
    let fixture = fixture(&funded);

    let (envelope, id) = fixture.seal(&TxKind::Transfer, &sender, 0, 6);
    fixture.apply(vec![envelope], 1).expect("include");

    // The shares are cryptographically perfect. They are refused because of
    // *when* they arrived: a plaintext published at height 3 would be a
    // plaintext that blocks 4 and 5 could be written against, which moves the
    // advantage from the miner to whoever collects shares fastest.
    let early = fixture.shares(&id, 6, 3, &keepers);
    let error = fixture.apply(early, 3).expect_err("must refuse");

    assert!(
        matches!(error, NodeError::UnknownSealedEnvelope(_)),
        "{error}"
    );
}

// ---------------------------------------------------------------------------
// what the committee can and cannot do
// ---------------------------------------------------------------------------

#[test]
fn a_share_that_fails_its_proof_is_refused_and_attributed() {
    let sender = generate_signing_key().expect("key");
    let keepers = keepers(3);

    let mut funded = vec![(sender.address(), 1_000_000u64)];
    funded.extend(keepers.iter().map(|(key, _)| (key.address(), 10_000u64)));
    let fixture = fixture(&funded);

    let (envelope, id) = fixture.seal(&TxKind::Transfer, &sender, 0, 4);
    fixture.apply(vec![envelope], 1).expect("include");

    // Member 1 submits member 2's share under member 1's index. The point is a
    // perfectly good curve point; only the proof says otherwise.
    let mut shares = fixture.shares(&id, 4, 2, &keepers);
    let (TxKind::RevealShare(first), TxKind::RevealShare(second)) =
        (&shares[0].kind, &shares[1].kind)
    else {
        panic!("expected reveal shares");
    };
    let forged = RevealShare {
        member: first.member,
        ..*second
    };
    shares[0] = signed(TxKind::RevealShare(forged), 0, &keepers[0].0);

    let error = fixture.apply(shares, 4).expect_err("must refuse");
    assert!(
        matches!(error, NodeError::InvalidDecryptionShare { member, .. } if member == 1),
        "{error}"
    );
}

#[test]
fn a_share_from_a_non_member_is_refused() {
    let sender = generate_signing_key().expect("key");
    let keeper = generate_signing_key().expect("key");
    let fixture = fixture(&[(sender.address(), 1_000_000), (keeper.address(), 10_000)]);

    let (envelope, id) = fixture.seal(&TxKind::Transfer, &sender, 0, 4);
    fixture.apply(vec![envelope], 1).expect("include");

    let outsider = TxKind::RevealShare(RevealShare {
        envelope: id,
        member: MEMBERS + 1,
        share: [0u8; 32],
        proof: [0u8; 64],
    });

    assert!(matches!(
        fixture.apply(vec![signed(outsider, 0, &keeper)], 4),
        Err(NodeError::InvalidDecryptionShare { .. })
    ));
}

#[test]
fn a_member_cannot_submit_two_shares_for_one_envelope() {
    let sender = generate_signing_key().expect("key");
    let keepers = keepers(1);

    let fixture = fixture(&[
        (sender.address(), 1_000_000),
        (keepers[0].0.address(), 10_000),
    ]);

    let (envelope, id) = fixture.seal(&TxKind::Transfer, &sender, 0, 4);
    fixture.apply(vec![envelope], 1).expect("include");

    let first = fixture.shares(&id, 4, 1, &keepers);
    let mut again = fixture.shares(&id, 4, 1, &keepers);
    again[0] = signed(again[0].kind.clone(), 1, &keepers[0].0);

    let mut both = first;
    both.extend(again);

    // Interpolation divides by the difference of two member indices, so a
    // duplicate is a division by zero before it is a member voting twice.
    let error = fixture.apply(both, 4).expect_err("must refuse");
    assert!(
        matches!(error, NodeError::DuplicateDecryptionShare { member, .. } if member == 1),
        "{error}"
    );
}

#[test]
fn a_share_for_an_envelope_that_does_not_exist_is_refused() {
    let keeper = generate_signing_key().expect("key");
    let fixture = fixture(&[(keeper.address(), 10_000)]);

    let share = TxKind::RevealShare(RevealShare {
        envelope: [7u8; 32],
        member: 1,
        share: [0u8; 32],
        proof: [0u8; 64],
    });

    assert!(matches!(
        fixture.apply(vec![signed(share, 0, &keeper)], 4),
        Err(NodeError::UnknownSealedEnvelope(_))
    ));
}

// ---------------------------------------------------------------------------
// a revealed action that fails
// ---------------------------------------------------------------------------

#[test]
fn a_revealed_action_that_fails_does_not_fail_its_block() {
    let sender = generate_signing_key().expect("key");
    let address = sender.address();
    let bystander = generate_signing_key().expect("key");
    let keepers = keepers(3);

    let mut funded = vec![(address, 1_000), (bystander.address(), 500_000u64)];
    funded.extend(keepers.iter().map(|(key, _)| (key.address(), 10_000u64)));
    let fixture = fixture(&funded);

    // A lock the sender cannot possibly afford. Sealed today, guaranteed to
    // fail at a height chosen days in advance — which is exactly the shape of
    // the censorship weapon that exists if a revealed failure aborts a block.
    let (envelope, id) = fixture.seal(
        &TxKind::LockStake(StakeLock {
            amount: primitive_types::U256::from(u64::MAX),
            unlock_height: 100_000,
        }),
        &sender,
        0,
        4,
    );
    fixture.apply(vec![envelope], 1).expect("include");

    let mut reveal = fixture.shares(&id, 4, 3, &keepers);
    // An unrelated transaction in the same block. If the revealed failure
    // aborted the block, this would be reverted along with it — one sealed
    // transaction censoring an arbitrary stranger.
    let payment = {
        let mut tx = Transaction::with_kind(TxKind::Transfer, 0);
        tx.outputs.push(custom_l1_node::core::TxOutput {
            recipient: address,
            amount: primitive_types::U256::from(7_000),
        });
        tx.sign(&bystander, &common::test_chain()).expect("sign");
        tx
    };
    reveal.push(payment);

    fixture.apply(reveal, 4).expect("the block must stand");

    // The stranger's payment landed; the sealed action did not happen.
    assert_eq!(fixture.balance(&address), 1_000 + 7_000);
    assert_eq!(
        fixture.db.stake_lock(&address).expect("lock").amount,
        primitive_types::U256::from(0)
    );
    assert!(!fixture.is_pending(&id, 4));
}

#[test]
fn a_sealed_envelope_cannot_contain_another_one() {
    let sender = generate_signing_key().expect("key");
    let address = sender.address();
    let keepers = keepers(3);

    let mut funded = vec![(address, 1_000_000u64)];
    funded.extend(keepers.iter().map(|(key, _)| (key.address(), 10_000u64)));
    let fixture = fixture(&funded);

    let inner = TxKind::Seal(Box::new(SealedEnvelope {
        reveal_height: 100,
        ciphertext: vec![0u8; 64],
    }));
    let (envelope, id) = fixture.seal(&inner, &sender, 0, 4);
    fixture.apply(vec![envelope], 1).expect("include");

    // The block stands and the nesting is discarded. A chain of envelopes would
    // be a queue that grows every time it is drained.
    fixture
        .apply(fixture.shares(&id, 4, 3, &keepers), 4)
        .expect("reveal");

    assert!(!fixture.is_pending(&id, 4));
    assert!(
        !fixture.is_pending(&id, 100),
        "a nested envelope must not be queued"
    );
}

// ---------------------------------------------------------------------------
// the MEV claim itself
// ---------------------------------------------------------------------------

#[test]
fn a_revealed_swap_clears_in_the_same_batch_as_a_plaintext_one() {
    // The heart of the design. A miner who learns a revealed swap while
    // assembling the reveal block can race it with a plaintext swap of their
    // own — and gains nothing, because both settle at the block's single
    // clearing price. See `docs/dex.md` on uniform-price batch clearing.
    let maker = generate_signing_key().expect("key");
    let victim = generate_signing_key().expect("key");
    let miner = generate_signing_key().expect("key");
    let keepers = keepers(3);

    let maker_address = maker.address();
    let mut funded = vec![
        (maker_address, 1_000_000u64),
        (victim.address(), 200_000u64),
        (miner.address(), 200_000u64),
    ];
    funded.extend(keepers.iter().map(|(key, _)| (key.address(), 10_000u64)));
    let fixture = fixture(&funded);

    let asset = derive_asset_id(&maker_address, 0, &symbol("USD"));
    let pair = derive_pair_id(&NATIVE_ASSET, &asset, 30);

    fixture
        .apply(
            vec![
                signed(
                    TxKind::RegisterAsset(AssetRegistration {
                        symbol: symbol("USD"),
                        total_supply: primitive_types::U256::from(4_000_000),
                    }),
                    0,
                    &maker,
                ),
                signed(
                    TxKind::CreatePool(PoolCreation {
                        asset_a: NATIVE_ASSET,
                        asset_b: asset,
                        lp_fee_bps: 30,
                        amount_a: primitive_types::U256::from(100_000),
                        amount_b: primitive_types::U256::from(400_000),
                    }),
                    1,
                    &maker,
                ),
            ],
            1,
        )
        .expect("market");

    let swap = |amount: u64, deadline: u64| {
        TxKind::Swap(SwapRequest {
            pair,
            direction: Direction::BaseToQuote.tag(),
            amount_in: primitive_types::U256::from(amount),
            min_out: primitive_types::U256::from(0),
            deadline,
        })
    };

    let (envelope, id) = fixture.seal(&swap(20_000, 10), &victim, 0, 4);
    fixture.apply(vec![envelope], 2).expect("include");

    let mut reveal = fixture.shares(&id, 4, 3, &keepers);
    // The miner races the swap they can now read. It executes *before* the
    // revealed one, which is the only ordering they can achieve.
    reveal.push(signed(swap(20_000, 10), 0, &miner));
    fixture.apply(reveal, 4).expect("reveal block");

    let victim_out: u64 = fixture
        .db
        .asset_balance(&asset, &victim.address())
        .expect("balance")
        .try_into()
        .expect("fits u64");
    let miner_out: u64 = fixture
        .db
        .asset_balance(&asset, &miner.address())
        .expect("balance")
        .try_into()
        .expect("fits u64");

    assert!(victim_out > 0, "the sealed swap must have executed");
    assert_eq!(
        victim_out, miner_out,
        "two equal swaps in one block must settle at one price, whatever their order"
    );
}

fn symbol(text: &str) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[..text.len()].copy_from_slice(text.as_bytes());
    out
}

// ---------------------------------------------------------------------------
// configuration
// ---------------------------------------------------------------------------

#[test]
fn a_chain_without_a_committee_refuses_sealed_transactions() {
    let dir = TempDir::new().expect("temp dir");
    let db = StateDB::open(dir.path()).expect("open");
    common::bind(&db);
    let sender = generate_signing_key().expect("key");
    db.put_account(
        &sender.address(),
        &Account {
            balance: U256::from(1_000_000),
            nonce: 0,
        },
    )
    .expect("fund");

    let envelope = TxKind::Seal(Box::new(SealedEnvelope {
        reveal_height: 5,
        ciphertext: vec![0u8; 64],
    }));

    // Not "the sender did something wrong" — the feature is absent, and saying
    // so is the honest answer.
    let error = db
        .apply_block(
            &block_of(vec![signed(envelope, 0, &sender)]),
            BlockContext::at_height(1),
        )
        .expect_err("must refuse");
    assert!(matches!(error, NodeError::SealedCommitteeUnset), "{error}");
}

#[test]
fn a_committee_record_survives_the_wire() {
    let (committee, _) = Committee::generate(THRESHOLD, MEMBERS).expect("committee");
    let record = CommitteeRecord::from_committee(&committee);

    let decoded = CommitteeRecord::decode(&record.encode()).expect("decode");

    assert_eq!(decoded, record);
    assert_eq!(decoded.to_committee(), committee);
    decoded.validate().expect("a generated committee is valid");
}

#[test]
fn a_committee_that_cannot_be_met_is_refused_at_configuration() {
    let (committee, _) = Committee::generate(THRESHOLD, MEMBERS).expect("committee");

    let mut impossible = CommitteeRecord::from_committee(&committee);
    impossible.threshold = MEMBERS + 1;
    assert!(matches!(
        impossible.validate(),
        Err(NodeError::SealedCommittee { .. })
    ));

    let mut zero_index = CommitteeRecord::from_committee(&committee);
    zero_index.members[0].0 = 0;
    assert!(matches!(
        zero_index.validate(),
        Err(NodeError::SealedCommittee { .. })
    ));

    let mut duplicated = CommitteeRecord::from_committee(&committee);
    duplicated.members[1].0 = duplicated.members[0].0;
    assert!(matches!(
        duplicated.validate(),
        Err(NodeError::SealedCommittee { .. })
    ));

    let mut rubbish = CommitteeRecord::from_committee(&committee);
    rubbish.encryption_key = [0xFFu8; 32];
    assert!(matches!(
        rubbish.validate(),
        Err(NodeError::SealedCommittee { .. })
    ));
}

#[test]
fn an_envelope_payload_survives_the_wire() {
    let envelope = SealedEnvelope {
        reveal_height: 12_345,
        ciphertext: vec![0xABu8; 96],
    };
    let kind = TxKind::Seal(Box::new(envelope.clone()));

    let mut bytes = Vec::new();
    kind.encode_into(&mut bytes);
    let mut reader = ByteReader::new(&bytes);
    let decoded = TxKind::decode(&mut reader).expect("decode");
    reader.finish().expect("no trailing bytes");

    assert_eq!(decoded, kind);

    let share = RevealShare {
        envelope: [3u8; 32],
        member: 4_097,
        share: [5u8; 32],
        proof: [6u8; 64],
    };
    let kind = TxKind::RevealShare(share);
    let mut bytes = Vec::new();
    kind.encode_into(&mut bytes);
    let mut reader = ByteReader::new(&bytes);
    assert_eq!(TxKind::decode(&mut reader).expect("decode"), kind);
    reader.finish().expect("no trailing bytes");
}

#[test]
fn the_sealed_layer_changes_the_state_root_only_when_it_holds_something() {
    let sender = generate_signing_key().expect("key");
    let fixture = fixture(&[(sender.address(), 1_000_000)]);

    // A committee is itself an `m:` record, so the root already reflects the
    // layer. What this pins is that a *pending envelope* moves it, and that
    // opening or expiring one moves it back — the layer is state, not a
    // decoration on state.
    let before = fixture.db.state_root().expect("root");

    let (envelope, id) = fixture.seal(&TxKind::Transfer, &sender, 0, 4);
    fixture.apply(vec![envelope], 1).expect("include");
    let pending = fixture.db.state_root().expect("root");
    assert_ne!(before, pending);

    fixture.apply(vec![], 4).expect("expire");
    let after = fixture.db.state_root().expect("root");
    assert_ne!(pending, after);
    assert!(!fixture.is_pending(&id, 4));
}

#[test]
fn share_and_envelope_keys_order_by_height_then_identity() {
    // The execution order of every revealed transaction. It has to be a
    // property of the key bytes, because that is all the settle pass sees.
    let low = envelope_key(9, &[0u8; 32]);
    let high = envelope_key(10, &[0u8; 32]);
    assert!(low < high, "a big-endian height must sort numerically");

    let first = envelope_key(9, &[1u8; 32]);
    let second = envelope_key(9, &[2u8; 32]);
    assert!(first < second);

    // Every share for one envelope must sit under one contiguous prefix, or
    // gathering them would be a scan of the whole subsystem.
    let a = share_key(9, &[1u8; 32], 1);
    let b = share_key(9, &[1u8; 32], 2);
    let elsewhere = share_key(9, &[2u8; 32], 1);
    assert!(a < b && b < elsewhere);
}

// ---------------------------------------------------------------------------
// contract gas at the reveal height (ADR-142, GAS-2; PR #549 review)
// ---------------------------------------------------------------------------

const WRITER_WAT: &str = r#"(module
    (import "env" "storage_write" (func $write (param i32 i32 i32 i32)))
    (memory (export "memory") 1)
    (func (export "invoke") (param i32) (result i64)
      (i32.store8 (i32.const 0) (i32.const 107))
      (call $write (i32.const 0) (i32.const 1) (i32.const 16) (i32.const 4))
      (i64.const 0)))"#;

const TRAP_WAT: &str = r#"(module (memory (export "memory") 1)
    (func (export "invoke") (param i32) (result i64) unreachable))"#;

fn wasm(text: &str) -> Vec<u8> {
    wat::parse_str(text).expect("valid WAT")
}

fn block_cap() -> u64 {
    maya_governance::params::ParameterKey::VmMaxBlockGas
        .bounds()
        .default
        .saturating_to_u64()
}

/// GAS-2: what the revealed actions of one height may spend between them.
fn sealed_budget() -> u64 {
    block_cap() / 4
}

fn contract_call(contract: [u8; 32], gas_limit: u64) -> TxKind {
    TxKind::CallContract(custom_l1_node::core::payload::ContractCall {
        contract,
        input: Vec::new(),
        gas_limit,
    })
}

fn contract_deploy(code: Vec<u8>) -> TxKind {
    TxKind::DeployContract(custom_l1_node::core::payload::ContractDeploy { code })
}

/// Deploys `codes` from `key` in one plaintext block at `height`.
fn deploy_plain(
    fixture: &Fixture,
    key: &HybridSigningKey,
    codes: &[Vec<u8>],
    height: u64,
) -> Vec<[u8; 32]> {
    let txs = codes
        .iter()
        .enumerate()
        .map(|(nonce, code)| signed(contract_deploy(code.clone()), nonce as u64, key))
        .collect();
    fixture.apply(txs, height).expect("deploy");
    codes
        .iter()
        .enumerate()
        .map(|(nonce, code)| {
            custom_l1_node::core::payload::derive_contract_id(&key.address(), nonce as u64, code)
        })
        .collect()
}

fn wrote(fixture: &Fixture, contract: &[u8; 32]) -> bool {
    fixture
        .db
        .get_contract_storage(contract, b"k")
        .expect("read")
        .is_some()
}

/// A loop contract that a cold call of it spends close to `target` gas on.
fn spinner_using(target: u64) -> Vec<u8> {
    looper_using(target, "")
}

/// [`spinner_using`] that writes `k` once the loop is done, so a call that
/// completed is visible in state.
fn writing_spinner_using(target: u64) -> Vec<u8> {
    looper_using(
        target,
        "(i32.store8 (i32.const 0) (i32.const 107))
         (call $write (i32.const 0) (i32.const 1) (i32.const 16) (i32.const 4))",
    )
}

/// A loop contract, then `tail`, that a cold call spends close to `target` on.
fn looper_using(target: u64, tail: &str) -> Vec<u8> {
    let make = |n: u64| {
        wasm(&format!(
            r#"(module
                (import "env" "storage_write" (func $write (param i32 i32 i32 i32)))
                (memory (export "memory") 1)
                (func (export "invoke") (param i32) (result i64)
                  (local $i i64)
                  (loop $l
                    (local.set $i (i64.add (local.get $i) (i64.const 1)))
                    (br_if $l (i64.lt_u (local.get $i) (i64.const {n}))))
                  {tail}
                  (i64.const 0)))"#
        ))
    };
    let vm = maya_vm::Vm::new().expect("vm");
    let gas = |n| {
        vm.execute(
            &make(n),
            [0; 32],
            &[],
            u64::MAX / 4,
            maya_vm::MemoryState::at_height(1),
        )
        .outcome
        .expect("runs")
        .gas_used
    };
    let (small, large) = (gas(1_000), gas(2_000));
    let per = (large - small) / 1_000;
    make(1_000 + (target - small) / per)
}

#[test]
fn a_plaintext_call_that_fills_the_block_gas_does_not_void_a_due_sealed_call() {
    // Before: revealed actions ran after every plaintext transaction against
    // the same block budget, so one byte-fee call that used the whole budget
    // made every sealed call due at that height fail, and consumed it.
    let deployer = generate_signing_key().expect("key");
    let sender = generate_signing_key().expect("key");
    let keepers = keepers(3);
    let mut funded = vec![
        (deployer.address(), 1_000_000u64),
        (sender.address(), 1_000_000),
    ];
    funded.extend(keepers.iter().map(|(key, _)| (key.address(), 10_000u64)));
    let fixture = fixture(&funded);

    let spinner = spinner_using(block_cap() - 1_000_000);
    let ids = deploy_plain(&fixture, &deployer, &[spinner, wasm(WRITER_WAT)], 1);
    let (sealed_call, call_id) = fixture.seal(&contract_call(ids[1], 5_000_000), &sender, 0, 5);
    fixture.apply(vec![sealed_call], 2).expect("include");

    // The plaintext spinner first, as a producer would order it: it leaves
    // 1 M of the block's gas, less than the sealed call names.
    let mut reveal = vec![signed(contract_call(ids[0], block_cap()), 2, &deployer)];
    reveal.extend(fixture.shares(&call_id, 5, 3, &keepers));
    fixture.apply(reveal, 5).expect("the reveal block applies");
    assert!(
        wrote(&fixture, &ids[1]),
        "the sealed call must run on its own budget"
    );
}

#[test]
fn a_block_spends_its_cap_on_plaintext_calls_and_the_sealed_budget_on_reveals() {
    // 09 R-10: GAS-2 bounds a block's contract gas at `vm.max_block_gas` of
    // plaintext work plus `sealed_gas_budget` of revealed work, 1.25 x the
    // cap in all, not at the cap. Both calls here complete (each writes), and
    // together they spend more than the cap, in a block that validates.
    let deployer = generate_signing_key().expect("key");
    let sender = generate_signing_key().expect("key");
    let keepers = keepers(3);
    let mut funded = vec![
        (deployer.address(), 1_000_000u64),
        (sender.address(), 1_000_000),
    ];
    funded.extend(keepers.iter().map(|(key, _)| (key.address(), 10_000u64)));
    let fixture = fixture(&funded);

    let margin = 2_000_000;
    let plain = writing_spinner_using(block_cap() - margin);
    let sealed = writing_spinner_using(sealed_budget() - margin);
    let ids = deploy_plain(&fixture, &deployer, &[plain, sealed], 1);
    let (sealed_call, call_id) =
        fixture.seal(&contract_call(ids[1], sealed_budget()), &sender, 0, 5);
    fixture.apply(vec![sealed_call], 2).expect("include");

    let mut reveal = vec![signed(contract_call(ids[0], block_cap()), 2, &deployer)];
    reveal.extend(fixture.shares(&call_id, 5, 3, &keepers));
    fixture.apply(reveal, 5).expect("the reveal block applies");
    assert!(wrote(&fixture, &ids[0]), "the plaintext call completed");
    assert!(wrote(&fixture, &ids[1]), "the revealed call completed");
    assert!(
        (block_cap() - 2 * margin) + (sealed_budget() - 2 * margin) > block_cap(),
        "the two together spent more than the plaintext cap"
    );
}

/// Two senders whose envelope ids at `nonce` sort `(first, second)`.
fn ordered_senders(nonce: u64) -> (HybridSigningKey, HybridSigningKey) {
    let a = generate_signing_key().expect("key");
    let b = generate_signing_key().expect("key");
    if derive_envelope_id(&a.address(), nonce) < derive_envelope_id(&b.address(), nonce) {
        (a, b)
    } else {
        (b, a)
    }
}

#[test]
fn a_sealed_deployment_that_fails_validation_still_spends_its_compile() {
    // Before: the compile ran before its gas was counted, so up to 128
    // reveals of a module with one unknown import compiled for free.
    let (bad_sender, good_sender) = ordered_senders(0);
    let (bad_keepers, good_keepers) = (keepers(3), keepers(3));
    let mut funded = vec![
        (bad_sender.address(), 1_000_000u64),
        (good_sender.address(), 1_000_000),
    ];
    funded.extend(
        bad_keepers
            .iter()
            .chain(&good_keepers)
            .map(|(key, _)| (key.address(), 10_000u64)),
    );
    let fixture = fixture(&funded);

    let len = usize::try_from(sealed_budget() * 3 / 5 / maya_vm::gas::CODE_BYTE_FUEL).expect("len");
    let data = "a".repeat(len);
    let bad = wasm(&format!(
        r#"(module (import "env" "no_such_host_function" (func))
            (memory (export "memory") 1) (data "{data}")
            (func (export "invoke") (param i32) (result i64) (i64.const 0)))"#
    ));
    let good = wasm(&format!(
        r#"(module (memory (export "memory") 1) (data "{data}")
            (func (export "invoke") (param i32) (result i64) (i64.const 0)))"#
    ));
    let (bad_envelope, bad_id) = fixture.seal(&contract_deploy(bad), &bad_sender, 0, 5);
    let (good_envelope, good_id) = fixture.seal(&contract_deploy(good.clone()), &good_sender, 0, 5);
    fixture
        .apply(vec![bad_envelope, good_envelope], 1)
        .expect("include");

    let mut reveal = fixture.shares(&bad_id, 5, 3, &bad_keepers);
    reveal.extend(fixture.shares(&good_id, 5, 3, &good_keepers));
    fixture.apply(reveal, 5).expect("the reveal block applies");

    let nonce = u64::from_le_bytes(good_id[..8].try_into().expect("8 bytes"));
    let deployed =
        custom_l1_node::core::payload::derive_contract_id(&good_sender.address(), nonce, &good);
    assert!(
        fixture.db.get_code(&deployed).expect("read").is_none(),
        "the failed deployment's compile must have used the budget the second needed"
    );
}

#[test]
fn a_sealed_call_over_the_sealed_budget_is_refused_before_it_runs() {
    // Before: a sealed call that trapped at once was charged its whole
    // `gas_limit`, so one envelope naming the block cap voided every sealed
    // call after it at that height.
    let (trap_sender, honest_sender) = ordered_senders(0);
    let deployer = generate_signing_key().expect("key");
    let (trap_keepers, honest_keepers) = (keepers(3), keepers(3));
    let mut funded = vec![
        (trap_sender.address(), 1_000_000u64),
        (honest_sender.address(), 1_000_000),
        (deployer.address(), 1_000_000),
    ];
    funded.extend(
        trap_keepers
            .iter()
            .chain(&honest_keepers)
            .map(|(key, _)| (key.address(), 10_000u64)),
    );
    let fixture = fixture(&funded);
    let ids = deploy_plain(&fixture, &deployer, &[wasm(TRAP_WAT), wasm(WRITER_WAT)], 1);

    let (trap, trap_id) = fixture.seal(&contract_call(ids[0], block_cap()), &trap_sender, 0, 5);
    let (honest, honest_id) = fixture.seal(&contract_call(ids[1], 5_000_000), &honest_sender, 0, 5);
    fixture.apply(vec![trap, honest], 2).expect("include");

    let mut reveal = fixture.shares(&trap_id, 5, 3, &trap_keepers);
    reveal.extend(fixture.shares(&honest_id, 5, 3, &honest_keepers));
    fixture.apply(reveal, 5).expect("the reveal block applies");
    assert!(wrote(&fixture, &ids[1]), "the honest sealed call must run");
}

// ---------------------------------------------------------------------------
// a revealed swap's rank in a full batch (DEX-3)
// ---------------------------------------------------------------------------

/// What a full pair's batch did with a revealed swap whose `Seal` paid
/// `seal_fee`, every plaintext intent in the batch having paid [`FLOOD_FEE`].
struct FullBatchReveal {
    /// Quote asset the revealed swap received.
    victim_out: u64,
    /// Native coin the victim spent after the seal block: the swap's input if
    /// the reveal took a slot, nothing if it was outbid.
    victim_swapped: u64,
    /// Native coin the flooders spent in the reveal block.
    flood_spent: u64,
    /// The weight the envelope record carried into the reveal block.
    recorded_fee: U256,
}

/// Fee every plaintext intent in the full batch pays.
const FLOOD_FEE: u64 = 50_000;
/// A pair's batch: `MAX_BATCH_INTENTS`.
const BATCH: u64 = 256;
/// One sender's share of it.
const SHARE: u64 = 16;
/// Each flooder's swap input.
const SWAP_IN: u64 = 1_000;
/// The revealed swap's input.
const VICTIM_IN: u64 = 20_000;

/// A transaction from `key` that pays `fee` to the collector.
fn paying(kind: TxKind, nonce: u64, key: &HybridSigningKey, fee: u64) -> Transaction {
    let mut tx = Transaction::with_kind(kind, nonce);
    tx.outputs = vec![TxOutput {
        amount: primitive_types::U256::from(fee),
        recipient: FEE_COLLECTOR,
    }];
    tx.sign(key, &common::test_chain()).expect("sign");
    tx
}

fn revealed_swap_meets_a_full_batch(seal_fee: u64) -> FullBatchReveal {
    let maker = generate_signing_key().expect("key");
    let victim = generate_signing_key().expect("key");
    let flooders: Vec<HybridSigningKey> = (0..BATCH / SHARE)
        .map(|_| generate_signing_key().expect("key"))
        .collect();
    let keepers = keepers(3);

    let maker_address = maker.address();
    let mut funded = vec![
        (maker_address, 1_000_000_000u64),
        (victim.address(), 1_000_000u64),
    ];
    funded.extend(flooders.iter().map(|key| (key.address(), 1_000_000u64)));
    funded.extend(keepers.iter().map(|(key, _)| (key.address(), 1_000_000u64)));
    let fixture = fixture(&funded);

    let asset = derive_asset_id(&maker_address, 0, &symbol("USD"));
    let pair = derive_pair_id(&NATIVE_ASSET, &asset, 30);
    fixture
        .apply(
            vec![
                signed(
                    TxKind::RegisterAsset(AssetRegistration {
                        symbol: symbol("USD"),
                        total_supply: primitive_types::U256::from(4_000_000_000u64),
                    }),
                    0,
                    &maker,
                ),
                signed(
                    TxKind::CreatePool(PoolCreation {
                        asset_a: NATIVE_ASSET,
                        asset_b: asset,
                        lp_fee_bps: 30,
                        amount_a: primitive_types::U256::from(100_000_000u64),
                        amount_b: primitive_types::U256::from(400_000_000u64),
                    }),
                    1,
                    &maker,
                ),
            ],
            1,
        )
        .expect("market");

    // Fees on from here, so every intent's weight is the fee its transaction
    // paid, the `Seal` that carries the revealed swap included.
    let record = FeeRecord {
        base_fee: maya_dex::Amount::from_u64(1),
        min_base_fee: maya_dex::Amount::from_u64(1),
        target_block_bytes: 1_000_000,
        change_denominator: 8,
    };
    fixture
        .db
        .raw_put_for_test(FEE_KEY, &record.encode())
        .expect("fees on");

    let swap = |amount: u64| {
        TxKind::Swap(SwapRequest {
            pair,
            direction: Direction::BaseToQuote.tag(),
            amount_in: primitive_types::U256::from(amount),
            min_out: primitive_types::U256::from(0),
            deadline: 10,
        })
    };
    let (sealed, id) = fixture.seal(&swap(VICTIM_IN), &victim, 0, 4);
    let envelope = paying(sealed.kind, 0, &victim, seal_fee);
    fixture.apply(vec![envelope], 2).expect("include");
    let recorded_fee = fixture
        .db
        .pending_envelope(4, &id)
        .expect("read")
        .expect("envelope is pending")
        .fee;
    let victim_before = fixture.balance(&victim.address());

    // The batch is full before the reveal runs, every plaintext intent paying
    // `FLOOD_FEE`.
    let mut reveal = Vec::new();
    for flooder in &flooders {
        for nonce in 0..SHARE {
            reveal.push(paying(swap(SWAP_IN), nonce, flooder, FLOOD_FEE));
        }
    }
    let payload =
        maya_mev::SealedPayload::decode(&fixture.stored_ciphertext(&id, 4)).expect("decode");
    for (secret, (key, nonce)) in fixture.secrets.iter().zip(&keepers) {
        let share = secret.decryption_share(&payload).expect("share");
        reveal.push(paying(
            TxKind::RevealShare(RevealShare {
                envelope: id,
                member: share.index,
                share: share.share.to_bytes(),
                proof: share.proof.encode(),
            }),
            *nonce,
            key,
            FLOOD_FEE,
        ));
    }
    let flood_before: u64 = flooders.iter().map(|f| fixture.balance(&f.address())).sum();
    fixture.apply(reveal, 4).expect("reveal block");

    let victim_out: u64 = fixture
        .db
        .asset_balance(&asset, &victim.address())
        .expect("balance")
        .try_into()
        .expect("fits u64");
    let flood_spent = flood_before
        - flooders
            .iter()
            .map(|f| fixture.balance(&f.address()))
            .sum::<u64>();
    FullBatchReveal {
        victim_out,
        victim_swapped: victim_before - fixture.balance(&victim.address()),
        flood_spent,
        recorded_fee,
    }
}

#[test]
fn a_revealed_swap_whose_seal_paid_more_evicts_the_cheapest_plaintext_intent() {
    let outcome = revealed_swap_meets_a_full_batch(2 * FLOOD_FEE);
    assert_eq!(
        outcome.recorded_fee,
        U256::from(2 * FLOOD_FEE),
        "the envelope record carries what its Seal paid the collector"
    );
    assert!(
        outcome.victim_out > 0,
        "the revealed swap took a place in the full batch"
    );
    assert_eq!(
        outcome.victim_swapped, VICTIM_IN,
        "its input went into escrow"
    );
    assert_eq!(
        outcome.flood_spent,
        (BATCH - 1) * SWAP_IN + BATCH * FLOOD_FEE,
        "exactly one plaintext intent was evicted, and its input refunded"
    );
}

#[test]
fn a_revealed_swap_whose_seal_paid_less_is_outbid_like_any_lower_bid() {
    // A reveal is weighed by the fee its `Seal` paid (ADR-154 section 2). At
    // `U256::MAX` an envelope paying the minimum evicted a plaintext intent
    // that paid far more, and 64 of them emptied a block's route slots.
    let outcome = revealed_swap_meets_a_full_batch(FLOOD_FEE / 2);
    assert_eq!(outcome.recorded_fee, U256::from(FLOOD_FEE / 2));
    assert_eq!(outcome.victim_out, 0, "the outbid reveal did not trade");
    assert_eq!(
        outcome.victim_swapped, 0,
        "an outbid reveal is a no-op: nothing taken, so nothing to refund"
    );
    assert_eq!(
        outcome.flood_spent,
        BATCH * SWAP_IN + BATCH * FLOOD_FEE,
        "no plaintext intent was evicted"
    );
}

#[test]
fn an_envelope_record_round_trips_its_seal_fee_and_refuses_trailing_bytes() {
    let record = EnvelopeRecord {
        sender: [7u8; 32],
        fee: U256::MAX - U256::from(1u8),
        ciphertext: vec![1, 2, 3],
    };
    let bytes = record.encode();
    assert_eq!(EnvelopeRecord::decode(&bytes).expect("decode"), record);

    let mut longer = bytes.clone();
    longer.push(0);
    assert!(EnvelopeRecord::decode(&longer).is_err(), "trailing byte");
    assert!(
        EnvelopeRecord::decode(&bytes[..bytes.len() - 1]).is_err(),
        "truncated"
    );
}

/// The envelope record's layout changed (the Seal fee, ADR-154 §2) with no
/// reader for the older one, and settling an undecodable record fails the
/// block. That is safe only while no chain can hold an older record, which
/// needs a sealed committee, which only a genesis installs. This pins that no
/// genesis the repository ships sets one (#699 review); a genesis that turns
/// the sealed mempool on starts with the current layout. The mainnet genesis
/// is not in the tree yet: the ceremony writes it, and neither the ceremony
/// nor `maya2c-genesis` has a code path that sets `sealed`. When it lands,
/// add it here.
#[test]
fn no_shipped_genesis_installs_a_sealed_committee() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let shipped = ["docs/site/public/testnet/genesis.json"];
    for path in shipped {
        let text = std::fs::read_to_string(root.join(path)).expect(path);
        let json: serde_json::Value = serde_json::from_str(&text).expect(path);
        assert!(
            json.get("sealed").is_none(),
            "{path} installs a sealed committee: an envelope record written \
             before ADR-154 §2 could exist on that chain"
        );
    }
}
