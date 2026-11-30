//! Transfers against a verified witness, by the node's rules.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use maya_stateless_core::{
    AccountState, Blake3, Defect, Error, Key, Value, VerifiedTree, Violation, apply_transfer,
    sparse,
};
use primitive_types::U256;

fn key(byte: u8) -> Key {
    *blake3::hash(&[byte]).as_bytes()
}

fn account(balance: u64, nonce: u64) -> Value {
    AccountState {
        balance: U256::from(balance),
        nonce,
    }
    .encode()
}

fn state(tree: &VerifiedTree<[u8; 32]>, key: &Key) -> AccountState {
    tree.get(key)
        .expect("opened")
        .map(|value| AccountState::decode(&value).expect("kind 0"))
        .unwrap_or_default()
}

fn tree(accounts: &[(Key, Value)], touched: &[Key]) -> VerifiedTree<[u8; 32]> {
    let mut set = accounts.to_vec();
    set.sort_unstable_by_key(|leaf| leaf.0);
    let root = sparse::root(&Blake3, &set).expect("root");
    sparse::open(&Blake3, &set, touched)
        .expect("open")
        .verify(&Blake3, |digest| *digest == root)
        .expect("verify")
}

#[test]
fn the_account_encoding_is_balance_then_nonce_little_endian() {
    let encoded = AccountState {
        balance: U256::from(1u64),
        nonce: 2,
    }
    .encode();
    // ADR-046: a 32-byte little-endian U256 balance, then the u64 nonce;
    // ADR-155: then auth kind 0.
    let mut one = [0u8; 32];
    one[0] = 1;
    assert_eq!(encoded[..32], one);
    assert_eq!(encoded[32..40], 2u64.to_le_bytes());
    assert_eq!(encoded[40..], [0]);
    assert_eq!(
        AccountState::decode(&encoded).unwrap(),
        AccountState {
            balance: U256::from(1u64),
            nonce: 2
        }
    );
}

#[test]
fn a_transfer_debits_credits_creates_and_bumps_the_nonce() {
    let (alice, bob, carol) = (key(1), key(2), key(3));
    let mut tree = tree(
        &[(alice, account(100, 4)), (bob, account(5, 0))],
        &[alice, bob, carol],
    );

    apply_transfer(
        &mut tree,
        alice,
        4,
        [(bob, U256::from(30u64)), (carol, U256::from(20u64))],
    )
    .expect("apply");

    assert_eq!(
        state(&tree, &alice),
        AccountState {
            balance: U256::from(50u64),
            nonce: 5
        }
    );
    assert_eq!(
        state(&tree, &bob),
        AccountState {
            balance: U256::from(35u64),
            nonce: 0
        }
    );
    assert_eq!(
        state(&tree, &carol),
        AccountState {
            balance: U256::from(20u64),
            nonce: 0
        }
    );
}

#[test]
fn a_self_transfer_reads_the_debited_balance_back() {
    let alice = key(1);
    let mut tree = tree(&[(alice, account(10, 0))], &[alice]);
    apply_transfer(&mut tree, alice, 0, [(alice, U256::from(10u64))]).expect("apply");
    assert_eq!(
        state(&tree, &alice),
        AccountState {
            balance: U256::from(10u64),
            nonce: 1
        }
    );
}

#[test]
fn a_transfer_with_no_outputs_still_spends_the_nonce() {
    let alice = key(1);
    let mut tree = tree(&[(alice, account(10, 0))], &[alice]);
    apply_transfer(&mut tree, alice, 0, []).expect("apply");
    assert_eq!(
        state(&tree, &alice),
        AccountState {
            balance: U256::from(10u64),
            nonce: 1
        }
    );
}

#[test]
fn a_sender_that_does_not_exist_reads_as_zero_and_can_send_nothing() {
    let (ghost, bob) = (key(9), key(2));
    let mut tree = tree(&[], &[ghost, bob]);
    apply_transfer(&mut tree, ghost, 0, []).expect("zero-value transfer");
    assert_eq!(
        apply_transfer(&mut tree, ghost, 1, [(bob, U256::from(1u64))]),
        Err(Error::Invalid(Violation::InsufficientBalance {
            key: ghost,
            required: U256::from(1u64),
            available: U256::from(0u64),
        }))
    );
}

#[test]
fn a_wrong_nonce_is_a_violation() {
    let (alice, bob) = (key(1), key(2));
    let mut tree = tree(&[(alice, account(10, 3))], &[alice, bob]);
    let error = apply_transfer(&mut tree, alice, 2, [(bob, U256::from(1u64))]).expect_err("nonce");
    assert!(error.is_invalid());
    assert_eq!(
        error,
        Error::Invalid(Violation::Nonce {
            key: alice,
            expected: 3,
            actual: 2
        })
    );
}

#[test]
fn an_output_total_past_u64_or_a_credit_past_u256_is_a_violation() {
    // Outputs and balances are 256-bit (ADR-046): the output total overflows
    // only past U256::MAX, and so does a credit.
    let (alice, bob) = (key(1), key(2));
    let full = AccountState {
        balance: U256::MAX,
        nonce: 0,
    }
    .encode();
    let mut tree = tree(&[(alice, account(u64::MAX, 0)), (bob, full)], &[alice, bob]);
    assert_eq!(
        apply_transfer(&mut tree, alice, 0, [(bob, U256::MAX), (bob, U256::one())]),
        Err(Error::Invalid(Violation::Overflow { key: alice }))
    );
    assert_eq!(
        apply_transfer(&mut tree, alice, 0, [(bob, U256::from(1u64))]),
        Err(Error::Invalid(Violation::Overflow { key: bob }))
    );
}

#[test]
fn a_recipient_the_witness_does_not_open_is_unverifiable_not_invalid() {
    let (alice, bob) = (key(1), key(2));
    let others: Vec<(Key, Value)> = (10..80).map(|byte| (key(byte), account(1, 0))).collect();
    let mut accounts = others.clone();
    accounts.push((alice, account(10, 0)));
    let mut tree = tree(&accounts, &[alice]);

    let error =
        apply_transfer(&mut tree, alice, 0, [(bob, U256::from(1u64))]).expect_err("unopened");
    assert!(!error.is_invalid());
    assert_eq!(error, Error::Unverifiable(Defect::Unopened { key: bob }));
}

#[test]
fn a_leaf_of_an_auth_kind_this_build_does_not_execute_is_refused_not_rewritten() {
    // ADR-155 / ROOT-1: a record of any auth kind but 0 is refused at decode,
    // never read as kind 0. A stateless verifier that spent such a leaf under
    // kind-0 rules, and wrote it back as kind 0, would compute a post-root no
    // full node computes. It cannot decide the block, so it says so.
    let (alice, bob) = (key(1), key(2));
    let mut kind_one = account(100, 0);
    kind_one[40] = 1;
    let refused = |e: &Error| matches!(e, Error::Unverifiable(Defect::Ineligible(_)));

    let mut as_sender = tree(&[(alice, kind_one), (bob, account(0, 0))], &[alice, bob]);
    let err = apply_transfer(&mut as_sender, alice, 0, [(bob, U256::from(1u64))]).unwrap_err();
    assert!(refused(&err), "sender: {err:?}");

    let mut as_recipient = tree(&[(alice, account(100, 0)), (bob, kind_one)], &[alice, bob]);
    let err = apply_transfer(&mut as_recipient, alice, 0, [(bob, U256::from(1u64))]).unwrap_err();
    assert!(refused(&err), "recipient: {err:?}");
    assert_eq!(
        AccountState::decode(&kind_one).unwrap_err(),
        Error::Unverifiable(Defect::Ineligible("account auth kind other than 0")),
    );
}
