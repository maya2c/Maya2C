//! The watcher's fees carry the random tip every launch-wallet fee carries
//! (hook X6, `docs/wallet-fee-tip.md`): its claims, refunds, locks and
//! allowances are signed with the person's own key, and an allowance is a
//! plain transfer, so a round fee would set them apart.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use custom_l1_node::core::{ChainTag, Transaction, TxKind};
use custom_l1_node::crypto::hybrid::{HybridSigningKey, generate_signing_key};
use maya_htlc_watcher::chain::Fees;
use maya_htlc_watcher::submit::{sign_with_fee, sign_with_fee_tip};
use primitive_types::U256;

const COLLECTOR: [u8; 32] = [0x22; 32];

/// A chain tag for the test's own key. Any tag will do: nothing here is
/// broadcast, and the fee rule does not read it.
fn tag_for(key: &HybridSigningKey) -> ChainTag {
    ChainTag::from_genesis(key.address())
}

fn fees() -> Fees {
    Fees {
        base_fee: U256::from(1_000_000_000u64),
        collector: COLLECTOR,
    }
}

fn fee_of(tx: &Transaction) -> U256 {
    let fee = tx.outputs.last().expect("a fee output");
    assert_eq!(fee.recipient, COLLECTOR);
    fee.amount
}

#[test]
fn a_given_tip_is_added_to_twice_the_base_requirement() {
    let key = generate_signing_key().unwrap();
    let tag = tag_for(&key);
    let untipped = sign_with_fee_tip(
        &TxKind::Transfer,
        vec![],
        0,
        &key,
        &tag,
        Some(fees()),
        U256::zero(),
    )
    .unwrap();
    let size = U256::from(untipped.to_bytes().len());
    assert_eq!(fee_of(&untipped), fees().base_fee * size * 2u8);

    let tip = U256::from(0xdead_beefu32);
    let tipped =
        sign_with_fee_tip(&TxKind::Transfer, vec![], 0, &key, &tag, Some(fees()), tip).unwrap();
    assert_eq!(fee_of(&tipped), fee_of(&untipped) + tip);
    assert_eq!(
        tipped.to_bytes().len(),
        untipped.to_bytes().len(),
        "the fee output is fixed-width, so the tip does not change the size it was priced on"
    );
}

#[test]
fn two_signings_of_one_transaction_differ_in_the_fee_low_32_bits() {
    // Two tips collide with probability 2^-32: a failure here means the
    // watcher's fee is not tipped.
    let key = generate_signing_key().unwrap();
    let tag = tag_for(&key);
    let sign = || sign_with_fee(&TxKind::Transfer, vec![], 0, &key, &tag, Some(fees())).unwrap();
    let (first, second) = (sign(), sign());
    assert_ne!(fee_of(&first).low_u32(), fee_of(&second).low_u32());
    let floor = sign_with_fee_tip(
        &TxKind::Transfer,
        vec![],
        0,
        &key,
        &tag,
        Some(fees()),
        U256::zero(),
    )
    .unwrap();
    for tx in [first, second] {
        let overpay = fee_of(&tx) - fee_of(&floor);
        assert!(
            overpay < U256::one() << 32u8,
            "overpay {overpay} reached 2^32"
        );
    }
}

#[test]
fn with_fees_off_nothing_is_added() {
    let key = generate_signing_key().unwrap();
    let tag = tag_for(&key);
    let tx = sign_with_fee(&TxKind::Transfer, vec![], 0, &key, &tag, None).unwrap();
    assert!(tx.outputs.is_empty(), "no fee output where fees are off");
}
