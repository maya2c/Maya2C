//! The random fee tip every offered fee carries (hook X6, `docs/wallet-fee-tip.md`).
//!
//! The rule is a wallet rule, not a consensus one: the chain accepts any fee at
//! or above `base_fee x size` and keeps the excess as a tip (spec/04 FEE-5,
//! FEE-7). What these tests pin is that the wallet's offered fees have uniform
//! low 32 bits, that the overpay stays below 2^32 base units, and that the tip
//! never wraps or reorders the tiers.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use maya_wallet_core::payment::{
    FEE_TIP_BITS, FeeTier, fee_tip, offered_fee_tiers, priced_fee_tiers, tipped_fee_tiers,
};
use maya_wallet_core::wallet::FeeQuote;
use primitive_types::U256;

/// About the size of a hybrid-signed transfer, in bytes; the exact figure does
/// not matter to the tip.
const SIZE: u64 = 13_000;

/// `2^FEE_TIP_BITS`, the exclusive bound on a tip.
fn tip_bound() -> U256 {
    U256::one() << FEE_TIP_BITS
}

/// The low `FEE_TIP_BITS` bits of a fee.
fn low_bits(fee: U256) -> U256 {
    fee & (tip_bound() - U256::one())
}

#[test]
fn the_tip_width_is_32_bits_and_tiny_against_the_coin() {
    // spec/tests/units.json: 24 decimals, so 2^32 base units is under
    // 4.3 x 10^-15 of a coin, and far below the 1 MAYA fee cap.
    assert_eq!(FEE_TIP_BITS, 32);
    assert!(tip_bound() < U256::from(10u64).pow(U256::from(10u8)));
    assert!(tip_bound() < U256::from(maya_amount::ONE_COIN));
}

#[test]
fn a_drawn_tip_is_below_the_bound() {
    for _ in 0..1024 {
        assert!(fee_tip().expect("entropy") < tip_bound());
    }
}

#[test]
fn a_given_tip_is_added_to_every_tier_and_keeps_their_order() {
    let base = U256::from(1_000_000_000u64);
    let tip = U256::from(0xdead_beefu32);
    let floors = priced_fee_tiers(base, SIZE).expect("priced");
    let tipped = tipped_fee_tiers(base, SIZE, tip).expect("tipped");
    for (floor, fee) in floors.iter().zip(tipped) {
        assert_eq!(fee, *floor + tip);
    }
    assert!(tipped[0] < tipped[1] && tipped[1] < tipped[2]);
}

#[test]
fn a_zero_tip_leaves_the_floors_unchanged() {
    let base = U256::from(7u8);
    assert_eq!(
        tipped_fee_tiers(base, SIZE, U256::zero()).expect("tipped"),
        priced_fee_tiers(base, SIZE).expect("priced")
    );
}

#[test]
fn a_tip_that_would_pass_two_to_the_256_is_refused_not_wrapped() {
    // Priority is 4 x base x size; at base (2^256 - 1) / 4 and size 1 it is
    // 2^256 - 4, and a tip of 4 passes the top.
    let base = U256::MAX >> 2u8;
    assert!(tipped_fee_tiers(base, 1, U256::from(3u8)).is_ok());
    assert!(tipped_fee_tiers(base, 1, U256::from(4u8)).is_err());
}

#[test]
fn two_quotes_of_one_transfer_differ_in_the_low_32_bits() {
    // Same base fee, same size: only the tip differs. Two draws collide with
    // probability 2^-32, so a failure here means the tip is not random.
    let base = U256::from(1_000_000_000u64);
    let first = offered_fee_tiers(base, SIZE).expect("offered");
    let second = offered_fee_tiers(base, SIZE).expect("offered");
    for (a, b) in first.iter().zip(second) {
        assert_ne!(
            low_bits(*a),
            low_bits(b),
            "fees {a} and {b} share their low bits"
        );
    }
}

#[test]
fn every_overpay_is_below_two_to_the_32_and_the_mean_is_near_half_of_it() {
    // A uniform tip on [0, 2^32) has mean 2^31 and standard deviation
    // 2^32 / sqrt(12). Over 4096 draws the sample mean deviates by about
    // 2^32 / sqrt(12 * 4096), under 2^26, so the band [2^30, 3 * 2^30] is
    // more than 16 deviations wide on either side of 2^31.
    const DRAWS: u64 = 4096;
    let base = U256::from(1_000_000_000u64);
    let floors = priced_fee_tiers(base, SIZE).expect("priced");
    let mut total = U256::zero();
    for _ in 0..DRAWS {
        let offered = offered_fee_tiers(base, SIZE).expect("offered");
        let overpay = offered[1] - floors[1];
        assert!(overpay < tip_bound(), "overpay {overpay} reached 2^32");
        // One tip per quote: every tier carries the same overpay.
        assert_eq!(offered[0] - floors[0], overpay);
        assert_eq!(offered[2] - floors[2], overpay);
        total += overpay;
    }
    let mean = total / U256::from(DRAWS);
    assert!(mean < tip_bound(), "mean overpay {mean}");
    let quarter = tip_bound() >> 2u8;
    assert!(
        mean > quarter && mean < quarter * 3,
        "mean overpay {mean} is not near 2^31"
    );
}

// --- what the desktop wallet shows ----------------------------------------
//
// `fee_options` in `src-tauri` hands `FeeQuote::offered_fees` straight to the
// screen, so these pin the desktop wallet's half of X6 in a crate CI tests.

fn quote(active: bool) -> FeeQuote {
    FeeQuote {
        active,
        base_fee: U256::from(1_000_000_000u64),
        collector: "00".repeat(32),
    }
}

#[test]
fn the_desktop_tiers_on_a_fee_chain_carry_one_fresh_tip() {
    let quote = quote(true);
    let floors = priced_fee_tiers(quote.base_fee, SIZE).expect("priced");
    let first = quote.offered_fees(SIZE).expect("offered");
    let second = quote.offered_fees(SIZE).expect("offered");
    assert_eq!(first.map(|(tier, _)| tier), FeeTier::all());
    let overpay = first[0].1 - floors[0];
    assert!(overpay < tip_bound(), "overpay {overpay} reached 2^32");
    for ((tier, fee), floor) in first.iter().zip(floors) {
        assert_eq!(*fee - floor, overpay, "{tier:?} carries the shared tip");
    }
    for ((_, a), (_, b)) in first.iter().zip(second) {
        assert_ne!(
            low_bits(*a),
            low_bits(b),
            "fees {a} and {b} share their low bits"
        );
    }
}

#[test]
fn the_desktop_tiers_with_fees_off_are_the_fixed_suggestions() {
    // Nothing is required where fees are off, and the size is not read.
    let offered = quote(false).offered_fees(0).expect("offered");
    for (tier, fee) in offered {
        assert_eq!(fee, tier.suggested_fee());
    }
}
