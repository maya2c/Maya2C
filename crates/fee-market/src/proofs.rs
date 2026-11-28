//! Kani harnesses for the fee rules.
//!
//! ```text
//! cargo kani -p maya-fee-market
//! ```
//!
//! What is worth proving is not that a fee is computed — the tests do that —
//! but that **no input creates or destroys a unit**, and that the base fee
//! cannot fall below its floor or step down faster than its denominator.

use crate::base_fee::next_base_fee;
use crate::limits::MAX_BASE_FEE_PER_BYTE;
use crate::split::split;
use crate::supply::Supply;
use maya_amount::Amount;

fn any_amount() -> Amount {
    Amount([kani::any(), kani::any(), kani::any(), kani::any()])
}

/// A symbolic `u32` widened to `u64`: the high 32 bits are structurally zero,
/// so CBMC builds 32-bit-wide products and divisors, not 64-bit symbolic ones.
///
/// Block sizes and targets are below `MAX_BLOCK_BYTES` (5 MiB, 2^23), and the
/// change denominator is a validated config value. Bounded, and said so; the
/// 256-bit fee and floor stay full width.
fn any_u32_as_u64() -> u64 {
    u64::from(kani::any::<u32>())
}

/// Proves the split for every 256-bit fee and tip, and every treasury share
/// from 0 to 65 535 basis points. `split` clamps above `BPS` (10 000), so the
/// clamp is inside the range; the validated share is at most
/// `MAX_TREASURY_BPS` (5 000). A 64-bit symbolic share made the 512-bit
/// product a 256-by-64 symbolic multiplier, which did not finish in CBMC
/// (nightly 2026-11-09). With this 16-bit share the harness still gave no
/// verdict in 30 min (WSL, 2026-11-10): the division by 10 000 is the
/// obstacle, so this harness is listed in kani-heavy.yml. Shares above 65 535 take the same `min` clamp; the
/// unit test `a_treasury_share_above_one_hundred_percent_cannot_create_value`
/// pins it at 50 000, and `no_unit_is_created_or_lost_across_a_wide_sweep`
/// sweeps the 256-bit fees.
#[kani::proof]
fn a_split_conserves_every_unit() {
    let fee = any_amount();
    let tip = any_amount();
    let bps = u64::from(kani::any::<u16>());
    let s = split(fee, tip, bps);
    assert!(s.total() == fee.checked_add(tip));
    assert!(s.treasury <= fee);
}

/// The floor holds and a fall is at most one denominator's share, for every
/// 256-bit parent fee and floor, and every size, target and denominator below
/// 2^32 (see [`any_u32_as_u64`]). Full-width `u64` inputs made the scale
/// `target * denominator` a 128-bit divisor. The bounded form gave no verdict
/// in about 27 min in WSL (2026-11-10), so it stays in kani-heavy.yml. That
/// run had no unwind bound, so it measured CBMC unrolling, not solving.
// 513: `Wide::long_div` runs at most 512 steps (one per bit of a 512-bit
// dividend) and 513 unwinds it fully; every other loop on this path is
// shorter (the longest is a byte-wise memcmp over at most 64 bytes). With no
// bound CBMC cannot see that `bit_len() <= 512`, and unrolled long_div past
// iteration 5,555 until the runner died (kani-heavy run 46159410839, job
// 141023133956). Kani's unwinding assertions stay on, so a bound that is too
// small fails the proof rather than passing it.
#[kani::proof]
#[kani::unwind(513)]
fn the_base_fee_respects_its_floor_and_its_step() {
    let parent = any_amount();
    let size = any_u32_as_u64();
    let target = any_u32_as_u64();
    let denominator = any_u32_as_u64();
    let floor = any_amount();
    kani::assume(target > 0 && denominator >= 8);
    let next = next_base_fee(parent, size, target, denominator, floor);
    assert!(next >= floor);
    if next < parent {
        // A decrease is bounded by one denominator's worth of the parent.
        let eighth = parent.checked_div(Amount::from_u64(denominator)).unwrap();
        assert!(parent.saturating_sub(next) <= eighth || next == floor);
    }
}

/// The linear rise is at most one denominator's share, and ends at the ceiling
/// (FEE-3 and FEE-6, ADR-076). Size, target and denominator are bounded to
/// below 2^32 as in [`the_base_fee_respects_its_floor_and_its_step`]; the fee
/// stays 256-bit.
// 513, as for the_base_fee_respects_its_floor_and_its_step: unbounded, CBMC
// reached long_div iteration 5,396 before the runner died (kani-heavy run
// 46159410839, job 141023133951).
#[kani::proof]
#[kani::unwind(513)]
fn a_rise_is_one_denominator_share_and_stops_at_the_ceiling() {
    let parent = any_amount();
    let size = any_u32_as_u64();
    let target = any_u32_as_u64();
    let denominator = any_u32_as_u64();
    let floor = any_amount();
    kani::assume(target > 0 && denominator >= 8 && size > target);
    let next = next_base_fee(parent, size, target, denominator, floor);

    let share = parent.checked_div(Amount::from_u64(denominator)).unwrap();
    let one = Amount::from_u64(1);
    assert!(next <= parent.saturating_add(share.max(one)).max(floor));
    assert!(next <= MAX_BASE_FEE_PER_BYTE.max(parent).max(floor));
}

/// The neural rule's envelope, for every gain — and so for every weight file.
///
/// In kani-heavy.yml, not nightly: it runs `next_base_fee` itself (the work of
/// the_base_fee_respects_its_floor_and_its_step, which is heavy) with
/// full-width `u64` size, target and denominator, so the scale is a 128-bit
/// symbolic divisor, plus the neural rule's own two `mul_div`s.
// 513, as for the_base_fee_respects_its_floor_and_its_step: unbounded, CBMC
// reached long_div iteration 5,545 and the runner died after 75 min (nightly
// run 46176326114, job 141075765259).
#[kani::proof]
#[kani::unwind(513)]
fn the_neural_rule_never_leaves_the_envelope() {
    let parent = any_amount();
    let size: u64 = kani::any();
    let target: u64 = kani::any();
    let denominator: u64 = kani::any();
    let floor = any_amount();
    let gain: u64 = kani::any();
    kani::assume(target > 0 && denominator >= 8);
    let next = crate::rule::neural_next_base_fee(parent, size, target, denominator, floor, gain);
    let linear = next_base_fee(parent, size, target, denominator, floor);

    // The producer's lever: no feature a producer writes prices below EIP-1559.
    assert!(next >= linear);
    assert!(next >= floor);
    if size > target {
        // Never falls under a full block; rises at most twice EIP-1559's rise.
        assert!(next >= parent);
        let linear_rise = linear.saturating_sub(parent);
        let bound = core::cmp::max(linear_rise.saturating_add(linear_rise), Amount::from_u64(1));
        assert!(next.saturating_sub(parent) <= bound || next == floor);
    } else if size < target {
        // Never rises under an empty one, except to meet the floor.
        assert!(next <= core::cmp::max(parent, floor));
    } else {
        assert!(next == core::cmp::max(parent, floor));
    }
}

/// 256-bit add and subtract are exact inverses wherever they succeed, and
/// fail exactly where the true result leaves 0..2^256. This is the carry and
/// borrow chain the supply bound rests on.
#[kani::proof]
// 41, not 5: `==` on `Amount` and `Option<Amount>` is a byte-wise memcmp
// over up to 40 bytes. 5 (the limb loops) failed the unwinding check in CI.
#[kani::unwind(41)]
fn amount_add_and_sub_are_exact_inverses() {
    let a = any_amount();
    let b = any_amount();
    match a.checked_add(b) {
        Some(sum) => {
            assert!(sum >= a && sum >= b);
            assert!(sum.checked_sub(b) == Some(a));
        }
        // Overflow happens only when b is more than MAX - a.
        None => assert!(Amount::MAX.checked_sub(a).is_some_and(|room| b > room)),
    }
    match a.checked_sub(b) {
        Some(diff) => assert!(diff.checked_add(b) == Some(a)),
        None => assert!(a < b),
    }
}

/// A burn conserves `total` and moves `circulating` by exactly the burn, for
/// every 256-bit supply, and is refused only when it exceeds what circulates.
#[kani::proof]
// 41, not 5: `==` on `Amount` and `Option<Amount>` is a byte-wise memcmp
// over up to 40 bytes. 5 (the limb loops) failed the unwinding check in CI.
#[kani::unwind(41)]
fn a_burn_moves_only_circulating_and_by_exactly_the_burn() {
    let total = any_amount();
    let circulating = any_amount();
    let burned = any_amount();
    kani::assume(circulating <= total);
    let Ok(supply) = Supply::new(total, circulating) else {
        // The cap is Amount::MAX, so every circulating <= total is accepted.
        panic!("a supply with circulating <= total was refused");
    };
    match supply.after_burn(burned) {
        Ok(after) => {
            assert!(after.total == total);
            assert!(after.circulating.checked_add(burned) == Some(circulating));
        }
        Err(_) => assert!(burned > circulating),
    }
}
