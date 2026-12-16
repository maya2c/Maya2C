//! Register `cheap-stake-takeover` (ADR-185, amended 2026-12-16):
//! registration is permissionless, so without a limit a party that bonds
//! twice the committee's stake holds two thirds of it one boundary later, and
//! can then refuse the upgrade that would add a limit.
//!
//! The genesis committee is the bootstrap committee until a written opening
//! time; after it, at most 1/833 of the committee's stake may enter per hour
//! of certified time and, separately, that much leave by withdrawal; and new
//! stake waits `min_stake_age_secs` of certified time before it votes. Every
//! window is time, never a block or epoch count.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use maya_staking::{
    Amount, CHURN_PERIOD_SECS, MAX_CHURN_ELAPSED_SECS, MIN_CONTROL_NOTICE_SECS, Params,
    Participation, StakeError, Staking,
};

/// The certified time registration opens in these tests.
const OPEN: u64 = 1_800_000_000;
/// One hour, the period the cap is a rate over.
const HOUR: u64 = CHURN_PERIOD_SECS;
/// A seat's bond: large enough that integer rounding of the budget is small.
const BOND: u64 = 1_000_000;

fn a(n: u64) -> Amount {
    Amount::from_u64(n)
}

fn id(n: u8) -> [u8; 32] {
    [n; 32]
}

fn account(n: u8) -> [u8; 32] {
    let mut out = [0xA0; 32];
    out[0] = n;
    out
}

fn boundary(s: &mut Staking) {
    s.end_epoch(&Participation::default(), Amount::ZERO)
        .unwrap();
}

/// An hour of certified time, then a boundary: a one-hour epoch.
fn hour(s: &mut Staking) {
    let t = s.clock + HOUR;
    s.observe_time(t);
    boundary(s);
}

/// The launch shape: a bootstrap committee until [`OPEN`], and new stake
/// waiting `age` seconds.
fn launch(age: u64) -> Params {
    Params {
        min_stake_age_secs: age,
        opening_time: OPEN,
        ..Params::DEVNET
    }
}

/// `n` validators of [`BOND`], seated as genesis seats them (registration
/// open while it does, then the opening time set), with the clock at `now`.
fn seated_at(params: Params, n: u8, now: u64) -> Staking {
    let mut s = Staking::new(Params {
        opening_time: 0,
        min_stake_age_secs: 0,
        ..params
    })
    .unwrap();
    for i in 1..=n {
        s.register(account(i), id(i), a(BOND), 0).unwrap();
    }
    boundary(&mut s);
    assert_eq!(s.active.len(), usize::from(n));
    assert!(s.entering.is_empty());
    s.params = params;
    s.observe_time(now);
    s
}

fn seated(params: Params, n: u8) -> Staking {
    seated_at(params, n, OPEN)
}

/// The attacker's share of the committee's voting stake, as (attacker, total).
fn share(s: &Staking, attacker: &[[u8; 32]]) -> (Amount, Amount) {
    let mut theirs = Amount::ZERO;
    let mut total = Amount::ZERO;
    for member in &s.active {
        let w = s.voting_stake(member);
        total = total.checked_add(w).unwrap();
        if attacker.contains(member) {
            theirs = theirs.checked_add(w).unwrap();
        }
    }
    (theirs, total)
}

fn at_least((theirs, total): (Amount, Amount), num: u64, den: u64) -> bool {
    theirs.checked_mul(a(den)).unwrap() >= total.checked_mul(a(num)).unwrap()
}

/// Seven honest seats; at the opening the attacker registers 100 more, over
/// fourteen times the committee's stake, and hourly boundaries follow.
/// Returns the hours until the attacker held a third and two thirds of the
/// committee's voting stake, checking at each boundary that what entered
/// stayed within the hour's budget.
fn flood(params: Params) -> (u64, u64) {
    let mut s = seated(params, 7);
    let attacker: Vec<[u8; 32]> = (100..200).map(id).collect();
    for (n, who) in (100u8..200).zip(&attacker) {
        s.register(account(n), *who, a(BOND), 0).unwrap();
    }
    let (mut third, mut two_thirds) = (None, None);
    for h in 1..=3_000u64 {
        let (theirs_before, _) = share(&s, &attacker);
        let t = s.clock + HOUR;
        s.observe_time(t);
        let budget = s.churn_budget().unwrap();
        boundary(&mut s);
        let (theirs, total) = share(&s, &attacker);
        // Nothing honest left, so what the attacker gained is what entered.
        let entered = theirs.saturating_sub(theirs_before);
        assert!(
            entered <= budget,
            "hour {h}: {entered:?} entered, cap {budget:?}"
        );
        if third.is_none() && at_least((theirs, total), 1, 3) {
            third = Some(h);
        }
        if at_least((theirs, total), 2, 3) {
            two_thirds = Some(h);
            break;
        }
    }
    // Paced, never refused: every attacker seat is still bonded.
    for who in &attacker {
        assert_eq!(s.validators[who].self_bond, a(BOND));
    }
    (third.unwrap(), two_thirds.unwrap())
}

#[test]
fn cheap_stake_takeover_registration_waits_for_the_opening_time() {
    let mut s = seated_at(launch(0), 7, OPEN - 10);
    // The bootstrap committee: no new seat before the opening, whatever the
    // bond, while its own seats may still top up.
    assert_eq!(
        s.register(account(100), id(100), a(BOND), 0),
        Err(StakeError::NotOpen)
    );
    s.bond_more(account(1), id(1), a(10)).unwrap();
    s.observe_time(OPEN - 1);
    assert_eq!(
        s.register(account(100), id(100), a(BOND), 0),
        Err(StakeError::NotOpen)
    );
    s.observe_time(OPEN);
    s.register(account(100), id(100), a(BOND), 0).unwrap();
}

#[test]
fn cheap_stake_takeover_a_flood_needs_two_weeks_for_a_third_and_longer_than_the_upgrade_lead_for_two_thirds()
 {
    // 1/833 per hour compounds on the committee the attacker joins:
    // ln 1.5 / ln(1 + 1/833) is about 338 hours, ln 3 / ln(1 + 1/833) about
    // 916. Integer rounding only slows it.
    let (third, two_thirds) = flood(launch(0));
    assert!(third >= 14 * 24, "a third after {third} hours");
    assert!(
        two_thirds > 30 * 24,
        "two thirds after {two_thirds} hours, inside the 30-day upgrade lead"
    );
    // And not stalled: the queue moves at the stated rate.
    assert!(third <= 345 && two_thirds <= 925, "{third} / {two_thirds}");
}

#[test]
fn cheap_stake_takeover_the_minimum_age_adds_its_hours_to_the_flood() {
    let (third, two_thirds) = flood(launch(0));
    let (aged_third, aged_two_thirds) = flood(launch(MIN_CONTROL_NOTICE_SECS));
    // Nothing enters before hour 72, where the unaged flood's first hour
    // entered at hour 1.
    assert_eq!(aged_third, third + 71);
    assert_eq!(aged_two_thirds, two_thirds + 71);
}

#[test]
fn cheap_stake_takeover_the_minimum_age_is_certified_time_not_boundaries() {
    let mut s = seated(launch(MIN_CONTROL_NOTICE_SECS), 7);
    s.register(account(100), id(100), a(BOND), 0).unwrap();
    // Bonded, held and slashable from now; voting from the age's end.
    assert_eq!(s.validators[&id(100)].self_bond, a(BOND));
    assert_eq!(s.voting_stake(&id(100)), Amount::ZERO);
    // A thousand boundaries in no certified time (a committee producing
    // blocks as fast as it can) do not seat it.
    for _ in 0..1_000 {
        boundary(&mut s);
    }
    assert!(!s.active.contains(&id(100)));
    // Seventy-one hours do not either.
    for _ in 0..71 {
        hour(&mut s);
        assert!(!s.active.contains(&id(100)), "seated at {}", s.clock);
        assert!(s.ranked().iter().all(|r| r.id != id(100)));
    }
    hour(&mut s);
    assert!(s.active.contains(&id(100)));
    // And then only the hour's share of it: 7,000,000 × 3,600 ÷ 2,998,800.
    assert_eq!(s.voting_stake(&id(100)), a(8_403));
}

#[test]
fn the_budget_is_a_rate_over_certified_time_and_a_long_stall_counts_one_day() {
    let mut s = seated(launch(0), 7);
    // No time since the boundary: one unit, so nothing is ever stuck at 0.
    assert_eq!(s.churn_budget(), Some(a(1)));
    s.observe_time(OPEN + HOUR);
    assert_eq!(s.churn_budget(), Some(a(8_403)));
    s.observe_time(OPEN + 2 * HOUR);
    assert_eq!(s.churn_budget(), Some(a(16_806)));
    // A week's stall, or a clock pushed forward, lets in one day's share.
    s.observe_time(OPEN + 7 * 24 * HOUR);
    let day = a(7 * BOND * MAX_CHURN_ELAPSED_SECS / (833 * HOUR));
    assert_eq!(s.churn_budget(), Some(day));
    // The clock never runs backwards.
    s.observe_time(OPEN);
    assert_eq!(s.clock, OPEN + 7 * 24 * HOUR);
}

#[test]
fn a_chain_without_a_bootstrap_committee_has_no_cap() {
    // A devnet: no opening time, registration open from the start, no cap.
    let mut s = seated_at(Params::DEVNET, 7, 0);
    assert_eq!(s.churn_budget(), None);
    s.register(account(100), id(100), a(50 * BOND), 0).unwrap();
    boundary(&mut s);
    assert_eq!(s.voting_stake(&id(100)), a(50 * BOND));
}

#[test]
fn cheap_stake_takeover_a_new_validator_does_not_count_toward_the_floor_before_it_enters() {
    let mut s = seated(launch(3 * HOUR), 4);
    s.register(account(9), id(9), a(BOND), 0).unwrap();
    // Four eligible members and one that has not entered: a whole exit
    // still holds the floor and waits.
    s.unbond(account(4), id(4), a(BOND)).unwrap();
    assert!(s.exits.contains(&id(4)));
    assert!(s.unbonding.is_empty());
}

#[test]
fn withdrawals_leave_within_the_hourly_cap_in_queue_order() {
    // Sixteen seats: the hour's budget is far below one seat, so each
    // boundary admits exactly the one whole exit that may exceed it.
    let mut s = seated(launch(0), 16);
    for i in 1..=8 {
        s.unbond(account(i), id(i), a(BOND)).unwrap();
    }
    // One starts at once; seven wait, still bonded and seated.
    assert_eq!(s.unbonding.len(), 1);
    assert_eq!(s.leaving.len(), 7);
    assert_eq!(s.validators[&id(3)].self_bond, a(BOND));
    let mut left_order = vec![id(1)];
    let mut previous = s.committee_stake();
    for _ in 0..20 {
        let t = s.clock + HOUR;
        s.observe_time(t);
        let budget = s.churn_budget().unwrap();
        boundary(&mut s);
        let now = s.committee_stake();
        let dropped = previous.checked_sub(now).unwrap();
        // One whole validator may exceed the cap alone; never two.
        assert!(
            dropped <= budget.max(a(BOND)),
            "{dropped:?} left, cap {budget:?}"
        );
        for u in &s.unbonding {
            if !left_order.contains(&u.validator) {
                left_order.push(u.validator);
            }
        }
        previous = now;
    }
    assert!(s.leaving.is_empty());
    assert_eq!(left_order, (1..=8).map(id).collect::<Vec<_>>());
}

#[test]
fn a_single_exit_larger_than_the_cap_still_leaves_alone_in_its_epoch() {
    let mut s = seated(launch(0), 7);
    s.unbond(account(1), id(1), a(BOND)).unwrap();
    s.unbond(account(2), id(2), a(BOND)).unwrap();
    assert_eq!(s.unbonding.len(), 1);
    assert_eq!(s.leaving.len(), 1);
    hour(&mut s);
    assert!(!s.active.contains(&id(1)));
    assert!(s.active.contains(&id(2)));
    hour(&mut s);
    assert!(!s.active.contains(&id(2)));
    assert!(s.leaving.is_empty());
}

#[test]
fn stake_that_never_entered_leaves_at_once_and_costs_the_cap_nothing() {
    let mut s = seated(launch(MIN_CONTROL_NOTICE_SECS), 7);
    s.bond_more(account(1), id(1), a(5 * BOND)).unwrap();
    s.unbond(account(1), id(1), a(5 * BOND)).unwrap();
    assert_eq!(s.unbonding.len(), 1);
    assert!(s.entering.is_empty());
    assert!(s.leaving.is_empty());
    assert_eq!(s.left, Amount::ZERO);
}

#[test]
fn a_slash_while_a_withdrawal_waits_shrinks_it_and_the_boundary_still_admits_it() {
    let mut s = seated(launch(0), 7);
    s.unbond(account(1), id(1), a(BOND)).unwrap();
    s.unbond(account(2), id(2), a(BOND)).unwrap();
    assert_eq!(s.leaving.len(), 1);
    s.slash_double_sign(id(2)).unwrap();
    // A tombstone's bond never leaves: its waiting withdrawal is gone.
    assert!(s.leaving.is_empty());
    s.delegate(account(50), id(3), a(400_000)).unwrap();
    hour(&mut s);
    s.unbond(account(4), id(4), a(BOND)).unwrap();
    s.undelegate(account(50), id(3), a(400_000)).unwrap();
    assert_eq!(s.leaving.len(), 1);
    // Half the delegation burns with the validator; the waiting
    // withdrawal shrinks with it and is admitted without an error.
    s.slash_double_sign(id(3)).unwrap();
    assert_eq!(s.leaving.len(), 1);
    // This epoch's cap went to validator 4's whole exit, so the withdrawal
    // waits a boundary (its tombstone is held at the floor, still seated).
    hour(&mut s);
    assert_eq!(s.leaving.len(), 1);
    hour(&mut s);
    assert!(s.leaving.is_empty());
    assert!(!s.delegations.contains_key(&(account(50), id(3))));
}
