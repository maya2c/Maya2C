//! Register `cheap-stake-takeover` (ADR-185): registration is permissionless,
//! so without a limit a party that bonds twice the committee's stake holds
//! two thirds of it one boundary later, and can then refuse the upgrade that
//! would add a limit. The churn cap lets at most 1/8 of the committee's stake
//! enter per epoch and, separately, 1/8 leave by withdrawal; the activation
//! delay keeps new stake out of the committee for `activation_delay_epochs`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use maya_staking::{Amount, CHURN_DIVISOR, Params, Participation, Staking};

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

/// `n` honest validators of 1,000 each (the mainnet bond), seated. The
/// first committee enters uncapped: there is no stake yet to take over.
fn seated(params: Params, n: u8) -> Staking {
    let mut s = Staking::new(params).unwrap();
    for i in 1..=n {
        s.register(account(i), id(i), a(1_000), 0).unwrap();
    }
    for _ in 0..=params.activation_delay_epochs {
        boundary(&mut s);
    }
    assert_eq!(s.active.len(), usize::from(n));
    assert!(s.entering.is_empty());
    s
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

fn at_least_two_thirds((theirs, total): (Amount, Amount)) -> bool {
    theirs.checked_mul(a(3)).unwrap() >= total.checked_mul(a(2)).unwrap()
}

/// Seven honest validators at 1,000; the attacker registers 100 more at
/// 1,000 in one epoch, fourteen times the committee's stake. Returns the
/// number of boundaries until the attacker held two thirds of the
/// committee's voting stake, checking at each that what entered stayed
/// within 1/8 of the committee that ended, and that all of it entered in the
/// end.
fn flood(params: Params) -> Option<u64> {
    let mut s = seated(params, 7);
    let attacker: Vec<[u8; 32]> = (100..200).map(id).collect();
    for (n, who) in (100u8..200).zip(&attacker) {
        s.register(account(n), *who, a(1_000), 0).unwrap();
    }
    let mut reached = None;
    for epoch in 1..=80u64 {
        let before = s.committee_stake();
        let budget = before.checked_div(a(CHURN_DIVISOR)).unwrap();
        let (theirs_before, _) = share(&s, &attacker);
        boundary(&mut s);
        let (theirs, total) = share(&s, &attacker);
        // Nothing honest left, so what the attacker gained is what entered.
        let entered = theirs.saturating_sub(theirs_before);
        assert!(
            entered <= budget,
            "epoch {epoch}: {entered:?} entered, cap {budget:?}"
        );
        if reached.is_none() && at_least_two_thirds((theirs, total)) {
            reached = Some(epoch);
        }
    }
    // Paced, never refused.
    assert!(s.entering.is_empty());
    for who in &attacker {
        assert_eq!(s.voting_stake(who), a(1_000));
    }
    reached
}

#[test]
fn cheap_stake_takeover_a_registration_flood_takes_many_epochs_to_reach_two_thirds() {
    // Before the cap all of it counted at the next boundary. (9/8)^k >= 3
    // first at k = 10: the cap is a fraction of a committee the attacker is
    // joining, so it compounds, and ten boundaries is what it buys.
    assert_eq!(
        flood(Params::DEVNET),
        Some(10),
        "boundaries to 2/3, no delay"
    );
}

#[test]
fn cheap_stake_takeover_the_launch_delay_adds_its_epochs_to_the_flood() {
    // The launch rules: a delay of one unbonding period (7 epochs). Nothing
    // enters until the boundary into the ready epoch, the seventh.
    let launch = Params {
        activation_delay_epochs: Params::DEVNET.unbonding_epochs,
        ..Params::DEVNET
    };
    assert_eq!(flood(launch), Some(16), "boundaries to 2/3, launch delay");
}

#[test]
fn cheap_stake_takeover_new_stake_waits_the_activation_delay() {
    let params = Params {
        activation_delay_epochs: Params::DEVNET.unbonding_epochs,
        ..Params::DEVNET
    };
    let mut s = seated(params, 7);
    let bonded_in = s.epoch;
    s.register(account(100), id(100), a(1_000), 0).unwrap();
    // Bonded, held and slashable from now; voting from the delay's end.
    assert_eq!(s.validators[&id(100)].self_bond, a(1_000));
    assert_eq!(s.voting_stake(&id(100)), Amount::ZERO);
    while s.epoch < bonded_in + params.activation_delay_epochs - 1 {
        boundary(&mut s);
        assert!(!s.active.contains(&id(100)), "seated in epoch {}", s.epoch);
        assert!(s.ranked().iter().all(|r| r.id != id(100)));
    }
    boundary(&mut s);
    assert_eq!(s.epoch, bonded_in + params.activation_delay_epochs);
    assert!(s.active.contains(&id(100)));
    // And then only the cap's share of it: 7,000 / 8.
    assert_eq!(s.voting_stake(&id(100)), a(875));
}

#[test]
fn cheap_stake_takeover_a_new_validator_does_not_count_toward_the_floor_before_it_enters() {
    let params = Params {
        activation_delay_epochs: 3,
        ..Params::DEVNET
    };
    let mut s = seated(params, 4);
    s.register(account(9), id(9), a(1_000), 0).unwrap();
    // Four eligible members and one that has not entered: a whole exit
    // still holds the floor and waits.
    s.unbond(account(4), id(4), a(1_000)).unwrap();
    assert!(s.exits.contains(&id(4)));
    assert!(s.unbonding.is_empty());
}

#[test]
fn withdrawals_leave_at_most_an_eighth_of_the_committee_per_epoch_in_queue_order() {
    // Sixteen at 1,000: the cap is 1/8 of the committee as it stands, 2,000
    // before the first exit and 1,875 after it.
    let mut s = seated(Params::DEVNET, 16);
    for i in 1..=8 {
        s.unbond(account(i), id(i), a(1_000)).unwrap();
    }
    // One starts at once; seven wait, still bonded and seated.
    assert_eq!(s.unbonding.len(), 1);
    assert_eq!(s.leaving.len(), 7);
    assert_eq!(s.validators[&id(3)].self_bond, a(1_000));
    let mut left_order = vec![id(1)];
    let mut previous = s.committee_stake();
    for _ in 0..20 {
        let budget = s.churn_budget().unwrap();
        boundary(&mut s);
        let now = s.committee_stake();
        let dropped = previous.checked_sub(now).unwrap();
        // One whole validator may exceed the cap alone; never two.
        assert!(
            dropped <= budget.max(a(1_000)),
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
    // Seven at 1,000: the cap is 875, below one validator.
    let mut s = seated(Params::DEVNET, 7);
    s.unbond(account(1), id(1), a(1_000)).unwrap();
    s.unbond(account(2), id(2), a(1_000)).unwrap();
    assert_eq!(s.unbonding.len(), 1);
    assert_eq!(s.leaving.len(), 1);
    boundary(&mut s);
    assert!(!s.active.contains(&id(1)));
    assert!(s.active.contains(&id(2)));
    boundary(&mut s);
    assert!(!s.active.contains(&id(2)));
    assert!(s.leaving.is_empty());
}

#[test]
fn stake_that_never_entered_leaves_at_once_and_costs_the_cap_nothing() {
    let params = Params {
        activation_delay_epochs: 7,
        ..Params::DEVNET
    };
    let mut s = seated(params, 7);
    s.bond_more(account(1), id(1), a(5_000)).unwrap();
    s.unbond(account(1), id(1), a(5_000)).unwrap();
    assert_eq!(s.unbonding.len(), 1);
    assert!(s.entering.is_empty());
    assert!(s.leaving.is_empty());
    assert_eq!(s.left, Amount::ZERO);
}

#[test]
fn a_slash_while_a_withdrawal_waits_shrinks_it_and_the_boundary_still_admits_it() {
    let mut s = seated(Params::DEVNET, 7);
    s.unbond(account(1), id(1), a(1_000)).unwrap();
    s.unbond(account(2), id(2), a(1_000)).unwrap();
    assert_eq!(s.leaving.len(), 1);
    s.slash_double_sign(id(2)).unwrap();
    // A tombstone's bond never leaves: its waiting withdrawal is gone.
    assert!(s.leaving.is_empty());
    s.delegate(account(50), id(3), a(400)).unwrap();
    boundary(&mut s);
    s.unbond(account(4), id(4), a(1_000)).unwrap();
    s.undelegate(account(50), id(3), a(400)).unwrap();
    assert_eq!(s.leaving.len(), 1);
    // Half the delegation burns with the validator; the waiting
    // withdrawal shrinks with it and is admitted without an error.
    s.slash_double_sign(id(3)).unwrap();
    assert_eq!(s.leaving.len(), 1);
    // This epoch's cap went to validator 4's whole exit, so the withdrawal
    // waits a boundary (its tombstone is held at the floor, still seated).
    boundary(&mut s);
    assert_eq!(s.leaving.len(), 1);
    boundary(&mut s);
    assert!(s.leaving.is_empty());
    assert!(!s.delegations.contains_key(&(account(50), id(3))));
}
