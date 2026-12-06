//! Owner decision 2026-11-30 #22: STK-23's refill draws only from
//! validators with proven liveness.
//!
//! The refill term of `entry_limit` (`MIN_COMMITTEE − seated`, past the
//! growth term) is the one the fault budget does not cover: it once let
//! never-online newcomers hold most of a four-seat committee. With a
//! liveness set given, an unproven newcomer may take only a growth slot.
//! The node passes no set yet (`Participation::proven_live` is `None`), so
//! these tests pin the staking rule, not a node behaviour.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use maya_staking::{Amount, Params, Participation, Staking, entry_limit, growth_limit};

fn a(n: u64) -> Amount {
    Amount::from_u64(n)
}

fn id(n: u8) -> [u8; 32] {
    [n; 32]
}

/// A payout address per validator, so every validator is its own operator
/// and its own seat (STK-24).
fn account(n: u8) -> [u8; 32] {
    [0xA0 ^ n; 32]
}

/// Two members left at 10,000 each, so `seated` is 2: `entry_limit(2)` is
/// 2 and its growth term 1, one refill slot past it. Three candidates
/// outrank them: 3 at 20,000, 4 at 15,000, 5 at 12,000.
fn shrunk_committee() -> Staking {
    let mut s = Staking::new(Params::DEVNET).unwrap();
    for (n, bond) in [
        (1, 10_000),
        (2, 10_000),
        (3, 20_000),
        (4, 15_000),
        (5, 12_000),
    ] {
        s.register(account(n), id(n), a(bond), 0).unwrap();
    }
    s.active = vec![id(1), id(2)];
    assert_eq!(entry_limit(2), 2);
    assert_eq!(growth_limit(2), 1);
    s
}

/// Ends the epoch with both members online, under `proven_live`.
fn boundary(s: &mut Staking, proven_live: Option<BTreeSet<[u8; 32]>>) -> Vec<[u8; 32]> {
    let expected: BTreeMap<_, _> = s.active.iter().map(|v| (*v, 10)).collect();
    let authored = expected.clone();
    s.end_epoch(
        &Participation {
            rounds: 10,
            expected,
            authored,
            proven_live,
        },
        Amount::ZERO,
    )
    .unwrap()
    .active
}

fn sorted(mut ids: Vec<[u8; 32]>) -> Vec<[u8; 32]> {
    ids.sort_unstable();
    ids
}

#[test]
fn without_a_liveness_source_stk23_is_unchanged() {
    // Two refill slots, filled by stake: 3 and 4, whether or not they were
    // ever online. This is the behaviour decision 22 closes once the node
    // has a source.
    let mut s = shrunk_committee();
    let next = boundary(&mut s, None);
    assert_eq!(sorted(next), vec![id(1), id(2), id(3), id(4)]);
}

#[test]
fn a_never_online_candidate_takes_no_refill_slot_and_a_live_one_does() {
    // 3 and 4 never proved liveness; 5 did. 3 takes the growth slot (the
    // fault budget's newcomer), 4 is refused the refill slot, and 5, the
    // lowest stake of the three, takes it.
    let mut s = shrunk_committee();
    let next = boundary(&mut s, Some(BTreeSet::from([id(5)])));
    assert_eq!(sorted(next), vec![id(1), id(2), id(3), id(5)]);
    assert!(!s.active.contains(&id(4)), "the never-online newcomer");
}

#[test]
fn with_no_live_candidate_only_the_growth_slot_is_filled() {
    let mut s = shrunk_committee();
    let next = boundary(&mut s, Some(BTreeSet::new()));
    assert_eq!(sorted(next), vec![id(1), id(2), id(3)]);
}

#[test]
fn live_candidates_fill_both_slots_in_stake_order() {
    // Every candidate live: the ranking decides, as without the gate, and
    // the limit still binds (5 is not admitted).
    let mut s = shrunk_committee();
    let all = BTreeSet::from([id(3), id(4), id(5)]);
    let next = boundary(&mut s, Some(all));
    assert_eq!(sorted(next), vec![id(1), id(2), id(3), id(4)]);
}

#[test]
fn liveness_never_admits_past_the_entry_limit() {
    // Two live candidates and one unproven, all outranking the members: two
    // join, not three. 3 (unproven) takes the growth slot first in rank, 4
    // the refill slot, and live 5 finds no slot left: proof of liveness
    // narrows who refills, it adds no slot.
    let mut s = shrunk_committee();
    let next = boundary(&mut s, Some(BTreeSet::from([id(4), id(5)])));
    assert_eq!(sorted(next), vec![id(1), id(2), id(3), id(4)]);
}

#[test]
fn a_full_committee_is_not_changed_by_the_gate() {
    // Seven seats: entry_limit(7) = growth_limit(7) = 1, no refill term, so
    // an unproven newcomer joins exactly as it did.
    let mut s = Staking::new(Params::DEVNET).unwrap();
    for n in 1..=8 {
        let bond = if n == 8 { 50_000 } else { 10_000 };
        s.register(account(n), id(n), a(bond), 0).unwrap();
    }
    s.active = (1..=7).map(id).collect();
    assert_eq!(entry_limit(7), growth_limit(7));
    let next = boundary(&mut s, Some(BTreeSet::new()));
    assert!(next.contains(&id(8)), "{next:?}");
}
