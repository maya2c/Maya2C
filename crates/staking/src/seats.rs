//! Seats per operator in the seat measure of the dual quorum (STK-24, CON-20;
//! Eric 2026-11-28, seat rule (c)), and the seat floor that keeps four of
//! them (dual-quorum review 2026-11-29).
//!
//! A quorum needs two thirds of the stake weight and two thirds of the seats
//! (CON-20). Counted one seat per validator, an operator that registers many
//! minimum-bond validators holds as many seats: enough, left offline, to stop
//! finality for good (a halted chain reaches no boundary that would jail
//! them), or, added to stake held at the 20% cap on a few addresses, to
//! finalize alone. Here an operator holds at most
//! [`MAX_SEATS_PER_OPERATOR`] seats however many validators it registers.
//!
//! **The seat floor.** Counted that way alone, a committee whose voters
//! share fewer than [`MIN_COMMITTEE`] operators has fewer than four seats
//! and `f_n` = 0: one seat offline stops finality, one newcomer under a fresh
//! address that never comes online stops it for good, and the floors that
//! keep four *validators* eligible (CON-07, S-033) keep no fault budget. So
//! while fewer than `MIN_COMMITTEE` voters hold seats, further voters do:
//! every operator's next voter in committee order, round by round, until
//! `MIN_COMMITTEE` hold seats or every voter does. A committee then holds at
//! least `min(MIN_COMMITTEE, voters)` seats, so four eligible validators are
//! four seats, and from `MIN_COMMITTEE` operators up the floor adds nothing.
//! Its cost: below four operators one operator holds more than one seat. In
//! a committee of two operators where one has a single voter and the other
//! three or more, the other holds three of the four seats, a seat quorum
//! (STK-24 states it).
//!
//! The operator is the validator record's `operator` address: the account
//! that bonded the validator and receives its commission, the identity the
//! 20% weight cap groups by (STK-16) and `cargo xtask genesis-check` counts.
//! The registrant chooses it. A party that registers each validator under a
//! fresh address is as many operators here as it is for the weight cap, so
//! this rule binds a party that names one address; seats under fresh
//! addresses still cost `min_self_bond` each and join at the STK-23 rate.
//!
//! Which validators hold seats is fixed for the epoch, so the seat measure
//! is a sum over one subset of the committee and two quorums still overlap
//! in more than `f_n` seats (ADR-040 amendment 2026-11-28).
//!
//! Consensus-critical: integers only, and the one map is used for lookups,
//! never iterated, so the result is a function of the order it is given.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::epoch::MIN_COMMITTEE;
use crate::types::Address;

/// Most seats one operator holds in the seat measure (STK-24).
///
/// One, so the seat measure counts operators: to stop finality a party needs
/// more than a third of the operators as well as of the weight, and the two
/// measures count the same identity. It is also the only value at which one
/// operator never holds more than the single seat fault of the smallest
/// committee the floor keeps: four other operators and it make n = 5 and
/// `f_n` = 1, so it must hold at most one seat. A compiled constant: no
/// parameter machinery governs a consensus value of this kind (invariant 34
/// covers the upgrade schedule only), and changing it is a re-freeze.
pub const MAX_SEATS_PER_OPERATOR: usize = 1;

const _: () = assert!(
    MAX_SEATS_PER_OPERATOR >= 1,
    "an operator with a voter holds a seat"
);

/// Which members hold a seat, in the order given (committee order).
///
/// A member that is not a voter (weight 0: a held tombstone) never holds
/// one. A voter's *place* is how many voters of its own operator come
/// before it. A voter holds a seat when its place is below
/// `max_per_operator`, so a held tombstone's seat goes to its operator's
/// next voter, if any. Then the seat floor: while fewer than
/// [`MIN_COMMITTEE`] voters hold seats, the voters at place
/// `max_per_operator` are seated in committee order, then those at the next
/// place, and so on, until `MIN_COMMITTEE` hold seats or every voter does.
#[must_use]
pub fn operator_seats(
    members: impl IntoIterator<Item = (Address, bool)>,
    max_per_operator: usize,
) -> Vec<bool> {
    let mut voters_of: BTreeMap<Address, usize> = BTreeMap::new();
    let places: Vec<Option<usize>> = members
        .into_iter()
        .map(|(operator, voter)| {
            if !voter {
                return None;
            }
            let n = voters_of.entry(operator).or_insert(0);
            let place = *n;
            *n += 1;
            Some(place)
        })
        .collect();
    let mut seats: Vec<bool> = places
        .iter()
        .map(|p| p.is_some_and(|p| p < max_per_operator))
        .collect();
    let mut seated = seats.iter().filter(|s| **s).count();
    let mut place = max_per_operator;
    while seated < MIN_COMMITTEE {
        let mut found = false;
        for (seat, p) in seats.iter_mut().zip(&places) {
            if seated == MIN_COMMITTEE {
                break;
            }
            if *p == Some(place) {
                *seat = true;
                seated += 1;
                found = true;
            }
        }
        // An operator's places run 0, 1, 2, … without a gap: no voter at
        // this place means none at any later one.
        if !found {
            break;
        }
        place += 1;
    }
    seats
}

/// Seats a set of voters holds together, one entry per voter naming its
/// operator: the sum over operators of `min(its voters, max_per_operator)`,
/// raised to `min(MIN_COMMITTEE, voters)` by the seat floor.
#[must_use]
pub fn seat_count(operators: impl IntoIterator<Item = Address>, max_per_operator: usize) -> usize {
    operator_seats(operators.into_iter().map(|o| (o, true)), max_per_operator)
        .into_iter()
        .filter(|s| *s)
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op(n: u8) -> Address {
        [n; 32]
    }

    #[test]
    fn the_first_voters_of_an_operator_hold_its_seats_in_committee_order() {
        // Four operators, so the seat floor adds nothing.
        let members = [
            (op(1), true),
            (op(2), true),
            (op(1), true),
            (op(1), false), // a held tombstone: no weight, no seat
            (op(3), false),
            (op(3), true), // the seat passes to its operator's next voter
            (op(4), true),
        ];
        assert_eq!(
            operator_seats(members, 1),
            [true, true, false, false, false, true, true]
        );
        assert_eq!(
            operator_seats(members, 2),
            [true, true, true, false, false, true, true]
        );
    }

    /// Dual-quorum review 2026-11-29, findings 1 and 2: below four
    /// operators rule (c) alone leaves fewer than four seats and `f_n` = 0.
    #[test]
    fn the_seat_floor_seats_further_voters_until_four_hold_seats() {
        // One operator: its first four voters in committee order.
        assert_eq!(
            operator_seats([(op(9), true); 7], MAX_SEATS_PER_OPERATOR),
            [true, true, true, true, false, false, false]
        );
        assert_eq!(
            seat_count([op(9); 100], MAX_SEATS_PER_OPERATOR),
            MIN_COMMITTEE
        );
        // Every operator's second voter, in committee order, before any
        // operator's third: the fourth seat goes to the last member.
        let two = [
            (op(1), true),
            (op(2), true),
            (op(1), true),
            (op(1), true),
            (op(2), true),
        ];
        assert_eq!(operator_seats(two, 1), [true, true, true, false, true]);
        // A member of weight 0 is never seated, by the floor either.
        let tombstone = [
            (op(1), true),
            (op(1), false),
            (op(1), true),
            (op(1), true),
            (op(1), true),
        ];
        assert_eq!(
            operator_seats(tombstone, 1),
            [true, false, true, true, true]
        );
        // Fewer than four voters: every voter holds one.
        let few = [(op(1), true), (op(1), true), (op(2), true), (op(3), false)];
        assert_eq!(operator_seats(few, 1), [true, true, true, false]);
        // The floor after two per operator.
        assert_eq!(
            operator_seats(
                [(op(1), true), (op(1), true), (op(1), true), (op(2), true)],
                2
            ),
            [true; 4]
        );
    }

    /// Every committee of up to six members over up to four operators: the
    /// seats are rule (c)'s, plus the fewest further voters that make
    /// `min(MIN_COMMITTEE, voters)`, taken by place and then committee order.
    #[test]
    fn the_seat_floor_on_every_small_committee() {
        for max in [1, 2] {
            for n in 0..=6u32 {
                for code in 0..8u32.pow(n) {
                    let members: Vec<(Address, bool)> = (0..n)
                        .map(|i| {
                            let digit = (code / 8u32.pow(i)) % 8;
                            (op(u8::try_from(digit % 4).unwrap_or(0)), digit >= 4)
                        })
                        .collect();
                    check_floor(&members, max);
                }
            }
        }
    }

    fn check_floor(members: &[(Address, bool)], max: usize) {
        let seats = operator_seats(members.iter().copied(), max);
        // Voters of each member's own operator before it.
        let place: Vec<usize> = (0..members.len())
            .map(|i| {
                members[..i]
                    .iter()
                    .filter(|(o, v)| *v && *o == members[i].0)
                    .count()
            })
            .collect();
        let voter = |i: usize| members[i].1;
        let voters = (0..members.len()).filter(|i| voter(*i)).count();
        let base = (0..members.len())
            .filter(|i| voter(*i) && place[*i] < max)
            .count();
        let seated = seats.iter().filter(|s| **s).count();
        assert_eq!(seated, base.max(MIN_COMMITTEE.min(voters)), "{members:?}");
        for i in 0..members.len() {
            assert!(!seats[i] || voter(i), "a seat on weight 0: {members:?}");
            if voter(i) && place[i] < max {
                assert!(seats[i], "rule (c) seat missing: {members:?}");
            }
            // The floor never passes over a voter at an earlier place, or an
            // earlier member at the same place, for a later one.
            if voter(i) && !seats[i] {
                for j in 0..members.len() {
                    if seats[j] && place[j] >= max {
                        assert!(
                            (place[j], j) < (place[i], i),
                            "floor out of order: {members:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn a_cap_larger_than_any_operator_seats_every_voter() {
        let members: Vec<(Address, bool)> = (0..40u8).map(|i| (op(i % 5), i % 7 != 0)).collect();
        let voters: Vec<bool> = members.iter().map(|(_, v)| *v).collect();
        for cap in [8, 40, 41, usize::MAX] {
            assert_eq!(
                operator_seats(members.iter().copied(), cap),
                voters,
                "cap {cap}"
            );
        }
        // Each operator has 8 members, 6 or 7 of them voters.
        assert_eq!(seat_count(members.iter().map(|(o, _)| *o), 3), 15);
    }

    #[test]
    fn one_operator_is_one_seat_however_many_validators_it_runs() {
        // Beside three other operators, a hundred validators are one seat.
        let mut many = vec![op(9); 100];
        many.extend([op(1), op(2), op(3)]);
        assert_eq!(seat_count(many.clone(), MAX_SEATS_PER_OPERATOR), 4);
        assert_eq!(seat_count(many, 4), 7);
        assert_eq!(seat_count(Vec::new(), MAX_SEATS_PER_OPERATOR), 0);
        let mixed = [op(1), op(2), op(1), op(3), op(2), op(1), op(4)];
        assert_eq!(seat_count(mixed, 1), 4);
        assert_eq!(seat_count(mixed, 2), 6);
    }
}
