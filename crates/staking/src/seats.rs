//! Seats per operator in the seat measure of the dual quorum (STK-24, CON-20;
//! Eric 2026-11-28, seat rule (c)).
//!
//! A quorum needs two thirds of the stake weight and two thirds of the seats
//! (CON-20). Counted one seat per validator, an operator that registers many
//! minimum-bond validators holds as many seats: enough, left offline, to stop
//! finality for good (a halted chain reaches no boundary that would jail
//! them), or, added to stake held at the 20% cap on a few addresses, to
//! finalize alone. Here an operator holds at most
//! [`MAX_SEATS_PER_OPERATOR`] seats however many validators it registers.
//!
//! The operator is the validator record's `operator` address: the account
//! that bonded the validator and receives its commission, the identity the
//! 20% weight cap groups by (STK-16) and `cargo xtask genesis-check` counts.
//! The registrant chooses it. A party that registers each validator under a
//! fresh address is as many operators here as it is for the weight cap, so
//! this rule binds a party that names one address; seats under fresh
//! addresses still cost `min_self_bond` each and join at the STK-23 rate.
//!
//! Which validator holds an operator's seat is fixed for the epoch, so the
//! seat measure is a sum over one subset of the committee and two quorums
//! still overlap in more than `f_n` seats (ADR-040 amendment 2026-11-28).
//!
//! Consensus-critical: integers only, and the one map is used for lookups,
//! never iterated, so the result is a function of the order it is given.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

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

/// Which members hold a seat, in the order given (committee order): a member
/// holds one when it is a voter (positive weight) and fewer than
/// `max_per_operator` earlier voters of its operator hold one. A member that
/// is not a voter never holds one, so a held tombstone's seat goes to the
/// next voter of its operator, if any.
#[must_use]
pub fn operator_seats(
    members: impl IntoIterator<Item = (Address, bool)>,
    max_per_operator: usize,
) -> Vec<bool> {
    let mut held: BTreeMap<Address, usize> = BTreeMap::new();
    members
        .into_iter()
        .map(|(operator, voter)| {
            if !voter {
                return false;
            }
            let n = held.entry(operator).or_insert(0);
            let seat = *n < max_per_operator;
            if seat {
                *n += 1;
            }
            seat
        })
        .collect()
}

/// Seats a set of voters holds together, one entry per voter naming its
/// operator: the sum over operators of `min(its voters, max_per_operator)`.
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
        let members = [
            (op(1), true),
            (op(2), true),
            (op(1), true),
            (op(1), false), // a held tombstone: no weight, no seat
            (op(3), false),
            (op(3), true), // the seat passes to its operator's next voter
        ];
        assert_eq!(
            operator_seats(members, 1),
            [true, true, false, false, false, true]
        );
        assert_eq!(
            operator_seats(members, 2),
            [true, true, true, false, false, true]
        );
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
        assert_eq!(seat_count([op(9); 100], MAX_SEATS_PER_OPERATOR), 1);
        assert_eq!(seat_count([op(9); 100], 4), 4);
        assert_eq!(seat_count(Vec::new(), MAX_SEATS_PER_OPERATOR), 0);
        let mixed = [op(1), op(2), op(1), op(3), op(2), op(1)];
        assert_eq!(seat_count(mixed, 1), 3);
        assert_eq!(seat_count(mixed, 2), 5);
    }
}
