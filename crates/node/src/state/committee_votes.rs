//! A stake-weighted committee's frozen votes, `k:cmw:<epoch>` (ADR-040 part 2):
//! each member's voting weight (STK-16, STK-22) and whether it holds a seat in
//! the dual quorum's seat measure (CON-20, STK-24).
//!
//! Both are computed once, at the boundary that elects the committee (and at
//! genesis for epoch 0), from one staking state, and frozen together under
//! the state root. Every node, every certificate replay and every light
//! client therefore counts a quorum over the same weights and the same seats,
//! whatever bonds change inside the epoch. Nothing reads a validator's
//! operator after the boundary: the seats are the record.
//!
//! | bytes | value |
//! |---|---|
//! | 8 | member count `n`, little-endian |
//! | 9 × n | per member, committee order: weight (`u64` LE), then seat (one byte, 0 or 1) |
//!
//! The record of the first build carried the weights alone and made every
//! voter a seat. That shape no longer decodes: seat rule (c) is a re-freeze
//! change and needs a re-genesis (Eric 2026-11-28).

use maya_dag_bft::Committee;
use maya_staking::{MAX_SEATS_PER_OPERATOR, Staking, operator_seats};

use crate::core::codec::ByteReader;
use crate::error::{NodeError, Result};
use crate::state::staking::{committee_operators, stake_weights};

/// One member's entry: eight bytes of weight and one of seat.
const MEMBER_BYTES: usize = 9;

/// Each member's weight and seat, committee order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitteeVotes {
    weights: Vec<u64>,
    seats: Vec<bool>,
}

impl CommitteeVotes {
    /// Votes from their parts.
    ///
    /// # Errors
    ///
    /// [`NodeError::Decode`] when `seats` has another length than `weights`,
    /// or gives a seat to a member of weight 0: a member with no say holds
    /// no seat (CON-20).
    pub fn new(weights: Vec<u64>, seats: Vec<bool>) -> Result<Self> {
        if seats.len() != weights.len() {
            return Err(NodeError::Decode(
                "committee seats do not match its weights".to_string(),
            ));
        }
        if weights.iter().zip(&seats).any(|(w, s)| *s && *w == 0) {
            return Err(NodeError::Decode(
                "a committee seat on a member of weight 0".to_string(),
            ));
        }
        Ok(Self { weights, seats })
    }

    /// Votes where every voter holds a seat: the seat rule's result when no
    /// operator runs more voters than it has seats for.
    #[must_use]
    pub fn every_voter_seated(weights: Vec<u64>) -> Self {
        let seats = weights.iter().map(|w| *w > 0).collect();
        Self { weights, seats }
    }

    /// The votes of `active`, in committee order, as `staking` stands: the
    /// capped stake weights (STK-16, STK-22), then the seats (STK-24): the
    /// first [`MAX_SEATS_PER_OPERATOR`] voters of each operator, in committee
    /// order, hold its seats, and where that makes fewer than four the seat
    /// floor seats further voters until four do or every voter does
    /// ([`operator_seats`]).
    #[must_use]
    pub fn of_committee(staking: &Staking, active: &[[u8; 32]]) -> Self {
        let weights = stake_weights(staking, active);
        let members = committee_operators(staking, active)
            .into_iter()
            .zip(&weights)
            .map(|(operator, w)| (operator, *w > 0));
        let seats = operator_seats(members, MAX_SEATS_PER_OPERATOR);
        Self { weights, seats }
    }

    /// Each member's weight, committee order.
    #[must_use]
    pub fn weights(&self) -> &[u64] {
        &self.weights
    }

    /// Whether each member holds a seat, committee order.
    #[must_use]
    pub fn seats(&self) -> &[bool] {
        &self.seats
    }

    /// Number of members.
    #[must_use]
    pub fn len(&self) -> usize {
        self.weights.len()
    }

    /// Whether the record names no member.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.weights.is_empty()
    }

    /// The engine's committee for these votes: every quorum the node, its
    /// certificate replay, its checkpoints and the light client count goes
    /// through it (CON-20).
    ///
    /// # Errors
    ///
    /// [`NodeError::Decode`] when the engine refuses the votes: more members
    /// than a `u16` names, weights that are all 0, or voters none of which
    /// holds a seat. Each would make a threshold vacuous.
    pub fn committee(&self) -> Result<Committee> {
        Committee::seated(self.weights.clone(), self.seats.clone()).ok_or_else(|| {
            NodeError::Decode(
                "committee votes the engine refuses: over u16 members, no weight, or no seat"
                    .to_string(),
            )
        })
    }

    /// The record's bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + MEMBER_BYTES * self.len());
        out.extend_from_slice(&(self.len() as u64).to_le_bytes());
        for (w, s) in self.weights.iter().zip(&self.seats) {
            out.extend_from_slice(&w.to_le_bytes());
            out.push(u8::from(*s));
        }
        out
    }

    /// Decodes a record.
    ///
    /// # Errors
    ///
    /// [`NodeError::Decode`] on malformed bytes, a seat byte other than 0 or
    /// 1, trailing bytes, or a seat on a member of weight 0.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = ByteReader::new(bytes);
        let n = r.read_collection_len(MEMBER_BYTES)?;
        let mut weights = Vec::with_capacity(n);
        let mut seats = Vec::with_capacity(n);
        for _ in 0..n {
            weights.push(r.read_u64()?);
            seats.push(match r.read_u8()? {
                0 => false,
                1 => true,
                other => {
                    return Err(NodeError::Decode(format!(
                        "committee seat byte {other}, expected 0 or 1"
                    )));
                }
            });
        }
        r.finish()?;
        Self::new(weights, seats)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use maya_staking::{Amount, Params};

    fn staking_with(members: &[(u8, u8, u64)]) -> (Staking, Vec<[u8; 32]>) {
        let mut s = Staking::new(Params::DEVNET).unwrap();
        for (id, operator, stake) in members {
            s.register([*operator; 32], [*id; 32], Amount::from_u64(*stake), 0)
                .unwrap();
        }
        let active = members.iter().map(|(id, _, _)| [*id; 32]).collect();
        (s, active)
    }

    #[test]
    fn a_record_round_trips_and_refuses_what_it_cannot_mean() {
        let votes = CommitteeVotes::new(vec![9, 0, 7], vec![true, false, false]).unwrap();
        let bytes = votes.encode();
        assert_eq!(bytes.len(), 8 + 3 * MEMBER_BYTES);
        assert_eq!(CommitteeVotes::decode(&bytes).unwrap(), votes);
        let mut bad_byte = bytes.clone();
        bad_byte[8 + 8] = 2;
        assert!(CommitteeVotes::decode(&bad_byte).is_err(), "seat byte 2");
        let mut seat_on_zero = bytes.clone();
        seat_on_zero[8 + MEMBER_BYTES + 8] = 1;
        assert!(CommitteeVotes::decode(&seat_on_zero).is_err());
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(CommitteeVotes::decode(&trailing).is_err());
        // The first build's shape: weights only. It must not be read as votes.
        let mut old = 3u64.to_le_bytes().to_vec();
        for w in [9u64, 0, 7] {
            old.extend_from_slice(&w.to_le_bytes());
        }
        assert!(CommitteeVotes::decode(&old).is_err());
        assert!(CommitteeVotes::new(vec![1], vec![]).is_err());
    }

    /// STK-24 on the chain's own state: one operator's three validators
    /// hold one seat, the first of them in committee order.
    #[test]
    fn an_operator_holds_one_seat_for_all_its_validators() {
        let (s, active) = staking_with(&[
            (1, 0xA1, 10_000),
            (2, 0xA2, 10_000),
            (3, 0xA3, 10_000),
            (4, 0xA4, 10_000),
            (5, 0xEE, 1_000),
            (6, 0xEE, 1_000),
            (7, 0xEE, 1_000),
        ]);
        let votes = CommitteeVotes::of_committee(&s, &active);
        assert_eq!(votes.seats(), [true, true, true, true, true, false, false]);
        assert!(votes.weights().iter().all(|w| *w > 0), "every member votes");
        let c = votes.committee().unwrap();
        assert_eq!((c.seats(), c.count_quorum()), (5, 4));
        assert!(c.is_quorum(0..4), "the four honest operators go on");
    }

    /// A single-operator committee (a test net, a stagenet): one seat by
    /// rule (c) alone, four with the seat floor (dual-quorum review
    /// 2026-11-29), so it survives one validator offline.
    #[test]
    fn a_committee_of_one_operator_holds_four_seats() {
        let members: Vec<(u8, u8, u64)> = (1..=7).map(|i| (i, 0x42, 10_000)).collect();
        let (s, active) = staking_with(&members);
        let votes = CommitteeVotes::of_committee(&s, &active);
        assert_eq!(votes.seats(), [true, true, true, true, false, false, false]);
        let c = votes.committee().unwrap();
        assert_eq!((c.seats(), c.count_quorum()), (4, 3));
        assert!(c.is_quorum(1..7), "one seat holder offline");
        assert!(c.weight_of(2..7) >= c.quorum());
        assert!(!c.is_quorum(2..7), "two seat holders offline");
    }

    /// Dual-quorum review 2026-11-29, finding 1, on the chain's own state:
    /// one operator's four validators and a newcomer under a fresh address
    /// that never comes online. Without the seat floor they were two seats
    /// (`f_n` = 0) and the absent newcomer stopped every quorum; with it the
    /// operator holds three of four and the four go on without it.
    #[test]
    fn an_absent_newcomer_beside_one_operator_cannot_stop_a_quorum() {
        let (s, active) = staking_with(&[
            (1, 0x42, 10_000),
            (2, 0x42, 10_000),
            (3, 0x42, 10_000),
            (4, 0x42, 10_000),
            (5, 0xEE, 1_000),
        ]);
        let votes = CommitteeVotes::of_committee(&s, &active);
        assert_eq!(votes.seats(), [true, true, true, false, true]);
        let c = votes.committee().unwrap();
        assert!(
            c.is_quorum([0, 1, 2, 3]),
            "the four go on without the newcomer"
        );
    }

    /// STK-22 with STK-24: a held tombstone has weight 0 and so no seat, and
    /// its operator's seat passes to that operator's next voter. Here the
    /// tombstone comes first in committee order, as it can after the
    /// empty-committee fallback keeps an old committee.
    #[test]
    fn a_tombstone_holds_no_seat_and_its_operator_seats_its_next_voter() {
        let (mut s, active) = staking_with(&[
            (1, 0xA1, 10_000),
            (2, 0xA2, 10_000),
            (3, 0xA3, 10_000),
            (4, 0xA3, 10_000),
        ]);
        s.active.clone_from(&active);
        s.slash_double_sign([3; 32]).unwrap();
        let votes = CommitteeVotes::of_committee(&s, &[[3; 32], [1; 32], [2; 32], [4; 32]]);
        assert_eq!(votes.weights()[0], 0, "the tombstone has no say");
        assert_eq!(votes.seats(), [false, true, true, true]);
        // An operator whose only member is a tombstone has no seat at all.
        let alone = CommitteeVotes::of_committee(&s, &[[1; 32], [2; 32], [3; 32]]);
        assert_eq!(alone.seats(), [true, true, false]);
    }
}
