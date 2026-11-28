//! Property tests for committee thresholds (ADR-039, ADR-040).
//!
//! The two conditions the doc on `Committee::quorum` states, over every
//! equal-weight size and arbitrary stake weights: two quorums overlap in
//! more than the faulty weight (safety), and the weight that is not faulty
//! still reaches a quorum (liveness).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use maya_dag_bft::Committee;
use proptest::prelude::*;

fn check(committee: &Committee, total: u128) -> Result<(), TestCaseError> {
    let (q, f) = (committee.quorum(), committee.faults());
    prop_assert!(total > 3 * f, "f too large: W={total} f={f}");
    prop_assert!(
        2 * q > total + f,
        "quorums may share no honest weight: W={total} q={q} f={f}"
    );
    prop_assert!(
        q <= total - f,
        "honest weight cannot reach quorum: W={total} q={q} f={f}"
    );
    prop_assert!(committee.validity() == f + 1);
    // The seat dimension of the dual quorum (ADR-040 amendment 2026-11-24),
    // counted over the members holding a seat (STK-24): a zero-weight member
    // holds none (third round 5).
    let n = u128::from(committee.seats());
    let (qc, fc) = (
        u128::from(committee.count_quorum()),
        u128::from(committee.count_faults()),
    );
    prop_assert!(n > 3 * fc, "f too large by seats: n={n} f={fc}");
    prop_assert!(
        2 * qc > n + fc,
        "quorums may share no honest seat: n={n} q={qc}"
    );
    prop_assert!(
        qc <= n - fc,
        "honest seats cannot reach quorum: n={n} q={qc}"
    );
    prop_assert!(u128::from(committee.count_validity()) == fc + 1);
    // Every member is a quorum together; the floor never exceeds the voters
    // (with fewer seats than voters the weight alone can need more members
    // than there are seats), and never falls below the seat quorum.
    prop_assert!(committee.is_quorum(0..committee.size()));
    prop_assert!(committee.min_quorum_size() <= committee.voters());
    prop_assert!(committee.min_quorum_size() >= committee.count_quorum());
    Ok(())
}

proptest! {
    #[test]
    fn equal_weight_thresholds_are_safe_and_live(size in 1u16..=512) {
        check(&Committee::new(size), u128::from(size))?;
    }

    #[test]
    fn stake_weight_thresholds_are_safe_and_live(
        weights in prop::collection::vec(1u64..=1_000_000_000, 1..64),
    ) {
        let total = weights.iter().map(|&w| u128::from(w)).sum();
        let committee = Committee::weighted(weights).expect("non-empty, non-zero weights");
        check(&committee, total)?;
    }

    #[test]
    fn zero_weight_seats_change_neither_threshold(
        weights in prop::collection::vec(0u64..=1_000, 1..64),
    ) {
        prop_assume!(weights.iter().any(|w| *w > 0));
        let total = weights.iter().map(|&w| u128::from(w)).sum();
        let voters: Vec<u64> = weights.iter().copied().filter(|w| *w > 0).collect();
        let committee = Committee::weighted(weights).expect("some weight");
        check(&committee, total)?;
        // The same thresholds as the committee of its voters alone.
        let without = Committee::weighted(voters).expect("some weight");
        prop_assert_eq!(committee.quorum(), without.quorum());
        prop_assert_eq!(committee.count_quorum(), without.count_quorum());
        prop_assert_eq!(committee.count_validity(), without.count_validity());
    }

    /// STK-24: seats on a subset of the voters (at most one per operator on
    /// the chain; any non-empty subset here). The seat thresholds are those of
    /// the seat holders alone, and the weight thresholds are unchanged.
    #[test]
    fn seat_subset_thresholds_are_safe_and_live(
        members in prop::collection::vec((1u64..=1_000, any::<bool>()), 1..64),
    ) {
        let weights: Vec<u64> = members.iter().map(|(w, _)| *w).collect();
        let mut seats: Vec<bool> = members.iter().map(|(_, s)| *s).collect();
        seats[0] = true;
        let total = weights.iter().map(|&w| u128::from(w)).sum();
        let committee = Committee::seated(weights.clone(), seats.clone()).expect("a seated voter");
        check(&committee, total)?;
        let seated = u16::try_from(seats.iter().filter(|s| **s).count()).unwrap();
        prop_assert_eq!(committee.seats(), seated);
        prop_assert_eq!(committee.count_quorum(), Committee::new(seated).count_quorum());
        let all = Committee::weighted(weights).expect("positive weights");
        prop_assert_eq!(committee.quorum(), all.quorum());
    }
}
