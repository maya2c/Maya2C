//! CON-07 (Eric 2026-11-24): no exit shrinks the committee below
//! `MIN_COMMITTEE`. A whole-bond unbond or a tombstone that would break the
//! four-seat floor waits for a replacement; the slash itself never waits.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use maya_staking::{
    Amount, Effect, MAX_SEATS_PER_OPERATOR, MIN_COMMITTEE, Params, Participation, StakeError,
    Staking, Status, operator_seats,
};

fn a(n: u64) -> Amount {
    Amount::from_u64(n)
}

fn id(n: u8) -> [u8; 32] {
    [n; 32]
}

fn account(n: u8) -> [u8; 32] {
    [0xA0 | n; 32]
}

/// `n` validators at 10,000 each, settled into the committee.
fn seated(n: u8) -> Staking {
    let mut s = Staking::new(Params::DEVNET).unwrap();
    for i in 1..=n {
        s.register(account(i), id(i), a(10_000), 0).unwrap();
    }
    boundary(&mut s);
    assert_eq!(s.active.len(), usize::from(n));
    s
}

fn boundary(s: &mut Staking) -> Vec<Effect> {
    s.end_epoch(&Participation::default(), Amount::ZERO)
        .unwrap()
        .effects
}

/// A boundary after an epoch in which every member `online` accepts led
/// and committed its 10 slots and every other member led 10 and missed them.
fn boundary_where(s: &mut Staking, online: impl Fn(&[u8; 32]) -> bool) {
    let authored: BTreeMap<_, _> = s
        .active
        .iter()
        .map(|v| (*v, if online(v) { 10 } else { 0 }))
        .collect();
    let expected = s.active.iter().map(|v| (*v, 10)).collect();
    s.end_epoch(
        &Participation {
            rounds: 10,
            expected,
            authored,
            proven_live: None,
        },
        Amount::ZERO,
    )
    .unwrap();
}

/// Seat faults the dual quorum tolerates: ⌊(n − 1) ÷ 3⌋.
fn seat_faults(n: usize) -> usize {
    n.saturating_sub(1) / 3
}

/// Which members hold a seat, as the node freezes them for a stake-weighted
/// epoch (`CommitteeVotes::of_committee`): every member but a held tombstone
/// is a voter (STK-22).
fn seats_of(s: &Staking) -> Vec<bool> {
    let members = s.active.iter().map(|v| {
        let record = &s.validators[v];
        (record.operator, record.status != Status::Tombstoned)
    });
    operator_seats(members, MAX_SEATS_PER_OPERATOR)
}

fn seat_total(s: &Staking) -> usize {
    seats_of(s).iter().filter(|seat| **seat).count()
}

/// Seven operators: operator 1 runs validators 1 to 4, validators 5 to 10
/// have one operator each, every one bonding `bond`. Seated as a first
/// committee.
fn seven_operators_one_running_four(bond: u64) -> Staking {
    let mut s = Staking::new(Params::DEVNET).unwrap();
    for i in 1..=4 {
        s.register(account(1), id(i), a(bond), 0).unwrap();
    }
    for i in 5..=10 {
        s.register(account(i), id(i), a(bond), 0).unwrap();
    }
    boundary(&mut s);
    assert_eq!((s.active.len(), seat_total(&s)), (10, 7));
    s
}

#[test]
fn a_whole_bond_exit_at_the_floor_waits_for_a_replacement() {
    let mut s = seated(4);
    s.unbond(account(4), id(4), a(10_000)).unwrap();
    // Waiting, not refused: still bonded, seated and slashable.
    assert_eq!(s.validators[&id(4)].self_bond, a(10_000));
    assert!(s.unbonding.is_empty());
    assert_eq!(
        s.unbond(account(4), id(4), a(10_000)),
        Err(StakeError::Leaving)
    );
    for _ in 0..3 {
        boundary(&mut s);
        assert_eq!(s.active.len(), MIN_COMMITTEE);
        assert!(s.active.contains(&id(4)));
    }
    // A replacement bonds: the exit starts at the next boundary.
    s.register(account(5), id(5), a(10_000), 0).unwrap();
    boundary(&mut s);
    assert_eq!(s.active.len(), MIN_COMMITTEE);
    assert!(!s.active.contains(&id(4)) && s.active.contains(&id(5)));
    assert!(s.exits.is_empty());
    assert_eq!(s.validators[&id(4)].self_bond, Amount::ZERO);
    let entry = &s.unbonding[0];
    assert_eq!((entry.owner, entry.amount), (account(4), a(10_000)));
    // The funds still wait out the evidence window from the exit, then return.
    let mut returned = Amount::ZERO;
    for _ in 0..Params::DEVNET.unbonding_epochs {
        for e in boundary(&mut s) {
            if let Effect::Credit(to, amount) = e
                && to == account(4)
            {
                returned = returned.saturating_add(amount);
            }
        }
    }
    assert_eq!(returned, a(10_000));
}

#[test]
fn an_exit_above_the_floor_leaves_at_once() {
    let mut s = seated(5);
    s.unbond(account(5), id(5), a(10_000)).unwrap();
    assert_eq!(s.validators[&id(5)].self_bond, Amount::ZERO);
    assert_eq!(s.unbonding.len(), 1);
    // The fifth seat was spare; the next whole exit is the one that waits.
    s.unbond(account(4), id(4), a(10_000)).unwrap();
    assert_eq!(s.validators[&id(4)].self_bond, a(10_000));
    assert!(s.exits.contains(&id(4)));
    boundary(&mut s);
    assert_eq!(s.active.len(), MIN_COMMITTEE);
}

#[test]
fn a_partial_unbond_at_the_floor_is_not_delayed() {
    let mut s = seated(4);
    s.unbond(account(4), id(4), a(9_000)).unwrap();
    assert_eq!(s.validators[&id(4)].self_bond, a(1_000));
    assert_eq!(s.unbonding.len(), 1);
    assert!(s.exits.is_empty());
}

#[test]
fn a_tombstone_at_the_floor_is_slashed_now_and_keeps_its_seat_until_a_replacement() {
    let mut s = seated(4);
    let effects = s.slash_double_sign(id(4)).unwrap();
    assert_eq!(
        effects,
        vec![Effect::Burn(a(5_000))],
        "the slash never waits"
    );
    assert_eq!(s.validators[&id(4)].status, Status::Tombstoned);
    boundary(&mut s);
    assert_eq!(s.active.len(), MIN_COMMITTEE);
    assert!(s.active.contains(&id(4)));
    // Held, but never paid.
    let reward = s
        .end_epoch(&Participation::default(), a(4_000))
        .unwrap()
        .effects;
    assert!(
        !reward
            .iter()
            .any(|e| matches!(e, Effect::Credit(to, _) if *to == account(4))),
        "{reward:?}"
    );
    s.register(account(5), id(5), a(10_000), 0).unwrap();
    boundary(&mut s);
    assert!(!s.active.contains(&id(4)) && s.active.contains(&id(5)));
    assert_eq!(s.active.len(), MIN_COMMITTEE);
}

#[test]
fn the_floor_never_holds_more_tombstones_than_the_one_fault_it_survives() {
    let mut s = seated(4);
    s.slash_double_sign(id(3)).unwrap();
    s.slash_double_sign(id(4)).unwrap();
    boundary(&mut s);
    let held = s
        .active
        .iter()
        .filter(|v| s.validators[*v].status == Status::Tombstoned)
        .count();
    assert_eq!(held, maya_staking::MAX_HELD_TOMBSTONES);
    assert_eq!(held, 1);
    assert_eq!(
        s.active.len(),
        3,
        "safety first: a second equivocator is not seated"
    );
}

#[test]
fn a_waiting_exit_that_is_then_tombstoned_is_dropped_from_the_queue() {
    let mut s = seated(4);
    s.unbond(account(4), id(4), a(10_000)).unwrap();
    // The exit waits at the floor: without this the test below would pass
    // just as well for an unbond that never queued.
    assert!(s.exits.contains(&id(4)), "the exit waits at the floor");
    s.slash_double_sign(id(4)).unwrap();
    assert!(s.exits.is_empty());
}

/// Dual-quorum review 2026-11-29, finding 2, by exits. The floor counts
/// eligible validators and the dual quorum counts seats. Six whole-bond
/// exits by the single-validator operators all start (four validators stay
/// eligible), and counted one seat per operator with no floor the four
/// validators of operator 1 were one seat: `f_n` = 0, and three
/// registrations under fresh addresses then left seven members, four seats
/// and one honest seat against a seat quorum of three. With the seat floor
/// (STK-24) the four are four seats, one newcomer joins per boundary and
/// the honest seats stay a quorum without it.
#[test]
fn whole_bond_exits_down_to_one_operator_still_leave_four_seats() {
    let mut s = seven_operators_one_running_four(10_000);
    for i in 5..=10 {
        s.unbond(account(i), id(i), a(10_000)).unwrap();
    }
    assert!(s.exits.is_empty(), "every exit started");
    boundary(&mut s);
    assert_eq!(s.active.len(), MIN_COMMITTEE);
    assert_eq!(
        seat_total(&s),
        MIN_COMMITTEE,
        "four validators of one operator are four seats"
    );
    for i in 20..23 {
        s.register(account(i), id(i), a(1_000), 0).unwrap();
    }
    let honest = |v: &[u8; 32]| v[0] <= 4;
    for epoch in 0..6 {
        boundary_where(&mut s, honest);
        let seats = seats_of(&s);
        let n = seats.iter().filter(|seat| **seat).count();
        let honest_seats = s
            .active
            .iter()
            .zip(&seats)
            .filter(|(v, seat)| **seat && honest(v))
            .count();
        let entered = s.active.iter().filter(|v| !honest(v)).count();
        assert!(entered <= 1, "epoch {epoch}: {entered} absent newcomers");
        assert!(
            honest_seats >= n - seat_faults(n),
            "epoch {epoch}: {honest_seats} honest seats of {n} are no quorum without the absent"
        );
    }
}

/// Finding 2, by downtime, at mainnet bonds (every bond exactly
/// `min_self_bond`, so the downtime slash leaves a jailed validator
/// ineligible for good). S-033 keeps four eligible validators, so with
/// stand-ins available it jails every down validator; counted one seat per
/// operator with no floor, jailing the single-validator operators took the
/// committee to three seats (`f_n` = 0) while it kept six members, with no
/// more than `f_n` seats offline in any epoch, so every boundary was
/// reached. With the seat floor every committee keeps four seats.
#[test]
fn downtime_jailing_never_leaves_fewer_than_four_seats() {
    assert_eq!(a(1_000), Params::DEVNET.min_self_bond);
    let mut s = seven_operators_one_running_four(1_000);
    let mut trace = Vec::new();
    for epoch in 0..8 {
        let seats = seats_of(&s);
        let n = seats.iter().filter(|seat| **seat).count();
        // As many seated single-validator operators offline as the seat
        // measure tolerates.
        let absent: Vec<[u8; 32]> = s
            .active
            .iter()
            .zip(&seats)
            .filter(|(v, seat)| **seat && v[0] >= 5)
            .map(|(v, _)| *v)
            .take(seat_faults(n))
            .collect();
        boundary_where(&mut s, |v| !absent.contains(v));
        let after = seat_total(&s);
        trace.push((n, after, s.active.len()));
        assert!(
            after >= MIN_COMMITTEE,
            "epoch {epoch}: {after} seats of {} members (trace {trace:?})",
            s.active.len()
        );
    }
    println!("seat floor, jailing: (seats before, seats after, members after) {trace:?}");
}
