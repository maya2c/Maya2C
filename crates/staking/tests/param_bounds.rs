//! Review of #704: `unbonding_epochs` and `jail_epochs` became
//! genesis-settable (`bft.staking.rules`). An epoch boundary that returns an
//! error refuses every candidate block at its height on every node, so no
//! accepted value may make one fail: `Params::is_valid` bounds both, and the
//! arithmetic that uses them is checked where it runs.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use maya_staking::{
    Amount, MAX_JAIL_EPOCHS, MAX_UNBONDING_EPOCHS, Params, Participation, StakeError, Staking,
    Status,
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
fn seated(params: Params, n: u8) -> Staking {
    let mut s = Staking::new(params).unwrap();
    for i in 1..=n {
        s.register(account(i), id(i), a(10_000), 0).unwrap();
    }
    s.end_epoch(&Participation::default(), Amount::ZERO)
        .unwrap();
    s
}

#[test]
fn delays_that_could_overflow_a_boundary_are_not_a_valid_parameter_set() {
    for p in [
        Params {
            unbonding_epochs: u64::MAX,
            ..Params::DEVNET
        },
        Params {
            jail_epochs: u64::MAX - 1,
            ..Params::DEVNET
        },
        Params {
            jail_epochs: u64::MAX,
            ..Params::DEVNET
        },
        Params {
            unbonding_epochs: MAX_UNBONDING_EPOCHS + 1,
            ..Params::DEVNET
        },
        Params {
            jail_epochs: MAX_JAIL_EPOCHS + 1,
            ..Params::DEVNET
        },
    ] {
        assert!(!p.is_valid(), "{p:?}");
        assert_eq!(Staking::new(p).err(), Some(StakeError::InvalidParams));
    }
}

/// The deferred whole-bond exit (CON-07) computes its release epoch when the
/// transaction runs, so an exit that is accepted cannot fail at the boundary
/// that starts it.
#[test]
fn a_deferred_exit_whose_release_would_overflow_is_refused_when_sent() {
    let mut s = seated(Params::DEVNET, 4);
    s.params.unbonding_epochs = u64::MAX;
    assert_eq!(
        s.unbond(account(4), id(4), a(10_000)),
        Err(StakeError::Overflow)
    );
    assert!(s.exits.is_empty());
}

/// Under `dist`'s wrapping arithmetic `1 + u64::MAX` was a zero-length jail;
/// under overflow checks it was a panic. Either way it is now an error.
#[test]
fn a_jail_term_that_overflows_is_an_error_not_a_panic_or_a_wrap() {
    let mut s = seated(Params::DEVNET, 4);
    s.params.jail_epochs = u64::MAX;
    assert_eq!(
        s.end_epoch(&Participation::default(), Amount::ZERO).err(),
        Some(StakeError::Overflow)
    );
}

/// At the largest valid delays a downtime jail and a deferred exit both run
/// through their boundaries.
#[test]
fn the_largest_valid_delays_survive_a_jail_and_a_deferred_exit() {
    let p = Params {
        unbonding_epochs: MAX_UNBONDING_EPOCHS,
        jail_epochs: MAX_JAIL_EPOCHS,
        ..Params::DEVNET
    };
    assert!(p.is_valid());
    let mut s = seated(p, 5);
    // Validator 5 authored nothing: jailed, leaving the four-seat floor.
    let mut down = Participation {
        rounds: 10,
        ..Participation::default()
    };
    for i in 1..=4 {
        down.authored.insert(id(i), 10);
    }
    let outcome = s.end_epoch(&down, Amount::ZERO).unwrap();
    assert_eq!(outcome.jailed, vec![id(5)]);
    assert!(matches!(s.validators[&id(5)].status, Status::Jailed { .. }));
    // At the floor, a whole-bond exit waits; a replacement lets it start.
    s.unbond(account(4), id(4), a(10_000)).unwrap();
    assert!(s.exits.contains(&id(4)));
    s.register(account(6), id(6), a(10_000), 0).unwrap();
    // The replacement counts once its stake has entered (ADR-185): at this
    // boundary, so the exit starts at the next.
    s.end_epoch(&Participation::default(), Amount::ZERO)
        .unwrap();
    assert!(s.exits.contains(&id(4)));
    s.end_epoch(&Participation::default(), Amount::ZERO)
        .unwrap();
    assert!(s.exits.is_empty());
    assert_eq!(
        s.unbonding[0].release_epoch,
        s.epoch - 1 + MAX_UNBONDING_EPOCHS
    );
}
