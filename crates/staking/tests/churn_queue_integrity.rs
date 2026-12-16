//! The churn queues (ADR-185) must never hold what the record encoding
//! refuses. The node decodes the staking record on every block, so a state
//! that encodes but does not decode refuses every later block: a halt.
//!
//! Review of the first version found two defects that combined into one. A
//! slash cut each waiting entry on its own, rounding each down, so two
//! entries could together claim a unit more than their position kept; a full
//! withdrawal then left that unit queued. And only `activate`'s budgeted walk
//! dropped an item whose validator was gone, so an item behind a congested
//! queue outlived its validator. These tests pin both, and drive random
//! operation sequences against every rule the decoder enforces.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use maya_staking::{Amount, Params, Participation, Staking};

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

/// One hour of certified time: every boundary here closes a one-hour epoch.
const HOUR: u64 = 3_600;

/// Registration open from certified time 1 (so the churn cap is on), and a
/// minimum stake age of seven hours.
const LAUNCH: Params = Params {
    min_stake_age_secs: 7 * HOUR,
    opening_time: 1,
    ..Params::DEVNET
};

/// Every rule the version-5 record decoder enforces on the churn queues,
/// plus the one that keeps them true: no position's queue items claim more
/// than the position holds.
fn assert_decodable(s: &Staking, at: &str) {
    let mut ready = 0;
    let mut claimed: BTreeMap<([u8; 32], [u8; 32], bool), Amount> = BTreeMap::new();
    for e in &s.entering {
        assert!(!e.amount.is_zero(), "{at}: empty entry");
        assert!(
            s.validators.contains_key(&e.validator),
            "{at}: entry for a validator that is gone"
        );
        assert!(e.ready_time >= ready, "{at}: ready times fall");
        ready = e.ready_time;
        let sum = claimed
            .entry((e.owner, e.validator, e.delegation))
            .or_insert(Amount::ZERO);
        *sum = sum.checked_add(e.amount).unwrap();
    }
    for l in &s.leaving {
        assert!(!l.amount.is_zero(), "{at}: empty withdrawal");
        assert!(
            s.validators.contains_key(&l.validator),
            "{at}: withdrawal for a validator that is gone"
        );
        assert!(
            l.amount <= position(s, l.owner, l.validator, l.delegation),
            "{at}: withdrawal larger than its position"
        );
    }
    for ((owner, validator, delegation), sum) in claimed {
        assert!(
            sum <= position(s, owner, validator, delegation),
            "{at}: waiting stake {sum:?} larger than its position"
        );
    }
}

fn position(s: &Staking, owner: [u8; 32], validator: [u8; 32], delegation: bool) -> Amount {
    if delegation {
        return s
            .delegations
            .get(&(owner, validator))
            .copied()
            .unwrap_or(Amount::ZERO);
    }
    s.validators
        .get(&validator)
        .filter(|v| v.operator == owner)
        .map_or(Amount::ZERO, |v| v.self_bond)
}

/// Every member of the committee authored all ten slots, except `down`.
fn everyone_but(s: &Staking, down: &[[u8; 32]]) -> Participation {
    Participation {
        rounds: 10,
        expected: BTreeMap::new(),
        authored: s
            .active
            .iter()
            .filter(|m| !down.contains(m))
            .map(|m| (*m, 10))
            .collect(),
    }
}

fn boundary(s: &mut Staking, down: &[[u8; 32]], at: &str) {
    let t = s.clock + HOUR;
    s.observe_time(t);
    let p = everyone_but(s, down);
    s.end_epoch(&p, Amount::ZERO).unwrap();
    assert_decodable(s, at);
}

/// The review's trace at the launch rules: a slash rounds two entries of
/// one delegation up past it, a full undelegation leaves one unit queued,
/// the validator's operator leaves, and four registrations ahead in the
/// queue keep the budgeted walk from ever reaching that unit before the
/// validator record is removed.
#[test]
fn cheap_stake_takeover_a_queue_item_never_outlives_its_validator() {
    let mut s = Staking::new(LAUNCH).unwrap();
    s.observe_time(LAUNCH.opening_time);
    for i in 1..=7 {
        s.register(account(i), id(i), a(1_000), 0).unwrap();
    }
    for _ in 0..=7 {
        boundary(&mut s, &[], "seating");
    }
    assert!(s.entering.is_empty());
    let v = id(1);
    let d = account(60);

    // Epoch a: four registrations, then the first delegation.
    for i in 20..24 {
        s.register(account(i), id(i), a(1_000), 0).unwrap();
    }
    s.delegate(d, v, a(150)).unwrap();
    boundary(&mut s, &[], "a");
    // Epoch a + 1: the second delegation; V is offline.
    s.delegate(d, v, a(150)).unwrap();
    boundary(&mut s, &[v], "a + 1: V slashed 1% and jailed");
    assert_eq!(s.delegations[&(d, v)], a(297));

    // Epoch a + 2: everything leaves.
    s.undelegate(d, v, a(297)).unwrap();
    s.unbond(account(1), v, s.validators[&v].self_bond).unwrap();
    assert!(
        !s.entering.iter().any(|e| e.validator == v),
        "a full undelegation leaves nothing of the position queued"
    );
    for epoch in 3..=12 {
        boundary(&mut s, &[], &format!("a + {epoch}"));
    }
    assert!(!s.validators.contains_key(&v), "V's record is gone");
}

/// splitmix64: a fixed, dependency-free stream, so a failing seed replays.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn pick(&mut self, n: u8) -> u8 {
        u8::try_from(self.below(u64::from(n))).unwrap()
    }
}

/// One random operation. A refused one leaves the state as it was, as the
/// node discards a refused transaction's changes.
fn step(s: &mut Staking, rng: &mut Rng) {
    const VALIDATORS: u8 = 10;
    const DELEGATORS: u8 = 4;
    let v = 1 + rng.pick(VALIDATORS);
    let who = account(v);
    let d = account(50 + rng.pick(DELEGATORS));
    let before = s.clone();
    let result = match rng.below(9) {
        0 => s
            .register(who, id(v), a(1_000 + rng.below(2_000)), 0)
            .map(drop),
        1 => s.bond_more(who, id(v), a(1 + rng.below(800))).map(drop),
        2 => s.delegate(d, id(v), a(10 + rng.below(400))).map(drop),
        3 => {
            let bond = s
                .validators
                .get(&id(v))
                .map_or(Amount::ZERO, |r| r.self_bond);
            let amount = if rng.below(2) == 0 {
                bond
            } else {
                a(1 + rng.below(1_500))
            };
            s.unbond(who, id(v), amount).map(drop)
        }
        4 => {
            let held = s
                .delegations
                .get(&(d, id(v)))
                .copied()
                .unwrap_or(Amount::ZERO);
            let amount = if rng.below(2) == 0 {
                held
            } else {
                a(10 + rng.below(300))
            };
            s.undelegate(d, id(v), amount).map(drop)
        }
        5 if rng.below(8) == 0 => s.slash_double_sign(id(v)).map(drop),
        _ => {
            let down: Vec<[u8; 32]> = s
                .active
                .iter()
                .copied()
                .filter(|_| rng.below(4) == 0)
                .collect();
            let t = s.clock + HOUR;
            s.observe_time(t);
            let p = everyone_but(s, &down);
            s.end_epoch(&p, Amount::ZERO)
                .expect("a boundary never fails");
            Ok(())
        }
    };
    if result.is_err() {
        *s = before;
    }
}

#[test]
fn cheap_stake_takeover_random_operations_keep_the_queues_decodable() {
    for seed in 0..64u64 {
        let mut rng = Rng(seed);
        let hours = [0, 3, 7, 12][usize::try_from(seed % 4).unwrap()];
        // Seed 0 mod 4 is a devnet: no opening time, so no cap.
        let params = Params {
            min_stake_age_secs: hours * HOUR,
            opening_time: u64::from(seed % 4 != 0),
            ..Params::DEVNET
        };
        let mut s = Staking::new(params).unwrap();
        s.observe_time(params.opening_time);
        for i in 1..=5 {
            s.register(account(i), id(i), a(1_000), 0).unwrap();
        }
        for _ in 0..=hours {
            boundary(&mut s, &[], "seating");
        }
        for n in 0..400 {
            step(&mut s, &mut rng);
            assert_decodable(&s, &format!("seed {seed}, step {n}"));
        }
    }
}
