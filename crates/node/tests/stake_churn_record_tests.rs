//! Every staking state reachable through the rules encodes to a record that
//! decodes back to it (ADR-185). `settle_staking` decodes the record on every
//! block, so a reachable state the decoder refuses halts the chain for good.
//!
//! The first version of the churn queues could reach one: a slash rounded two
//! waiting entries of one delegation past the delegation, a full withdrawal
//! left one unit queued, and the validator record was removed while that unit
//! still named it. The decoder refuses an item naming an unknown validator.
//! `crates/staking/tests/churn_queue_integrity.rs` pins the rules; this pins
//! the bytes.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use custom_l1_node::state::staking::StakingRecord;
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

fn round_trips(s: &Staking, at: &str) {
    let record = StakingRecord {
        staking: s.clone(),
        epoch_blocks: 3_600,
        last_round: 0,
        expected: BTreeMap::new(),
        authored: BTreeMap::new(),
    };
    let bytes = record.encode();
    let back = StakingRecord::decode(&bytes).unwrap_or_else(|e| panic!("{at}: {e}"));
    assert_eq!(back, record, "{at}");
}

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

/// One hour of certified time: every boundary here closes a one-hour epoch.
const HOUR: u64 = 3_600;

fn boundary(s: &mut Staking, down: &[[u8; 32]], at: &str) {
    let t = s.clock + HOUR;
    s.observe_time(t);
    let p = everyone_but(s, down);
    s.end_epoch(&p, Amount::ZERO).unwrap();
    round_trips(s, at);
}

/// The review's trace at the launch shape (a seven-hour minimum age, the
/// cap on, unbonding 7, downtime
/// slash 1%, seven validators of 1,000), through the record encoding.
#[test]
fn cheap_stake_takeover_the_slash_and_exit_trace_keeps_a_decodable_record() {
    let launch = Params {
        min_stake_age_secs: 7 * HOUR,
        opening_time: 1,
        ..Params::DEVNET
    };
    let mut s = Staking::new(launch).unwrap();
    s.observe_time(launch.opening_time);
    for i in 1..=7 {
        s.register(account(i), id(i), a(1_000), 0).unwrap();
    }
    for _ in 0..=7 {
        boundary(&mut s, &[], "seating");
    }
    let v = id(1);
    let d = account(60);
    for i in 20..24 {
        s.register(account(i), id(i), a(1_000), 0).unwrap();
    }
    s.delegate(d, v, a(150)).unwrap();
    boundary(&mut s, &[], "a");
    s.delegate(d, v, a(150)).unwrap();
    boundary(&mut s, &[v], "a + 1");
    s.undelegate(d, v, s.delegations[&(d, v)]).unwrap();
    s.unbond(account(1), v, s.validators[&v].self_bond).unwrap();
    round_trips(&s, "a + 2");
    for epoch in 3..=12 {
        boundary(&mut s, &[], &format!("a + {epoch}"));
    }
    assert!(!s.validators.contains_key(&v));
}

struct Rng(u64);

impl Rng {
    /// splitmix64: dependency-free, so a failing seed replays exactly.
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        (z ^ (z >> 31)) % n
    }

    fn pick(&mut self, n: u8) -> u8 {
        u8::try_from(self.below(u64::from(n))).unwrap()
    }
}

/// One random operation; a refused one leaves the state as it was, as the
/// node discards a refused transaction's changes.
fn step(s: &mut Staking, rng: &mut Rng) {
    let v = 1 + rng.pick(10);
    let who = account(v);
    let d = account(50 + rng.pick(4));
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
fn cheap_stake_takeover_random_operations_always_round_trip_the_record() {
    for seed in 0..32u64 {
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
        for n in 0..300 {
            step(&mut s, &mut rng);
            round_trips(&s, &format!("seed {seed}, step {n}"));
        }
    }
}
