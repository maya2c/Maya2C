//! BCN-1 .. BCN-8: the beacon frame, version 1 (spec/07, ADR-173). Seven
//! members of weight 10, hash chains of length 8 from public test seeds
//! `[0xA0 + i; 32]`, lag 2, slot 0's window at `START`, 10-second slots. A
//! real chain's top key is a secret held by the validator's signer; these
//! seeds are published on purpose.

use maya_spec_ref::beacon::{
    self, Anchor, Disclosed, Entry, Frame, MAX_LENGTH, Member, Opening, Receiver, Recorded,
};
use serde_json::{Value, json};

use super::hex;

const CHAIN_TAG: [u8; 32] = [0x11; 32];
const START: u64 = 1_800_000_000;
const INTERVAL: u32 = 10;
const CLOCK_ERROR: u64 = 2;
/// Every key of a length-8 chain may be public by now.
const NOW: u64 = START + 200;

struct Fixture {
    chains: Vec<Vec<[u8; 32]>>,
    members: Vec<Member>,
}

fn opening_json(o: &Opening) -> Value {
    json!({"length": o.length.to_string(), "lag": o.lag.to_string(), "start": o.start.to_string(), "interval": o.interval.to_string(), "tip": hex(&o.tip), "few_time_root": hex(&o.few_time_root)})
}

fn members_json(members: &[Member]) -> Vec<Value> {
    members
        .iter()
        .map(|m| {
            let mut v = opening_json(&m.opening);
            v["validator"] = json!(m.validator.to_string());
            v["weight"] = json!(m.weight.to_string());
            v["commit"] = json!(hex(&m.opening.commit(&CHAIN_TAG)));
            v["anchor_slot"] = json!(m.anchor.slot.to_string());
            v["anchor_key"] = json!(hex(&m.anchor.key));
            v
        })
        .collect()
}

fn disclosed_json(d: &[Disclosed]) -> Vec<Value> {
    d.iter()
        .map(|d| json!({"validator": d.validator.to_string(), "slot": d.slot.to_string(), "key": hex(&d.key)}))
        .collect()
}

impl Fixture {
    fn new() -> Self {
        let chains: Vec<Vec<[u8; 32]>> = (0..7u8)
            .map(|i| {
                let mut keys = vec![[0xA0 + i; 32]];
                for _ in 0..8 {
                    keys.push(beacon::step(&CHAIN_TAG, keys.last().unwrap()));
                }
                keys.reverse();
                keys
            })
            .collect();
        let members = chains
            .iter()
            .zip(0u32..)
            .map(|(c, validator)| {
                let opening = Opening {
                    length: 8,
                    lag: 2,
                    start: START,
                    interval: INTERVAL,
                    tip: c[0],
                    few_time_root: [0; 32],
                };
                Member::new(validator, 10, opening)
            })
            .collect();
        Self { chains, members }
    }

    /// The checkpoint `block` at `slot`, tagged by `signers`.
    fn frame(&self, slot: u32, block: u8, signers: &[u32]) -> Frame {
        let mut f = Frame {
            epoch: 3,
            height: 1_000,
            block_id: [block; 32],
            rules_digest: [0x33; 32],
            slot,
            lag: 2,
            entries: Vec::new(),
        };
        let statement = f.statement(&CHAIN_TAG);
        let (s, d) = (slot as usize, f.disclosed_slot() as usize);
        f.entries = signers
            .iter()
            .map(|&v| {
                let c = &self.chains[v as usize];
                Entry {
                    validator: v,
                    tag: beacon::tag(&c[s], &statement, v),
                    disclosed_key: c[d],
                }
            })
            .collect();
        f
    }

    /// Every member's key for `slot`, as a later frame would disclose it.
    fn keys_at(&self, slot: u32) -> Vec<Disclosed> {
        self.chains
            .iter()
            .zip(0u32..)
            .map(|(c, validator)| Disclosed {
                validator,
                slot,
                key: c[slot as usize],
            })
            .collect()
    }
}

/// Arrival in the middle of the frame's own window.
fn on_time(slot: u32) -> u64 {
    START + u64::from(slot) * u64::from(INTERVAL) + 5
}

pub(crate) fn beacon_vectors() -> Value {
    let fx = Fixture::new();
    let all = fx.frame(3, 0x22, &[0, 1, 2, 3, 4, 5, 6]);
    let bytes = all.encode().unwrap();
    let mut cases = vec![
        json!({"id": "beacon-frame-layout-seven", "rules": ["BCN-1", "BCN-4", "BCN-5"], "fn": "frame_layout", "chain_tag": hex(&CHAIN_TAG),
        "frame": {"epoch": "3", "height": "1000", "block_id": hex(&all.block_id), "rules_digest": hex(&all.rules_digest), "slot": "3", "lag": "2"},
        "slot_keys": fx.chains.iter().map(|c| hex(&c[3])).collect::<Vec<_>>(), "disclosed_keys": fx.chains.iter().map(|c| hex(&c[1])).collect::<Vec<_>>(),
        "expect": {"result": "ok", "bytes": hex(&bytes), "len": bytes.len().to_string(), "statement": hex(&all.statement(&CHAIN_TAG))}}),
        json!({"id": "beacon-chain-and-commit", "rules": ["BCN-2", "BCN-3"], "fn": "chain_commit", "chain_tag": hex(&CHAIN_TAG), "top_key": hex(&fx.chains[0][8]), "length": "8",
        "members": members_json(&fx.members), "expect": {"result": "ok", "chain": fx.chains[0].iter().map(|k| hex(k)).collect::<Vec<_>>()}}),
    ];
    cases.extend(opening_cases(&fx));
    cases.extend(refusal_cases(&bytes));
    cases.extend(finality_cases(&fx));
    cases.extend(equivocation_cases(&fx));
    json!({"format": 1, "u64": "decimal strings", "spec": "spec/07-networking.md §Beacon frame", "generator": "maya-spec-ref spec-vectors", "cases": cases})
}

/// BCN-2: the bounds a receiver checks on an opening.
fn opening_cases(fx: &Fixture) -> Vec<Value> {
    let base = fx.members[0].opening;
    let cases = [
        (
            "beacon-opening-at-length-cap",
            Opening {
                length: MAX_LENGTH,
                ..base
            },
        ),
        (
            "beacon-opening-refuse-length-zero",
            Opening { length: 0, ..base },
        ),
        (
            "beacon-opening-refuse-length-over-cap",
            Opening {
                length: MAX_LENGTH + 1,
                ..base
            },
        ),
        ("beacon-opening-refuse-lag-zero", Opening { lag: 0, ..base }),
        (
            "beacon-opening-refuse-interval-zero",
            Opening {
                interval: 0,
                ..base
            },
        ),
    ];
    cases
        .into_iter()
        .map(|(id, o)| {
            let expect = match o.check() {
                Ok(()) => json!({"result": "ok"}),
                Err(e) => json!({"result": "error", "error": format!("{e:?}")}),
            };
            json!({"id": id, "rules": ["BCN-2"], "fn": "opening_check", "opening": opening_json(&o), "expect": expect})
        })
        .collect()
}

/// A change to a valid frame's bytes.
type Mutation = fn(&mut Vec<u8>);

/// BCN-1: each refusal, made by one change to the seven-entry frame.
fn refusal_cases(bytes: &[u8]) -> Vec<Value> {
    let refusals: [(&str, Mutation, &str); 7] = [
        ("beacon-refuse-version-2", |b| b[0] = 2, "Version"),
        ("beacon-refuse-slot-zero", |b| b[81..85].fill(0), "ZeroSlot"),
        ("beacon-refuse-lag-zero", |b| b[85] = 0, "ZeroLag"),
        ("beacon-refuse-empty", |b| b[86] = 0, "Empty"),
        (
            "beacon-refuse-truncated",
            |b| b.truncate(b.len() - 1),
            "Truncated",
        ),
        ("beacon-refuse-trailing", |b| b.push(0), "Trailing"),
        (
            "beacon-refuse-repeated-validator",
            |b| b[87 + 52..87 + 52 + 4].fill(0),
            "Order",
        ),
    ];
    refusals
        .into_iter()
        .map(|(id, mutate, error)| {
            let mut b = bytes.to_vec();
            mutate(&mut b);
            let got = Frame::decode(&b).unwrap_err();
            assert!(format!("{got:?}").starts_with(error), "{id}: {got:?}");
            json!({"id": id, "rules": ["BCN-1"], "fn": "decode", "bytes": hex(&b), "expect": {"result": "error", "error": error}})
        })
        .collect()
}

/// One finality case: a frame, when it arrived, the receiver's view, and the
/// other frames it holds for BCN-8.
struct Judged {
    id: &'static str,
    rules: &'static [&'static str],
    frame: Frame,
    at: u64,
    members: Vec<Member>,
    disclosed: Vec<Disclosed>,
    now: u64,
    others: Vec<(Frame, u64)>,
}

impl Judged {
    fn new(fx: &Fixture, id: &'static str, frame: Frame, disclosed: Vec<Disclosed>) -> Self {
        let at = on_time(frame.slot);
        Self {
            id,
            rules: &["BCN-3", "BCN-4", "BCN-6", "BCN-7"],
            frame,
            at,
            members: fx.members.clone(),
            disclosed,
            now: NOW,
            others: Vec::new(),
        }
    }

    fn to_json(&self) -> Value {
        let rx = Receiver {
            chain_tag: CHAIN_TAG,
            members: &self.members,
            disclosed: &self.disclosed,
            now: self.now,
            clock_error: CLOCK_ERROR,
        };
        let others: Vec<Recorded<'_>> = self
            .others
            .iter()
            .map(|(frame, at)| Recorded { frame, at: *at })
            .collect();
        let v = rx.finality(
            &Recorded {
                frame: &self.frame,
                at: self.at,
            },
            &others,
        );
        json!({"id": self.id, "rules": self.rules, "fn": "finality", "chain_tag": hex(&CHAIN_TAG), "bytes": hex(&self.frame.encode().unwrap()),
        "recorded_at": self.at.to_string(), "now": self.now.to_string(), "clock_error": CLOCK_ERROR.to_string(),
        "members": members_json(&self.members), "disclosed": disclosed_json(&self.disclosed),
        "others": self.others.iter().map(|(f, at)| json!({"bytes": hex(&f.encode().unwrap()), "recorded_at": at.to_string()})).collect::<Vec<_>>(),
        "expect": {"result": "ok", "entries": v.entries.iter().map(|s| format!("{s:?}")).collect::<Vec<_>>(), "weight": v.weight.to_string(), "final": v.is_final}})
    }
}

/// BCN-2 .. BCN-8: one case per entry status, and the bounds on work.
fn finality_cases(fx: &Fixture) -> Vec<Value> {
    let five = || fx.frame(3, 0x22, &[0, 1, 2, 3, 4]);
    let mut forged_key = fx.keys_at(5);
    forged_key[0].key[0] ^= 1;
    let mut bad_then_good = forged_key.clone();
    bad_then_good.push(fx.keys_at(5)[0]);
    let mut wrong_lag = five();
    wrong_lag.lag = 3;
    // Tags made over the honest statement, header changed afterwards.
    let mut other_rules = five();
    other_rules.rules_digest[0] ^= 1;
    let mut unknown = five();
    unknown.entries[4].validator = 99;
    let mut beyond = five();
    beyond.slot = 9;
    let all = fx.frame(3, 0x22, &[0, 1, 2, 3, 4, 5, 6]);
    let own = beacon::disclosures(&all);

    let mut cases = vec![
        Judged::new(fx, "beacon-final-five-of-seven", five(), fx.keys_at(5)),
        Judged::new(
            fx,
            "beacon-final-key-from-a-later-slot",
            fx.frame(3, 0x22, &[0, 2, 3, 5, 6]),
            fx.keys_at(8),
        ),
        Judged::new(
            fx,
            "beacon-short-four-of-seven",
            fx.frame(3, 0x22, &[0, 1, 2, 3]),
            fx.keys_at(5),
        ),
        Judged::new(fx, "beacon-pending-own-disclosures-only", all, own),
        Judged::new(fx, "beacon-forged-key-not-counted", five(), forged_key),
        Judged::new(
            fx,
            "beacon-good-key-after-a-forged-one",
            five(),
            bad_then_good,
        ),
        Judged::new(
            fx,
            "beacon-lag-mismatch-not-counted",
            wrong_lag,
            fx.keys_at(5),
        ),
        Judged::new(
            fx,
            "beacon-tag-under-other-rules-statement",
            other_rules,
            fx.keys_at(5),
        ),
        Judged::new(
            fx,
            "beacon-unknown-validator-not-counted",
            unknown,
            fx.keys_at(5),
        ),
        Judged::new(
            fx,
            "beacon-slot-beyond-chain-not-counted",
            beyond,
            fx.keys_at(8),
        ),
    ];

    let mut bad_opening = Judged::new(fx, "beacon-bad-opening-not-counted", five(), fx.keys_at(5));
    bad_opening.rules = &["BCN-2", "BCN-7"];
    bad_opening.members[0].opening.interval = 0;
    cases.push(bad_opening);

    // k[3] may be public from START + 50; arrival at 48 with a 2 s error
    // bound is too late, at 47 it is not.
    let mut late = Judged::new(fx, "beacon-late-arrival-not-counted", five(), fx.keys_at(5));
    late.at = START + 48;
    cases.push(late);
    let mut just_in = Judged::new(
        fx,
        "beacon-arrival-one-second-before-late",
        five(),
        fx.keys_at(5),
    );
    just_in.at = START + 47;
    cases.push(just_in);

    // k[5] may be public from START + 70; the clock says at most START + 69.
    let mut early = Judged::new(
        fx,
        "beacon-key-not-yet-public-ignored",
        five(),
        fx.keys_at(5),
    );
    early.now = START + 67;
    cases.push(early);

    // A chain at the length cap: junk at its last slot is ignored unhashed,
    // junk past it is refused unhashed.
    let mut far = Judged::new(
        fx,
        "beacon-far-slot-junk-costs-no-walk",
        fx.frame(3, 0x22, &[0, 1]),
        vec![
            Disclosed {
                validator: 0,
                slot: MAX_LENGTH,
                key: [0x55; 32],
            },
            Disclosed {
                validator: 1,
                slot: u32::MAX,
                key: [0x55; 32],
            },
        ],
    );
    far.members[0].opening.length = MAX_LENGTH;
    cases.push(far);

    let mut anchored = Judged::new(
        fx,
        "beacon-anchor-checks-a-key-below-it",
        five(),
        fx.keys_at(4),
    );
    anchored.rules = &["BCN-3", "BCN-7"];
    for (m, c) in anchored.members.iter_mut().zip(&fx.chains) {
        m.anchor = Anchor { slot: 5, key: c[5] };
    }
    cases.push(anchored);

    let mut equivocated = Judged::new(
        fx,
        "beacon-equivocator-counted-for-neither",
        five(),
        fx.keys_at(5),
    );
    equivocated.rules = &["BCN-7", "BCN-8"];
    equivocated.others = vec![(fx.frame(3, 0x44, &[0]), on_time(3))];
    cases.push(equivocated);

    let mut junk_copy = five();
    junk_copy.block_id[0] ^= 1;
    let mut junk = Judged::new(
        fx,
        "beacon-junk-copy-excludes-nobody",
        five(),
        fx.keys_at(5),
    );
    junk.rules = &["BCN-7", "BCN-8"];
    junk.others = vec![(junk_copy, on_time(3))];
    cases.push(junk);

    cases.iter().map(Judged::to_json).collect()
}

/// BCN-8: who equivocated between two frames, and the frame-level test.
fn equivocation_cases(fx: &Fixture) -> Vec<Value> {
    let a = fx.frame(3, 0x22, &[0, 1, 2, 3, 4]);
    let real = fx.frame(3, 0x44, &[0]);
    let mut junk = a.clone();
    junk.block_id[0] ^= 1;
    let next = fx.frame(4, 0x44, &[0]);
    let keys = fx.keys_at(5);
    let rx = Receiver {
        chain_tag: CHAIN_TAG,
        members: &fx.members,
        disclosed: &keys,
        now: NOW,
        clock_error: CLOCK_ERROR,
    };
    let pairs = [
        ("beacon-equivocation-real", &real, on_time(3)),
        (
            "beacon-equivocation-junk-copy-names-nobody",
            &junk,
            on_time(3),
        ),
        (
            "beacon-equivocation-forged-after-disclosure-is-late",
            &real,
            START + 50,
        ),
        (
            "beacon-equivocation-same-statement-no-conflict",
            &a,
            on_time(3),
        ),
        (
            "beacon-equivocation-other-slot-no-conflict",
            &next,
            on_time(4),
        ),
    ];
    pairs
        .into_iter()
        .map(|(id, b, b_at)| {
            let ra = Recorded { frame: &a, at: on_time(3) };
            let rb = Recorded { frame: b, at: b_at };
            let names = rx.equivocators(&ra, &rb);
            json!({"id": id, "rules": ["BCN-8"], "fn": "equivocators", "chain_tag": hex(&CHAIN_TAG), "now": NOW.to_string(), "clock_error": CLOCK_ERROR.to_string(),
            "members": members_json(&fx.members), "disclosed": disclosed_json(&keys),
            "a": {"bytes": hex(&a.encode().unwrap()), "recorded_at": ra.at.to_string()}, "b": {"bytes": hex(&b.encode().unwrap()), "recorded_at": b_at.to_string()},
            "expect": {"result": "ok", "conflicting": beacon::conflicting(&a, b, &CHAIN_TAG), "equivocators": names.iter().map(u32::to_string).collect::<Vec<_>>()}})
        })
        .collect()
}
