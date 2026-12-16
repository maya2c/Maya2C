#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

const CHAIN: [u8; 32] = [0x11; 32];
/// Slot 0's window opens here; slots are 10 s, lag 2.
const START: u64 = 1_800_000_000;
const INTERVAL: u32 = 10;
const CLOCK_ERROR: u64 = 2;
/// Late enough that every key of a length-8 chain may be public.
const NOW: u64 = START + 200;

/// `k[0..=length]` from a public test seed at `k[length]`. Test-only: a
/// real chain's top key is a secret and belongs in the signer.
fn chain(seed: u8, length: u32) -> Vec<[u8; 32]> {
    let mut keys = vec![[seed; 32]];
    for _ in 0..length {
        keys.push(step(&CHAIN, keys.last().unwrap()));
    }
    keys.reverse();
    keys
}

fn opening(keys: &[[u8; 32]], lag: u8) -> Opening {
    Opening {
        length: u32::try_from(keys.len() - 1).unwrap(),
        lag,
        start: START,
        interval: INTERVAL,
        tip: keys[0],
        few_time_root: [0; 32],
    }
}

/// Seven equal members, chains of 8, lag 2.
fn committee() -> (Vec<Member>, Vec<Vec<[u8; 32]>>) {
    let chains: Vec<_> = (0..7u8).map(|i| chain(0xA0 + i, 8)).collect();
    let members = chains
        .iter()
        .zip(0u32..)
        .map(|(c, v)| Member::new(v, 10, opening(c, 2)))
        .collect();
    (members, chains)
}

/// The frame at `slot` stating `block`, tagged by `signers` with `k[slot]`,
/// disclosing `k[slot − 2]`.
fn frame_for(chains: &[Vec<[u8; 32]>], slot: u32, block: u8, signers: &[u32]) -> Frame {
    let mut frame = Frame {
        epoch: 3,
        height: 1_000,
        block_id: [block; 32],
        rules_digest: [0x33; 32],
        slot,
        lag: 2,
        entries: Vec::new(),
    };
    let statement = frame.statement(&CHAIN);
    let s = usize::try_from(slot).unwrap();
    let d = usize::try_from(frame.disclosed_slot()).unwrap();
    frame.entries = signers
        .iter()
        .map(|&v| {
            let c = &chains[usize::try_from(v).unwrap()];
            Entry {
                validator: v,
                tag: tag(&c[s], &statement, v),
                disclosed_key: c[d],
            }
        })
        .collect();
    frame
}

fn setup(slot: u32, signers: &[u32]) -> (Frame, Vec<Member>, Vec<Vec<[u8; 32]>>) {
    let (members, chains) = committee();
    (frame_for(&chains, slot, 0x22, signers), members, chains)
}

/// Arrival in the middle of the frame's own window.
fn on_time(frame: &Frame) -> Recorded<'_> {
    Recorded {
        frame,
        at: START + u64::from(frame.slot) * u64::from(INTERVAL) + 5,
    }
}

fn later(chains: &[Vec<[u8; 32]>], slot: u32) -> Vec<Disclosed> {
    let s = usize::try_from(slot).unwrap();
    chains
        .iter()
        .zip(0u32..)
        .map(|(c, validator)| Disclosed {
            validator,
            slot,
            key: c[s],
        })
        .collect()
}

fn rx<'a>(members: &'a [Member], disclosed: &'a [Disclosed]) -> Receiver<'a> {
    Receiver {
        chain_tag: CHAIN,
        members,
        disclosed,
        now: NOW,
        clock_error: CLOCK_ERROR,
    }
}

fn judge_alone(r: &Receiver<'_>, frame: &Frame) -> Verdict {
    r.finality(&on_time(frame), &[])
}

#[test]
fn header_and_entry_sizes_are_the_spec_arithmetic() {
    assert_eq!(HEADER_LEN, 87);
    assert_eq!(ENTRY_LEN, 52);
    let (frame, _, _) = setup(3, &[0, 1, 2, 3, 4, 5, 6]);
    assert_eq!(frame.encode().unwrap().len(), 87 + 7 * 52);
}

#[test]
fn codec_round_trips() {
    let (frame, _, _) = setup(3, &[0, 2, 4, 5, 6]);
    let bytes = frame.encode().unwrap();
    assert_eq!(Frame::decode(&bytes), Ok(frame));
}

#[test]
fn decode_refuses_every_malformed_frame() {
    let (frame, _, _) = setup(3, &[0, 1]);
    let good = frame.encode().unwrap();
    let mutate = |f: &dyn Fn(&mut Vec<u8>)| {
        let mut b = good.clone();
        f(&mut b);
        Frame::decode(&b)
    };
    assert_eq!(mutate(&|b| b[0] = 2), Err(DecodeError::Version(2)));
    assert_eq!(mutate(&|b| b[81..85].fill(0)), Err(DecodeError::ZeroSlot));
    assert_eq!(mutate(&|b| b[85] = 0), Err(DecodeError::ZeroLag));
    assert_eq!(mutate(&|b| b[86] = 0), Err(DecodeError::Empty));
    assert_eq!(mutate(&|b| b[86] = 3), Err(DecodeError::Truncated));
    assert_eq!(mutate(&|b| b.push(0)), Err(DecodeError::Trailing));
    assert_eq!(
        mutate(&|b| b.truncate(HEADER_LEN - 1)),
        Err(DecodeError::Truncated)
    );
    // Second entry's validator equal to the first's.
    assert_eq!(
        mutate(&|b| b[HEADER_LEN + ENTRY_LEN..HEADER_LEN + ENTRY_LEN + 4].fill(0)),
        Err(DecodeError::Order)
    );
}

#[test]
fn encode_refuses_what_decode_refuses() {
    let (frame, _, _) = setup(3, &[0, 1]);
    let mut out_of_order = frame.clone();
    out_of_order.entries.swap(0, 1);
    assert_eq!(out_of_order.encode(), None, "out of order");
    let mut zero_slot = frame.clone();
    zero_slot.slot = 0;
    assert_eq!(zero_slot.encode(), None, "slot 0");
    let mut zero_lag = frame.clone();
    zero_lag.lag = 0;
    assert_eq!(zero_lag.encode(), None, "lag 0");
    let mut too_many = frame.clone();
    too_many.entries = (0..256u32)
        .map(|validator| Entry {
            validator,
            ..frame.entries[0]
        })
        .collect();
    assert_eq!(too_many.encode(), None, "256 entries");
    let mut empty = frame;
    empty.entries.clear();
    assert_eq!(empty.encode(), None, "empty");
}

#[test]
fn five_of_seven_is_final_four_is_not() {
    let (frame, members, chains) = setup(3, &[0, 1, 2, 3, 4]);
    let keys = later(&chains, 5);
    let v = judge_alone(&rx(&members, &keys), &frame);
    assert_eq!(v.weight, 50);
    assert!(v.is_final, "W = 70, f = 23, quorum 47");
    let (frame, members, chains) = setup(3, &[0, 1, 2, 3]);
    let keys = later(&chains, 5);
    assert!(
        !judge_alone(&rx(&members, &keys), &frame).is_final,
        "40 < 47"
    );
}

#[test]
fn a_later_key_settles_an_earlier_slot() {
    let (frame, members, chains) = setup(3, &[0, 1, 2, 3, 4]);
    let keys = later(&chains, 8);
    assert!(judge_alone(&rx(&members, &keys), &frame).is_final);
}

#[test]
fn nothing_counts_before_disclosure() {
    let (frame, members, _) = setup(3, &[0, 1, 2, 3, 4, 5, 6]);
    let own = disclosures(&frame);
    let v = judge_alone(&rx(&members, &own), &frame);
    assert!(v.entries.iter().all(|s| *s == EntryStatus::Pending));
    assert!(!v.is_final);
}

#[test]
fn another_chain_tag_or_rules_digest_does_not_count() {
    let (frame, members, chains) = setup(3, &[0, 1, 2, 3, 4]);
    let keys = later(&chains, 5);
    let mut other = rx(&members, &keys);
    other.chain_tag = [0x12; 32];
    // The step binds the chain tag: these keys are not that chain's.
    let v = judge_alone(&other, &frame);
    assert!(v.entries.iter().all(|s| *s == EntryStatus::BadKey));
    let mut other_rules = frame;
    other_rules.rules_digest[0] ^= 1;
    let v = judge_alone(&rx(&members, &keys), &other_rules);
    assert!(v.entries.iter().all(|s| *s == EntryStatus::BadTag));
    assert!(!v.is_final);
}

#[test]
fn a_forged_key_or_lag_does_not_count_and_a_good_key_after_a_bad_one_does() {
    let (mut frame, members, chains) = setup(3, &[0, 1, 2, 3, 4]);
    let mut keys = later(&chains, 5);
    keys[0].key[0] ^= 1;
    let v = judge_alone(&rx(&members, &keys), &frame);
    assert_eq!(v.entries[0], EntryStatus::BadKey);
    keys.push(later(&chains, 5)[0]);
    let v = judge_alone(&rx(&members, &keys), &frame);
    assert_eq!(v.entries[0], EntryStatus::Verified);
    frame.lag = 3;
    let keys = later(&chains, 5);
    let v = judge_alone(&rx(&members, &keys), &frame);
    assert!(v.entries.iter().all(|s| *s == EntryStatus::LagMismatch));
}

#[test]
fn slot_past_the_chain_and_unknown_validators_do_not_count() {
    let (mut frame, members, chains) = setup(3, &[0, 1, 2, 3, 4]);
    frame.entries[4].validator = 99;
    let keys = later(&chains, 5);
    let v = judge_alone(&rx(&members, &keys), &frame);
    assert_eq!(v.entries[4], EntryStatus::UnknownValidator);
    frame.slot = 9;
    let keys = later(&chains, 8);
    let v = judge_alone(&rx(&members, &keys), &frame);
    assert!(
        v.entries[..4]
            .iter()
            .all(|s| *s == EntryStatus::BeyondChain)
    );
}

#[test]
fn an_opening_out_of_bounds_is_refused() {
    let base = opening(&chain(0xA0, 8), 2);
    assert_eq!(base.check(), Ok(()));
    let max = Opening {
        length: MAX_LENGTH,
        ..base
    };
    assert_eq!(max.check(), Ok(()));
    for (bad, err) in [
        (Opening { length: 0, ..base }, OpeningError::Length),
        (
            Opening {
                length: MAX_LENGTH + 1,
                ..base
            },
            OpeningError::Length,
        ),
        (Opening { lag: 0, ..base }, OpeningError::ZeroLag),
        (
            Opening {
                interval: 0,
                ..base
            },
            OpeningError::ZeroInterval,
        ),
    ] {
        assert_eq!(bad.check(), Err(err));
        let (frame, mut members, chains) = setup(3, &[0]);
        members[0].opening = bad;
        let keys = later(&chains, 5);
        let v = judge_alone(&rx(&members, &keys), &frame);
        assert_eq!(v.entries[0], EntryStatus::BadOpening);
    }
}

#[test]
fn a_frame_that_arrives_once_its_key_may_be_public_is_late() {
    let (frame, members, chains) = setup(3, &[0, 1, 2, 3, 4]);
    let keys = later(&chains, 5);
    let r = rx(&members, &keys);
    // k[3] may be public from the window of slot 5: START + 50.
    let safe_until = START + 50;
    assert_eq!(
        members[0].opening.disclosure_time(3),
        u128::from(safe_until)
    );
    let just_in = Recorded {
        frame: &frame,
        at: safe_until - CLOCK_ERROR - 1,
    };
    assert!(r.finality(&just_in, &[]).is_final);
    let late = Recorded {
        frame: &frame,
        at: safe_until - CLOCK_ERROR,
    };
    let v = r.finality(&late, &[]);
    assert!(v.entries.iter().all(|s| *s == EntryStatus::Late));
    assert!(!v.is_final);
}

#[test]
fn a_key_the_schedule_says_is_not_out_yet_is_ignored_unhashed() {
    let (frame, members, chains) = setup(3, &[0, 1, 2, 3, 4]);
    let keys = later(&chains, 5);
    let mut r = rx(&members, &keys);
    // k[5] may be public from START + 70; the receiver's clock says at most
    // START + 67 + 2.
    r.now = START + 67;
    let v = r.finality(&on_time(&frame), &[]);
    assert!(v.entries.iter().all(|s| *s == EntryStatus::Pending));
    r.now = START + 68;
    assert!(r.finality(&on_time(&frame), &[]).is_final);
}

#[test]
fn a_far_slot_costs_no_walk() {
    // A chain at the length cap, anchored at its tip. A junk key at the last
    // slot is ignored by the schedule (Pending, not BadKey: never hashed),
    // and one past the chain is refused before hashing.
    let (frame, mut members, _) = setup(3, &[0]);
    members[0].opening.length = MAX_LENGTH;
    let junk = [
        Disclosed {
            validator: 0,
            slot: MAX_LENGTH,
            key: [0x55; 32],
        },
        Disclosed {
            validator: 0,
            slot: u32::MAX,
            key: [0x55; 32],
        },
    ];
    let v = judge_alone(&rx(&members, &junk[..1]), &frame);
    assert_eq!(v.entries[0], EntryStatus::Pending);
    let v = judge_alone(&rx(&members, &junk[1..]), &frame);
    assert_eq!(v.entries[0], EntryStatus::BadKey);
}

#[test]
fn an_anchor_checks_keys_above_and_below_it() {
    let (frame, mut members, chains) = setup(3, &[0, 1, 2, 3, 4]);
    for (m, c) in members.iter_mut().zip(&chains) {
        m.anchor = Anchor { slot: 5, key: c[5] };
    }
    for slot in [4, 6] {
        let keys = later(&chains, slot);
        assert!(judge_alone(&rx(&members, &keys), &frame).is_final, "{slot}");
    }
    let mut keys = later(&chains, 4);
    keys[0].key[0] ^= 1;
    let v = judge_alone(&rx(&members, &keys), &frame);
    assert_eq!(v.entries[0], EntryStatus::BadKey);
}

#[test]
fn disclosed_keys_check_against_the_opening() {
    let (frame, members, _) = setup(5, &[0, 1, 2]);
    for d in disclosures(&frame) {
        assert_eq!(d.slot, 3);
        let m = &members[usize::try_from(d.validator).unwrap()];
        assert!(key_reaches(&CHAIN, &m.anchor, d.slot, &d.key));
        assert!(!key_reaches(&CHAIN, &m.anchor, d.slot + 1, &d.key));
    }
    let (early, members, _) = setup(1, &[0]);
    assert_eq!(early.disclosed_slot(), 0, "slot <= lag discloses the tip");
    assert_eq!(early.entries[0].disclosed_key, members[0].opening.tip);
}

#[test]
fn commit_binds_every_field_and_the_chain() {
    let keys = chain(0xA0, 8);
    let base = opening(&keys, 2);
    let variants = [
        base,
        Opening { length: 9, ..base },
        Opening { lag: 3, ..base },
        Opening {
            start: START + 1,
            ..base
        },
        Opening {
            interval: INTERVAL + 1,
            ..base
        },
        Opening {
            tip: [0; 32],
            ..base
        },
        Opening {
            few_time_root: [1; 32],
            ..base
        },
    ];
    let mut commits: BTreeSet<_> = variants.iter().map(|o| o.commit(&CHAIN)).collect();
    commits.insert(base.commit(&[0x12; 32]));
    assert_eq!(commits.len(), variants.len() + 1);
}

#[test]
fn one_secret_on_two_chains_gives_unrelated_keys() {
    let main = chain(0xA0, 8);
    let mut other = vec![[0xA0; 32]];
    for _ in 0..8 {
        other.push(step(&[0x12; 32], other.last().unwrap()));
    }
    other.reverse();
    assert_eq!(main[8], other[8], "same secret");
    assert!((0..8).all(|s| main[s] != other[s]));
}

#[test]
fn a_schedule_at_the_type_limits_does_not_overflow() {
    let o = Opening {
        length: MAX_LENGTH,
        lag: u8::MAX,
        start: u64::MAX,
        interval: u32::MAX,
        tip: [0; 32],
        few_time_root: [0; 32],
    };
    let want =
        u128::from(u64::MAX) + (u128::from(u32::MAX) + u128::from(u8::MAX)) * u128::from(u32::MAX);
    assert_eq!(o.disclosure_time(u32::MAX), want);
}

#[test]
fn equivocation_needs_a_tag_that_verifies_in_both_frames() {
    let (members, chains) = committee();
    let a = frame_for(&chains, 3, 0x22, &[0, 1, 2, 3, 4]);
    let keys = later(&chains, 5);
    let r = rx(&members, &keys);

    // Validator 0 really tagged a second block for the same slot.
    let real = frame_for(&chains, 3, 0x44, &[0]);
    assert_eq!(r.equivocators(&on_time(&a), &on_time(&real)), vec![0]);
    let v = r.finality(&on_time(&a), &[on_time(&real)]);
    assert_eq!(v.entries[0], EntryStatus::Equivocated);
    assert_eq!(v.weight, 40);
    assert!(!v.is_final);

    // A copy of `a` with another block id: conflicting, names nobody.
    let mut junk = a.clone();
    junk.block_id[0] ^= 1;
    assert!(conflicting(&a, &junk, &CHAIN));
    assert!(r.equivocators(&on_time(&a), &on_time(&junk)).is_empty());
    assert!(r.finality(&on_time(&a), &[on_time(&junk)]).is_final);

    // A real-looking second frame made once k[3] was out arrives late.
    let forged_late = Recorded {
        frame: &real,
        at: START + 50,
    };
    assert!(r.equivocators(&on_time(&a), &forged_late).is_empty());

    // The same statement twice is no conflict.
    assert!(!conflicting(&a, &a.clone(), &CHAIN));
    assert!(
        r.equivocators(&on_time(&a), &on_time(&a.clone()))
            .is_empty()
    );

    // Another slot is no conflict either.
    let next = frame_for(&chains, 4, 0x44, &[0]);
    assert!(!conflicting(&a, &next, &CHAIN));
}

#[test]
fn key_reaches_both_directions_from_an_anchor() {
    let keys = chain(0xA0, 4);
    let anchor = Anchor {
        slot: 1,
        key: keys[1],
    };
    assert!(key_reaches(&CHAIN, &anchor, 4, &keys[4]));
    assert!(key_reaches(&CHAIN, &anchor, 0, &keys[0]));
    assert!(!key_reaches(&CHAIN, &anchor, 0, &keys[1]));
    assert!(!key_reaches(&CHAIN, &anchor, 3, &keys[4]));
}
