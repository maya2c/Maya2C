//! Writes `spec/tests/*.json` from the reference implementation.
//!
//! `cargo run -p maya-spec-ref --bin spec-vectors` regenerates them; CI runs it
//! with `--check`, which fails if the committed files differ from what the
//! reference produces now. `spec/tests/keys.json` is the one input: seeds and
//! the hybrid public keys the node derives from them. This binary recomputes
//! every address from its key (TX-2) and refuses to run if one disagrees.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use maya_spec_ref::balance::Balance;
use maya_spec_ref::fees::MAX_BASE_FEE_PER_BYTE;
use maya_spec_ref::stf::{Account, Transfer, apply_block};
use maya_spec_ref::wire::{self, Frame};
use maya_spec_ref::{Address, consensus, fees, header, mining, root, signing};
use serde_json::{Value, json};

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|b| {
            [
                char::from(DIGITS[usize::from(b >> 4)]),
                char::from(DIGITS[usize::from(b & 0x0f)]),
            ]
        })
        .collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Every u64 in a vector is a decimal string: JSON numbers above 2^53 are
/// rounded by most parsers (JavaScript's among them), and a vector that means
/// something different in each language is not language-neutral.
fn num(v: &Value) -> u64 {
    v.as_str()
        .expect("u64 fields are decimal strings")
        .parse()
        .expect("decimal u64")
}

fn spec_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/tests")
}

/// Key name → address, from keys.json, each address recomputed from its key.
fn keys() -> BTreeMap<String, Address> {
    let text = std::fs::read_to_string(spec_dir().join("keys.json")).expect("spec/tests/keys.json");
    let doc: Value = serde_json::from_str(&text).unwrap();
    let mut out = BTreeMap::new();
    for k in doc["keys"].as_array().unwrap() {
        let pk = unhex(k["public_key"].as_str().unwrap());
        let claimed: Address = unhex(k["address"].as_str().unwrap()).try_into().unwrap();
        assert_eq!(
            wire::address_of(&pk),
            claimed,
            "TX-2: keys.json address for {} is not blake3(domain ‖ pk)",
            k["name"]
        );
        out.insert(k["name"].as_str().unwrap().to_string(), claimed);
    }
    out
}

/// A named key (`k0`) or a literal 64-hex-digit address.
fn resolve(keys: &BTreeMap<String, Address>, name: &str) -> Address {
    keys.get(name)
        .copied()
        .unwrap_or_else(|| unhex(name).try_into().expect("address or key name"))
}

/// One state-transition case: pre-state and block as JSON, expectation computed.
fn stf_case(
    keys: &BTreeMap<String, Address>,
    id: &str,
    rules: &[&str],
    pre: &Value,
    block: &Value,
) -> Value {
    let mut state = BTreeMap::new();
    for a in pre.as_array().unwrap() {
        let acc = Account {
            balance: Balance::from_dec_str(a["balance"].as_str().unwrap()).unwrap(),
            nonce: num(&a["nonce"]),
        };
        state.insert(resolve(keys, a["account"].as_str().unwrap()), acc);
    }
    let txs: Vec<Transfer> = block
        .as_array()
        .unwrap()
        .iter()
        .map(|t| Transfer {
            sender: resolve(keys, t["from"].as_str().unwrap()),
            signature_valid: t["signature"] == "valid",
            nonce: num(&t["nonce"]),
            outputs: t["outputs"]
                .as_array()
                .unwrap()
                .iter()
                .map(|o| {
                    let amount = Balance::from_dec_str(o["amount"].as_str().unwrap()).unwrap();
                    (resolve(keys, o["to"].as_str().unwrap()), amount)
                })
                .collect(),
        })
        .collect();
    let expect = match apply_block(&state, &txs) {
        Ok(post) => {
            let accounts: Vec<Value> = post.iter().map(|(a, acc)| json!({"address": hex(a), "balance": acc.balance.to_string(), "nonce": acc.nonce.to_string()})).collect();
            json!({"result": "ok", "post": accounts, "post_root": hex(&root::accounts_root(&post))})
        }
        Err((index, why)) => json!({"result": "error", "error": why.name(), "tx_index": index}),
    };
    json!({"id": id, "rules": rules, "pre": pre.clone(), "pre_root": hex(&root::accounts_root(&state)), "block": block.clone(), "expect": expect})
}

fn tx(from: &str, nonce: u64, outputs: &[(&str, u64)]) -> Value {
    let wide: Vec<(&str, Balance)> = outputs
        .iter()
        .map(|(to, a)| (*to, Balance::from(*a)))
        .collect();
    tx_wide(from, nonce, &wide)
}

/// A transfer whose output amounts are 256-bit (ADR-046).
fn tx_wide(from: &str, nonce: u64, outputs: &[(&str, Balance)]) -> Value {
    let outs: Vec<Value> = outputs
        .iter()
        .map(|(to, amount)| json!({"to": to, "amount": amount.to_string()}))
        .collect();
    json!({"from": from, "nonce": nonce.to_string(), "outputs": outs, "signature": "valid"})
}

fn acct(name: &str, balance: impl Into<Balance>, nonce: u64) -> Value {
    let balance: Balance = balance.into();
    json!({"account": name, "balance": balance.to_string(), "nonce": nonce.to_string()})
}

const FRESH: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";

fn state_transitions(k: &BTreeMap<String, Address>) -> Value {
    let mut bad_sig = tx("k0", 0, &[("k1", 5)]);
    bad_sig["signature"] = json!("invalid");
    // TX-5: a well-formed signature, made for another chain's genesis — a
    // testnet transfer replayed on mainnet. The executing node must refuse it.
    let mut other_chain = tx("k0", 0, &[("k1", 5)]);
    other_chain["signature"] = json!("other-chain");
    let cases = vec![
        stf_case(
            k,
            "transfer-basic",
            &[
                "TX-1", "STF-1", "STF-3", "STF-4", "STF-5", "ROOT-1", "ROOT-2", "ROOT-4", "ROOT-5",
            ],
            &json!([acct("k0", 1000, 0), acct("k1", 0, 0)]),
            &json!([tx("k0", 0, &[("k1", 10)])]),
        ),
        stf_case(
            k,
            "bad-signature",
            &["TX-1"],
            &json!([acct("k0", 1000, 0)]),
            &json!([bad_sig]),
        ),
        stf_case(
            k,
            "signed-for-another-chain",
            &["TX-1", "TX-5"],
            &json!([acct("k0", 1000, 0)]),
            &json!([other_chain]),
        ),
        stf_case(
            k,
            "replayed-nonce",
            &["STF-1"],
            &json!([acct("k0", 1000, 3)]),
            &json!([tx("k0", 2, &[("k1", 1)])]),
        ),
        stf_case(
            k,
            "skipped-nonce",
            &["STF-1"],
            &json!([acct("k0", 1000, 3)]),
            &json!([tx("k0", 4, &[("k1", 1)])]),
        ),
        stf_case(
            k,
            "outputs-overflow",
            &["STF-2"],
            // ADR-046: outputs are 256-bit, so the sum overflows only past
            // 2^256 - 1; a u64-sized pair no longer overflows.
            &json!([acct("k0", Balance::MAX, 0)]),
            &json!([tx_wide(
                "k0",
                0,
                &[("k1", Balance::MAX), ("k2", Balance::from(1))]
            )]),
        ),
        stf_case(
            k,
            "multi-output",
            &["STF-2", "ROOT-3"],
            &json!([acct("k0", 100, 0)]),
            &json!([tx("k0", 0, &[("k1", 30), ("k2", 20)])]),
        ),
        stf_case(
            k,
            "overdraft",
            &["STF-3"],
            &json!([acct("k0", 100, 0)]),
            &json!([tx("k0", 0, &[("k1", 101)])]),
        ),
        stf_case(
            k,
            "spend-exact-balance",
            &["STF-3"],
            &json!([acct("k0", 100, 0)]),
            &json!([tx("k0", 0, &[("k1", 100)])]),
        ),
        stf_case(
            k,
            "nonce-overflow",
            &["STF-4"],
            &json!([acct("k0", 100, u64::MAX)]),
            &json!([tx("k0", u64::MAX, &[("k1", 1)])]),
        ),
        stf_case(
            k,
            "recipient-overflow",
            &["STF-5"],
            // ADR-046: a credit overflows only past 2^256 - 1.
            &json!([
                acct("k0", 100, 0),
                acct("k1", Balance::MAX.checked_sub(Balance::from(5)).unwrap(), 0)
            ]),
            &json!([tx("k0", 0, &[("k1", 10)])]),
        ),
        stf_case(
            k,
            "self-transfer-nets-zero",
            &["STF-6"],
            &json!([acct("k0", 100, 0)]),
            &json!([tx("k0", 0, &[("k0", 100)])]),
        ),
        stf_case(
            k,
            "credit-creates-account",
            &["STF-7"],
            &json!([acct("k0", 100, 0)]),
            &json!([tx("k0", 0, &[(FRESH, 7)])]),
        ),
        stf_case(
            k,
            "absent-sender-has-nothing",
            &["STF-7"],
            &json!([]),
            &json!([tx("k3", 0, &[("k1", 1)])]),
        ),
        stf_case(
            k,
            "absent-sender-zero-outputs",
            &["STF-7", "ROOT-3"],
            &json!([]),
            &json!([tx("k3", 0, &[])]),
        ),
        stf_case(
            k,
            "chained-in-block",
            &["STF-8"],
            &json!([acct("k0", 100, 0)]),
            &json!([tx("k0", 0, &[("k1", 60)]), tx("k1", 0, &[("k2", 50)])]),
        ),
        stf_case(
            k,
            "one-bad-tx-voids-block",
            &["STF-8"],
            &json!([acct("k0", 100, 0)]),
            &json!([tx("k0", 0, &[("k1", 10)]), tx("k0", 0, &[("k1", 10)])]),
        ),
        stf_case(k, "empty-state", &["ROOT-3"], &json!([]), &json!([])),
        stf_case(
            k,
            "untouched-record-does-not-change-the-outcome",
            // transfer-basic plus a record the transfer never reads: k0's and
            // k1's post records are transfer-basic's, and k2 is unchanged.
            &["STF-10"],
            &json!([acct("k0", 1000, 0), acct("k1", 0, 0), acct("k2", 555, 4)]),
            &json!([tx("k0", 0, &[("k1", 10)])]),
        ),
    ];
    let cases: Vec<Value> = cases.into_iter().chain(declared_root_cases(k)).collect();
    json!({"format": 1, "u64": "decimal strings", "spec": "spec/03-state.md", "generator": "maya-spec-ref spec-vectors", "cases": cases})
}

fn fee_vectors() -> Value {
    let mut cases = Vec::new();
    for (base, bps) in [
        (1_000u64, 2_000u64),
        (7, 2_000),
        (u64::MAX, 2_000),
        (1_000, 0),
        (1_000, 10_000),
        (1_000, 20_000),
    ] {
        let (burned, treasury) = fees::split(base, bps);
        cases.push(json!({"id": format!("split-{base}-{bps}"), "rules": ["FEE-1"], "fn": "split", "base_fee_paid": base.to_string(), "treasury_bps": bps.to_string(), "expect": {"burned": burned.to_string(), "treasury": treasury.to_string()}}));
    }
    let steps = [
        (
            "at-target",
            1_000u64,
            1_000_000u64,
            1_000_000u64,
            8u64,
            1u64,
            &["FEE-3"][..],
        ),
        ("full-block", 8_000, 2_000_000, 1_000_000, 8, 1, &["FEE-3"]),
        ("empty-block", 8_000, 0, 1_000_000, 8, 1, &["FEE-3"]),
        (
            "rise-at-least-one",
            1,
            1_000_001,
            1_000_000,
            8,
            1,
            &["FEE-3"],
        ),
        ("floor-holds", 1, 0, 1_000_000, 8, 5, &["FEE-4"]),
        ("zero-target", 100, 5_000, 0, 8, 1, &["FEE-2"]),
        ("zero-denominator", 100, 5_000, 1_000, 0, 1, &["FEE-2"]),
    ];
    for (id, parent, size, target, denom, floor, rules) in steps {
        let next = fees::next_base_fee(
            Balance::from(parent),
            size,
            target,
            denom,
            Balance::from(floor),
        );
        cases.push(json!({"id": id, "rules": rules, "fn": "next_base_fee", "parent_base_fee": parent.to_string(), "parent_size": size.to_string(), "target": target.to_string(), "denominator": denom.to_string(), "floor": floor.to_string(), "ceiling": MAX_BASE_FEE_PER_BYTE.to_string(), "expect": next.to_string()}));
    }
    // FEE-3's one-eighth cap (ADR-076): a block at 64 times the target still
    // raises the fee by one denominator's share, not by 63/8 of it.
    let capped_rise = fees::next_base_fee(
        Balance::from(1_000),
        64_000_000,
        1_000_000,
        8,
        Balance::from(1),
    );
    cases.push(json!({"id": "rise-capped-at-one-eighth", "rules": ["FEE-3"], "fn": "next_base_fee", "parent_base_fee": "1000", "parent_size": "64000000", "target": "1000000", "denominator": "8", "floor": "1", "ceiling": MAX_BASE_FEE_PER_BYTE.to_string(), "expect": capped_rise.to_string()}));
    // FEE-6 (ADR-076): a rise stops at the ceiling, and a fee already above it holds.
    for (id, parent, rules) in [
        (
            "rise-to-ceiling",
            Balance::from(MAX_BASE_FEE_PER_BYTE - 1),
            &["FEE-6"][..],
        ),
        (
            "at-ceiling-holds",
            Balance::from(MAX_BASE_FEE_PER_BYTE),
            &["FEE-6"],
        ),
        ("above-ceiling-holds", Balance::MAX, &["FEE-6"]),
    ] {
        let next = fees::next_base_fee(parent, 2_000_000, 1_000_000, 8, Balance::from(1));
        cases.push(json!({"id": id, "rules": rules, "fn": "next_base_fee", "parent_base_fee": parent.to_string(), "parent_size": "2000000", "target": "1000000", "denominator": "8", "floor": "1", "ceiling": MAX_BASE_FEE_PER_BYTE.to_string(), "expect": next.to_string()}));
    }
    // FEE-5 at the testing configuration's initial base fee of 10 per byte.
    for (id, size, max_fee) in [
        ("admit-exact", 1_000u64, 10_000u64),
        ("admit-one-short", 1_000, 9_999),
        ("admit-huge-size", u64::MAX, u64::MAX),
    ] {
        let expect = if fees::admits(10, size, max_fee) {
            json!({"result": "ok"})
        } else {
            json!({"result": "error", "error": "Underpriced"})
        };
        cases.push(json!({"id": id, "rules": ["FEE-5"], "fn": "admit", "base_fee": "10", "size_bytes": size.to_string(), "max_fee": max_fee.to_string(), "expect": expect}));
    }
    json!({"format": 1, "u64": "decimal strings", "spec": "spec/04-fees.md", "generator": "maya-spec-ref spec-vectors", "cases": cases})
}

fn pattern(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add(u8::try_from(i % 251).expect("below 251")))
        .collect()
}

fn encoding_vectors(k: &BTreeMap<String, Address>) -> Value {
    let signed = Frame {
        outputs: vec![
            (k["k1"], Balance::from(42)),
            (resolve(k, FRESH), Balance::from(7)),
        ],
        public_key: pattern(wire::HYBRID_PK, 3),
        nonce: 9,
        signature: Some(pattern(wire::HYBRID_SIG, 101)),
    };
    let unsigned = Frame {
        signature: None,
        ..signed.clone()
    };
    // TX-5: what the frame signs depends on the chain it is meant for; any
    // fixed genesis id shows the layout.
    let chain_tag = [0x5A; 32];
    let good = |id: &str, f: &Frame| {
        json!({"id": id, "rules": ["ENC-1", "ENC-2", "ENC-3", "ENC-4", "ENC-5", "ENC-6", "ENC-7", "ENC-8", "TX-2", "TX-3", "TX-5"], "bytes": hex(&wire::encode(f)),
               "chain_tag": hex(&chain_tag),
               "expect": {"result": "ok", "txid": hex(&wire::txid(f)), "sender": hex(&wire::address_of(&f.public_key)), "nonce": f.nonce.to_string(),
                          "signing_bytes_blake3": hex(blake3::hash(&wire::signing_bytes(f, &chain_tag)).as_bytes())}})
    };
    let bad = |id: &str, rules: &[&str], bytes: Vec<u8>| json!({"id": id, "rules": rules, "bytes": hex(&bytes), "expect": {"result": "error", "error": "Decode"}});
    let full = wire::encode(&signed);
    let mut flag2 = wire::encode(&unsigned);
    *flag2.last_mut().unwrap() = 2;
    let mut trailing = full.clone();
    trailing.push(0);
    let mut too_many = vec![wire::WIRE_VERSION_TRANSFER];
    too_many.extend_from_slice(&0u64.to_le_bytes());
    too_many.extend_from_slice(&(wire::MAX_COLLECTION_LEN + 1).to_le_bytes());
    let mut short_count = vec![wire::WIRE_VERSION_TRANSFER];
    short_count.extend_from_slice(&0u64.to_le_bytes());
    short_count.extend_from_slice(&3u64.to_le_bytes());
    short_count.extend_from_slice(&[0; 40]);
    let cases = vec![
        good("signed-transfer", &signed),
        good("unsigned-transfer", &unsigned),
        bad("single-signature-era-version", &["ENC-1"], vec![4]),
        bad("unknown-version", &["ENC-1"], vec![9]),
        bad("signature-flag-2", &["ENC-4"], flag2),
        bad("trailing-byte", &["ENC-2", "ENC-5"], trailing),
        bad("truncated", &["ENC-5"], full[..full.len() - 1].to_vec()),
        bad("count-above-maximum", &["ENC-6"], too_many),
        bad("count-exceeds-input", &["ENC-3", "ENC-7"], short_count),
    ];
    json!({"format": 1, "u64": "decimal strings", "spec": "spec/01-encoding.md", "generator": "maya-spec-ref spec-vectors", "cases": cases})
}

/// CON-4: the same block with its header declaring the root execution
/// produces (accepted) or another one (refused, nothing written).
fn declared_root_cases(k: &BTreeMap<String, Address>) -> Vec<Value> {
    let pre = json!([acct("k0", 1000, 0), acct("k1", 0, 0)]);
    let block = json!([tx("k0", 0, &[("k1", 10)])]);
    let honest = stf_case(k, "declared-root-matches", &["CON-4"], &pre, &block);
    let root = honest["expect"]["post_root"].clone();
    let mut matches = honest.clone();
    matches["declared_state_root"] = root;
    let mut lies = stf_case(k, "declared-root-mismatch", &["CON-4"], &pre, &block);
    lies["declared_state_root"] = json!(FRESH);
    lies["expect"] = json!({"result": "error", "error": "StateRootMismatch"});
    vec![matches, lies]
}

fn target(lead_zero_bytes: usize, fill: u8) -> [u8; 32] {
    let mut t = [fill; 32];
    t[..lead_zero_bytes].fill(0);
    t
}

/// CON-9: a DAG-BFT block keeps its parent's target, whatever the timing.
/// Cases pin the unlimited genesis target and a hard one, and a header that
/// declares anything else.
fn dag_bft_target_cases() -> Vec<Value> {
    let mut cases: Vec<Value> = [
        ("dag-bft-target-unlimited", target(0, 0xFF)),
        ("dag-bft-target-hard", target(5, 0x7F)),
    ]
    .iter()
    .map(|(id, parent)| {
        let next = consensus::dag_bft_target(parent);
        json!({"id": id, "rules": ["CON-9"], "fn": "dag_bft_target", "parent": hex(parent), "expect": {"result": "ok", "target": hex(&next)}})
    })
    .collect();
    // What the proof-of-work retarget would have produced on a one-second
    // window, declared under DAG-BFT: invalid.
    let parent = target(0, 0xFF);
    let retargeted = consensus::retarget(&parent, 1, &target(0, 0xFF));
    cases.push(json!({"id": "dag-bft-target-retargeted-is-invalid", "rules": ["CON-9"], "fn": "dag_bft_target", "parent": hex(&parent), "declared": hex(&retargeted), "expect": {"result": "error", "error": "WrongTarget"}}));
    cases
}

fn retarget_cases() -> Vec<Value> {
    let limit = target(4, 0xFF);
    let previous = target(5, 0x7F);
    let expected = consensus::EXPECTED_TIMESPAN;
    let mut cases: Vec<Value> = [
        ("retarget-on-time", expected),
        ("retarget-slow-window", expected * 2),
        ("retarget-fast-window", expected / 2),
        ("retarget-clamped-slow", expected * 10),
        ("retarget-clamped-fast", 1),
    ]
    .iter()
    .map(|(id, span)| {
        let next = consensus::retarget(&previous, *span, &limit);
        json!({"id": id, "rules": ["CON-5"], "fn": "retarget", "previous": hex(&previous), "timespan": span.to_string(), "pow_limit": hex(&limit), "expect": {"result": "ok", "target": hex(&next)}})
    })
    .collect();
    let easy = target(4, 0x80);
    let capped = consensus::retarget(&easy, expected * 4, &limit);
    cases.push(json!({"id": "retarget-capped-at-limit", "rules": ["CON-5"], "fn": "retarget", "previous": hex(&easy), "timespan": (expected * 4).to_string(), "pow_limit": hex(&limit), "expect": {"result": "ok", "target": hex(&capped)}}));
    // A header declaring anything else is invalid.
    let right = consensus::retarget(&previous, expected * 2, &limit);
    let mut wrong = right;
    wrong[31] ^= 1;
    cases.push(json!({"id": "retarget-declared-wrong", "rules": ["CON-5"], "fn": "retarget", "previous": hex(&previous), "timespan": (expected * 2).to_string(), "pow_limit": hex(&limit), "declared": hex(&wrong), "expect": {"result": "error", "error": "WrongTarget"}}));
    cases
}

fn pow_cases() -> Vec<Value> {
    let t = target(2, 0x40);
    let mut equal = t;
    let mut above = t;
    above[2] = 0x41;
    let mut below = t;
    below[31] = 0x3F;
    equal[0] = 0;
    [("pow-below-target", below), ("pow-equal-target", equal), ("pow-above-target", above)]
        .iter()
        .map(|(id, hash)| {
            let expect = if consensus::meets_target(hash, &t) {
                json!({"result": "ok"})
            } else {
                json!({"result": "error", "error": "InsufficientWork"})
            };
            json!({"id": id, "rules": ["CON-6"], "fn": "meets_target", "hash": hex(hash), "target": hex(&t), "expect": expect})
        })
        .collect()
}

fn fork_choice_cases() -> Vec<Value> {
    let hard = target(6, 0xFF);
    let easy = target(4, 0xFF);
    // Three hard blocks against ten easy ones: fewer blocks, more work.
    let a = vec![hard; 3];
    let b = vec![easy; 10];
    let (wa, wb) = (
        consensus::cumulative_work(&a),
        consensus::cumulative_work(&b),
    );
    let branch = |ts: &[[u8; 32]]| ts.iter().map(|t| json!(hex(t))).collect::<Vec<_>>();
    let winner = if wa > wb { "a" } else { "b" };
    let work_case = |id: &str, t: [u8; 32]| json!({"id": id, "rules": ["CON-7"], "fn": "work", "target": hex(&t), "expect": {"result": "ok", "work": hex(&consensus::work(&t))}});
    vec![
        work_case("work-of-a-target", hard),
        work_case("work-of-the-zero-target-saturates", [0; 32]),
        work_case("work-of-the-easiest-target-is-one", [0xFF; 32]),
        json!({"id": "most-work-not-most-blocks", "rules": ["CON-7"], "fn": "fork_choice", "a": branch(&a), "b": branch(&b), "expect": {"result": "ok", "work_a": hex(&wa), "work_b": hex(&wb), "winner": winner}}),
    ]
}

fn prune_cases() -> Vec<Value> {
    [("prune-above-horizon", 101u64, 100u64), ("prune-at-horizon", 100, 100), ("prune-below-horizon", 40, 100)]
        .iter()
        .map(|(id, height, horizon)| {
            let expect = if consensus::below_prune_horizon(*height, *horizon) {
                json!({"result": "error", "error": "BelowPruneHorizon"})
            } else {
                json!({"result": "ok"})
            };
            json!({"id": id, "rules": ["CON-8"], "fn": "prune_horizon", "height": height.to_string(), "horizon": horizon.to_string(), "expect": expect})
        })
        .collect()
}

/// CON-10: a header version other than 0 is invalid.
fn header_version_cases() -> Vec<Value> {
    [("header-version-zero", 0u8), ("header-version-one-is-invalid", 1), ("header-version-max-is-invalid", 255)]
        .iter()
        .map(|(id, version)| {
            let expect = if consensus::header_version_ok(*version) {
                json!({"result": "ok"})
            } else {
                json!({"result": "error", "error": "UnsupportedHeaderVersion"})
            };
            json!({"id": id, "rules": ["CON-10"], "fn": "header_version", "version": version, "expect": expect})
        })
        .collect()
}

/// CON-12: the wire size of a block, the transactions a cap admits (first-fit,
/// as indices, comma-separated), and the cap itself. Lengths are encodings in bytes.
fn block_size_cases() -> Vec<Value> {
    let lens = |v: &[u64]| v.iter().map(u64::to_string).collect::<Vec<_>>();
    let idx = |v: &[usize]| v.iter().map(usize::to_string).collect::<Vec<_>>().join(",");
    // Illustrative lengths: the hybrid signature alone is 11,165 bytes
    // (docs/blockgraph.md); a whole transaction encodes larger.
    let hybrid = 11_165u64;
    let mut cases = vec![
        json!({"id": "block-cap-value", "rules": ["CON-12"], "fn": "block_cap", "expect": {"result": "ok", "cap": consensus::MAX_BLOCK_BYTES.to_string()}}),
    ];
    let empty: Vec<u64> = vec![];
    cases.push(json!({"id": "block-size-empty", "rules": ["CON-12"], "fn": "block_size", "tx_lens": lens(&empty), "cap": consensus::MAX_BLOCK_BYTES.to_string(), "expect": {"result": "ok", "bytes": "153", "admitted": ""}}));
    let two = vec![hybrid, hybrid];
    let exact = consensus::block_wire_bytes(&two);
    cases.push(json!({"id": "block-size-exact-cap-admits", "rules": ["CON-12"], "fn": "block_size", "tx_lens": lens(&two), "cap": exact.to_string(), "expect": {"result": "ok", "bytes": exact.to_string(), "admitted": "0,1"}}));
    cases.push(json!({"id": "block-size-one-byte-under-cut", "rules": ["CON-12"], "fn": "block_size", "tx_lens": lens(&two), "cap": (exact - 1).to_string(), "expect": {"result": "ok", "bytes": exact.to_string(), "admitted": "0"}}));
    // First-fit: an oversized transaction is passed over and the small one after it is admitted.
    let mixed = vec![6_000u64, 100];
    let small_cap = consensus::block_wire_bytes(&[100]);
    cases.push(json!({"id": "block-first-fit-passes-over-oversized", "rules": ["CON-12"], "fn": "block_size", "tx_lens": lens(&mixed), "cap": small_cap.to_string(), "expect": {"result": "ok", "bytes": consensus::block_wire_bytes(&mixed).to_string(), "admitted": "1"}}));
    cases.push(json!({"id": "block-over-cap-refused", "rules": ["CON-12"], "fn": "block_within_cap", "tx_lens": lens(&two), "cap": (exact - 1).to_string(), "expect": {"result": "error", "error": "BlockTooLarge"}}));
    cases.push(json!({"id": "block-at-cap-accepted", "rules": ["CON-12"], "fn": "block_within_cap", "tx_lens": lens(&two), "cap": exact.to_string(), "expect": {"result": "ok"}}));
    let big = vec![hybrid; 400];
    let cap = consensus::MAX_BLOCK_BYTES;
    cases.push(json!({"id": "block-size-400-hybrid-within-cap", "rules": ["CON-12"], "fn": "block_size", "tx_lens": lens(&big), "cap": cap.to_string(), "expect": {"result": "ok", "bytes": consensus::block_wire_bytes(&big).to_string(), "admitted": idx(&consensus::first_fit(&big, cap))}}));
    cases.extend(decode_cut_cases());
    cases
}

/// CON-13: the builder decodes a prefix of the distinct payloads, and the
/// prefix stops at the first payload past the budget (first-fit would pass it over).
fn decode_cut_cases() -> Vec<Value> {
    let lens = |v: &[u64]| v.iter().map(u64::to_string).collect::<Vec<_>>();
    let case = |id: &str, tx_lens: &[u64], budget: u64, count: usize| json!({"id": id, "rules": ["CON-13"], "fn": "decode_cut", "tx_lens": lens(tx_lens), "budget": budget.to_string(), "expect": {"result": "ok", "count": count.to_string()}});
    vec![
        case("decode-cut-empty", &[], 5, 0),
        case("decode-cut-all-fit", &[1, 2, 3], 6, 3),
        case("decode-cut-one-byte-short", &[1, 2, 3], 5, 2),
        case("decode-cut-stops-not-passes-over", &[6_000, 100], 1_000, 0),
        case(
            "decode-cut-budget-of-one-maximal-payload",
            &[4_194_304, 4_194_304],
            4_194_304,
            1,
        ),
    ]
}

/// CON-11: the median of the last eleven timestamps, and the rule that a
/// timestamp must be later than it.
fn median_time_cases() -> Vec<Value> {
    let stamps = |v: &[u64]| v.iter().map(u64::to_string).collect::<Vec<_>>();
    let history: Vec<u64> = (0..15).map(|i| 1_000 + 15 * i).collect();
    let shuffled = vec![50u64, 10, 40, 20, 30];
    // One far-future block among eleven does not move the median.
    let mut skewed: Vec<u64> = (0..11).map(|i| 1_000 + 15 * i).collect();
    skewed[10] = 9_000_000_000;
    let median_case = |id: &str, recent: &[u64]| json!({"id": id, "rules": ["CON-11"], "fn": "median_time", "recent": stamps(recent), "expect": {"result": "ok", "median": consensus::median_time_past(recent).to_string()}});
    let rule_case = |id: &str, timestamp: u64, median: u64| {
        let expect = if consensus::timestamp_ok(timestamp, median) {
            json!({"result": "ok"})
        } else {
            json!({"result": "error", "error": "TimestampNotAfterMedian"})
        };
        json!({"id": id, "rules": ["CON-11"], "fn": "timestamp_rule", "timestamp": timestamp.to_string(), "median": median.to_string(), "expect": expect})
    };
    vec![
        median_case("median-uses-only-the-last-eleven", &history),
        median_case("median-of-an-unsorted-short-history", &shuffled),
        median_case("median-of-a-single-block-is-that-block", &[777]),
        median_case("one-far-future-block-does-not-move-the-median", &skewed),
        rule_case("timestamp-after-median", 1_100, 1_099),
        rule_case("timestamp-equal-to-median-is-invalid", 1_099, 1_099),
        rule_case("timestamp-before-median-is-invalid", 900, 1_099),
    ]
}

fn verification_cases() -> Vec<Value> {
    [
        ("v5-verify", 5u8, "verify", true),
        ("v7-verify-needs-height", 7, "verify", true),
        ("v7-verify-at", 7, "verify_at", true),
        ("v7-verify-at-bad-signature", 7, "verify_at", false),
        ("v8-verify-needs-height", 8, "verify", true),
        ("v8-verify-at", 8, "verify_at", true),
    ]
    .iter()
    .map(|(id, version, call, valid)| {
        let expect = match consensus::verification(*version, call, *valid) {
            Ok(()) => json!({"result": "ok"}),
            Err(why) => json!({"result": "error", "error": why}),
        };
        json!({"id": id, "rules": ["TX-4"], "fn": "verification", "version": version, "call": call, "signature": if *valid { "valid" } else { "invalid" }, "height": "0", "expect": expect})
    })
    .collect()
}

/// CON-20: the dual quorum and dual validity, each a pair of thresholds,
/// over a committee's weights and seats (STK-24 names the seats).
fn quorum_cases() -> Vec<Value> {
    let strs = |v: &[u64]| v.iter().map(u64::to_string).collect::<Vec<_>>();
    let seated = |id: &str, f: &str, weights: &[u64], seats: &[bool], signers: &[u16]| {
        let (result, (w, n)) = if f == "quorum" {
            (
                consensus::dual_quorum(weights, seats, signers),
                consensus::quorum_thresholds(weights, seats),
            )
        } else {
            (
                consensus::dual_validity(weights, seats, signers),
                consensus::validity_thresholds(weights, seats),
            )
        };
        let expect = match result {
            Ok(()) => json!({"result": "ok", "weight": w.to_string(), "seats": n.to_string()}),
            Err(e) => json!({"result": "error", "error": e}),
        };
        json!({"id": id, "rules": ["CON-20"], "fn": f, "weights": strs(weights), "seats": seats, "signers": signers, "expect": expect})
    };
    // One validator per operator: every voter holds a seat.
    let case = |id: &str, f: &str, weights: &[u64], signers: &[u16]| {
        let seats: Vec<bool> = weights.iter().map(|w| *w > 0).collect();
        seated(id, f, weights, &seats, signers)
    };
    let capped = [200, 200, 200, 200, 34, 33, 33, 33, 33, 34];
    let cheap = [1_000_000_000, 1_000, 1_000, 1_000];
    let two_heavy = [1_000, 1_000, 1, 1, 1, 1, 1];
    // A tombstone held in its seat at weight 0 (third round 5).
    let held = [5, 5, 5, 0];
    // STK-24 shapes: 80% of the capped weight on four operators, plus eleven
    // cheap validators under those operators; nine members, six seats.
    let mut capped_and_cheap = capped.to_vec();
    capped_and_cheap.extend([1; 11]);
    let first_ten: Vec<bool> = (0..21).map(|i| i < 10).collect();
    let capped_party: Vec<u16> = (0..4).chain(10..21).collect();
    let six_of_nine: Vec<bool> = (0..9).map(|i| i % 3 != 2).collect();
    vec![
        case(
            "quorum-equal-four-three-signers",
            "quorum",
            &[1; 4],
            &[0, 1, 2],
        ),
        case(
            "quorum-equal-four-two-signers-short",
            "quorum",
            &[1; 4],
            &[0, 1],
        ),
        case(
            "quorum-equal-six-five-signers",
            "quorum",
            &[1; 6],
            &[0, 1, 2, 3, 4],
        ),
        case("quorum-equal-six-half-short", "quorum", &[1; 6], &[0, 1, 2]),
        case(
            "quorum-stake-on-few-seats-short",
            "quorum",
            &capped,
            &[0, 1, 2, 3],
        ),
        case(
            "quorum-stake-and-seven-seats",
            "quorum",
            &capped,
            &[0, 1, 2, 3, 4, 5, 6],
        ),
        case(
            "quorum-seats-without-stake-short",
            "quorum",
            &capped,
            &[4, 5, 6, 7, 8, 9],
        ),
        case("quorum-heavy-member-alone-short", "quorum", &cheap, &[0]),
        case(
            "quorum-cheap-seats-alone-short",
            "quorum",
            &cheap,
            &[1, 2, 3],
        ),
        case(
            "quorum-heavy-member-and-two-seats",
            "quorum",
            &cheap,
            &[0, 1, 2],
        ),
        case(
            "quorum-repeats-count-once",
            "quorum",
            &[1; 4],
            &[0, 0, 0, 1],
        ),
        case(
            "quorum-strangers-count-for-nothing",
            "quorum",
            &[1; 4],
            &[0, 1, 9],
        ),
        case(
            "quorum-zero-weight-seat-is-no-voter",
            "quorum",
            &held,
            &[0, 1, 3],
        ),
        case(
            "quorum-voters-around-a-zero-weight-seat",
            "quorum",
            &held,
            &[0, 1, 2],
        ),
        case(
            "quorum-zero-weight-seat-spends-no-seat-fault",
            "quorum",
            &[5, 5, 5, 5, 0],
            &[0, 1, 2],
        ),
        case(
            "validity-zero-weight-seat-is-no-second-voter",
            "validity",
            &[20, 1, 1, 1, 0],
            &[0, 4],
        ),
        case(
            "quorum-committee-of-zero-weights-refused",
            "quorum",
            &[0; 4],
            &[0, 1, 2],
        ),
        case(
            "validity-equal-four-two-signers",
            "validity",
            &[1; 4],
            &[0, 1],
        ),
        case(
            "validity-equal-four-one-signer-short",
            "validity",
            &[1; 4],
            &[0],
        ),
        case(
            "validity-weight-on-faulty-seats-short",
            "validity",
            &two_heavy,
            &[0, 1],
        ),
        case(
            "validity-weight-and-seats",
            "validity",
            &two_heavy,
            &[0, 1, 2],
        ),
        case(
            "validity-seats-without-weight-short",
            "validity",
            &two_heavy,
            &[2, 3, 4, 5, 6],
        ),
        // STK-24: one operator's absent validators are one absent seat.
        seated(
            "quorum-one-operators-absent-validators-are-one-seat",
            "quorum",
            &[10_000, 10_000, 10_000, 10_000, 1_000, 1_000, 1_000],
            &[true, true, true, true, true, false, false],
            &[0, 1, 2, 3],
        ),
        case(
            "quorum-absent-validators-counted-per-validator-halt",
            "quorum",
            &[10_000, 10_000, 10_000, 10_000, 1_000, 1_000, 1_000],
            &[0, 1, 2, 3],
        ),
        // STK-24: cheap validators under capped operators add no seat.
        seated(
            "quorum-cheap-validators-under-capped-operators-short",
            "quorum",
            &capped_and_cheap,
            &first_ten,
            &capped_party,
        ),
        case(
            "quorum-cheap-validators-counted-per-validator-finalize",
            "quorum",
            &capped_and_cheap,
            &capped_party,
        ),
        // Exactly two thirds of either measure is short by one.
        seated(
            "quorum-two-thirds-of-the-seats-short",
            "quorum",
            &[1; 9],
            &six_of_nine,
            &[0, 1, 3, 4, 2, 5, 8],
        ),
        seated(
            "quorum-two-thirds-of-the-weight-short",
            "quorum",
            &[1; 9],
            &six_of_nine,
            &[0, 1, 3, 4, 6, 2],
        ),
        seated(
            "quorum-one-more-than-two-thirds-of-each",
            "quorum",
            &[1; 9],
            &six_of_nine,
            &[0, 1, 3, 4, 6, 2, 5],
        ),
        seated(
            "validity-weight-without-seats-short",
            "validity",
            &[1; 9],
            &six_of_nine,
            &[2, 5, 8],
        ),
        seated(
            "validity-weight-and-two-seats",
            "validity",
            &[1; 9],
            &six_of_nine,
            &[0, 1, 2],
        ),
        // One seat among four voters: every quorum needs it. (STK-24's seat
        // floor no longer gives four voters one seat; CON-20 counts any
        // seat subset this way.)
        seated(
            "quorum-one-seat-of-four-voters-without-it-short",
            "quorum",
            &[5; 4],
            &[true, false, false, false],
            &[1, 2, 3],
        ),
        seated(
            "quorum-one-seat-of-four-voters-with-it",
            "quorum",
            &[5; 4],
            &[true, false, false, false],
            &[0, 1, 2],
        ),
        // Refused: a seat on a member of weight 0, and voters with no seat.
        seated(
            "quorum-seat-on-a-zero-weight-member-refused",
            "quorum",
            &[5, 5, 5, 0],
            &[true, true, true, true],
            &[0, 1, 2],
        ),
        seated(
            "quorum-voters-without-a-seat-refused",
            "quorum",
            &[5, 5, 5],
            &[false, false, false],
            &[0, 1, 2],
        ),
        // Refused: no members, so every threshold would be zero and the
        // empty set of signers a quorum.
        seated("quorum-empty-committee-refused", "quorum", &[], &[], &[]),
        seated(
            "validity-empty-committee-refused",
            "validity",
            &[],
            &[],
            &[],
        ),
    ]
}

/// STK-24: the seats a committee's members hold, from their operators (the
/// 32-byte addresses the weight cap groups by) and their weights, at most
/// `max_per_operator` per operator, then filled to the seat floor of four.
/// `chain_value` marks the cases at the chain's own maximum,
/// `MAX_SEATS_PER_OPERATOR` = 1.
fn seat_case(id: &str, operators: &[u8], weights: &[u64], max: usize) -> Value {
    let addresses: Vec<[u8; 32]> = operators.iter().map(|n| [*n; 32]).collect();
    let seats = consensus::operator_seats(&addresses, weights, max);
    json!({
        "id": id,
        "rules": ["STK-24"],
        "fn": "operator_seats",
        "operators": operators.iter().map(|n| hex(&[*n; 32])).collect::<Vec<_>>(),
        "weights": weights.iter().map(u64::to_string).collect::<Vec<_>>(),
        "max_per_operator": max.to_string(),
        "chain_value": max == consensus::MAX_SEATS_PER_OPERATOR,
        "expect": {"result": "ok", "seats": seats}
    })
}

/// STK-24 from four operators up, where the seat floor adds nothing, and
/// the cases where fewer voters exist than it would seat.
fn seat_cases() -> Vec<Value> {
    let case = seat_case;
    let one = consensus::MAX_SEATS_PER_OPERATOR;
    vec![
        case(
            "seats-one-operator-many-validators-one-seat",
            &[1, 2, 3, 4, 9, 9, 9],
            &[10_000, 10_000, 10_000, 10_000, 1_000, 1_000, 1_000],
            one,
        ),
        case(
            "seats-every-operator-alone-every-voter-seated",
            &[1, 2, 3, 4, 5, 6, 7],
            &[3; 7],
            one,
        ),
        case(
            "seats-committee-order-not-weight-decides",
            &[1, 2, 1, 2, 3, 4],
            &[1, 9, 9, 1, 5, 5],
            one,
        ),
        case(
            "seats-a-tombstone-holds-none-and-passes-its-operators",
            &[1, 2, 1, 3],
            &[0, 5, 5, 5],
            one,
        ),
        case(
            "seats-an-operator-of-only-a-tombstone-has-none",
            &[1, 2, 3],
            &[5, 5, 0],
            one,
        ),
        case("seats-two-per-operator", &[1, 1, 1, 2, 3], &[5; 5], 2),
        case(
            "seats-a-cap-larger-than-the-set-seats-every-voter",
            &[1, 1, 1, 2, 2],
            &[5, 5, 0, 5, 5],
            10,
        ),
    ]
}

/// STK-24's seat floor (dual-quorum review 2026-11-29): fewer than four
/// operators would leave fewer than four seats and `f_n` = 0.
fn seat_floor_cases() -> Vec<Value> {
    let case = seat_case;
    let one = consensus::MAX_SEATS_PER_OPERATOR;
    vec![
        case(
            "seats-floor-a-single-operator-committee-holds-four",
            &[4, 4, 4, 4],
            &[5; 4],
            one,
        ),
        case(
            "seats-floor-seats-the-first-four-voters-of-one-operator",
            &[4; 7],
            &[5; 7],
            one,
        ),
        case(
            "seats-floor-second-voters-before-third-then-committee-order",
            &[1, 2, 1, 1, 2],
            &[5; 5],
            one,
        ),
        case(
            "seats-floor-never-seats-a-tombstone",
            &[1, 1, 1, 1, 1],
            &[5, 0, 5, 5, 5],
            one,
        ),
        case(
            "seats-floor-fewer-than-four-voters-are-all-seated",
            &[1, 1, 2, 3],
            &[5, 5, 5, 0],
            one,
        ),
        case(
            "seats-floor-adds-nothing-from-four-operators",
            &[1, 2, 3, 4, 1, 1],
            &[5; 6],
            one,
        ),
        case(
            "seats-floor-two-operators-one-with-a-single-voter",
            &[1, 2, 2, 2],
            &[9, 5, 5, 5],
            one,
        ),
        case(
            "seats-floor-after-two-per-operator",
            &[1, 1, 1, 2],
            &[5; 4],
            2,
        ),
    ]
}

/// STK-23: the next committee from the eligible validators in rank order,
/// each a member of the ending committee (`m`) or a newcomer (`n`), given the
/// seats the staying members hold and `max_validators`. Ids are `[k; 32]`.
fn entry_case(id: &str, ranked: &[(u8, char)], seats: usize, max: usize) -> Value {
    let walk: Vec<([u8; 32], bool)> = ranked.iter().map(|(k, m)| ([*k; 32], *m == 'm')).collect();
    let next = consensus::committee_entry(&walk, seats, max);
    json!({
        "id": id,
        "rules": ["STK-23"],
        "fn": "committee_entry",
        "ranked": ranked.iter().map(|(k, _)| hex(&[*k; 32])).collect::<Vec<_>>(),
        "members": ranked.iter().map(|(_, m)| *m == 'm').collect::<Vec<_>>(),
        "seats": seats.to_string(),
        "max_validators": max.to_string(),
        "expect": {"result": "ok", "committee": next.iter().map(|v| hex(v.as_slice())).collect::<Vec<_>>()}
    })
}

/// STK-23 with owner decision 2026-11-30 #22: newcomers take growth slots
/// only, so a committee below four seats is not refilled at once.
fn entry_cases() -> Vec<Value> {
    let case = entry_case;
    vec![
        case(
            "entry-one-seat-admits-one-newcomer-not-three",
            &[(5, 'n'), (6, 'n'), (7, 'n'), (1, 'm')],
            1,
            100,
        ),
        case(
            "entry-two-seats-admit-one-newcomer",
            &[(3, 'n'), (4, 'n'), (1, 'm'), (2, 'm'), (5, 'n')],
            2,
            100,
        ),
        case(
            "entry-no-staying-seat-admits-one-newcomer",
            &[(5, 'n'), (6, 'n'), (7, 'n'), (8, 'n')],
            0,
            100,
        ),
        case(
            "entry-four-seats-admit-one",
            &[(1, 'm'), (9, 'n'), (2, 'm'), (8, 'n'), (3, 'm'), (4, 'm')],
            4,
            100,
        ),
        case(
            "entry-thirteen-seats-admit-two",
            &[
                (40, 'n'),
                (1, 'm'),
                (41, 'n'),
                (2, 'm'),
                (42, 'n'),
                (3, 'm'),
                (4, 'm'),
                (5, 'm'),
                (6, 'm'),
                (7, 'm'),
                (8, 'm'),
                (9, 'm'),
                (10, 'm'),
                (11, 'm'),
                (12, 'm'),
                (13, 'm'),
            ],
            13,
            100,
        ),
        case(
            "entry-members-are-never-skipped-whatever-their-rank",
            &[
                (9, 'n'),
                (8, 'n'),
                (7, 'n'),
                (1, 'm'),
                (2, 'm'),
                (3, 'm'),
                (4, 'm'),
            ],
            4,
            100,
        ),
        case(
            "entry-an-admitted-newcomer-can-outrank-a-member-out-of-a-full-committee",
            &[(9, 'n'), (1, 'm'), (2, 'm'), (3, 'm'), (4, 'm')],
            4,
            4,
        ),
    ]
}

/// CON-18 (vertex digest over parents and batch roots) and CON-19 (the
/// versioned certificate record with four-byte ids), ADR-155.
fn bft_format_cases() -> Vec<Value> {
    use maya_spec_ref::bft::{self, Vertex};
    let parents = [[1u8; 32], [2; 32], [4; 32]];
    let batch = vec![vec![0xaa; 10], vec![], vec![0xbb; 3]];
    let full = Vertex {
        epoch: 5,
        round: 3,
        author: 2,
        timestamp_ms: 11,
        parents: &parents,
        batch: &batch,
    };
    let empty = Vertex {
        epoch: 0,
        round: 0,
        author: 0,
        timestamp_ms: 0,
        parents: &[],
        batch: &[],
    };
    let vertex_json = |v: &Vertex<'_>| {
        json!({
            "epoch": v.epoch.to_string(),
            "round": v.round.to_string(),
            "author": v.author.to_string(),
            "timestamp_ms": v.timestamp_ms.to_string(),
            "parents": v.parents.iter().map(|p| hex(p)).collect::<Vec<_>>(),
            "batch": v.batch.iter().map(|t| hex(t)).collect::<Vec<_>>(),
        })
    };
    let digest = |id: &str, v: &Vertex<'_>| {
        json!({"id": id, "rules": ["CON-18"], "fn": "vertex_digest", "vertex": vertex_json(v),
            "expect": {"result": "ok", "parents_root": hex(&bft::parents_root(v.parents)),
                "batch_root": hex(&bft::batch_root(v.batch)), "digest": hex(&bft::vertex_digest(v))}})
    };
    let votes = vec![(0u32, vec![1u8; 5]), (1, vec![2; 5]), (3, vec![3; 5])];
    let record = bft::certificate_record(&full, &votes);
    let mut unknown_version = record.clone();
    unknown_version[0] = 2;
    // The author follows the version byte, epoch and round.
    let mut wide_author = record.clone();
    wide_author[17..21].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    // All ones is the wire's broadcast / no-sender value, never a validator.
    let mut all_ones_author = record.clone();
    all_ones_author[17..21].copy_from_slice(&u32::MAX.to_le_bytes());
    // 0x0000FFFF is the ordinary id 65,535, not the broadcast value.
    let votes_65535 = vec![(0xFFFFu32, vec![4u8; 5])];
    let record_65535 = bft::certificate_record(&full, &votes_65535);
    let bad = |id: &str, bytes: &[u8]| {
        json!({"id": id, "rules": ["CON-19"], "fn": "certificate_record", "bytes": hex(bytes),
            "expect": {"result": "error", "error": "Decode"}})
    };
    let mut cases = vec![
        digest("vertex-digest-genesis", &empty),
        digest("vertex-digest-with-parents-and-batch", &full),
        json!({"id": "certificate-record-v1", "rules": ["CON-19"], "fn": "certificate_record",
            "vertex": vertex_json(&full),
            "votes": votes.iter().map(|(v, s)| json!({"voter": v.to_string(), "signature": hex(s)})).collect::<Vec<_>>(),
            "bytes": hex(&record), "expect": {"result": "ok"}}),
        bad("certificate-record-unknown-version", &unknown_version),
        bad("certificate-record-id-wider-than-u16", &wide_author),
        bad(
            "certificate-record-author-all-ones-is-not-an-id",
            &all_ones_author,
        ),
        json!({"id": "certificate-record-voter-0x0000ffff-is-ordinary", "rules": ["CON-19"],
            "fn": "certificate_record", "vertex": vertex_json(&full),
            "votes": votes_65535.iter().map(|(v, s)| json!({"voter": v.to_string(), "signature": hex(s)})).collect::<Vec<_>>(),
            "bytes": hex(&record_65535), "expect": {"result": "ok"}}),
    ];
    cases.extend(signed_header_cases(&full, &vertex_json));
    cases.extend(account_record_cases());
    cases
}

/// CON-18: one half of an equivocation report, and each way it is refused.
fn signed_header_cases(
    full: &maya_spec_ref::bft::Vertex<'_>,
    vertex_json: &dyn Fn(&maya_spec_ref::bft::Vertex<'_>) -> Value,
) -> Vec<Value> {
    use maya_spec_ref::bft::{self, MAX_HEADER_SIGNATURE_BYTES};
    let good = |id: &str, v: &bft::Vertex<'_>, sig: &[u8]| {
        json!({"id": id, "rules": ["CON-18"], "fn": "signed_header", "vertex": vertex_json(v),
            "signature": hex(sig), "bytes": hex(&bft::signed_header(v, sig)), "expect": {"result": "ok"}})
    };
    let bad = |id: &str, bytes: &[u8]| {
        json!({"id": id, "rules": ["CON-18"], "fn": "signed_header", "bytes": hex(bytes),
            "expect": {"result": "error", "error": "Decode"}})
    };
    let sig = vec![0x5a; 7];
    let header = bft::signed_header(full, &sig);
    let mut version_2 = header.clone();
    version_2[0] = 2;
    let mut trailing = header.clone();
    trailing.push(0);
    // The author follows the version byte, epoch and round.
    let author_at = 1 + 8 + 8;
    let mut all_ones = header.clone();
    all_ones[author_at..author_at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    let mut wide = header;
    wide[author_at..author_at + 4].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    let at_bound = vec![0xa5; MAX_HEADER_SIGNATURE_BYTES];
    let over_bound = bft::signed_header(full, &vec![0xa5; MAX_HEADER_SIGNATURE_BYTES + 1]);
    let mut cases = vec![
        good("signed-header-v1", full, &sig),
        good("signed-header-signature-at-the-bound", full, &at_bound),
        bad("signed-header-version-2", &version_2),
        bad("signed-header-trailing-byte", &trailing),
        bad("signed-header-author-all-ones", &all_ones),
        bad("signed-header-author-wider-than-u16", &wide),
        bad("signed-header-signature-one-over-the-bound", &over_bound),
    ];
    cases.extend(evidence_action_cases(full));
    cases
}

/// CON-18: the evidence action's kind byte. Kind 0 files two signed headers
/// as before; reserved kinds 1 and 2 and an unknown kind are refused.
fn evidence_action_cases(full: &maya_spec_ref::bft::Vertex<'_>) -> Vec<Value> {
    use maya_spec_ref::bft;
    let later = bft::Vertex {
        timestamp_ms: full.timestamp_ms + 1,
        ..*full
    };
    let first = bft::signed_header(full, &[0x5a; 7]);
    let second = bft::signed_header(&later, &[0x6b; 7]);
    let case = |id: &str, kind: u8| {
        let result = if kind == 0 {
            json!({"result": "ok"})
        } else {
            json!({"result": "error", "error": "Decode"})
        };
        json!({"id": id, "rules": ["CON-18"], "fn": "evidence_action", "kind": kind,
            "first": hex(&first), "second": hex(&second),
            "bytes": hex(&bft::evidence_action(kind, &first, &second)), "expect": result})
    };
    vec![
        case("evidence-kind-0-equivocation", 0),
        case("evidence-kind-1-invalid-transition-reserved", 1),
        case("evidence-kind-2-single-voice-reserved", 2),
        case("evidence-kind-255-unknown", 0xFF),
    ]
}

/// ROOT-1: the 41-byte account record; another kind or length is refused.
fn account_record_cases() -> Vec<Value> {
    let account = Account {
        balance: Balance::from(77u64),
        nonce: 9,
    };
    let record = root::account_record(&account, 0);
    let bad = |id: &str, bytes: &[u8]| {
        json!({"id": id, "rules": ["ROOT-1"], "fn": "account_record", "bytes": hex(bytes),
            "expect": {"result": "error", "error": "Decode"}})
    };
    let mut long = record.clone();
    long.push(0);
    vec![
        json!({"id": "account-record-auth-kind-0", "rules": ["ROOT-1"], "fn": "account_record",
            "bytes": hex(&record), "balance": "77", "nonce": "9", "expect": {"result": "ok"}}),
        bad(
            "account-record-auth-kind-1",
            &root::account_record(&account, 1),
        ),
        bad("account-record-40-bytes", &record[..40]),
        bad("account-record-42-bytes", &long),
    ]
}

fn consensus_vectors() -> Value {
    let cases: Vec<Value> = [
        retarget_cases(),
        dag_bft_target_cases(),
        pow_cases(),
        fork_choice_cases(),
        prune_cases(),
        header_version_cases(),
        median_time_cases(),
        verification_cases(),
        block_size_cases(),
        decode_fair_cases(),
        quorum_cases(),
        seat_cases(),
        seat_floor_cases(),
        entry_cases(),
        bft_format_cases(),
        signed_bytes_cases(),
    ]
    .into_iter()
    .flatten()
    .collect();
    json!({"format": 1, "u64": "decimal strings", "spec": "spec/05-consensus.md, spec/02-transactions.md", "generator": "maya-spec-ref spec-vectors", "cases": cases})
}

fn header_vectors(k: &BTreeMap<String, Address>) -> Value {
    let h = header::Header {
        prev_hash: [0x11; 32],
        state_root: [0x22; 32],
        timestamp: 1_756_252_800,
        nonce: 0x0123_4567_89ab_cdef,
        difficulty_target: [0x0f; 32],
        tx_root: [0x33; 32],
        version: 0,
    };
    let frames: Vec<Frame> = (0..3u64)
        .map(|n| Frame {
            outputs: vec![(k["k1"], Balance::from(5 + n))],
            public_key: pattern(wire::HYBRID_PK, 7),
            nonce: n,
            signature: (n == 0).then(|| pattern(wire::HYBRID_SIG, 9)),
        })
        .collect();
    let txs: Vec<String> = frames.iter().map(|f| hex(&wire::encode(f))).collect();
    let root = header::tx_root(&frames.iter().map(wire::txid).collect::<Vec<_>>());
    let fields = |tx_root: [u8; 32]| json!({"prev_hash": hex(&h.prev_hash), "state_root": hex(&h.state_root), "timestamp": h.timestamp.to_string(), "nonce": h.nonce.to_string(), "difficulty_target": hex(&h.difficulty_target), "tx_root": hex(&tx_root), "version": h.version});
    let cases = vec![
        json!({"id": "header-layout-and-id", "rules": ["CON-1", "CON-2"], "header": fields(h.tx_root), "expect": {"result": "ok", "bytes": hex(&header::serialize(&h)), "id": hex(&header::block_id(&h))}}),
        json!({"id": "tx-root-matches", "rules": ["CON-3", "ROOT-3"], "header": fields(root), "transactions": txs, "expect": {"result": "ok", "tx_root": hex(&root)}}),
        json!({"id": "tx-root-mismatch", "rules": ["CON-3"], "header": fields([0; 32]), "transactions": txs, "expect": {"result": "error", "error": "TxRootMismatch"}}),
    ];
    json!({"format": 1, "u64": "decimal strings", "spec": "spec/05-consensus.md", "generator": "maya-spec-ref spec-vectors", "cases": cases})
}

fn mining_vectors() -> Value {
    let mut cases = Vec::new();
    let big = Balance::MAX
        .checked_sub(Balance::from(0))
        .unwrap_or(Balance::MAX);
    for (id, initial, tail, h, epoch) in [
        (
            "halving-epoch-0",
            Balance::from(1_000_000),
            Balance::from(0),
            10u64,
            0u64,
        ),
        (
            "halving-last-of-era",
            Balance::from(1_000_000),
            Balance::from(0),
            10,
            9,
        ),
        (
            "halving-once",
            Balance::from(1_000_000),
            Balance::from(0),
            10,
            10,
        ),
        (
            "halving-to-zero",
            Balance::from(1_000_000),
            Balance::from(0),
            10,
            640,
        ),
        (
            "tail-floor",
            Balance::from(1_000_000),
            Balance::from(100_000),
            10,
            40,
        ),
        (
            "tail-forever",
            Balance::from(1_000_000),
            Balance::from(100_000),
            10,
            u64::MAX,
        ),
        ("max-reward-256-halvings", big, Balance::from(0), 1, 256),
        (
            "halving-every-epoch-at-max",
            Balance::from(1_000_000),
            Balance::from(0),
            1,
            u64::MAX,
        ),
        (
            "halving-by-19",
            Balance::from(1_000_000),
            Balance::from(0),
            1,
            19,
        ),
        (
            "halving-interval-max",
            Balance::from(1_000_000),
            Balance::from(0),
            u64::MAX,
            u64::MAX,
        ),
        (
            "tail-equals-initial",
            Balance::from(1_000_000),
            Balance::from(1_000_000),
            10,
            9_999,
        ),
    ] {
        let expect = mining::epoch_reward(initial, tail, h, epoch);
        cases.push(json!({"id": id, "rules": ["MINE-1"], "fn": "epoch_reward", "initial": initial.to_string(), "tail": tail.to_string(), "halving_epochs": h.to_string(), "epoch": epoch.to_string(), "expect": expect.to_string()}));
    }
    for (id, reward, bps) in [
        ("split-70", Balance::from(1_000_000), 7_000u64),
        ("split-rounds-down", Balance::from(7), 7_000),
        ("split-all-miners", Balance::from(9), 10_000),
        ("split-bps-clamped", Balance::from(9), 20_000),
        ("split-max", Balance::MAX, 7_000),
        ("split-zero-reward", Balance::from(0), 7_000),
        ("split-zero-bps", Balance::from(9), 0),
    ] {
        let (miners, committee) = mining::split(reward, bps);
        cases.push(json!({"id": id, "rules": ["MINE-2"], "fn": "split", "reward": reward.to_string(), "miner_bps": bps.to_string(), "expect": {"miners": miners.to_string(), "committee": committee.to_string()}}));
    }
    for (id, initial, tail, h, blocks) in [
        (
            "lifetime-no-tail",
            Balance::from(1_000_000),
            Balance::from(0),
            10u64,
            u64::MAX / 50,
        ),
        (
            "lifetime-tail",
            Balance::from(1_000_000),
            Balance::from(100_000),
            10,
            u64::MAX / 50,
        ),
        (
            "lifetime-era-cut-short",
            Balance::from(1_000_000),
            Balance::from(1),
            1_000,
            u64::MAX / 50,
        ),
        (
            "lifetime-testnet-shape",
            Balance::from(1_000_000),
            Balance::from(24),
            4_380,
            3_600,
        ),
        (
            "lifetime-at-ceiling",
            Balance::from(1)
                .checked_mul_count(1 << 64)
                .and_then(|b| b.checked_mul_count(1 << 64))
                .unwrap_or(Balance::MAX),
            Balance::from(1)
                .checked_mul_count(1 << 64)
                .and_then(|b| b.checked_mul_count(1 << 64))
                .unwrap_or(Balance::MAX),
            1,
            1,
        ),
    ] {
        let expect = match mining::lifetime_emission(initial, tail, h, blocks) {
            Some(total) => json!({"result": "ok", "total": total.to_string()}),
            None => json!({"result": "error", "error": "AboveCeiling"}),
        };
        cases.push(json!({"id": id, "rules": ["MINE-3"], "fn": "lifetime_emission", "initial": initial.to_string(), "tail": tail.to_string(), "halving_epochs": h.to_string(), "epoch_blocks": blocks.to_string(), "expect": expect}));
    }
    share_reward_cases(&mut cases);
    mine_retarget_cases(&mut cases);
    validate_cases(&mut cases);
    share_header_and_target_cases(&mut cases);
    json!({"format": 1, "u64": "decimal strings", "spec": "spec/09-mining.md", "generator": "maya-spec-ref spec-vectors", "cases": cases})
}

/// `2^bits`, exact: the vectors need 256-bit targets and limits.
fn pow2(bits: u32) -> Balance {
    (0..bits).fold(Balance::from(1), |b, _| {
        b.checked_mul_count(2).unwrap_or(Balance::MAX)
    })
}

fn mine_case(id: &str, rule: &str, extra: Value) -> Value {
    let mut case = json!({"id": id, "rules": [rule]});
    for (k, v) in extra.as_object().into_iter().flatten() {
        case[k] = v.clone();
    }
    case
}

fn share_reward_cases(cases: &mut Vec<Value>) {
    let zero = Balance::from(0);
    let rows = [
        ("share-first-of-epoch", 1_000_000u64, 7_000u64, 10u64, zero),
        ("share-rounds-down", 7, 7_000, 3, zero),
        (
            "share-last-remainder",
            1_000_000,
            7_000,
            10,
            Balance::from(699_000),
        ),
        (
            "share-budget-spent",
            1_000_000,
            7_000,
            10,
            Balance::from(700_000),
        ),
        ("share-zero-bps", 1_000_000, 0, 10, zero),
        ("share-bps-clamped", 1_000_000, 20_000, 10, zero),
        ("share-zero-reward", 0, 7_000, 10, zero),
    ];
    for (id, reward, bps, shares, paid) in rows {
        let expect = mining::share_reward(Balance::from(reward), bps, shares, paid);
        cases.push(mine_case(id, "MINE-4", json!({"fn": "share_reward", "reward": reward.to_string(), "miner_bps": bps.to_string(), "target_shares": shares.to_string(), "paid": paid.to_string(), "expect": expect.to_string()})));
    }
}

fn mine_retarget_cases(cases: &mut Vec<Value>) {
    let t = pow2(200);
    let limit = pow2(240);
    // (id, target, shares, spent_after, epoch_blocks)
    let rows = [
        ("retarget-on-target", t, 8u64, 0u64, 3_600u64),
        ("retarget-hardens-x2", t, 16, 0, 3_600),
        ("retarget-hardens-clamped-x4", t, 1_000, 0, 3_600),
        ("retarget-eases-clamped-x4", t, 0, 0, 3_600),
        ("retarget-spent-early", t, 8, 1_000, 3_600),
        ("retarget-demand-huge-clamped", t, u64::MAX, 1, 1),
        ("retarget-capped-at-limit", limit, 0, 0, 3_600),
        ("retarget-never-zero", Balance::from(1), 1_000, 0, 3_600),
    ];
    for (id, target, shares, spent, blocks) in rows {
        let expect = mining::retarget(target, limit, 8, shares, spent, blocks);
        cases.push(mine_case(id, "MINE-5", json!({"fn": "retarget", "target": target.to_string(), "target_limit": limit.to_string(), "target_shares": "8", "shares": shares.to_string(), "spent_after": spent.to_string(), "epoch_blocks": blocks.to_string(), "expect": expect.to_string()})));
    }
}

fn validate_cases(cases: &mut Vec<Value>) {
    let base = mining::Schedule {
        initial: Balance::from(1_000_000),
        tail: Balance::from(0),
        halving_epochs: 10,
        target_shares: 10,
        epoch_blocks: 3_600,
        max_shares_per_block: 16,
        miner_bps: 7_000,
        spent_after: 0,
        target: pow2(200),
        target_limit: pow2(240),
    };
    let tweak = |f: &dyn Fn(&mut mining::Schedule)| {
        let mut s = base;
        f(&mut s);
        s
    };
    let rows: Vec<(&str, mining::Schedule)> = vec![
        ("schedule-ok", base),
        (
            "schedule-tail-ok",
            tweak(&|s| s.tail = Balance::from(100_000)),
        ),
        ("refuse-zero-halving", tweak(&|s| s.halving_epochs = 0)),
        ("refuse-zero-target-shares", tweak(&|s| s.target_shares = 0)),
        ("refuse-zero-epoch-blocks", tweak(&|s| s.epoch_blocks = 0)),
        (
            "refuse-zero-max-shares",
            tweak(&|s| s.max_shares_per_block = 0),
        ),
        ("refuse-bps-above-whole", tweak(&|s| s.miner_bps = 10_001)),
        (
            "refuse-tail-above-initial",
            tweak(&|s| s.tail = Balance::from(1_000_001)),
        ),
        ("refuse-spent-past-epoch", tweak(&|s| s.spent_after = 3_601)),
        (
            "refuse-share-pays-nothing",
            tweak(&|s| s.initial = Balance::from(9)),
        ),
        (
            "refuse-tail-share-pays-nothing",
            tweak(&|s| s.tail = Balance::from(1)),
        ),
        (
            "refuse-lifetime-at-ceiling",
            tweak(&|s| {
                s.initial = pow2(128);
                s.tail = pow2(128);
                s.halving_epochs = 1;
                s.epoch_blocks = 1;
            }),
        ),
        (
            "refuse-target-zero",
            tweak(&|s| s.target = Balance::from(0)),
        ),
        (
            "refuse-target-above-limit",
            tweak(&|s| s.target = pow2(241)),
        ),
    ];
    for (id, s) in rows {
        let (result, rule) = match mining::validate(&s) {
            Ok(()) => ("ok", None),
            Err(rule) => ("error", Some(rule)),
        };
        let mut expect = json!({"result": result});
        if let Some(rule) = rule {
            expect["error"] = json!(rule);
        }
        let rules = match rule {
            Some(r) => vec![r],
            None => vec!["MINE-3", "MINE-6", "MINE-7", "MINE-8"],
        };
        cases.push(json!({"id": id, "rules": rules, "fn": "validate", "initial": s.initial.to_string(), "tail": s.tail.to_string(), "halving_epochs": s.halving_epochs.to_string(), "target_shares": s.target_shares.to_string(), "epoch_blocks": s.epoch_blocks.to_string(), "max_shares_per_block": s.max_shares_per_block.to_string(), "miner_share_bps": s.miner_bps.to_string(), "spent_after": s.spent_after.to_string(), "target": s.target.to_string(), "target_limit": s.target_limit.to_string(), "expect": expect}));
    }
}

fn share_header_and_target_cases(cases: &mut Vec<Value>) {
    for (id, chain, epoch, anchor, miner) in [
        (
            "share-header-epoch-1",
            [0x11u8; 32],
            1u64,
            [0x22u8; 32],
            [0x33u8; 32],
        ),
        (
            "share-header-epoch-max",
            [0x44; 32],
            u64::MAX,
            [0x55; 32],
            [0x66; 32],
        ),
    ] {
        let header = mining::share_header(&chain, epoch, &anchor, &miner);
        cases.push(json!({"id": id, "rules": ["MINE-9"], "fn": "share_header", "chain_tag": hex(&chain), "epoch": epoch.to_string(), "anchor": hex(&anchor), "miner": hex(&miner), "expect": hex(&header)}));
    }
    let mut target = [0u8; 32];
    target[0] = 0x0f;
    let mut above = target;
    above[31] = 1;
    let rows = [
        ("share-digest-equal-target", target, "ok"),
        ("share-digest-zero", [0u8; 32], "ok"),
        ("refuse-digest-above-target", above, "error"),
    ];
    for (id, digest, want) in rows {
        let mut expect = json!({"result": want});
        if want == "error" {
            expect["error"] = json!("MINE-10");
        }
        cases.push(json!({"id": id, "rules": ["MINE-10"], "fn": "meets_target", "digest": hex(&digest), "target": hex(&target), "expect": expect}));
    }
}

fn main() {
    let check = std::env::args().any(|a| a == "--check");
    let k = keys();
    let outputs = [
        ("state_transitions.json", state_transitions(&k)),
        ("fees.json", fee_vectors()),
        ("encoding.json", encoding_vectors(&k)),
        ("headers.json", header_vectors(&k)),
        ("consensus.json", consensus_vectors()),
        ("mining.json", mining_vectors()),
    ];
    let mut stale = Vec::new();
    for (name, doc) in outputs {
        let text = serde_json::to_string_pretty(&doc).unwrap() + "\n";
        let path = spec_dir().join(name);
        if check {
            if std::fs::read_to_string(&path).ok().as_deref() != Some(text.as_str()) {
                stale.push(name);
            }
        } else {
            std::fs::write(&path, text).unwrap();
            println!("wrote spec/tests/{name}");
        }
    }
    if !stale.is_empty() {
        eprintln!(
            "spec vectors are stale; run `cargo run -p maya-spec-ref --bin spec-vectors`: {stale:?}"
        );
        std::process::exit(1);
    }
}

/// CON-13 fair share: deficit round-robin over authors. `authors`, `lens` and
/// `keys` are parallel lists in commit order; the expectation is the spec-ref
/// oracle's, so the committed vectors and the oracle cannot drift apart.
/// CON-21: the exact bytes a vote or an attestation signs. The pairs that
/// differ only in the epoch pin that round `r` of epoch `e + 1` is a different
/// message from round `r` of epoch `e` (rounds restart every epoch).
fn signed_bytes_cases() -> Vec<Value> {
    let chain = [0x11; 32];
    let votes: [(&str, u64, u64, u32, [u8; 32]); 4] = [
        (
            "vote-bytes-layout",
            0x1112_1314_1516_1718,
            0x0102_0304_0506_0708,
            0x0A0B,
            [0x22; 32],
        ),
        ("vote-bytes-epoch-3-round-5", 3, 5, 1, [0x44; 32]),
        ("vote-bytes-epoch-4-round-5", 4, 5, 1, [0x44; 32]),
        ("vote-bytes-genesis-epoch-round-1", 0, 1, 0, [0x55; 32]),
    ];
    let attestations: [(&str, u64, u64, u32, [u8; 32]); 3] = [
        (
            "attestation-bytes-layout",
            3,
            0x0102_0304_0506_0708,
            0x0A0B,
            [0x33; 32],
        ),
        (
            "attestation-bytes-epoch-3-height-100",
            3,
            100,
            2,
            [0x66; 32],
        ),
        (
            "attestation-bytes-epoch-4-height-100",
            4,
            100,
            2,
            [0x66; 32],
        ),
    ];
    let mut cases: Vec<Value> = votes
        .iter()
        .map(|(id, epoch, round, author, digest)| {
            let bytes = signing::vote_signed_bytes(&chain, *epoch, *round, *author, digest);
            json!({"id": id, "rules": ["CON-21"], "fn": "vote_signed_bytes", "chain_tag": hex(&chain), "epoch": epoch.to_string(), "round": round.to_string(), "author": author.to_string(), "vertex_digest": hex(digest), "expect": {"result": "ok", "bytes": hex(&bytes)}})
        })
        .collect();
    cases.extend(attestations.iter().map(|(id, epoch, height, validator, block)| {
        let bytes = signing::attestation_signed_bytes(&chain, *epoch, *height, *validator, block);
        json!({"id": id, "rules": ["CON-21"], "fn": "attestation_signed_bytes", "chain_tag": hex(&chain), "epoch": epoch.to_string(), "height": height.to_string(), "validator": validator.to_string(), "block": hex(block), "expect": {"result": "ok", "bytes": hex(&bytes)}})
    }));
    cases
}

fn decode_fair_cases() -> Vec<Value> {
    let mib = 1u64 << 20;
    let case =
        |id: &str, authors: &[u16], lens: &[u64], keys: &[u64], committee: u64, budget: u64| {
            let entries: Vec<(u16, u64, u64)> = authors
                .iter()
                .zip(lens)
                .zip(keys)
                .map(|((a, l), k)| (*a, *l, *k))
                .collect();
            let (admitted, charged) = consensus::decode_fair(&entries, committee, budget);
            let idx = admitted
                .iter()
                .map(usize::to_string)
                .collect::<Vec<_>>()
                .join(",");
            json!({"id": id, "rules": ["CON-13"], "fn": "decode_fair",
            "authors": authors.iter().map(u16::to_string).collect::<Vec<_>>(),
            "lens": lens.iter().map(u64::to_string).collect::<Vec<_>>(),
            "keys": keys.iter().map(u64::to_string).collect::<Vec<_>>(),
            "committee": committee.to_string(), "budget": budget.to_string(),
            "expect": {"result": "ok", "admitted": idx, "charged": charged.to_string()}})
        };
    let mut junk_authors = vec![0u16; 10];
    junk_authors.extend([1, 2, 3]);
    let mut junk_lens = vec![mib; 10];
    junk_lens.extend([mib / 2; 3]);
    let mut junk_keys: Vec<u64> = (0..10).collect();
    junk_keys.extend([101, 102, 103]);
    vec![
        case(
            "fair-junk-heavy-low-index-author",
            &junk_authors,
            &junk_lens,
            &junk_keys,
            4,
            5 * mib,
        ),
        case(
            "fair-one-author-is-the-old-prefix-cut",
            &[7; 5],
            &[300, 900, 200, 5000, 10],
            &[0, 1, 2, 3, 4],
            16,
            1500,
        ),
        case(
            "fair-repeat-across-authors-charged-once",
            &[0, 1, 1],
            &[1000, 1000, 500],
            &[7, 7, 8],
            2,
            mib,
        ),
        case(
            "fair-absent-authors-share-redistributed",
            &[0, 0, 1, 1, 1, 1, 1, 1, 1, 1],
            &[mib, 15 * mib / 2, mib, mib, mib, mib, mib, mib, mib, mib],
            &[1, 2, 10, 11, 12, 13, 14, 15, 16, 17],
            4,
            8 * mib,
        ),
        case(
            "fair-misfit-finishes-only-its-author",
            &[0, 0, 1, 1],
            &[5 * mib / 2, mib / 10, mib / 2, mib / 2],
            &[1, 2, 3, 4],
            2,
            3 * mib,
        ),
        case(
            "fair-admitted-in-commit-order",
            &[2, 0, 1],
            &[500, 500, 500],
            &[1, 2, 3],
            3,
            10 * mib,
        ),
    ]
}
