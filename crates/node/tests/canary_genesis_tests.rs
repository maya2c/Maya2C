//! Genesis canaries (hook X1; spec/11 R16, CAN-1 to CAN-4; ADR-198).
//!
//! Driven by `spec/tests/canaries.json`, which `crates/spec-ref` generates
//! from the spec text and `spec/verifier-ts` replays: the node must load
//! exactly the documents the spec accepts and refuse the rest, and a listed
//! canary must change the genesis id. Everything here goes through the JSON
//! a ceremony writes, so it reads the node as an operator's tool does.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use custom_l1_node::genesis::GenesisConfig;
use serde_json::{Value, json};

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../spec/tests/canaries.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).expect("spec/tests/canaries.json"))
        .expect("canaries.json is JSON")
}

/// The vector's list as the genesis document carries it: the suite as a
/// number, the index as a number.
fn listed(case: &Value) -> Vec<Value> {
    case["canaries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let suite =
                u8::from_str_radix(e["suite"].as_str().unwrap().trim_start_matches("0x"), 16)
                    .unwrap();
            let index: u32 = e["index"].as_str().unwrap().parse().unwrap();
            json!({
                "suite": suite,
                "index": index,
                "public_key": e["public_key"],
                "address": e["address"],
            })
        })
        .collect()
}

fn genesis(chain_id: &str, canaries: &[Value], allocations: &[Value]) -> String {
    json!({
        "chain_id": chain_id,
        "timestamp": 1_800_000_000u64,
        "difficulty_bits": 0,
        "pow_limit_bits": 0,
        "allocations": allocations,
        "canaries": canaries,
    })
    .to_string()
}

fn case<'a>(doc: &'a Value, id: &str) -> &'a Value {
    doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap_or_else(|| panic!("no vector case {id}"))
}

#[test]
fn every_vector_loads_exactly_when_the_spec_accepts_it() {
    let doc = vectors();
    let cases = doc["cases"].as_array().unwrap();
    assert!(cases.len() >= 10, "canaries.json lost its cases");
    let mut wrong = Vec::new();
    for c in cases {
        let text = genesis(c["chain_id"].as_str().unwrap(), &listed(c), &[]);
        let loaded = GenesisConfig::from_json(&text);
        let want_ok = c["expect"]["result"] == "ok";
        if loaded.is_ok() != want_ok {
            wrong.push(format!(
                "{}: spec says {}, node {}",
                c["id"],
                c["expect"]["result"],
                match &loaded {
                    Ok(_) => "loaded it".to_string(),
                    Err(e) => format!("refused it ({e})"),
                }
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "CAN-1..3 disagreements:\n{}",
        wrong.join("\n")
    );
}

#[test]
fn a_listed_canary_list_is_committed_into_the_genesis_id() {
    let doc = vectors();
    let launch = case(&doc, "launch-list");
    let chain = launch["chain_id"].as_str().unwrap();
    let id = |canaries: &[Value]| {
        GenesisConfig::from_json(&genesis(chain, canaries, &[]))
            .unwrap()
            .genesis_block()
            .unwrap()
            .header
            .id()
    };
    let list = listed(launch);
    let without = id(&[]);
    let with = id(&list);
    assert_ne!(
        with, without,
        "CAN-4: a non-empty list must change the genesis id"
    );
    // One canary fewer is another genesis.
    assert_ne!(id(&list[..list.len() - 1]), with);
}

#[test]
fn a_tampered_key_or_address_is_refused_at_load() {
    let doc = vectors();
    let launch = case(&doc, "launch-list");
    let chain = launch["chain_id"].as_str().unwrap();
    let list = listed(launch);
    GenesisConfig::from_json(&genesis(chain, &list, &[])).expect("the launch list loads");

    // Flip one hex digit of the hash-based key (suite 0x20, third entry).
    let mut bad_key = list.clone();
    let key = bad_key[2]["public_key"].as_str().unwrap().to_string();
    let flipped = if key.starts_with('0') { "1" } else { "0" };
    bad_key[2]["public_key"] = json!(format!("{flipped}{}", &key[1..]));
    assert!(GenesisConfig::from_json(&genesis(chain, &bad_key, &[])).is_err());

    let mut bad_address = list.clone();
    bad_address[0]["address"] = list[1]["address"].clone();
    assert!(GenesisConfig::from_json(&genesis(chain, &bad_address, &[])).is_err());

    // The same list under another chain id is another chain's list.
    assert!(GenesisConfig::from_json(&genesis("maya-mainnet-2", &list, &[])).is_err());
}

#[test]
fn a_funded_canary_is_an_ordinary_account_and_the_list_survives_json() {
    let doc = vectors();
    let launch = case(&doc, "launch-list");
    let chain = launch["chain_id"].as_str().unwrap();
    let list = listed(launch);
    let bounty = "1000000000000000000000000000";
    let allocations: Vec<Value> = list
        .iter()
        .map(|c| json!({"address": c["address"], "balance": bounty}))
        .collect();
    let config = GenesisConfig::from_json(&genesis(chain, &list, &allocations)).unwrap();
    assert_eq!(
        config.total_supply().unwrap(),
        primitive_types::U256::from_dec_str(bounty).unwrap() * list.len()
    );
    let written = config.to_json().unwrap();
    let back: Value = serde_json::from_str(&written).unwrap();
    assert_eq!(back["canaries"].as_array().map(Vec::len), Some(list.len()));
    assert_eq!(GenesisConfig::from_json(&written).unwrap(), config);
}
