//! The production node against `spec/tests/consensus.json`: retargeting
//! (CON-5), the work check (CON-6), fork choice by cumulative work (CON-7),
//! the prune horizon (CON-8) and the verification path for v7/v8 frames
//! (TX-4). The vectors come from `crates/spec-ref`, which shares no code with
//! the node; any disagreement fails with the case id.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use custom_l1_node::consensus::chain::{below_prune_horizon, median_of, timestamp_after_median};
use custom_l1_node::consensus::{cumulative_work, dag_bft_target, retarget, work_from_target};
use custom_l1_node::core::multisig_tx::MultisigAuth;
use custom_l1_node::core::transaction::{Transaction, TxOutput};
use custom_l1_node::crypto::pow::meets_target;
use maya_crypto_pq::agility::{Network, SuitePolicy};
use maya_crypto_pq::multisig::{Approval, MultisigPolicy, PolicyKey};
use maya_crypto_pq::suite::{MasterSeed, MlDsa87, SignatureSuite, SuiteId};
use serde_json::Value;

mod common;

fn load() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/tests/consensus.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn bytes32(v: &Value) -> [u8; 32] {
    hex::decode(v.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

fn num(v: &Value) -> u64 {
    v.as_str().unwrap().parse().unwrap()
}

fn pay() -> Transaction {
    Transaction::new(
        Vec::new(),
        vec![TxOutput {
            amount: primitive_types::U256::from(1),
            recipient: [0x5a; 32],
        }],
        0,
    )
}

fn key(i: u8) -> <MlDsa87 as SignatureSuite>::SigningKey {
    MlDsa87::signing_key_from_seed(&MasterSeed::from_bytes([0x40 + i; 32]))
}

/// A transaction of `version` whose signature does (or does not) verify.
fn transaction(version: u64, valid: bool) -> Transaction {
    let mut tx = pay();
    match version {
        7 => tx
            .sign_with_suite::<MlDsa87>(&key(0), &common::test_chain())
            .unwrap(),
        8 => {
            let keys: Vec<_> = (1..=3).map(key).collect();
            let listed = keys
                .iter()
                .map(|k| PolicyKey {
                    suite: SuiteId::MlDsa87,
                    public_key: MlDsa87::public_key(k),
                })
                .collect();
            let policy = MultisigPolicy::new(2, listed).unwrap();
            tx.multisig = Some(Box::new(MultisigAuth::unsigned(policy.clone())));
            let message = tx.signing_bytes(&common::test_chain());
            let approvals = (0..2u8)
                .map(|i| Approval {
                    index: i,
                    signature: MlDsa87::sign(&keys[usize::from(i)], &message).unwrap(),
                })
                .collect();
            tx.multisig = Some(Box::new(MultisigAuth::new(policy, approvals).unwrap()));
        }
        _ => {
            let signer = custom_l1_node::crypto::hybrid::signing_key_from_seed(&[7; 32]).unwrap();
            tx.sign(&signer, &common::test_chain()).unwrap();
        }
    }
    if !valid {
        // Change what was signed: the signature no longer covers the frame.
        tx.outputs[0].amount += primitive_types::U256::from(1);
    }
    tx
}

fn outcome(ok: bool) -> &'static str {
    if ok { "ok" } else { "error" }
}

/// A block of `count` empty unsigned transactions: what the count rules judge.
fn empty_block(count: u64) -> custom_l1_node::core::block::Block {
    let txs = (0..count)
        .map(|n| Transaction::new(vec![], vec![], n))
        .collect();
    custom_l1_node::core::block::Block::new(
        custom_l1_node::core::block::BlockHeader {
            version: 0,
            prev_hash: [0; 32],
            state_root: [0; 32],
            timestamp: 0,
            nonce: 0,
            difficulty_target: [0xff; 32],
            tx_root: [0; 32],
        },
        txs,
    )
}

/// An unsigned deployment whose encoding is exactly `len` bytes: the block
/// rules are judged on lengths alone, and a deployment's code sets its length
/// to the byte. Vector entries stay under every per-transaction bound.
fn tx_of_len(len: u64) -> Transaction {
    use custom_l1_node::core::payload::{ContractDeploy, TxKind};
    let deploy = |code_len: usize| {
        Transaction::with_kind(
            TxKind::DeployContract(ContractDeploy {
                code: vec![0; code_len],
            }),
            0,
        )
    };
    let base = deploy(0).to_bytes().len();
    let tx = deploy(usize::try_from(len).unwrap() - base);
    assert_eq!(
        tx.to_bytes().len() as u64,
        len,
        "deployments encode linearly"
    );
    tx
}

/// A block whose transactions encode to `case["tx_lens"]` bytes each.
fn block_of_lens(case: &Value) -> custom_l1_node::core::block::Block {
    let txs = case["tx_lens"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| tx_of_len(num(v)))
        .collect();
    let mut block = empty_block(0);
    block.transactions = txs;
    block
}

fn check(case: &Value) {
    let id = case["id"].as_str().unwrap();
    let expect = &case["expect"];
    let want = expect["result"].as_str().unwrap();
    match case["fn"].as_str().unwrap() {
        "retarget" => {
            let next = retarget(
                &bytes32(&case["previous"]),
                num(&case["timespan"]),
                &bytes32(&case["pow_limit"]),
            );
            if let Some(declared) = case.get("declared") {
                assert_eq!(outcome(next == bytes32(declared)), want, "{id}");
            } else {
                assert_eq!(
                    hex::encode(next),
                    expect["target"].as_str().unwrap(),
                    "{id}"
                );
            }
        }
        "dag_bft_target" => {
            let next = dag_bft_target(&bytes32(&case["parent"]));
            if let Some(declared) = case.get("declared") {
                assert_eq!(outcome(next == bytes32(declared)), want, "{id}");
            } else {
                assert_eq!(
                    hex::encode(next),
                    expect["target"].as_str().unwrap(),
                    "{id}"
                );
            }
        }
        "meets_target" => {
            let ok = meets_target(&bytes32(&case["hash"]), &bytes32(&case["target"]));
            assert_eq!(outcome(ok), want, "{id}");
        }
        "work" => {
            let work = work_from_target(&bytes32(&case["target"])).to_be_bytes();
            assert_eq!(hex::encode(work), expect["work"].as_str().unwrap(), "{id}");
        }
        "fork_choice" => {
            let branch = |k: &str| -> Vec<[u8; 32]> {
                case[k].as_array().unwrap().iter().map(bytes32).collect()
            };
            let (a, b) = (cumulative_work(&branch("a")), cumulative_work(&branch("b")));
            assert_eq!(
                hex::encode(a.to_be_bytes()),
                expect["work_a"].as_str().unwrap(),
                "{id}"
            );
            assert_eq!(
                hex::encode(b.to_be_bytes()),
                expect["work_b"].as_str().unwrap(),
                "{id}"
            );
            assert_eq!(
                if a > b { "a" } else { "b" },
                expect["winner"].as_str().unwrap(),
                "{id}"
            );
        }
        "header_version" => {
            let version = u8::try_from(case["version"].as_u64().unwrap()).unwrap();
            let accepted = custom_l1_node::core::block::HEADER_VERSION == version;
            assert_eq!(outcome(accepted), want, "{id}");
        }
        "median_time" => {
            let recent: Vec<u64> = case["recent"].as_array().unwrap().iter().map(num).collect();
            let start = recent
                .len()
                .saturating_sub(custom_l1_node::consensus::chain::MEDIAN_TIME_SPAN);
            assert_eq!(
                median_of(&recent[start..]).to_string(),
                expect["median"].as_str().unwrap(),
                "{id}"
            );
        }
        "timestamp_rule" => {
            let ok = timestamp_after_median(num(&case["timestamp"]), num(&case["median"]));
            assert_eq!(outcome(ok), want, "{id}");
        }
        "prune_horizon" => {
            let refused = below_prune_horizon(num(&case["height"]), num(&case["horizon"]));
            assert_eq!(outcome(!refused), want, "{id}");
        }
        "verification" => {
            let tx = transaction(
                case["version"].as_u64().unwrap(),
                case["signature"] == "valid",
            );
            let result = match case["call"].as_str().unwrap() {
                "verify" => tx.verify(&common::test_chain()),
                _ => tx.verify_at(
                    num(&case["height"]),
                    &SuitePolicy::genesis(Network::Mainnet),
                    &common::test_chain(),
                ),
            };
            assert_eq!(outcome(result.is_ok()), want, "{id}: {result:?}");
        }
        "block_cap" => {
            assert_eq!(
                maya_fee_market::limits::MAX_BLOCK_BYTES.to_string(),
                expect["cap"].as_str().unwrap(),
                "{id}"
            );
        }
        "block_within_cap" => {
            // Judged by the node's own check, on a block of real entries
            // (PR #702 review), not by restating the sum here.
            let judged = block_of_lens(case).check_size_within(num(&case["cap"]), u64::MAX);
            assert_eq!(outcome(judged.is_ok()), want, "{id}: {judged:?}");
            if let Err(error) = judged {
                assert!(
                    matches!(
                        error,
                        custom_l1_node::error::NodeError::BlockTooLarge { .. }
                    ),
                    "{id}: {error:?}"
                );
            }
        }
        "block_size" => {
            let lens: Vec<usize> = case["tx_lens"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| usize::try_from(num(v)).unwrap())
                .collect();
            let bytes = custom_l1_node::core::block::block_wire_len(lens.iter().copied());
            let listed = custom_l1_node::core::block::first_fit(&lens, num(&case["cap"]))
                .iter()
                .map(usize::to_string)
                .collect::<Vec<_>>()
                .join(",");
            assert_eq!(bytes.to_string(), expect["bytes"].as_str().unwrap(), "{id}");
            assert_eq!(listed, expect["admitted"].as_str().unwrap(), "{id}");
        }
        "block_caps_range" => {
            use maya_governance::params::ParameterKey;
            for (key, name) in [
                (ParameterKey::BlockMaxBytes, "bytes"),
                (ParameterKey::BlockMaxTransactions, "transactions"),
            ] {
                let bounds = key.bounds();
                let want = &expect[name];
                for (got, field) in [
                    (bounds.min, "min"),
                    (bounds.default, "default"),
                    (bounds.max, "max"),
                ] {
                    assert_eq!(
                        got.saturating_to_u64().to_string(),
                        want[field].as_str().unwrap(),
                        "{id}: {name} {field}"
                    );
                }
            }
        }
        "block_count_within_cap" => {
            let block = empty_block(num(&case["count"]));
            let judged = block.check_size_within(u64::MAX, num(&case["cap"]));
            assert_eq!(outcome(judged.is_ok()), want, "{id}: {judged:?}");
        }
        "block_decode_count" => {
            // A hand-written frame: the header, then the count claim. Building
            // the block would take gigabytes at the ceiling (PR #702 review).
            let mut bytes = empty_block(0).to_bytes();
            bytes.truncate(custom_l1_node::core::block::HEADER_LEN);
            bytes.extend_from_slice(&num(&case["count"]).to_le_bytes());
            let decoded = custom_l1_node::core::block::Block::from_bytes(&bytes);
            assert_eq!(outcome(decoded.is_ok()), want, "{id}");
        }
        "block_decode_frame" => {
            let block = block_of_lens(case);
            let bytes = block.to_bytes();
            let decoded = custom_l1_node::core::block::Block::from_bytes(&bytes);
            assert_eq!(
                outcome(decoded.is_ok()),
                want,
                "{id}: {} bytes",
                bytes.len()
            );
            if let Ok(back) = decoded {
                assert_eq!(back, block, "{id}");
            }
        }
        "decode_budget" => {
            assert_eq!(
                custom_l1_node::consensus::bft::builder::decode_budget(num(&case["cap"]))
                    .to_string(),
                expect["budget"].as_str().unwrap(),
                "{id}"
            );
        }
        "decode_cut" => {
            let lens: Vec<usize> = case["tx_lens"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| usize::try_from(num(v)).unwrap())
                .collect();
            let count = custom_l1_node::core::block::decode_cut(lens, num(&case["budget"]));
            assert_eq!(count.to_string(), expect["count"].as_str().unwrap(), "{id}");
        }
        "decode_fair" => {
            let list =
                |key: &str| -> Vec<u64> { case[key].as_array().unwrap().iter().map(num).collect() };
            let (authors, lens, keys) = (list("authors"), list("lens"), list("keys"));
            let entries: Vec<(u16, usize, u64)> = authors
                .iter()
                .zip(&lens)
                .zip(&keys)
                .map(|((a, l), k)| (u16::try_from(*a).unwrap(), usize::try_from(*l).unwrap(), *k))
                .collect();
            let committee = usize::try_from(num(&case["committee"])).unwrap();
            let (admitted, charged) =
                custom_l1_node::core::block::decode_plan(&entries, committee, num(&case["budget"]));
            let listed = admitted
                .iter()
                .map(usize::to_string)
                .collect::<Vec<_>>()
                .join(",");
            assert_eq!(listed, expect["admitted"].as_str().unwrap(), "{id}");
            assert_eq!(
                charged.to_string(),
                expect["charged"].as_str().unwrap(),
                "{id}"
            );
        }
        other => panic!("{id}: unknown fn {other}"),
    }
}

#[test]
fn consensus_vectors() {
    let doc = load();
    let cases = doc["cases"].as_array().unwrap();
    assert!(cases.len() >= 20, "the consensus vectors are all here");
    cases.iter().for_each(check);
}
