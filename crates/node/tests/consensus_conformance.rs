//! The production node against `spec/tests/consensus.json`: retargeting
//! (CON-5), the work check (CON-6), fork choice by cumulative work (CON-7),
//! the prune horizon (CON-8), the verification path for v7/v8 frames
//! (TX-4), the dual quorum (CON-20) and the seats per operator it counts
//! (STK-24). The vectors come from `crates/spec-ref`, which shares no code
//! with the node; any disagreement fails with the case id.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use custom_l1_node::consensus::bft::attest::attestation_bytes;
use custom_l1_node::consensus::bft::auth::MlDsaAuthenticator;
use custom_l1_node::consensus::chain::{below_prune_horizon, median_of, timestamp_after_median};
use custom_l1_node::consensus::{cumulative_work, dag_bft_target, retarget, work_from_target};
use custom_l1_node::core::ChainTag;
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
            let lens: Vec<usize> = case["tx_lens"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| usize::try_from(num(v)).unwrap())
                .collect();
            let bytes = custom_l1_node::core::block::block_wire_len(lens.iter().copied());
            assert_eq!(outcome(bytes <= num(&case["cap"])), want, "{id}");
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
        // CON-20 against the engine itself: the node, its checkpoints and the
        // light client all count a quorum through `Committee`.
        f @ ("quorum" | "validity") => {
            let weights: Vec<u64> = case["weights"]
                .as_array()
                .unwrap()
                .iter()
                .map(num)
                .collect();
            let seats: Vec<bool> = case["seats"]
                .as_array()
                .unwrap_or_else(|| panic!("{id}: a CON-20 case names its seats"))
                .iter()
                .map(|v| v.as_bool().unwrap())
                .collect();
            let signers: Vec<u16> = case["signers"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| u16::try_from(v.as_u64().unwrap()).unwrap())
                .collect();
            let Some(committee) = maya_dag_bft::Committee::seated(weights, seats) else {
                assert_eq!(expect["error"], "NoCommittee", "{id}: refused committee");
                return;
            };
            let met = if f == "quorum" {
                committee.is_quorum(signers)
            } else {
                committee.is_validity(signers)
            };
            assert_eq!(outcome(met), want, "{id}");
            if met {
                let (weight, seats) = if f == "quorum" {
                    (committee.quorum(), committee.count_quorum())
                } else {
                    (committee.validity(), committee.count_validity())
                };
                assert_eq!(
                    weight.to_string(),
                    expect["weight"].as_str().unwrap(),
                    "{id}"
                );
                assert_eq!(seats.to_string(), expect["seats"].as_str().unwrap(), "{id}");
            }
        }
        // STK-24 against the function the node freezes every epoch's seats
        // with (`CommitteeVotes::of_committee`).
        "operator_seats" => {
            let operators: Vec<[u8; 32]> = case["operators"]
                .as_array()
                .unwrap()
                .iter()
                .map(bytes32)
                .collect();
            let voters: Vec<bool> = case["weights"]
                .as_array()
                .unwrap()
                .iter()
                .map(|w| num(w) > 0)
                .collect();
            assert_eq!(operators.len(), voters.len(), "{id}");
            let max = usize::try_from(num(&case["max_per_operator"])).unwrap();
            let seats = maya_staking::operator_seats(operators.into_iter().zip(voters), max);
            let want: Vec<bool> = expect["seats"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_bool().unwrap())
                .collect();
            assert_eq!(seats, want, "{id}");
            if case["chain_value"].as_bool() == Some(true) {
                assert_eq!(max, maya_staking::MAX_SEATS_PER_OPERATOR, "{id}");
            }
        }
        // STK-23 against the walk the node's epoch boundary runs, with the
        // arguments `staking_exec` gives it: no newcomer proven live (owner
        // decision 2026-11-30 #22).
        "committee_entry" => {
            let ranked: Vec<[u8; 32]> = case["ranked"]
                .as_array()
                .unwrap()
                .iter()
                .map(bytes32)
                .collect();
            let members: Vec<bool> = case["members"]
                .as_array()
                .unwrap()
                .iter()
                .map(|m| m.as_bool().unwrap())
                .collect();
            assert_eq!(ranked.len(), members.len(), "{id}");
            let seats = usize::try_from(num(&case["seats"])).unwrap();
            let max = usize::try_from(num(&case["max_validators"])).unwrap();
            let next = maya_staking::admit(
                ranked.into_iter().zip(members),
                maya_staking::entry_limit(seats),
                maya_staking::growth_limit(seats),
                max,
                Some(&std::collections::BTreeSet::new()),
            );
            let want: Vec<[u8; 32]> = expect["committee"]
                .as_array()
                .unwrap()
                .iter()
                .map(bytes32)
                .collect();
            assert_eq!(next, want, "{id}");
        }
        "vertex_digest" => {
            let v = vertex(&case["vertex"]);
            let header = v.header();
            assert_eq!(
                hex::encode(header.parents_root),
                expect["parents_root"].as_str().unwrap(),
                "{id}"
            );
            assert_eq!(
                hex::encode(header.batch_root),
                expect["batch_root"].as_str().unwrap(),
                "{id}"
            );
            assert_eq!(
                hex::encode(v.digest()),
                expect["digest"].as_str().unwrap(),
                "{id}"
            );
        }
        "certificate_record" => {
            use custom_l1_node::consensus::bft::wire::{decode_certificate, encode_certificate};
            let bytes = hex::decode(case["bytes"].as_str().unwrap()).unwrap();
            let decoded = decode_certificate(&bytes);
            assert_eq!(outcome(decoded.is_ok()), want, "{id}: {decoded:?}");
            if let Ok(cert) = decoded {
                assert_eq!(cert.vertex, vertex(&case["vertex"]), "{id}");
                let votes: Vec<(u16, Vec<u8>)> = case["votes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| {
                        (
                            u16::try_from(num(&v["voter"])).unwrap(),
                            hex::decode(v["signature"].as_str().unwrap()).unwrap(),
                        )
                    })
                    .collect();
                let got: Vec<(u16, Vec<u8>)> = cert
                    .votes
                    .iter()
                    .copied()
                    .zip(cert.signatures.clone())
                    .collect();
                assert_eq!(got, votes, "{id}");
                assert_eq!(encode_certificate(&cert), bytes, "{id}: one encoding");
            }
        }
        "signed_header" => {
            use custom_l1_node::consensus::bft::wire::{
                decode_signed_header, encode_signed_header,
            };
            let bytes = hex::decode(case["bytes"].as_str().unwrap()).unwrap();
            let decoded = decode_signed_header(&bytes);
            assert_eq!(outcome(decoded.is_ok()), want, "{id}: {decoded:?}");
            if let Ok((header, signature)) = decoded {
                assert_eq!(header, vertex(&case["vertex"]).header(), "{id}");
                assert_eq!(
                    hex::encode(&signature),
                    case["signature"].as_str().unwrap(),
                    "{id}"
                );
                assert_eq!(
                    encode_signed_header(&header, &signature),
                    bytes,
                    "{id}: one encoding"
                );
            }
        }
        "account_record" => {
            use custom_l1_node::state::Account;
            let bytes = hex::decode(case["bytes"].as_str().unwrap()).unwrap();
            let decoded = Account::decode(&bytes);
            assert_eq!(outcome(decoded.is_ok()), want, "{id}: {decoded:?}");
            if let Ok(account) = decoded {
                assert_eq!(
                    account.balance.to_string(),
                    case["balance"].as_str().unwrap(),
                    "{id}"
                );
                assert_eq!(account.nonce, num(&case["nonce"]), "{id}");
                assert_eq!(account.encode().to_vec(), bytes, "{id}: one encoding");
            }
        }
        "evidence_action" => {
            use custom_l1_node::core::codec::ByteReader;
            use custom_l1_node::core::staking_payload::StakingAction;
            let bytes = hex::decode(case["bytes"].as_str().unwrap()).unwrap();
            let mut reader = ByteReader::new(&bytes);
            let decoded = StakingAction::decode(&mut reader).and_then(|a| {
                reader.finish()?;
                Ok(a)
            });
            assert_eq!(outcome(decoded.is_ok()), want, "{id}: {decoded:?}");
            if let Ok(action) = decoded {
                let StakingAction::ReportEquivocation { first, second } = &action else {
                    panic!("{id}: kind 0 is a ReportEquivocation, got {action:?}");
                };
                assert_eq!(hex::encode(first), case["first"].as_str().unwrap(), "{id}");
                assert_eq!(
                    hex::encode(second),
                    case["second"].as_str().unwrap(),
                    "{id}"
                );
                let mut again = Vec::new();
                action.encode_into(&mut again);
                assert_eq!(again, bytes, "{id}: one encoding");
            }
        }
        "vote_signed_bytes" => {
            let auth = MlDsaAuthenticator::observer(
                Vec::new().into(),
                ChainTag(bytes32(&case["chain_tag"])),
            );
            let bytes = auth.signed_bytes(
                num(&case["epoch"]),
                num(&case["round"]),
                u16::try_from(num(&case["author"])).unwrap(),
                &bytes32(&case["vertex_digest"]),
            );
            assert_eq!(
                hex::encode(bytes),
                expect["bytes"].as_str().unwrap(),
                "{id}"
            );
        }
        "attestation_signed_bytes" => {
            let bytes = attestation_bytes(
                &ChainTag(bytes32(&case["chain_tag"])),
                num(&case["epoch"]),
                num(&case["height"]),
                u16::try_from(num(&case["validator"])).unwrap(),
                &bytes32(&case["block"]),
            );
            assert_eq!(
                hex::encode(bytes),
                expect["bytes"].as_str().unwrap(),
                "{id}"
            );
        }
        other => panic!("{id}: unknown fn {other}"),
    }
}

fn vertex(v: &Value) -> maya_dag_bft::Vertex {
    let hexes = |k: &str| -> Vec<Vec<u8>> {
        v[k].as_array()
            .unwrap()
            .iter()
            .map(|h| hex::decode(h.as_str().unwrap()).unwrap())
            .collect()
    };
    maya_dag_bft::Vertex {
        epoch: num(&v["epoch"]),
        round: num(&v["round"]),
        author: u16::try_from(num(&v["author"])).unwrap(),
        timestamp_ms: num(&v["timestamp_ms"]),
        parents: hexes("parents")
            .into_iter()
            .map(|p| p.try_into().unwrap())
            .collect(),
        batch: hexes("batch"),
    }
}

#[test]
fn consensus_vectors() {
    let doc = load();
    let cases = doc["cases"].as_array().unwrap();
    assert!(cases.len() >= 20, "the consensus vectors are all here");
    cases.iter().for_each(check);
}
