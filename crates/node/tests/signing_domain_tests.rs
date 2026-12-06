//! spec/11 R15, SCL-3 (hook X17, ADR-161): a successor claim is never
//! anything this node accepts.
//!
//! A claim is signed with an account's own key, so the danger is a claim
//! standing in for something the chain acts on. Two things prevent it, and
//! this file checks both against the vectors in
//! `spec/tests/successor_claims.json`:
//!
//! - **No decoder accepts the bytes.** The transaction, block, header,
//!   payload, BFT frame and every typed-payload decoder refuse each claim in
//!   the file, whole.
//! - **The node's verifiers agree with the vectors.** The node's own hybrid
//!   (`crypto::hybrid`, not the suite registry that wrote the vectors)
//!   accepts the accepted `0x30` claims and refuses the replayed ones, and
//!   the node's address functions give the addresses the vectors name.
//!
//! That the claim domain is distinct from and prefix-free with every domain
//! the node signs under, and absent from node code while `reserved`, is
//! REG-3, checked by `reservation_table_tests.rs` over the same table.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use custom_l1_node::consensus::bft::attest::Attestation;
use custom_l1_node::consensus::bft::wire::{Envelope, decode_certificate};
use custom_l1_node::core::codec::ByteReader;
use custom_l1_node::core::council_payload::CouncilAction;
use custom_l1_node::core::dex_payload::{
    AssetRegistration, AssetTransfer, LiquidityDeposit, LiquidityWithdrawal, OrderPlacement,
    PoolCreation, SwapRequest, SwapRoute,
};
use custom_l1_node::core::governance_payload::{
    Ballot, ProposalSubmission, ScheduleUpgrade, StakeLock, StakeUnlock, WorkClaim,
};
use custom_l1_node::core::htlc_payload::{HtlcClaim, HtlcLock, HtlcRefund};
use custom_l1_node::core::identity_payload::{
    AnchorAttestation, RegisterDid, RevokeDid, RotateDidKey, SetRevocationBit,
};
use custom_l1_node::core::mining_payload::MiningShare;
use custom_l1_node::core::oracle_payload::{
    BeaconSubmission, FeedCreation, FeedObservation, FeedSubmission, RegistryRotation,
};
use custom_l1_node::core::payload::ShieldedJoinSplit;
use custom_l1_node::core::rwa_payload::{
    AttestLegal, DistributeRevenue, IssueRwa, RecordEligibility, SettleDvp,
};
use custom_l1_node::core::sealed_payload::{RevealShare, SealedEnvelope};
use custom_l1_node::core::staking_payload::StakingAction;
use custom_l1_node::core::vault_payload::{VaultAction, VaultConfig};
use custom_l1_node::core::{Block, BlockHeader, Transaction, TxKind, iot_payload, threat_payload};
use custom_l1_node::crypto::hybrid::{
    HybridPublicKey, HybridSignature, HybridVerifyingKey, address_of,
};
use custom_l1_node::crypto::suites::suite_address;
use maya_crypto_pq::suite::SuiteId;
use serde_json::Value;

const DOMAIN: &[u8] = b"maya2c.successor-claim.v1";

fn vectors() -> Value {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/tests/successor_claims.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn unhex(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn suite_of(v: &Value) -> u8 {
    u8::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

/// Every claim in the file, accepted or refused: a refused claim's bytes
/// must not decode either.
fn claims() -> Vec<(String, Vec<u8>)> {
    let doc = vectors();
    let cases = doc["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    cases
        .iter()
        .map(|c| {
            (
                c["id"].as_str().unwrap().to_owned(),
                unhex(&c["claim_bytes"]),
            )
        })
        .collect()
}

/// A typed decoder refuses `bytes` when it errors or leaves bytes over: every
/// caller requires the frame to be consumed exactly.
fn refused<T>(decode: fn(&mut ByteReader<'_>) -> custom_l1_node::Result<T>, bytes: &[u8]) -> bool {
    let mut reader = ByteReader::new(bytes);
    decode(&mut reader).is_err() || reader.finish().is_err()
}

/// Whether one typed decoder refuses the bytes.
type Refuses = fn(&[u8]) -> bool;

#[test]
fn the_vectors_are_claims_under_the_reserved_domain() {
    let doc = vectors();
    assert_eq!(doc["domain"].as_str().unwrap().as_bytes(), DOMAIN);
    let accepted = doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["expect"]["result"] == "ok")
        .count();
    assert_eq!(accepted, 3, "0x11, 0x30 untagged and 0x30 tagged");
}

#[test]
fn no_frame_decoder_accepts_a_claim() {
    for (id, bytes) in claims() {
        assert_eq!(bytes.first(), Some(&0x6d), "{id}: a claim starts with 'm'");
        assert!(
            Transaction::from_bytes(&bytes).is_err(),
            "{id}: transaction"
        );
        assert!(Block::from_bytes(&bytes).is_err(), "{id}: block");
        assert!(BlockHeader::from_bytes(&bytes).is_err(), "{id}: header");
        assert!(refused(TxKind::decode, &bytes), "{id}: payload section");
        assert!(Attestation::decode(&bytes).is_err(), "{id}: attestation");
        assert!(Envelope::decode(&bytes).is_err(), "{id}: BFT envelope");
        assert!(decode_certificate(&bytes).is_err(), "{id}: certificate");
    }
}

#[test]
fn no_typed_payload_decoder_accepts_a_claim() {
    // Each of these is reached only behind a payload tag inside a signed
    // transaction, so accepting a claim here would not by itself be a
    // replay; refusing it whole keeps the property simple to state.
    let decoders: &[(&str, Refuses)] = &[
        ("council", |b| refused(CouncilAction::decode, b)),
        ("staking", |b| refused(StakingAction::decode, b)),
        ("vault config", |b| refused(VaultConfig::decode, b)),
        ("vault action", |b| refused(VaultAction::decode, b)),
        ("sealed envelope", |b| refused(SealedEnvelope::decode, b)),
        ("reveal share", |b| refused(RevealShare::decode, b)),
        ("schedule upgrade", |b| refused(ScheduleUpgrade::decode, b)),
        ("work claim", |b| refused(WorkClaim::decode, b)),
        ("stake lock", |b| refused(StakeLock::decode, b)),
        ("stake unlock", |b| refused(StakeUnlock::decode, b)),
        ("proposal", |b| refused(ProposalSubmission::decode, b)),
        ("ballot", |b| refused(Ballot::decode, b)),
        ("asset registration", |b| {
            refused(AssetRegistration::decode, b)
        }),
        ("asset transfer", |b| refused(AssetTransfer::decode, b)),
        ("pool creation", |b| refused(PoolCreation::decode, b)),
        ("liquidity deposit", |b| {
            refused(LiquidityDeposit::decode, b)
        }),
        ("liquidity withdrawal", |b| {
            refused(LiquidityWithdrawal::decode, b)
        }),
        ("swap request", |b| refused(SwapRequest::decode, b)),
        ("swap route", |b| refused(SwapRoute::decode, b)),
        ("order placement", |b| refused(OrderPlacement::decode, b)),
        ("htlc lock", |b| refused(HtlcLock::decode, b)),
        ("htlc claim", |b| refused(HtlcClaim::decode, b)),
        ("htlc refund", |b| refused(HtlcRefund::decode, b)),
        ("register did", |b| refused(RegisterDid::decode, b)),
        ("rotate did key", |b| refused(RotateDidKey::decode, b)),
        ("revoke did", |b| refused(RevokeDid::decode, b)),
        ("anchor attestation", |b| {
            refused(AnchorAttestation::decode, b)
        }),
        ("revocation bit", |b| refused(SetRevocationBit::decode, b)),
        ("mining share", |b| refused(MiningShare::decode, b)),
        ("feed observation", |b| refused(FeedObservation::decode, b)),
        ("feed submission", |b| refused(FeedSubmission::decode, b)),
        ("feed creation", |b| refused(FeedCreation::decode, b)),
        ("registry rotation", |b| {
            refused(RegistryRotation::decode, b)
        }),
        ("beacon submission", |b| {
            refused(BeaconSubmission::decode, b)
        }),
        ("shielded join-split", |b| {
            refused(ShieldedJoinSplit::decode, b)
        }),
        ("issue rwa", |b| refused(IssueRwa::decode, b)),
        ("settle dvp", |b| refused(SettleDvp::decode, b)),
        ("record eligibility", |b| {
            refused(RecordEligibility::decode, b)
        }),
        ("distribute revenue", |b| {
            refused(DistributeRevenue::decode, b)
        }),
        ("attest legal", |b| refused(AttestLegal::decode, b)),
        ("iot enrollment", |b| {
            refused(iot_payload::decode_enrollment, b)
        }),
        ("iot batch", |b| refused(iot_payload::decode_batch, b)),
        ("iot tamper", |b| refused(iot_payload::decode_tamper, b)),
        ("iot equivocation", |b| {
            refused(iot_payload::decode_equivocation, b)
        }),
        ("iot device", |b| refused(iot_payload::decode_device, b)),
        ("threat attestation", |b| refused(threat_payload::decode, b)),
    ];
    for (id, bytes) in claims() {
        for (name, refuses) in decoders {
            assert!(refuses(&bytes), "{id}: the {name} decoder accepted a claim");
        }
    }
}

#[test]
fn the_nodes_addresses_match_the_vectors() {
    let doc = vectors();
    for k in doc["keys"].as_array().unwrap() {
        let suite = SuiteId::try_from(suite_of(&k["suite"])).unwrap();
        let pk = unhex(&k["public_key"]);
        assert_eq!(
            suite_address(suite, &pk).to_vec(),
            unhex(&k["tagged_address"])
        );
        if suite == SuiteId::HybridMlDsa65SlhDsa128s {
            let decoded = HybridPublicKey::decode(&mut ByteReader::new(&pk)).unwrap();
            assert_eq!(address_of(&decoded).to_vec(), unhex(&k["untagged_address"]));
        }
    }
}

#[test]
fn the_nodes_hybrid_agrees_on_every_0x30_signature() {
    // The vectors were signed and checked through the suite registry; the
    // node's hybrid is a separate implementation over the same backends.
    let doc = vectors();
    let keys = doc["keys"].as_array().unwrap();
    let cases = doc["cases"].as_array().unwrap();
    let mut checked = 0;
    for c in cases.iter().filter(|c| suite_of(&c["suite"]) == 0x30) {
        let want = c["expect"]["result"] == "ok";
        if !want && c["expect"]["error"] != "signature" {
            continue;
        }
        let key = keys.iter().find(|k| k["name"] == c["key"]).unwrap();
        let pk = unhex(&key["public_key"]);
        let signature = match c.get("signature") {
            Some(s) => unhex(s),
            None => {
                let from = cases.iter().find(|b| b["id"] == c["signature_of"]).unwrap();
                unhex(&from["signature"])
            }
        };
        let public_key = HybridPublicKey::decode(&mut ByteReader::new(&pk)).unwrap();
        let verifier = HybridVerifyingKey::from_public_key(&public_key).unwrap();
        let signature = HybridSignature::decode(&mut ByteReader::new(&signature)).unwrap();
        let claim = unhex(&c["claim_bytes"]);
        assert_eq!(
            verifier.verify(&claim, &signature).is_ok(),
            want,
            "{}",
            c["id"]
        );
        checked += 1;
    }
    assert!(checked >= 4, "two accepted and two replayed 0x30 claims");
}
