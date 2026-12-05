//! CON-3, the two-part transaction leaf (hook X11).
//!
//! Every frame's leaf in `tx_root` is
//! `blake3_derive_key("custom-l1-node tx leaf v2", body_id ‖ witness_id)`:
//! what the transaction does, and how it was authorized, kept apart so that
//! signatures can later be replaced by one proof while every body stays
//! provable. The leaf binds both halves, so the header binds the witness: a
//! v8 multisig id leaves its approvals out (one spend, one id, whichever
//! quorum signed), and a relay must still not be able to file a body with
//! other approvals under an honest block id (invariant 24, audit CT-03).
//!
//! `reference_leaf` recomputes a leaf from a frame's wire bytes and the
//! spec's text alone, so the node's own encoders are not what checks them.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use custom_l1_node::core::multisig_tx::MultisigAuth;
use custom_l1_node::core::payload::ContractDeploy;
use custom_l1_node::core::transaction::{Transaction, TxInput, TxOutput};
use custom_l1_node::core::{Block, BlockHeader, TxKind, block_leaf};
use custom_l1_node::crypto::hybrid::signing_key_from_seed;
use custom_l1_node::crypto::pow::target_from_leading_zero_bits;
use maya_crypto_pq::multisig::{Approval, MultisigPolicy, PolicyKey};
use maya_crypto_pq::suite::{MasterSeed, MlDsa87, SignatureSuite, SuiteId};

const CHAIN: custom_l1_node::core::ChainTag =
    custom_l1_node::core::ChainTag::from_genesis([42; 32]);

/// The spec's strings (spec/05 CON-3, spec/01 ENC-8), written out here rather
/// than imported, so a renamed constant in the node fails this file.
const TXID_DOMAIN: &[u8] = b"custom-l1-node.txid.v1";
const WITNESS_CONTEXT: &str = "maya2c tx witness v1";
const LEAF_CONTEXT: &str = "custom-l1-node tx leaf v2";

/// ML-DSA-65 + SLH-DSA-SHA2-128s key and signature lengths (FIPS 204, 205).
const HYBRID_PK: usize = 1952 + 32;
const HYBRID_SIG: usize = 3309 + 7856;

type Key = <MlDsa87 as SignatureSuite>::SigningKey;

fn le64(bytes: &[u8], at: usize) -> usize {
    usize::try_from(u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())).unwrap()
}

fn le32(bytes: &[u8], at: usize) -> usize {
    usize::try_from(u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())).unwrap()
}

/// CON-3 from a frame's bytes (spec/01 layouts for v5 to v8).
///
/// `body_id` is the txid preimage without signatures: `domain ‖ kind ‖ io ‖
/// authorizing party ‖ nonce ‖ valid_until ‖ flags ‖ payload`. `witness_id`
/// hashes the three authorization sections exactly as the frame writes them,
/// `0x00` for each the frame does not carry, in the order suite, hybrid,
/// approvals.
fn reference_leaf(frame: &[u8]) -> [u8; 32] {
    let version = frame[0];
    let mut at = 1;
    let inputs = le64(frame, at);
    at += 8 + 36 * inputs;
    let outputs = le64(frame, at);
    at += 8 + 64 * outputs;
    match version {
        5 | 6 => at += HYBRID_PK,
        7 => at += 1 + 4 + le32(frame, at + 1),
        8 => {
            let members = frame[at + 1];
            at += 2;
            for _ in 0..members {
                let suite = SuiteId::try_from(frame[at]).unwrap();
                at += 1 + suite.info().public_key_len;
            }
        }
        other => panic!("no reference for wire version {other}"),
    }
    at += 8 + 8 + 1; // nonce, valid_until, flags (TX-7)
    let head = &frame[1..at];
    let start = at;
    let none: &[u8] = &[0];
    let (kind, suite, hybrid, approvals, payload) = match version {
        5 | 6 => {
            at += if frame[at] == 1 { 1 + HYBRID_SIG } else { 1 };
            (0u8, none, &frame[start..at], none, &frame[at..])
        }
        7 => {
            at += if frame[at] == 1 {
                1 + 4 + le32(frame, at + 1)
            } else {
                1
            };
            // The payload follows its one-byte presence flag.
            (7, &frame[start..at], none, none, &frame[at + 1..])
        }
        _ => {
            let count = frame[at];
            at += 1;
            for _ in 0..count {
                at += 1 + 4 + le32(frame, at + 1);
            }
            (8, none, none, &frame[start..at], &frame[at + 1..])
        }
    };
    let mut body = blake3::Hasher::new();
    body.update(TXID_DOMAIN);
    body.update(&[kind]);
    body.update(head);
    body.update(payload);
    let body_id = body.finalize();

    let mut witness = blake3::Hasher::new_derive_key(WITNESS_CONTEXT);
    witness.update(suite);
    witness.update(hybrid);
    witness.update(approvals);
    let witness_id = witness.finalize();

    let mut leaf = blake3::Hasher::new_derive_key(LEAF_CONTEXT);
    leaf.update(body_id.as_bytes());
    leaf.update(witness_id.as_bytes());
    *leaf.finalize().as_bytes()
}

fn transfer() -> Transaction {
    let mut tx = Transaction::new(
        vec![TxInput {
            prev_tx: [7; 32],
            index: 0,
        }],
        vec![TxOutput {
            amount: primitive_types::U256::from(40),
            recipient: [9; 32],
        }],
        3,
    );
    tx.valid_until = 900;
    tx
}

fn members() -> Vec<Key> {
    (1..=3u8)
        .map(|i| MlDsa87::signing_key_from_seed(&MasterSeed::from_bytes([i; 32])))
        .collect()
}

fn policy(keys: &[Key]) -> MultisigPolicy {
    let listed = keys
        .iter()
        .map(|k| PolicyKey {
            suite: MlDsa87::ID,
            public_key: MlDsa87::public_key(k),
        })
        .collect();
    MultisigPolicy::new(2, listed).expect("2-of-3")
}

/// A 2-of-3 spend approved by the members at `signers`; the first approval
/// signs `first_message` instead of the honest signing bytes when given.
fn spend(keys: &[Key], signers: [u8; 2], first_message: Option<&[u8]>) -> Transaction {
    let mut tx = transfer();
    let policy = policy(keys);
    tx.multisig = Some(Box::new(MultisigAuth::unsigned(policy.clone())));
    let honest = tx.signing_bytes(&CHAIN);
    let approvals = signers
        .iter()
        .enumerate()
        .map(|(n, &index)| {
            let message = if n == 0 {
                first_message.unwrap_or(&honest)
            } else {
                &honest
            };
            Approval {
                index,
                signature: MlDsa87::sign(&keys[usize::from(index)], message).expect("sign"),
            }
        })
        .collect();
    tx.multisig = Some(Box::new(
        MultisigAuth::new(policy, approvals).expect("shape"),
    ));
    tx
}

fn header() -> BlockHeader {
    BlockHeader {
        version: 0,
        prev_hash: [3; 32],
        state_root: [4; 32],
        timestamp: 1_756_252_800,
        nonce: 0,
        difficulty_target: target_from_leading_zero_bits(0),
        tx_root: [0; 32],
    }
}

/// One transaction of every frame the genesis format carries: v5 signed and
/// unsigned, v6 with a payload, v7 signed and unsigned, v8 with a quorum.
fn every_frame() -> Vec<(&'static str, Transaction)> {
    let hybrid = signing_key_from_seed(&[5; 32]).expect("hybrid key");
    let mut v5 = transfer();
    v5.sign(&hybrid, &CHAIN).expect("sign v5");
    let mut v6 = Transaction::with_kind(
        TxKind::DeployContract(ContractDeploy {
            code: vec![0, 0x61, 0x73, 0x6d],
        }),
        4,
    );
    v6.sign(&hybrid, &CHAIN).expect("sign v6");
    let mut v7 = transfer();
    v7.sign_with_suite::<MlDsa87>(&members()[0], &CHAIN)
        .expect("sign v7");
    let mut v7_unsigned = transfer();
    v7_unsigned.suite_auth = v7.suite_auth.clone();
    v7_unsigned.suite_auth.as_mut().unwrap().signature = None;
    vec![
        ("v5 unsigned", transfer()),
        ("v5", v5),
        ("v6 payload", v6),
        ("v7", v7),
        ("v7 unsigned", v7_unsigned),
        ("v8 2-of-3", spend(&members(), [0, 1], None)),
    ]
}

#[test]
fn every_frame_kind_has_the_two_part_leaf_the_spec_defines() {
    for (name, tx) in every_frame() {
        let bytes = tx.to_bytes();
        let decoded = Transaction::from_bytes(&bytes).expect("decodes");
        assert_eq!(
            block_leaf(&tx),
            reference_leaf(&bytes),
            "{name}: leaf differs from CON-3"
        );
        assert_eq!(block_leaf(&decoded), block_leaf(&tx), "{name}: round trip");
    }
}

#[test]
fn one_txid_under_two_quorums_gives_two_leaves() {
    let keys = members();
    let first = spend(&keys, [0, 1], None);
    let second = spend(&keys, [0, 2], None);
    // One spend, one id: the id leaves the approvals out on purpose.
    assert_eq!(first.txid(), second.txid());
    // The leaf does not.
    assert_ne!(block_leaf(&first), block_leaf(&second));
    assert_eq!(block_leaf(&second), reference_leaf(&second.to_bytes()));
}

#[test]
fn the_header_binds_the_witness() {
    // The "Poisoned Sync" lesson: if the header did not bind the witness, two
    // blocks with one id could disagree about who authorized a spend.
    let keys = members();
    let a = Block::new(header(), vec![spend(&keys, [0, 1], None)]);
    let b = Block::new(header(), vec![spend(&keys, [0, 2], None)]);
    assert_eq!(a.transactions[0].txid(), b.transactions[0].txid());
    assert_ne!(a.header.tx_root, b.header.tx_root);
    assert_ne!(a.header.id(), b.header.id());
}

#[test]
fn swapped_approvals_under_an_honest_header_fail_the_tx_root_check() {
    let keys = members();
    let honest = Block::new(header(), vec![spend(&keys, [0, 1], None)]);
    for altered_tx in [
        spend(&keys, [0, 2], None),
        spend(&keys, [0, 1], Some(b"not the transaction")),
    ] {
        assert_eq!(altered_tx.txid(), honest.transactions[0].txid());
        assert_ne!(altered_tx.to_bytes(), honest.transactions[0].to_bytes());
        let altered = Block {
            header: honest.header.clone(),
            transactions: vec![altered_tx],
        };
        assert!(
            altered.check_tx_root().is_err(),
            "a v8 body with other approvals passed the header's tx_root"
        );
    }
}

#[test]
fn a_hybrid_signature_swap_also_fails_the_tx_root_check() {
    let mut tx = transfer();
    tx.sign(&signing_key_from_seed(&[5; 32]).expect("key"), &CHAIN)
        .expect("sign");
    let honest = Block::new(header(), vec![tx.clone()]);
    let mut altered_tx = tx;
    altered_tx.signature.as_mut().unwrap().hash_based[0] ^= 1;
    let altered = Block {
        header: honest.header.clone(),
        transactions: vec![altered_tx],
    };
    assert!(altered.check_tx_root().is_err());
}

#[test]
fn the_honest_multisig_block_still_checks() {
    let block = Block::new(header(), vec![spend(&members(), [0, 1], None)]);
    block.check_tx_root().expect("honest root");
}

#[test]
fn approvals_out_of_member_order_do_not_decode() {
    // The witness hashes approvals in the order the frame carries them, which
    // is one order only because the decoder refuses any other: member index,
    // strictly increasing.
    let tx = spend(&members(), [0, 1], None);
    let bytes = tx.to_bytes();
    let approvals = tx.multisig.as_ref().unwrap().approvals();
    let one = 1 + 4 + approvals[0].signature.len();
    // The approvals end one byte (the payload flag) before the frame does.
    let end = bytes.len() - 1;
    let start = end - 2 * one;
    let mut swapped = bytes[..start].to_vec();
    swapped.extend_from_slice(&bytes[start + one..end]);
    swapped.extend_from_slice(&bytes[start..start + one]);
    swapped.push(bytes[end]);
    assert_eq!(swapped.len(), bytes.len());
    assert!(
        Transaction::from_bytes(&swapped).is_err(),
        "approvals out of member order decoded"
    );
}

#[test]
fn the_two_ids_split_what_was_done_from_who_authorized_it() {
    let keys = members();
    let (a, b) = (spend(&keys, [0, 1], None), spend(&keys, [0, 2], None));
    // One spend: one body. Two quorums: two witnesses.
    assert_eq!(a.body_id(), b.body_id());
    assert_ne!(a.witness_id(), b.witness_id());
    // A v8 id hashes no signature, so its body id is its txid.
    assert_eq!(a.body_id(), a.txid());
    // A signed hybrid id does hash its signature; the body id does not.
    // (Signing also writes the signer's keys, which are body, so the
    // unsigned twin is the signed frame with its signature taken off.)
    let mut v5 = transfer();
    v5.sign(&signing_key_from_seed(&[5; 32]).expect("key"), &CHAIN)
        .expect("sign");
    let mut unsigned = v5.clone();
    unsigned.signature = None;
    assert_eq!(v5.body_id(), unsigned.body_id());
    assert_ne!(v5.witness_id(), unsigned.witness_id());
    assert_ne!(v5.txid(), v5.body_id());
    assert_eq!(unsigned.txid(), unsigned.body_id());
}

#[test]
fn an_inclusion_proof_needs_both_ids_and_the_txid_alone_proves_nothing() {
    use custom_l1_node::core::transaction_leaf;
    use custom_l1_node::state::merkle::verify_path;

    let keys = members();
    let tx = spend(&keys, [0, 1], None);
    let other = spend(&keys, [0, 2], None);
    let block = Block::new(header(), vec![tx.clone(), every_frame().remove(1).1]);
    let path = block.tx_inclusion_path(0).expect("in range");
    let root = block.header.tx_root;
    assert_eq!(
        verify_path(&transaction_leaf(&tx.body_id(), &tx.witness_id()), &path),
        root
    );
    // The same body under another quorum's witness does not prove.
    assert_ne!(
        verify_path(&transaction_leaf(&tx.body_id(), &other.witness_id()), &path),
        root
    );
    // Nor does any leaf built from the txid in place of either half.
    assert_ne!(
        verify_path(&transaction_leaf(&tx.txid(), &[0; 32]), &path),
        root
    );
}
