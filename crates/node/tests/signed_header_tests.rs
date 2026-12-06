//! ADR-143: what a transaction signature commits to beyond its fields, and the
//! hash id a block header reserves.
//!
//! - Every signed message is `domain ‖ chain_tag ‖ wire_version ‖ suite ‖ body`
//!   (TX-6), so a signature made for one version can never be read as one
//!   made for another. `every_signed_message_names_its_wire_version_and_suite`
//!   is the test that fails without TX-6. The two cross-version tests below
//!   (a v5 transfer against a v7 suite-`0x30` envelope with the same key) are
//!   regression pins: domain separation (`tx.v5` against `tx.suite.v3`) and
//!   v7's `suite ‖ pk_len` prefix already refuse them, so they pass with or
//!   without the header.
//! - The high nibble of the header's version byte is a hash id (CON-16):
//!   0 is BLAKE3, and every other value is refused at decode.
//! - Every frame signs `valid_until ‖ flags` after its nonce (TX-7): valid
//!   at `height == valid_until`, refused one block later at apply, in the
//!   mempool and past the verified-signature cache; any set flag is refused.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use custom_l1_node::consensus::chain::{Chain, ChainConfig};
use custom_l1_node::core::block::{Block, BlockHeader, HashId, VERSION_OFFSET};
use custom_l1_node::core::multisig_tx::MultisigAuth;
use custom_l1_node::core::payload::TxKind;
use custom_l1_node::core::suite_tx::SuiteAuth;
use custom_l1_node::core::transaction::TX_FLAG_CLAIM_WINDOW;
use custom_l1_node::core::{ChainTag, Transaction, TxOutput};
use custom_l1_node::crypto::hybrid::signing_key_from_seed;
use custom_l1_node::crypto::pow::target_from_leading_zero_bits;
use custom_l1_node::crypto::suites::{SuiteSunsets, verification_policy};
use custom_l1_node::error::NodeError;
use custom_l1_node::genesis::{Allocation, GenesisConfig};
use custom_l1_node::network::mempool::Mempool;
use custom_l1_node::state::{Account, BlockContext, StateDB};
use maya_crypto_pq::multisig::{Approval, MultisigPolicy, PolicyKey};
use maya_crypto_pq::suite::{
    HybridMlDsa65SlhDsa128s, MasterSeed, MlDsa65, SignatureSuite, SuiteId,
};
use tempfile::TempDir;

const CHAIN: ChainTag = ChainTag::from_genesis([0x5a; 32]);
/// `ml_dsa_65_sig[3309] ‖ slh_dsa_sig[7856]`, the tail of a signed v5 frame.
const HYBRID_SIG_LEN: usize = 3309 + 7856;

fn outputs() -> Vec<TxOutput> {
    vec![TxOutput {
        amount: primitive_types::U256::from(1_000u64),
        recipient: [0x33; 32],
    }]
}

/// The two bytes after `domain ‖ chain_tag` in a signed message.
fn signed_header(tx: &Transaction) -> [u8; 2] {
    let bytes = tx.signing_bytes(&CHAIN);
    let at = bytes
        .windows(32)
        .position(|w| w == CHAIN.as_bytes())
        .expect("the chain tag is signed")
        + 32;
    [bytes[at], bytes[at + 1]]
}

fn ml_dsa_key(seed: u8) -> <MlDsa65 as SignatureSuite>::SigningKey {
    MlDsa65::signing_key_from_seed(&MasterSeed::from_bytes([seed; 32]))
}

#[test]
fn every_signed_message_names_its_wire_version_and_suite() {
    let hybrid = SuiteId::HybridMlDsa65SlhDsa128s.to_byte();

    let v5 = Transaction::new(Vec::new(), outputs(), 1);
    assert_eq!(v5.to_bytes()[0], 5);
    assert_eq!(signed_header(&v5), [5, hybrid], "v5");

    let v6 = Transaction::with_kind(TxKind::FinalizeDispute([7; 32]), 1);
    assert_eq!(v6.to_bytes()[0], 6);
    assert_eq!(signed_header(&v6), [6, hybrid], "v6");

    let mut v7 = Transaction::new(Vec::new(), outputs(), 1);
    v7.sign_with_suite::<MlDsa65>(&ml_dsa_key(1), &CHAIN)
        .expect("sign");
    assert_eq!(v7.to_bytes()[0], 7);
    assert_eq!(signed_header(&v7), [7, SuiteId::MlDsa65.to_byte()], "v7");

    let keys = [ml_dsa_key(2), ml_dsa_key(3)]
        .iter()
        .map(|k| PolicyKey {
            suite: SuiteId::MlDsa65,
            public_key: MlDsa65::public_key(k),
        })
        .collect();
    let mut v8 = Transaction::new(Vec::new(), outputs(), 1);
    v8.multisig = Some(Box::new(MultisigAuth::unsigned(
        MultisigPolicy::new(2, keys).expect("2-of-2"),
    )));
    assert_eq!(v8.to_bytes()[0], 8);
    // No one suite: each key's is in the policy, which the body covers.
    assert_eq!(signed_header(&v8), [8, 0], "v8");
}

#[test]
fn a_v5_signature_is_refused_when_presented_as_a_v7_0x30_envelope() {
    // Same key, same suite (0x30 is the node hybrid byte for byte), same
    // outputs and nonce. A regression pin: the domains and v7's body layout
    // also differ, so this holds with or without TX-6.
    let key = signing_key_from_seed(&[42; 32]).expect("key");
    let mut v5 = Transaction::new(Vec::new(), outputs(), 3);
    v5.sign(&key, &CHAIN).expect("sign");
    v5.verify(&CHAIN).expect("valid as signed");

    let mut public_key = Vec::new();
    v5.public_key.encode_into(&mut public_key);
    let mut signature = Vec::new();
    v5.signature
        .as_deref()
        .expect("signed")
        .encode_into(&mut signature);

    let mut as_v7 = Transaction::new(Vec::new(), outputs(), 3);
    as_v7.suite_auth = Some(Box::new(SuiteAuth {
        suite: SuiteId::HybridMlDsa65SlhDsa128s,
        public_key,
        signature: Some(signature),
    }));
    let policy = verification_policy(&SuiteSunsets::EMPTY).expect("genesis policy");
    assert!(
        as_v7.verify_at(0, &policy, &CHAIN).is_err(),
        "a v5 signature must not authorize a v7 frame"
    );
}

#[test]
fn a_v7_0x30_signature_is_refused_when_presented_as_a_v5_transfer() {
    let seed = [43; 32];
    let suite_key = HybridMlDsa65SlhDsa128s::signing_key_from_seed(&MasterSeed::from_bytes(seed));
    let mut v7 = Transaction::new(Vec::new(), outputs(), 4);
    v7.sign_with_suite::<HybridMlDsa65SlhDsa128s>(&suite_key, &CHAIN)
        .expect("sign");
    let policy = verification_policy(&SuiteSunsets::EMPTY).expect("genesis policy");
    v7.verify_at(0, &policy, &CHAIN).expect("valid as signed");
    let v7_signature = v7
        .suite_auth
        .as_deref()
        .and_then(|a| a.signature.clone())
        .expect("signed");

    // A v5 frame for the same key, outputs and nonce, carrying the v7 signature.
    let mut v5 = Transaction::new(Vec::new(), outputs(), 4);
    v5.sign(&signing_key_from_seed(&seed).expect("key"), &CHAIN)
        .expect("sign");
    let mut frame = v5.to_bytes();
    let tail = frame.len() - HYBRID_SIG_LEN;
    frame[tail..].copy_from_slice(&v7_signature);
    let forged = Transaction::from_bytes(&frame).expect("decodes");
    assert!(
        forged.verify(&CHAIN).is_err(),
        "a v7 signature must not authorize a v5 frame"
    );
}

fn header() -> BlockHeader {
    BlockHeader {
        version: 0,
        prev_hash: [1; 32],
        state_root: [2; 32],
        timestamp: 1_756_252_800,
        nonce: 9,
        difficulty_target: target_from_leading_zero_bits(0),
        tx_root: [3; 32],
    }
}

#[test]
fn hash_id_zero_is_blake3_and_every_other_value_is_refused() {
    assert_eq!(HashId::from_byte(0), Ok(HashId::Blake3));
    assert_eq!(HashId::Blake3.to_byte(), 0);
    for byte in 1..=u8::MAX {
        assert!(HashId::from_byte(byte).is_err(), "hash id {byte}");
    }
    assert_eq!(header().hash_id(), Ok(HashId::Blake3));
}

#[test]
fn a_header_naming_an_unknown_hash_id_is_refused() {
    let good = header().serialize();
    BlockHeader::from_bytes(&good).expect("hash id 0 decodes");
    for hash_id in 1..=0x0Fu8 {
        let mut bytes = good;
        bytes[VERSION_OFFSET] = hash_id << 4;
        let err = BlockHeader::from_bytes(&bytes)
            .expect_err("unknown hash id refused")
            .to_string();
        assert!(err.contains("hash id"), "hash id {hash_id}: {err}");
    }
    // The layout nibble is still its own rule.
    let mut bytes = good;
    bytes[VERSION_OFFSET] = 0x01;
    let err = BlockHeader::from_bytes(&bytes)
        .expect_err("layout 1")
        .to_string();
    assert!(err.contains("header version"), "{err}");
}

// ---------------------------------------------------------------------------
// TX-7: `valid_until` and `flags`, signed in every frame after the nonce.
// ---------------------------------------------------------------------------

/// The last height the TX-7 tests let a transaction execute at.
const LAST: u64 = 10;

fn genesis_policy() -> maya_crypto_pq::agility::SuitePolicy {
    verification_policy(&SuiteSunsets::EMPTY).expect("genesis policy")
}

/// A v5 transfer with the given terms, signed under the hybrid.
fn signed_v5(nonce: u64, valid_until: u64, flags: u8) -> Transaction {
    let mut tx = Transaction::new(Vec::new(), outputs(), nonce);
    tx.valid_until = valid_until;
    tx.flags = flags;
    tx.sign(&signing_key_from_seed(&[44; 32]).expect("key"), &CHAIN)
        .expect("sign");
    tx
}

/// A 2-of-2 ML-DSA-65 v8 spend with the given `valid_until`, both approving.
fn signed_v8(valid_until: u64) -> Transaction {
    let keys = [ml_dsa_key(5), ml_dsa_key(6)];
    let listed = keys
        .iter()
        .map(|k| PolicyKey {
            suite: SuiteId::MlDsa65,
            public_key: MlDsa65::public_key(k),
        })
        .collect();
    let policy = MultisigPolicy::new(2, listed).expect("2-of-2");
    let mut tx = Transaction::new(Vec::new(), outputs(), 1);
    tx.valid_until = valid_until;
    tx.multisig = Some(Box::new(MultisigAuth::unsigned(policy.clone())));
    let message = tx.signing_bytes(&CHAIN);
    let approvals = (0..2u8)
        .map(|i| Approval {
            index: i,
            signature: MlDsa65::sign(&keys[usize::from(i)], &message).expect("sign"),
        })
        .collect();
    tx.multisig = Some(Box::new(
        MultisigAuth::new(policy, approvals).expect("shape"),
    ));
    tx
}

#[test]
fn every_frame_carries_its_signed_terms_and_decodes_them_back() {
    let mut v5 = signed_v5(1, LAST, 0);
    let mut v6 = Transaction::with_kind(TxKind::FinalizeDispute([7; 32]), 1);
    v6.valid_until = LAST;
    let mut v7 = Transaction::new(Vec::new(), outputs(), 1);
    v7.valid_until = LAST;
    v7.sign_with_suite::<MlDsa65>(&ml_dsa_key(1), &CHAIN)
        .expect("sign");
    let v8 = signed_v8(LAST);
    for tx in [&mut v5, &mut v6, &mut v7] {
        // A flags value outside the active set still round-trips: it is a
        // validity rule, not a decoding one.
        tx.flags = 0x80;
    }
    for tx in [&v5, &v6, &v7, &v8] {
        let decoded = Transaction::from_bytes(&tx.to_bytes()).expect("decodes");
        assert_eq!(
            decoded.valid_until,
            tx.valid_until,
            "v{}",
            tx.wire_version()
        );
        assert_eq!(decoded.flags, tx.flags, "v{}", tx.wire_version());
        assert_eq!(decoded.to_bytes(), tx.to_bytes(), "v{}", tx.wire_version());
    }
}

#[test]
fn a_transaction_is_valid_at_its_valid_until_and_refused_one_block_later() {
    let policy = genesis_policy();
    let tx = signed_v5(1, LAST, 0);
    tx.verify_at(LAST, &policy, &CHAIN)
        .expect("valid at height == valid_until");
    let err = tx
        .verify_at(LAST + 1, &policy, &CHAIN)
        .expect_err("expired at valid_until + 1");
    assert!(
        matches!(
            err,
            NodeError::SignedActionExpired {
                valid_until: LAST,
                height
            } if height == LAST + 1
        ),
        "{err:?}"
    );

    // 0 is no expiry, at any height.
    let open = signed_v5(1, 0, 0);
    open.verify_at(u64::MAX, &policy, &CHAIN)
        .expect("valid_until 0 never expires");

    // The same rule for a suite-tagged and a multisig frame.
    let mut v7 = Transaction::new(Vec::new(), outputs(), 1);
    v7.valid_until = LAST;
    v7.sign_with_suite::<MlDsa65>(&ml_dsa_key(1), &CHAIN)
        .expect("sign");
    v7.verify_at(LAST, &policy, &CHAIN).expect("v7 at LAST");
    assert!(matches!(
        v7.verify_at(LAST + 1, &policy, &CHAIN),
        Err(NodeError::SignedActionExpired { .. })
    ));
    let v8 = signed_v8(LAST);
    v8.verify_at(LAST, &policy, &CHAIN).expect("v8 at LAST");
    assert!(matches!(
        v8.verify_at(LAST + 1, &policy, &CHAIN),
        Err(NodeError::SignedActionExpired { .. })
    ));
}

#[test]
fn a_set_flag_is_refused_at_every_height_and_by_the_height_free_verify() {
    let policy = genesis_policy();
    assert_eq!(
        TX_FLAG_CLAIM_WINDOW, 0x01,
        "bit 0 is the reserved claim window"
    );
    for flags in [TX_FLAG_CLAIM_WINDOW, 0x02, 0x80, 0xFF] {
        // Signed with the flag, so the refusal is the rule, not the signature.
        let tx = signed_v5(1, 0, flags);
        for height in [0, LAST, u64::MAX] {
            assert!(
                matches!(
                    tx.verify_at(height, &policy, &CHAIN),
                    Err(NodeError::ReservedTxFlags { flags: f }) if f == flags
                ),
                "flags {flags:#04x} at {height}"
            );
        }
        assert!(
            matches!(tx.verify(&CHAIN), Err(NodeError::ReservedTxFlags { .. })),
            "flags {flags:#04x} through verify"
        );
    }
}

#[test]
fn valid_until_and_flags_are_signed_in_every_version() {
    let policy = genesis_policy();

    // v5: extending or removing the expiry after signing breaks the signature.
    let mut v5 = signed_v5(1, LAST, 0);
    v5.valid_until = LAST + 100;
    assert!(v5.verify_at(LAST, &policy, &CHAIN).is_err(), "v5 extended");
    let mut v5 = signed_v5(1, LAST, 0);
    v5.valid_until = 0;
    assert!(
        v5.verify_at(LAST, &policy, &CHAIN).is_err(),
        "v5 expiry removed"
    );

    // v6: the payload frame signs the same terms.
    let mut v6 = Transaction::with_kind(TxKind::FinalizeDispute([7; 32]), 1);
    v6.valid_until = LAST;
    let before = v6.signing_bytes(&CHAIN);
    v6.valid_until = LAST + 1;
    assert_ne!(before, v6.signing_bytes(&CHAIN), "v6 valid_until");
    v6.valid_until = LAST;
    v6.flags = TX_FLAG_CLAIM_WINDOW;
    assert_ne!(before, v6.signing_bytes(&CHAIN), "v6 flags");

    // v7.
    let mut v7 = Transaction::new(Vec::new(), outputs(), 1);
    v7.valid_until = LAST;
    v7.sign_with_suite::<MlDsa65>(&ml_dsa_key(1), &CHAIN)
        .expect("sign");
    v7.valid_until = LAST + 100;
    assert!(v7.verify_at(LAST, &policy, &CHAIN).is_err(), "v7 extended");

    // v8: approvals made for one expiry do not authorize another.
    let mut v8 = signed_v8(LAST);
    v8.valid_until = LAST + 100;
    assert!(v8.verify_at(LAST, &policy, &CHAIN).is_err(), "v8 extended");
}

#[test]
fn a_v5_signature_with_one_expiry_does_not_authorize_a_v7_frame_with_another() {
    // The cross-version replay with the terms changed: a relayer holding a
    // short-lived v5 transfer re-wraps its signature as a v7 0x30 envelope
    // with a later expiry, or none.
    let key = signing_key_from_seed(&[45; 32]).expect("key");
    let mut v5 = Transaction::new(Vec::new(), outputs(), 3);
    v5.valid_until = LAST;
    v5.sign(&key, &CHAIN).expect("sign");
    let policy = genesis_policy();
    v5.verify_at(LAST, &policy, &CHAIN)
        .expect("valid as signed");

    let mut public_key = Vec::new();
    v5.public_key.encode_into(&mut public_key);
    let mut signature = Vec::new();
    v5.signature
        .as_deref()
        .expect("signed")
        .encode_into(&mut signature);
    for valid_until in [0, LAST, LAST + 1_000] {
        let mut as_v7 = Transaction::new(Vec::new(), outputs(), 3);
        as_v7.valid_until = valid_until;
        as_v7.suite_auth = Some(Box::new(SuiteAuth {
            suite: SuiteId::HybridMlDsa65SlhDsa128s,
            public_key: public_key.clone(),
            signature: Some(signature.clone()),
        }));
        assert!(
            as_v7.verify_at(0, &policy, &CHAIN).is_err(),
            "a v5 signature must not authorize a v7 frame (valid_until {valid_until})"
        );
    }
}

/// A state database funded for the v5 test key, bound to [`CHAIN`].
fn funded_state(dir: &TempDir) -> StateDB {
    let state = StateDB::open(dir.path()).expect("open");
    state.bind_chain(CHAIN).expect("bind");
    let sender = signing_key_from_seed(&[44; 32]).expect("key").address();
    state
        .put_account(
            &sender,
            &Account {
                balance: primitive_types::U256::from(1_000_000u64),
                nonce: 0,
            },
        )
        .expect("fund");
    state
}

fn block_at(height: u64, txs: Vec<Transaction>) -> Block {
    let header = BlockHeader {
        timestamp: 1_790_000_000 + height,
        ..header()
    };
    Block::new(header, txs)
}

#[test]
fn the_apply_path_applies_at_valid_until_and_refuses_one_block_later() {
    let dir = TempDir::new().expect("dir");
    let state = funded_state(&dir);
    let policy = genesis_policy();

    let first = signed_v5(0, LAST, 0);
    state
        .apply_block(&block_at(LAST, vec![first]), BlockContext::at_height(LAST))
        .expect("applies at its last height");

    let second = signed_v5(1, LAST, 0);
    // Verified (and cached) while it was valid...
    state
        .verify_cached(&second, LAST, &policy)
        .expect("valid at LAST");
    // ...and still refused once it is not: the cache key has no height.
    assert!(matches!(
        state.verify_cached(&second, LAST + 1, &policy),
        Err(NodeError::SignedActionExpired { .. })
    ));
    let err = state
        .apply_block(
            &block_at(LAST + 1, vec![second]),
            BlockContext::at_height(LAST + 1),
        )
        .expect_err("a block carrying an expired transaction is invalid");
    assert!(
        matches!(err, NodeError::SignedActionExpired { .. }),
        "{err:?}"
    );
}

#[test]
fn the_mempool_refuses_an_expired_transaction_and_evicts_one_that_expires() {
    let dir = TempDir::new().expect("dir");
    let key = signing_key_from_seed(&[44; 32]).expect("key");
    let genesis = GenesisConfig {
        chain_id: "tx7-regtest".to_string(),
        timestamp: 1_000_000,
        difficulty_bits: 0,
        pow_limit_bits: 0,
        allocations: vec![Allocation {
            address: hex::encode(key.address()),
            balance: primitive_types::U256::from(1_000_000u64),
        }],
        oracle: None,
        sealed: None,
        treasury: None,
        protocol_upgrades: Vec::new(),
        suite_deprecations: Vec::new(),
        security_council: None,
        shielded_activation_height: None,
        bft: None,
    };
    let state = Arc::new(StateDB::open(dir.path()).expect("open"));
    genesis.seed_state(&state).expect("seed");
    let mut chain = Chain::open(
        Arc::clone(&state),
        genesis.genesis_block().expect("genesis block"),
        ChainConfig::without_pow_verification(),
    )
    .expect("open chain");
    let tag = ChainTag::from_genesis(chain.genesis());
    let pay = |nonce: u64, valid_until: u64| {
        let mut tx = Transaction::new(Vec::new(), Vec::new(), nonce);
        tx.valid_until = valid_until;
        tx.sign(&key, &tag).expect("sign");
        tx
    };
    let extend_to = |chain: &mut Chain, height: u64| {
        while chain.height() < height {
            let h = chain.height() + 1;
            let block = chain
                .candidate_block(1_000_000 + h * 15, Vec::new())
                .expect("candidate");
            chain.insert_block(block).expect("insert");
        }
    };
    let pool = Mempool::new(Arc::clone(&state));

    // Tip 1, so the pool judges at 2: valid through 2 is admitted.
    extend_to(&mut chain, 1);
    let short = pay(0, 2);
    assert!(
        pool.insert(short.clone())
            .expect("admitted at its last height")
    );

    // Tip 2: no block can include it any more, so the round evicts it...
    extend_to(&mut chain, 2);
    // `settle_round` counts only pruned `dropped` entries (none here); the
    // expiry pass is the same `evict_expired` call, whose count this checks.
    assert_eq!(pool.settle_round(&[], &[]), 0, "no dropped entry to prune");
    assert!(!pool.contains(&short.txid()), "evicted once it expired");
    assert_eq!(pool.evict_expired(3), 0, "the round already evicted it");
    // ...and it is refused when it arrives again.
    let err = pool.insert(short).expect_err("refused once expired");
    assert!(
        matches!(
            err,
            NodeError::SignedActionExpired {
                valid_until: 2,
                height: 3
            }
        ),
        "{err:?}"
    );
    // One with room left is still admitted.
    assert!(pool.insert(pay(0, 3)).expect("valid through 3"));
}
