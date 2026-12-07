//! The mempool's size bound on a fee-free mining share (ADR-144 §4).
//!
//! A share with no inputs and no outputs pays no base fee (FEE-8), and nothing
//! in the fee looks at its authorization. A v8 share from a 16-of-16
//! SLH-DSA-SHAKE-256f policy carries about 800 KB of approvals that every peer
//! relays and every validator verifies, for free. The pool refuses a free
//! share larger than the largest single-signature frame, before it reads
//! state or checks a signature. One key's frame, of any suite in the
//! registry, stays inside the bound, whether v7 or a 1-of-1 v8 policy.
//!
//! The bound is checked first in share admission, so these tests need no
//! mining chain: a frame the bound refuses fails with `MempoolRejected`, and
//! one inside it gets past the bound to the share rules, which a chain without
//! mining refuses for another reason.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use custom_l1_node::core::mining_payload::MiningShare;
use custom_l1_node::core::multisig_tx::MultisigAuth;
use custom_l1_node::core::suite_tx::SuiteAuth;
use custom_l1_node::core::{Transaction, TxKind};
use custom_l1_node::crypto::hybrid::signing_key_from_seed;
use custom_l1_node::error::NodeError;
use custom_l1_node::network::mempool::Mempool;
use custom_l1_node::state::fee_exec::max_free_share_bytes;
use maya_crypto_pq::multisig::{Approval, MAX_SIGNERS, MultisigPolicy, PolicyKey};
use maya_crypto_pq::suite::{REGISTRY, SuiteId};
use tempfile::TempDir;

mod common;

fn empty_share() -> Transaction {
    Transaction::with_kind(TxKind::MiningShare(MiningShare { epoch: 1, nonce: 7 }), 0)
}

/// An empty share under one `suite` key, its signature bytes of the right
/// length. The bound is a size check, so the bytes need not verify.
fn suite_share(suite: SuiteId) -> Transaction {
    let info = suite.info();
    let mut tx = empty_share();
    tx.suite_auth = Some(Box::new(SuiteAuth {
        suite,
        public_key: vec![1; info.public_key_len],
        signature: Some(vec![2; info.signature_len]),
    }));
    tx
}

/// An empty share from an `m`-of-`m` policy of SLH-DSA-SHAKE-256f keys, every
/// approval present.
fn wide_share(m: usize) -> Transaction {
    let suite = SuiteId::SlhDsaShake256f;
    let info = suite.info();
    let keys = (0..m)
        .map(|i| PolicyKey {
            suite,
            public_key: vec![u8::try_from(i).unwrap(); info.public_key_len],
        })
        .collect();
    let policy = MultisigPolicy::new(m, keys).unwrap();
    let approvals = (0..m)
        .map(|i| Approval {
            index: u8::try_from(i).unwrap(),
            signature: vec![3; info.signature_len],
        })
        .collect();
    let mut tx = empty_share();
    tx.multisig = Some(Box::new(MultisigAuth::new(policy, approvals).unwrap()));
    tx
}

/// An empty share from a 1-of-1 `suite` policy: one key, one approval, the
/// frame a miner whose account is a single-key policy sends. `None` for a
/// suite a policy may not hold (a classical one).
fn one_of_one_share(suite: SuiteId) -> Option<Transaction> {
    let info = suite.info();
    let policy = MultisigPolicy::new(
        1,
        vec![PolicyKey {
            suite,
            public_key: vec![1; info.public_key_len],
        }],
    )
    .ok()?;
    let approval = Approval {
        index: 0,
        signature: vec![2; info.signature_len],
    };
    let mut tx = empty_share();
    tx.multisig = Some(Box::new(MultisigAuth::new(policy, vec![approval]).unwrap()));
    Some(tx)
}

fn pool(dir: &TempDir) -> Mempool {
    Mempool::new(Arc::new(common::bound_state(dir.path())))
}

fn refused_for_size(err: &NodeError) -> bool {
    matches!(err, NodeError::MempoolRejected(reason) if reason.contains("single-signature frame"))
}

#[test]
fn the_bound_is_the_largest_one_key_share_in_the_registry() {
    let largest = REGISTRY
        .iter()
        .flat_map(|info| {
            [
                Some(suite_share(info.id).to_bytes().len()),
                one_of_one_share(info.id).map(|tx| tx.to_bytes().len()),
            ]
        })
        .flatten()
        .max()
        .unwrap();
    assert_eq!(max_free_share_bytes(), largest);
    // SLH-DSA-SHAKE-256f's 49,856-byte signature is the widest one key makes.
    let shake = SuiteId::SlhDsaShake256f.info();
    assert!(largest > shake.signature_len + shake.public_key_len);
    assert!(largest < 2 * shake.signature_len);
}

#[test]
fn a_hybrid_signed_free_share_is_inside_the_bound() {
    let mut tx = empty_share();
    tx.sign(
        &signing_key_from_seed(&[5; 32]).unwrap(),
        &common::test_chain(),
    )
    .unwrap();
    assert!(tx.to_bytes().len() <= max_free_share_bytes());

    let dir = TempDir::new().unwrap();
    let err = pool(&dir).validate(&tx).unwrap_err();
    assert!(!refused_for_size(&err), "{err:?}");
}

#[test]
fn a_one_key_free_share_of_every_suite_passes_the_bound() {
    let dir = TempDir::new().unwrap();
    let pool = pool(&dir);
    for info in &REGISTRY {
        let err = pool.validate(&suite_share(info.id)).unwrap_err();
        assert!(!refused_for_size(&err), "{:?}: {err:?}", info.id);
    }
}

/// A 1-of-1 policy is one signature with a little policy framing; the bound
/// must not refuse it for that framing (#699 review).
#[test]
fn a_one_of_one_multisig_free_share_of_every_suite_passes_the_bound() {
    let dir = TempDir::new().unwrap();
    let pool = pool(&dir);
    let mut checked = 0;
    for info in &REGISTRY {
        let Some(tx) = one_of_one_share(info.id) else {
            continue;
        };
        assert!(
            tx.to_bytes().len() <= max_free_share_bytes(),
            "{:?}",
            info.id
        );
        let err = pool.validate(&tx).unwrap_err();
        assert!(!refused_for_size(&err), "{:?}: {err:?}", info.id);
        checked += 1;
    }
    assert!(checked > 0, "at least one suite can hold a policy");
}

#[test]
fn a_wide_multisig_free_share_is_refused_for_its_size() {
    let tx = wide_share(MAX_SIGNERS);
    let size = tx.to_bytes().len();
    assert!(size > 16 * SuiteId::SlhDsaShake256f.info().signature_len);

    let dir = TempDir::new().unwrap();
    let err = pool(&dir).validate(&tx).unwrap_err();
    assert!(refused_for_size(&err), "{err:?}");
    // Two approvals already exceed one key's frame.
    let err = pool(&dir).validate(&wide_share(2)).unwrap_err();
    assert!(refused_for_size(&err), "{err:?}");
}

#[test]
fn the_bound_holds_on_insert_too() {
    let dir = TempDir::new().unwrap();
    let pool = pool(&dir);
    let err = pool.insert(wide_share(MAX_SIGNERS)).unwrap_err();
    assert!(refused_for_size(&err), "{err:?}");
    assert!(pool.is_empty());
}
