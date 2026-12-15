//! Signatures verified once (Master Prompt 12, bottleneck #1).
//!
//! Hybrid verification was 93 % of block application (`reports/12-performance.md`),
//! and on a DAG-BFT node every transaction was verified at least three times:
//! mempool admission, the builder's `select_applicable`, then `apply_block`.
//! Verification is a pure function of the transaction's bytes, so a result can
//! be remembered.
//!
//! # What the key covers, and why not `txid`
//!
//! The key is BLAKE3 over the chain tag (ADR-036) and the transaction's
//! complete wire encoding — signing bytes, keys and every signature. For a v5/v6 frame `txid` would do
//! (it hashes both signatures), but a v8 multisig id deliberately excludes
//! approvals, and a cache keyed on it would let a frame with forged approvals
//! ride on a genuine one's result. The wire hash has no such exception.
//!
//! # What is cached
//!
//! Untagged hybrid (v5/v6) frames, which are the suite 0x30, and suite-tagged
//! (v7) frames. For both, the only height- and policy-dependent step — whether
//! the suite is admissible — runs on every call, before the cache is
//! consulted; what is cached is the signature check alone. Multisig
//! (v8) frames are verified every time: their threshold rules read policy in
//! more than one place. Only *successes* are stored. A frame's signed terms
//! (`valid_until` and flags, TX-7) are height-dependent too, and are checked on
//! every call before the cache is consulted.
//!
//! Bounded FIFO: at capacity the oldest entry goes. An evicted entry costs one
//! re-verification, never a wrong answer.

use std::collections::{BTreeSet, VecDeque};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use maya_crypto_pq::agility::SuitePolicy;
use maya_crypto_pq::suite::SuiteId;

use crate::core::{ChainTag, Transaction};
use crate::error::Result;

/// Entries kept. Two full blocks' worth of a large mempool with room over.
pub const CAPACITY: usize = 131_072;

/// A bounded set of wire hashes that verified.
#[derive(Debug, Default)]
pub struct VerifiedCache {
    inner: Mutex<Inner>,
    /// Full verifications run (misses plus every v8 frame): a diagnostic for
    /// tests that a path does not re-verify, never read by consensus.
    verifications: AtomicU64,
}

#[derive(Debug, Default)]
struct Inner {
    set: BTreeSet<[u8; 32]>,
    order: VecDeque<[u8; 32]>,
}

impl VerifiedCache {
    /// Verifies `tx` at `height`, or answers from the cache.
    ///
    /// The cache key includes the chain tag, so a transaction verified on one
    /// chain will not hit for another chain (ADR-036).
    ///
    /// # Errors
    ///
    /// Exactly what `Transaction::verify_at` returns; the cache never turns a
    /// failure into a success.
    pub fn verify(
        &self,
        tx: &Transaction,
        height: u64,
        policy: &SuitePolicy,
        chain: &ChainTag,
    ) -> Result<()> {
        if tx.multisig.is_some() {
            self.verifications.fetch_add(1, Ordering::Relaxed);
            return tx.verify_at(height, policy, chain);
        }
        // The signed terms (TX-7) depend on the height, which the key does
        // not cover: a frame cached while valid must still expire. Run on
        // every call, like the suite's admissibility below.
        tx.check_signed_terms(height)?;
        // Admissibility depends on height and policy, so it runs on every call
        // and before the cache: a hit may stand in for the signature check,
        // never for the rule. An untagged frame is the hybrid 0x30, exactly as
        // `Transaction::verify_at` judges it (M1) — otherwise bytes cached
        // before 0x30 sunsets would still pass after it on this node and fail
        // on a node that never saw them, and the two would fork.
        let suite = tx
            .suite_auth
            .as_ref()
            .map_or(SuiteId::HybridMlDsa65SlhDsa128s, |auth| auth.suite);
        crate::crypto::suites::check_admissible(policy, suite, height)?;
        // Cache key includes chain tag to prevent cross-chain cache hits (ADR-036).
        let mut hasher = blake3::Hasher::new_derive_key("maya.verified_cache.v1");
        hasher.update(&chain.0);
        hasher.update(&tx.to_bytes());
        let key = *hasher.finalize().as_bytes();
        if self.contains(&key) {
            return Ok(());
        }
        self.verifications.fetch_add(1, Ordering::Relaxed);
        tx.verify_at(height, policy, chain)?;
        self.insert(key);
        Ok(())
    }

    /// Full verifications run since this cache was created.
    #[must_use]
    pub fn verifications(&self) -> u64 {
        self.verifications.load(Ordering::Relaxed)
    }

    /// Entries held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().set.len()
    }

    /// Whether nothing is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // A poisoned lock holds a set of hashes; every entry in it is still a
        // hash that verified, so recovering it cannot produce a wrong answer.
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn contains(&self, key: &[u8; 32]) -> bool {
        self.lock().set.contains(key)
    }

    fn insert(&self, key: [u8; 32]) {
        let mut inner = self.lock();
        if !inner.set.insert(key) {
            return;
        }
        inner.order.push_back(key);
        while inner.order.len() > CAPACITY {
            if let Some(old) = inner.order.pop_front() {
                inner.set.remove(&old);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::core::transaction::TxOutput;
    use crate::crypto::hybrid::signing_key_from_seed;

    fn signed(amount: u64) -> Transaction {
        let mut tx = Transaction::new(
            vec![],
            vec![TxOutput {
                amount: primitive_types::U256::from(amount),
                recipient: [9; 32],
            }],
            0,
        );
        tx.sign(
            &signing_key_from_seed(&[4; 32]).unwrap(),
            &crate::core::ChainTag::from_genesis([42; 32]),
        )
        .unwrap();
        tx
    }

    #[test]
    fn a_verified_transaction_is_remembered_and_a_tampered_one_is_not_let_through() {
        let cache = VerifiedCache::default();
        let policy =
            crate::crypto::suites::verification_policy(&crate::crypto::suites::SuiteSunsets::EMPTY)
                .expect("genesis policy");
        let chain = ChainTag::from_genesis([42; 32]);
        let tx = signed(5);
        cache.verify(&tx, 1, &policy, &chain).unwrap();
        assert_eq!(cache.len(), 1);
        cache.verify(&tx, 1, &policy, &chain).unwrap();
        assert_eq!(cache.len(), 1, "a hit adds nothing");
        // Same signature, different amount: a different key, and it fails.
        let mut forged = tx.clone();
        forged.outputs[0].amount = primitive_types::U256::from(6);
        assert!(cache.verify(&forged, 1, &policy, &chain).is_err());
        assert_eq!(cache.len(), 1, "failures are never stored");
    }

    #[test]
    fn verified_cache_skips_policy_an_untagged_hybrid_cached_before_a_sunset_is_refused_at_it() {
        // An untagged v5/v6 frame is the hybrid 0x30 (M1). Verified and cached
        // one block before 0x30 sunsets, the same bytes must still be refused at
        // the sunset height: a cache hit may skip the signature, never the rule.
        use maya_crypto_pq::agility::MIN_EMERGENCY_WINDOW;

        let announced = 1;
        let sunset_height = announced + MIN_EMERGENCY_WINDOW;
        let sunsets =
            crate::crypto::suites::SuiteSunsets::new(&[crate::crypto::suites::SuiteSunset {
                suite: SuiteId::HybridMlDsa65SlhDsa128s,
                announced_at: announced,
                sunset_height,
                emergency: true,
            }])
            .unwrap();
        let policy = crate::crypto::suites::verification_policy(&sunsets).unwrap();
        let chain = ChainTag::from_genesis([42; 32]);
        let tx = signed(5);
        assert!(tx.suite_auth.is_none(), "the frame under test is untagged");

        let cache = VerifiedCache::default();
        cache
            .verify(&tx, sunset_height - 1, &policy, &chain)
            .unwrap();
        assert_eq!(cache.len(), 1, "cached before the sunset");
        assert!(
            cache.verify(&tx, sunset_height, &policy, &chain).is_err(),
            "a cached untagged hybrid must be refused once 0x30 is sunset"
        );
        // The cache and the uncached rule agree.
        assert!(tx.verify_at(sunset_height, &policy, &chain).is_err());
    }
}
