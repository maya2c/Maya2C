//! ML-DSA-87 validator keys (CRY-4) behind the engine's [`Authenticator`].

use std::sync::Arc;

use maya_dag_bft::{Authenticator, Digest, SignContext, ValidatorId};

use super::remote::ValidatorKey;
use crate::crypto::validator_keys::SIGNATURE_LENGTH;
use crate::crypto::validator_keys::VerifyingKey;

use maya_dag_bft::{VOTE_DOMAIN, slot_message};

use crate::core::ChainTag;

/// A validator's signing key and its committee's verifying keys.
///
/// Observers hold no signing key: they verify, and an engine running as an
/// observer never asks them to sign.
#[derive(Clone)]
pub struct MlDsaAuthenticator {
    signer: Option<ValidatorKey>,
    committee: Arc<[VerifyingKey]>,
    /// The chain every vote is bound to (pre-audit HIGH-4): a key reused on a
    /// testnet cannot have its testnet votes count, or slash, on mainnet.
    chain: ChainTag,
}

impl MlDsaAuthenticator {
    /// A voting validator's authenticator, signing with a local key or
    /// through the remote signer (ADR-033).
    #[must_use]
    pub fn validator(
        signer: impl Into<ValidatorKey>,
        committee: Arc<[VerifyingKey]>,
        chain: ChainTag,
    ) -> Self {
        Self {
            signer: Some(signer.into()),
            committee,
            chain,
        }
    }

    /// An observer's: verifies, never signs.
    #[must_use]
    pub fn observer(committee: Arc<[VerifyingKey]>, chain: ChainTag) -> Self {
        Self {
            signer: None,
            committee,
            chain,
        }
    }

    /// The committee, in validator-id order.
    #[must_use]
    pub fn committee(&self) -> &[VerifyingKey] {
        &self.committee
    }

    /// The engine's digest bound to this chain. What is signed is
    /// `VOTE_DOMAIN ‖ epoch ‖ round ‖ author ‖ bound` ([`slot_message`],
    /// CT-05, CON-21), and a
    /// remote signer is handed `bound` as the digest with the slot beside it,
    /// so local keys and remote signers still sign the same bytes.
    fn bound(&self, digest: &Digest) -> Digest {
        let mut h = blake3::Hasher::new_derive_key("maya2c dag-bft vote chain v1");
        h.update(&self.chain.0);
        h.update(digest);
        *h.finalize().as_bytes()
    }

    fn message(epoch: u64, round: u64, author: ValidatorId, bound: &Digest) -> Vec<u8> {
        slot_message(VOTE_DOMAIN, epoch, round, author, bound)
    }

    /// The exact bytes a validator signs for the vertex `digest` at the slot
    /// (`epoch`, `round`, `author`) on this chain (CON-21): what `sign` signs
    /// and `verify` checks. Public for the conformance vectors.
    #[must_use]
    pub fn signed_bytes(
        &self,
        epoch: u64,
        round: u64,
        author: ValidatorId,
        digest: &Digest,
    ) -> Vec<u8> {
        Self::message(epoch, round, author, &self.bound(digest))
    }
}

impl core::fmt::Debug for MlDsaAuthenticator {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MlDsaAuthenticator")
            .field("signs", &self.signer.is_some())
            .field("committee", &self.committee.len())
            .finish()
    }
}

impl Authenticator for MlDsaAuthenticator {
    fn sign(&self, ctx: SignContext, digest: &Digest) -> Vec<u8> {
        // An empty signature verifies nowhere, so a failure here costs this
        // validator its vote and nothing else. FIPS 204 lets the rejection
        // loop report failure; it is not a condition to retry. A local key's
        // protection is the node's safety log; a remote signer adds its own
        // and needs `ctx` for it.
        let bound = self.bound(digest);
        match &self.signer {
            None => Vec::new(),
            Some(ValidatorKey::Local(key)) => key
                .sign(&Self::message(ctx.epoch, ctx.round, ctx.author, &bound))
                .map(|sig| sig.to_vec())
                .unwrap_or_default(),
            Some(ValidatorKey::Remote(remote)) => remote.sign(ctx, &bound).unwrap_or_default(),
        }
    }

    fn verify(
        &self,
        signer: ValidatorId,
        epoch: u64,
        round: u64,
        author: ValidatorId,
        digest: &Digest,
        signature: &[u8],
    ) -> bool {
        let Some(key) = self.committee.get(usize::from(signer)) else {
            return false;
        };
        let Ok(sig) = <&[u8; SIGNATURE_LENGTH]>::try_from(signature) else {
            return false;
        };
        key.verify(&self.signed_bytes(epoch, round, author, digest), sig)
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    const TAG: ChainTag = ChainTag([1; 32]);
    use crate::crypto::validator_keys::{SigningKey, signing_key_from_seed};

    const CTX: SignContext = SignContext {
        kind: maya_dag_bft::SignKind::Vote,
        epoch: 2,
        round: 1,
        author: 0,
    };

    fn keys(n: u8) -> (Vec<Arc<SigningKey>>, Arc<[VerifyingKey]>) {
        let signers: Vec<_> = (0..n)
            .map(|i| Arc::new(signing_key_from_seed(&[i; 32]).unwrap()))
            .collect();
        let committee: Arc<[VerifyingKey]> = signers.iter().map(|k| k.verifying_key()).collect();
        (signers, committee)
    }

    #[test]
    fn a_vote_verifies_only_for_its_signer_and_its_digest() {
        let (signers, committee) = keys(3);
        let auth =
            MlDsaAuthenticator::validator(Arc::clone(&signers[1]), Arc::clone(&committee), TAG);
        let digest = [7u8; 32];
        let sig = auth.sign(CTX, &digest);
        assert_eq!(sig.len(), SIGNATURE_LENGTH);
        let observer = MlDsaAuthenticator::observer(committee, TAG);
        let (e, r, a) = (CTX.epoch, CTX.round, CTX.author);
        assert!(observer.verify(1, e, r, a, &digest, &sig));
        assert!(
            !observer.verify(0, e, r, a, &digest, &sig),
            "someone else's key"
        );
        assert!(
            !observer.verify(1, e, r, a, &[8u8; 32], &sig),
            "another digest"
        );
        assert!(
            !observer.verify(9, e, r, a, &digest, &sig),
            "outside the committee"
        );
        assert!(
            !observer.verify(1, e, r, a, &digest, &sig[1..]),
            "truncated"
        );
    }

    #[test]
    fn a_signature_fills_only_the_slot_it_was_made_for() {
        // CT-05: the slot is signed, so a signature made under one epoch,
        // round or author label is no signature for the same digest at
        // another slot. Rounds restart every epoch, so the epoch is part of
        // the slot (review of #693, 2026-11-30).
        let (signers, committee) = keys(2);
        let auth =
            MlDsaAuthenticator::validator(Arc::clone(&signers[0]), Arc::clone(&committee), TAG);
        let digest = [5u8; 32];
        let sig = auth.sign(CTX, &digest);
        let observer = MlDsaAuthenticator::observer(committee, TAG);
        let (e, r, a) = (CTX.epoch, CTX.round, CTX.author);
        assert!(observer.verify(0, e, r, a, &digest, &sig));
        assert!(
            !observer.verify(0, e, r + 1, a, &digest, &sig),
            "another round"
        );
        assert!(
            !observer.verify(0, e, r, a + 1, &digest, &sig),
            "another author"
        );
        assert!(
            !observer.verify(0, e + 1, r, a, &digest, &sig),
            "the next epoch"
        );
        assert!(
            !observer.verify(0, e - 1, r, a, &digest, &sig),
            "the previous epoch"
        );
    }

    /// The CON-21 vote vector, end to end: from the chain tag, the vertex
    /// digest and its slot to the exact bytes a voter signs (and a remote
    /// signer rebuilds). Computed independently (Python `blake3`).
    #[test]
    fn the_vote_signed_bytes_vector() {
        let auth = MlDsaAuthenticator::observer(Vec::new().into(), ChainTag([0x11; 32]));
        let bytes = MlDsaAuthenticator::message(
            0x1112_1314_1516_1718,
            0x0102_0304_0506_0708,
            0x0A0B,
            &auth.bound(&[0x22; 32]),
        );
        assert_eq!(
            hex::encode(bytes),
            "6d61796132632f6461672d6266742f766f74652f7631181716151413121108070605040302010b0a00000b3877ed9e4fdb78ff5c34e1a9106f77712d3dbc8eec036512816ee9c4249cf0"
        );
    }

    #[test]
    fn an_observer_signs_nothing() {
        let (_, committee) = keys(1);
        assert!(
            MlDsaAuthenticator::observer(committee, TAG)
                .sign(CTX, &[0; 32])
                .is_empty()
        );
    }

    #[test]
    fn a_vote_signed_for_one_chain_does_not_verify_on_another() {
        // Pre-audit HIGH-4: a validator key reused on a testnet must not let
        // its testnet votes (or equivocations) count on mainnet.
        let key = Arc::new(crate::crypto::validator_keys::signing_key_from_seed(&[3; 32]).unwrap());
        let committee: Arc<[VerifyingKey]> = vec![key.verifying_key()].into();
        let testnet = MlDsaAuthenticator::validator(Arc::clone(&key), Arc::clone(&committee), TAG);
        let mainnet = MlDsaAuthenticator::observer(committee, ChainTag([2; 32]));
        let digest = [9u8; 32];
        let sig = testnet.sign(CTX, &digest);
        let (e, r, a) = (CTX.epoch, CTX.round, CTX.author);
        assert!(testnet.verify(0, e, r, a, &digest, &sig));
        assert!(!mainnet.verify(0, e, r, a, &digest, &sig));
    }
}
