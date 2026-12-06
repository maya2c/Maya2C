//! Block attestations and checkpoints (ADR-038, mainnet gate 8).
//!
//! On a DAG-BFT chain a block is a function of certificates, and a node never
//! imports a block it did not derive — so a validator that missed the
//! certificates (down longer than the engine's 50-round window) could never
//! derive the blocks, and never rejoined. Here every validator signs each
//! block it built; `2f + 1` such signatures from the epoch's committee make
//! the block a **checkpoint**. A lagging node imports blocks up to a
//! checkpoint, re-executing each (invariant 24 refuses a state root its own
//! execution does not reproduce), so the peer that serves them is trusted for
//! nothing: the quorum names the chain, re-execution checks the state.
//!
//! Engine-free and transport-free, like the rest of `consensus::bft`'s pure
//! parts: the driver signs and gossips, the node fetches and imports.

use std::collections::BTreeMap;

use maya_dag_bft::Committee;

use crate::core::ChainTag;
use crate::crypto::validator_keys::{SIGNATURE_LENGTH, SigningKey, VerifyingKey};
use crate::error::{NodeError, Result};
use crate::state::committee_votes::CommitteeVotes;

/// Domain of the bytes an attestation signs, distinct from every vertex,
/// vote and transaction domain so no signature can be replayed as another.
/// Defined by the remote signer, which must sign exactly these bytes.
pub use maya_signer::service::ATTEST_DOMAIN;

/// First byte of an attestation frame on the BFT topic. Engine frames start
/// with `wire::WIRE_VERSION`; this byte differs, so the two never parse as
/// each other.
pub const ATTEST_FRAME: u8 = 0xA7;

/// Where the attester's committee index starts in a frame: after the frame
/// byte, the epoch, the height and the block id.
const VALIDATOR_AT: usize = 1 + 8 + 8 + 32;

/// Encoded length of an attestation frame. The index is four bytes, as in
/// the bytes it signs (CON-21) and every other BFT frame (CON-19), so a
/// committee wider than `u16` changes no frame (decision 6, ADR-155).
const FRAME_LEN: usize = VALIDATOR_AT + 4 + SIGNATURE_LENGTH;

/// How many recent heights the collector keeps partial attestation sets
/// for. A block's attestations arrive within a few rounds of it; older
/// partial sets will not complete and only cost memory. Also how far below
/// the newest checkpoint a late attestation is still checked for a double
/// sign: at most one signature per validator per height is held for it.
const PENDING_HEIGHTS: u64 = 64;

/// How far below the local tip `seen` and `pending` are ever kept, and below
/// which an attestation is dropped unverified (but for the newest
/// checkpoint's height, paired with its signatures). The evidence window runs
/// [`PENDING_HEIGHTS`] below the newest checkpoint; this caps it when the
/// checkpoint stalls while the tip moves on, so memory stays bounded by the
/// committee times a fixed number of heights.
const SEEN_SPAN: u64 = 2 * PENDING_HEIGHTS;

/// What an attestation commits to: `blake3(chain ‖ epoch ‖ height ‖ block)`,
/// keyed under [`ATTEST_DOMAIN`]. A digest, so the remote signer handles 32
/// bytes per request as it does for vertices and votes (ADR-033).
#[must_use]
pub fn attestation_digest(chain: &ChainTag, epoch: u64, height: u64, block: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("maya2c block attestation digest v1");
    h.update(chain.as_bytes());
    h.update(&epoch.to_le_bytes());
    h.update(&height.to_le_bytes());
    h.update(block);
    *h.finalize().as_bytes()
}

/// The bytes committee member `validator` signs to attest that block `block`
/// is height `height` of the chain `chain`, in staking epoch `epoch`:
/// `ATTEST_DOMAIN ‖ epoch ‖ height ‖ validator (u32 LE) ‖ attestation_digest`
/// ([`maya_dag_bft::slot_message`], CON-21). The epoch, the height and the
/// attester are signed as well as hashed, so a remote signer's
/// one-block-per-height record protects the height the signature really
/// fills (CT-05). That record is keyed by height alone, not by
/// `(height, validator)` or `(epoch, height)`: the index changes between
/// epochs, and heights, unlike rounds, never restart.
#[must_use]
pub fn attestation_bytes(
    chain: &ChainTag,
    epoch: u64,
    height: u64,
    validator: u16,
    block: &[u8; 32],
) -> Vec<u8> {
    maya_dag_bft::slot_message(
        ATTEST_DOMAIN,
        epoch,
        height,
        validator,
        &attestation_digest(chain, epoch, height, block),
    )
}

/// One validator's signature on one block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attestation {
    /// Staking epoch whose committee the validator belongs to.
    pub epoch: u64,
    /// Height of the block.
    pub height: u64,
    /// The block's id.
    pub block: [u8; 32],
    /// The validator's index in that epoch's committee.
    pub validator: u16,
    /// ML-DSA-87 validator signature over [`attestation_bytes`].
    pub signature: Vec<u8>,
}

impl Attestation {
    /// Signs block `block` at `height` as committee member `validator`.
    ///
    /// # Errors
    ///
    /// The signer failed (ML-DSA's rejection loop may report this).
    pub fn sign(
        key: &SigningKey,
        validator: u16,
        chain: &ChainTag,
        epoch: u64,
        height: u64,
        block: [u8; 32],
    ) -> Result<Self> {
        let signature = key
            .sign(&attestation_bytes(chain, epoch, height, validator, &block))?
            .to_vec();
        Ok(Self {
            epoch,
            height,
            block,
            validator,
            signature,
        })
    }

    /// Checks the signature against `committee[validator]`.
    ///
    /// # Errors
    ///
    /// [`NodeError::Decode`] for a validator outside the committee or a
    /// signature of the wrong length; [`NodeError::SignatureVerification`]
    /// if it does not verify.
    pub fn verify(&self, chain: &ChainTag, committee: &[VerifyingKey]) -> Result<()> {
        let key = committee.get(usize::from(self.validator)).ok_or_else(|| {
            NodeError::Decode(format!(
                "attestation from validator {} outside the committee",
                self.validator
            ))
        })?;
        let signature: &[u8; SIGNATURE_LENGTH] =
            self.signature.as_slice().try_into().map_err(|_| {
                NodeError::Decode("attestation signature has the wrong length".to_string())
            })?;
        key.verify(
            &attestation_bytes(chain, self.epoch, self.height, self.validator, &self.block),
            signature,
        )
    }

    /// The frame gossiped on the BFT topic.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FRAME_LEN);
        out.push(ATTEST_FRAME);
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&self.block);
        out.extend_from_slice(&u32::from(self.validator).to_le_bytes());
        out.extend_from_slice(&self.signature);
        out
    }

    /// Parses a frame written by [`Attestation::encode`].
    ///
    /// # Errors
    ///
    /// [`NodeError::Decode`] for any other length or first byte, or an index
    /// above this build's 16-bit committee index (all ones included: it is
    /// never a validator id, CON-19).
    pub fn decode(frame: &[u8]) -> Result<Self> {
        if frame.len() != FRAME_LEN || frame[0] != ATTEST_FRAME {
            return Err(NodeError::Decode("not an attestation frame".to_string()));
        }
        let u64_at = |at: usize| {
            let mut b = [0u8; 8];
            b.copy_from_slice(&frame[at..at + 8]);
            u64::from_le_bytes(b)
        };
        let mut block = [0u8; 32];
        block.copy_from_slice(&frame[17..VALIDATOR_AT]);
        let mut index = [0u8; 4];
        index.copy_from_slice(&frame[VALIDATOR_AT..VALIDATOR_AT + 4]);
        let validator = u16::try_from(u32::from_le_bytes(index)).map_err(|_| {
            NodeError::Decode("attestation index wider than this build's committee".to_string())
        })?;
        Ok(Self {
            epoch: u64_at(1),
            height: u64_at(9),
            block,
            validator,
            signature: frame[VALIDATOR_AT + 4..].to_vec(),
        })
    }
}

/// A block with a quorum of its epoch committee's attestations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    /// Staking epoch of the attesting committee.
    pub epoch: u64,
    /// Height of the block.
    pub height: u64,
    /// The block's id.
    pub block: [u8; 32],
    /// Signatures by committee index; ordered, so the encoding is canonical.
    pub signatures: BTreeMap<u16, Vec<u8>>,
}

impl Checkpoint {
    /// Checks that a quorum of distinct `committee` members signed it: on a
    /// stake-weighted chain (ADR-040 part 2) the dual quorum over `votes`,
    /// the epoch's frozen weights and seats (CON-20, STK-24), and with equal
    /// weights and a seat each where `votes` is `None`. There is no default:
    /// a caller that forgets the votes would count cheap seats as equals. A
    /// catching-up node imports blocks on this quorum alone, so on a weighted
    /// chain it must be stake and seats, or cheap seats could attest a chain
    /// of their own making.
    ///
    /// # Errors
    ///
    /// [`NodeError::Decode`] if fewer than a quorum signed or the votes do
    /// not match the committee, or as [`Attestation::verify`] for any one
    /// signature.
    pub fn verify(
        &self,
        chain: &ChainTag,
        committee: &[VerifyingKey],
        votes: Option<&CommitteeVotes>,
    ) -> Result<()> {
        if !has_quorum(self.signatures.keys().copied(), committee.len(), votes)? {
            return Err(NodeError::Decode(format!(
                "checkpoint at height {} is signed by {} member(s), short of a quorum",
                self.height,
                self.signatures.len()
            )));
        }
        for (&validator, signature) in &self.signatures {
            Attestation {
                epoch: self.epoch,
                height: self.height,
                block: self.block,
                validator,
                signature: signature.clone(),
            }
            .verify(chain, committee)?;
        }
        Ok(())
    }
}

/// Whether `signers` form a quorum of a committee of `size`: n − f heads
/// (ADR-039) where `votes` is `None`, else W − f of the frozen weights and
/// n − f of the frozen seats (ADR-040 part 2, its dual-quorum amendment
/// 2026-11-24, STK-24). The engine's own rule, so a checkpoint and a
/// certificate can never disagree about what a quorum is.
fn has_quorum(
    signers: impl IntoIterator<Item = u16>,
    size: usize,
    votes: Option<&CommitteeVotes>,
) -> Result<bool> {
    let committee = match votes {
        Some(v) if v.len() == size => v.committee()?,
        Some(_) => {
            return Err(NodeError::Decode(
                "committee votes do not match the committee".to_string(),
            ));
        }
        None => u16::try_from(size)
            .map(Committee::new)
            .map_err(|_| NodeError::Decode("committee larger than u16".to_string()))?,
    };
    Ok(committee.is_quorum(signers))
}

/// How many epochs' final checkpoints a node keeps serving. A validator
/// down for longer catches up from a snapshot instead.
pub const KEPT_EPOCHS: usize = 8;

/// How many of an epoch's newest checkpoints the book keeps. A follower's tip
/// trails the newest checkpoint it has seen by a block or so, and the older
/// ones are what it can still serve ([`CheckpointBook::set_tip`]). At most
/// `KEPT_EPOCHS * HELD_PER_EPOCH` (64) checkpoints are held, each a quorum of
/// signatures: a few MB for a large committee.
pub const HELD_PER_EPOCH: usize = 8;

/// The newest checkpoints of each recent epoch: what `get_checkpoint` serves.
///
/// A node that was down across an epoch boundary trusts only its own
/// epoch's committee, so it cannot check a checkpoint the next committee
/// signed. It imports up to its own epoch's final checkpoint first; the
/// boundary block in that span writes the next committee into its state,
/// and the next epoch's checkpoint then checks out. One epoch at a time.
///
/// Once the owner has said its tip, only a checkpoint at or below it is
/// served. A follower is about one block behind the newest checkpoint it has
/// seen; serving that one gave a catching-up node nothing it could import, so
/// a restart whose sources were all followers never rejoined (pre-freeze audit
/// M-2). Every checkpoint here is fully attested, so serving an older one
/// weakens nothing ADR-038 checks.
#[derive(Clone, Debug, Default)]
pub struct CheckpointBook {
    by_epoch: BTreeMap<u64, BTreeMap<u64, Checkpoint>>,
    /// This node's chain height. `None` (a book nobody publishes a tip into,
    /// as in tests) serves the newest checkpoint held.
    tip: Option<u64>,
}

impl CheckpointBook {
    /// Keeps `checkpoint` among its epoch's newest [`HELD_PER_EPOCH`], and
    /// forgets epochs beyond [`KEPT_EPOCHS`].
    pub fn offer(&mut self, checkpoint: &Checkpoint) {
        let held = self.by_epoch.entry(checkpoint.epoch).or_default();
        held.entry(checkpoint.height)
            .or_insert_with(|| checkpoint.clone());
        while held.len() > HELD_PER_EPOCH {
            held.pop_first();
        }
        while self.by_epoch.len() > KEPT_EPOCHS {
            self.by_epoch.pop_first();
        }
    }

    /// Records this node's chain height: a checkpoint above it is kept but not
    /// served until the node holds its block.
    pub fn set_tip(&mut self, height: u64) {
        self.tip = Some(height);
    }

    /// The newest checkpoint of `held` this node can back with its own blocks.
    fn servable<'a>(&self, held: &'a BTreeMap<u64, Checkpoint>) -> Option<&'a Checkpoint> {
        match self.tip {
            Some(tip) => held.range(..=tip).next_back(),
            None => held.last_key_value(),
        }
        .map(|(_, c)| c)
    }

    /// The newest servable checkpoint, of the newest epoch that has one.
    #[must_use]
    pub fn newest(&self) -> Option<&Checkpoint> {
        self.by_epoch
            .values()
            .rev()
            .find_map(|held| self.servable(held))
    }

    /// The newest servable checkpoint held for `epoch`.
    #[must_use]
    pub fn of_epoch(&self, epoch: u64) -> Option<&Checkpoint> {
        self.by_epoch
            .get(&epoch)
            .and_then(|held| self.servable(held))
    }
}

/// What a collector made of one attestation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Collected {
    /// Counted; no new checkpoint yet.
    Counted,
    /// Already held, or for a height at or below the newest checkpoint:
    /// never counted, though a recent one is remembered as evidence.
    Ignored,
    /// It completed a quorum: the newest checkpoint.
    Checkpoint(Checkpoint),
    /// The validator attested a different block at a height it had already
    /// attested: evidence of a broken or malicious node. The caller reports
    /// it; nothing persists it or turns it into a slashing transaction yet
    /// (ADR-038, "What this does not close").
    Equivocation(Box<(Attestation, Attestation)>),
}

/// Signatures on one block by committee index.
type Signatures = BTreeMap<u16, Vec<u8>>;

/// One validator's attestation slot: `(epoch, height, validator)`.
type Slot = (u64, u64, u16);

/// The first block a slot attested and the signature on it.
type FirstSigned = ([u8; 32], Vec<u8>);

/// Gathers attestations into checkpoints and keeps the newest.
#[derive(Debug, Default)]
pub struct Collector {
    /// Partial sets by `(epoch, height, block)`.
    pending: BTreeMap<(u64, u64, [u8; 32]), Signatures>,
    /// The first block each validator attested at each recent height, with
    /// its signature: the half of a double sign a later attestation pairs
    /// with. Kept through a checkpoint, unlike `pending`, so a conflicting
    /// attestation at or below it is still caught; bounded by
    /// `forget_stale`.
    seen: BTreeMap<Slot, FirstSigned>,
    newest: Option<Checkpoint>,
    /// The epoch whose committee this collector is given, when bound. The
    /// driver routes by epoch; binding it here keeps an attestation of
    /// another epoch out even if a caller passes the wrong committee, since
    /// the same keys at the same indices verify in both epochs.
    epoch: Option<u64>,
    /// The local chain's height, when the caller gives it: what bounds how
    /// far `seen` is pruned. An attestation's own height is the signer's
    /// choice, so it alone must never move that floor.
    tip: Option<u64>,
}

impl Collector {
    /// A collector that refuses any attestation not of `epoch`.
    #[must_use]
    pub fn for_epoch(epoch: u64) -> Self {
        Self {
            epoch: Some(epoch),
            ..Self::default()
        }
    }

    /// The newest checkpoint, if any block has reached a quorum.
    #[must_use]
    pub fn newest(&self) -> Option<&Checkpoint> {
        self.newest.as_ref()
    }

    /// Records the local chain's height. Call before each [`Collector::add`]:
    /// a far-ahead attestation then cannot prune the evidence held at
    /// heights this node has already passed.
    pub fn set_tip(&mut self, height: u64) {
        self.tip = Some(height);
    }

    /// Adds a verified-on-entry attestation from `committee` (the epoch's),
    /// the quorum counted over `votes` on a stake-weighted chain, else heads.
    ///
    /// # Errors
    ///
    /// As [`Attestation::verify`]: a bad attestation is refused, never
    /// counted. A repeat of the block already counted for its slot returns
    /// [`Collected::Ignored`] without being verified again (ADR-147).
    /// [`NodeError::Decode`] for an attestation of another epoch than the one
    /// a [`Collector::for_epoch`] collector is bound to, before any check.
    pub fn add(
        &mut self,
        attestation: Attestation,
        chain: &ChainTag,
        committee: &[VerifyingKey],
        votes: Option<&CommitteeVotes>,
    ) -> Result<Collected> {
        if let Some(epoch) = self.epoch.filter(|e| *e != attestation.epoch) {
            return Err(NodeError::Decode(format!(
                "attestation of epoch {} offered to the collector of epoch {epoch}",
                attestation.epoch
            )));
        }
        let slot = (attestation.epoch, attestation.height, attestation.validator);
        // A repeat of the block already held is dropped before the ML-DSA
        // check, so replayed frames cost no signature verification.
        if self
            .seen
            .get(&slot)
            .is_some_and(|(block, _)| *block == attestation.block)
        {
            return Ok(Collected::Ignored);
        }
        // The newest checkpoint's own signature for this slot, if it has one:
        // the first half of a double sign at the checkpointed height even once
        // `seen` has let go of that height (a checkpoint stalled more than
        // [`SEEN_SPAN`] below the tip).
        let at_checkpoint = self
            .newest
            .as_ref()
            .is_some_and(|c| (c.epoch, c.height) == (attestation.epoch, attestation.height));
        let in_checkpoint = self
            .newest
            .as_ref()
            .filter(|_| at_checkpoint)
            .and_then(|c| {
                c.signatures
                    .get(&attestation.validator)
                    .map(|s| (c.block, s))
            });
        if in_checkpoint.is_some_and(|(block, _)| block == attestation.block) {
            return Ok(Collected::Ignored);
        }
        // At or below the newest checkpoint an attestation can no longer
        // count, but it can still be half of a double sign: the one that
        // fools a catching-up node is a second block at a checkpointed height.
        // So the equivocation check runs before it is dropped, as far back as
        // the signatures it would pair with are kept. Older than that, or
        // below what `seen` keeps under the tip, nothing held could pair with
        // it, and it is dropped unverified; the checkpointed height itself is
        // always checked, against the checkpoint's signatures.
        let late = self
            .newest
            .as_ref()
            .filter(|c| (attestation.epoch, attestation.height) <= (c.epoch, c.height));
        let unpairable = attestation.height < self.span_floor()
            || late.is_some_and(|c| {
                attestation.epoch != c.epoch
                    || attestation.height.saturating_add(PENDING_HEIGHTS) < c.height
            });
        if unpairable && !at_checkpoint {
            return Ok(Collected::Ignored);
        }
        let late = late.is_some();
        attestation.verify(chain, committee)?;
        let first = self
            .seen
            .get(&slot)
            .map(|(block, signature)| (*block, signature))
            .or(in_checkpoint);
        if let Some((block, signature)) = first {
            let earlier = Attestation {
                block,
                signature: signature.clone(),
                ..attestation.clone()
            };
            return Ok(Collected::Equivocation(Box::new((earlier, attestation))));
        }
        if late {
            // Remembered, never counted: a second block for this slot is
            // then evidence however late both arrive.
            self.seen
                .insert(slot, (attestation.block, attestation.signature));
            return Ok(Collected::Ignored);
        }
        self.forget_stale(attestation.epoch, attestation.height);
        self.seen
            .insert(slot, (attestation.block, attestation.signature.clone()));
        let key = (attestation.epoch, attestation.height, attestation.block);
        let set = self.pending.entry(key).or_default();
        set.insert(attestation.validator, attestation.signature);
        if !has_quorum(set.keys().copied(), committee.len(), votes)? {
            return Ok(Collected::Counted);
        }
        let checkpoint = Checkpoint {
            epoch: key.0,
            height: key.1,
            block: key.2,
            signatures: set.clone(),
        };
        self.newest = Some(checkpoint.clone());
        self.forget_through(key.0, key.1);
        Ok(Collected::Checkpoint(checkpoint))
    }

    /// Drops partial sets at or below the new checkpoint: they can no
    /// longer make a newer one. `seen` stays: it is what a late conflicting
    /// attestation is checked against.
    fn forget_through(&mut self, epoch: u64, height: u64) {
        self.pending
            .retain(|&(e, h, _), _| (e, h) > (epoch, height));
    }

    /// Bounds memory when no quorum forms: partial sets more than
    /// [`PENDING_HEIGHTS`] below the newest height seen will never complete.
    ///
    /// `seen` is pruned against a different floor. `height` is whatever the
    /// signer put in the frame: one validly signed attestation far ahead
    /// would otherwise drop the first half of every double sign below the
    /// tip, and the second half would then be taken for a first. So `seen`
    /// is kept [`PENDING_HEIGHTS`] below the lowest of that height, the local
    /// tip and the newest checkpoint — the window a late attestation is
    /// checked in — and never more than [`SEEN_SPAN`] below the tip.
    ///
    /// `pending` is held to the same cap below the tip, so every partial set
    /// still has its slot in `seen`. Were it kept longer, a member could sign
    /// a new block at an old height each time `seen` let go of it and have
    /// every one counted as a first.
    fn forget_stale(&mut self, epoch: u64, height: u64) {
        let floor = height
            .saturating_sub(PENDING_HEIGHTS)
            .max(self.span_floor());
        self.pending
            .retain(|&(e, h, _), _| e > epoch || (e == epoch && h >= floor));
        let checkpoint = self
            .newest
            .as_ref()
            .filter(|c| c.epoch == epoch)
            .map_or(height, |c| c.height);
        let tip = self.tip.unwrap_or(height);
        let seen_floor = height
            .min(tip)
            .min(checkpoint)
            .saturating_sub(PENDING_HEIGHTS)
            .max(self.span_floor());
        self.seen
            .retain(|&(e, h, _), _| e > epoch || (e == epoch && h >= seen_floor));
    }

    /// The lowest height anything is held at: [`SEEN_SPAN`] below the local
    /// tip, or zero before a tip is given.
    fn span_floor(&self) -> u64 {
        self.tip.map_or(0, |t| t.saturating_sub(SEEN_SPAN))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use crate::crypto::validator_keys::signing_key_from_seed;

    const CHAIN: ChainTag = ChainTag::from_genesis([7; 32]);

    /// The CON-21 attestation vector, end to end: from the chain tag and the
    /// attestation's fields to the exact bytes an attester signs. Computed
    /// independently (Python `blake3`); an implementation that matches the
    /// layout but derives the digest differently fails here.
    #[test]
    fn the_attestation_signed_bytes_vector() {
        let bytes = attestation_bytes(
            &ChainTag::from_genesis([0x11; 32]),
            3,
            0x0102_0304_0506_0708,
            0x0A0B,
            &[0x33; 32],
        );
        assert_eq!(
            hex::encode(bytes),
            "6d617961326320626c6f636b206174746573746174696f6e207631030000000000000008070605040302010b0a0000bd4a636235f2a89676c5ee3936fe40ea291a20086f6e513eb00976615616e30d"
        );
    }

    fn keys(n: u8) -> (Vec<SigningKey>, Vec<VerifyingKey>) {
        let signing: Vec<SigningKey> = (1..=n)
            .map(|i| signing_key_from_seed(&[i; 32]).unwrap())
            .collect();
        let verifying = signing.iter().map(SigningKey::verifying_key).collect();
        (signing, verifying)
    }

    fn attest(keys: &[SigningKey], v: u16, height: u64, block: u8) -> Attestation {
        Attestation::sign(&keys[usize::from(v)], v, &CHAIN, 0, height, [block; 32]).unwrap()
    }

    #[test]
    fn an_attestation_round_trips_and_verifies_only_for_its_chain_and_signer() {
        let (signing, committee) = keys(4);
        let a = attest(&signing, 2, 10, 9);
        let decoded = Attestation::decode(&a.encode()).unwrap();
        assert_eq!(decoded, a);
        decoded.verify(&CHAIN, &committee).unwrap();
        assert!(
            decoded
                .verify(&ChainTag::from_genesis([8; 32]), &committee)
                .is_err()
        );
        let claimed_by_other = Attestation {
            validator: 1,
            ..decoded.clone()
        };
        assert!(claimed_by_other.verify(&CHAIN, &committee).is_err());
        let outside = Attestation {
            validator: 4,
            ..decoded
        };
        assert!(outside.verify(&CHAIN, &committee).is_err());
    }

    #[test]
    fn a_frame_of_another_shape_is_refused() {
        let (signing, _) = keys(1);
        let frame = attest(&signing, 0, 1, 1).encode();
        assert!(Attestation::decode(&frame[..frame.len() - 1]).is_err());
        let mut engine_frame = frame.clone();
        engine_frame[0] = crate::consensus::bft::wire::WIRE_VERSION;
        assert!(Attestation::decode(&engine_frame).is_err());
    }

    #[test]
    fn three_of_four_make_a_checkpoint_that_verifies() {
        let (signing, committee) = keys(4);
        let mut collector = Collector::default();
        for v in 0..2 {
            assert_eq!(
                collector
                    .add(attest(&signing, v, 5, 1), &CHAIN, &committee, None)
                    .unwrap(),
                Collected::Counted
            );
        }
        let Collected::Checkpoint(c) = collector
            .add(attest(&signing, 3, 5, 1), &CHAIN, &committee, None)
            .unwrap()
        else {
            panic!("the third attestation completes a quorum of four");
        };
        assert_eq!((c.height, c.block, c.signatures.len()), (5, [1; 32], 3));
        c.verify(&CHAIN, &committee, None).unwrap();
        assert_eq!(collector.newest(), Some(&c));
        // Late and repeated attestations change nothing.
        assert_eq!(
            collector
                .add(attest(&signing, 2, 5, 1), &CHAIN, &committee, None)
                .unwrap(),
            Collected::Ignored
        );
    }

    #[test]
    fn a_checkpoint_short_of_quorum_or_with_a_forged_signature_is_refused() {
        let (signing, committee) = keys(4);
        let mut c = Checkpoint {
            epoch: 0,
            height: 3,
            block: [2; 32],
            signatures: BTreeMap::new(),
        };
        for v in 0..2u16 {
            c.signatures.insert(v, attest(&signing, v, 3, 2).signature);
        }
        assert!(
            c.verify(&CHAIN, &committee, None).is_err(),
            "two of four is not a quorum"
        );
        c.signatures.insert(2, attest(&signing, 2, 3, 99).signature);
        assert!(
            c.verify(&CHAIN, &committee, None).is_err(),
            "a signature on another block"
        );
        c.signatures.insert(2, attest(&signing, 2, 3, 2).signature);
        c.verify(&CHAIN, &committee, None).unwrap();
    }

    #[test]
    fn two_blocks_at_one_height_from_one_validator_is_equivocation() {
        let (signing, committee) = keys(4);
        let mut collector = Collector::default();
        collector
            .add(attest(&signing, 1, 8, 1), &CHAIN, &committee, None)
            .unwrap();
        let Collected::Equivocation(pair) = collector
            .add(attest(&signing, 1, 8, 2), &CHAIN, &committee, None)
            .unwrap()
        else {
            panic!("a second block at the same height must be evidence");
        };
        assert_eq!((pair.0.block, pair.1.block), ([1; 32], [2; 32]));
        pair.0.verify(&CHAIN, &committee).unwrap();
        pair.1.verify(&CHAIN, &committee).unwrap();
    }

    /// Three of four attest block 1 at height 10: the checkpoint.
    fn checkpointed_at_ten(signing: &[SigningKey], committee: &[VerifyingKey]) -> Collector {
        let mut collector = Collector::default();
        for v in 0..3 {
            collector
                .add(attest(signing, v, 10, 1), &CHAIN, committee, None)
                .unwrap();
        }
        assert_eq!(collector.newest().map(|c| c.height), Some(10));
        collector
    }

    #[test]
    fn nothing_at_stake_a_conflicting_attestation_at_the_checkpoint_is_evidence() {
        // A checkpoint signer later signs another block at the checkpoint's
        // height. Dropping it as "at or below the newest checkpoint" before
        // the equivocation check threw away the one double-sign that fools a
        // catching-up node.
        let (signing, committee) = keys(4);
        let mut collector = checkpointed_at_ten(&signing, &committee);
        let Collected::Equivocation(pair) = collector
            .add(attest(&signing, 0, 10, 2), &CHAIN, &committee, None)
            .unwrap()
        else {
            panic!("a second block at a checkpointed height must be evidence");
        };
        assert_eq!((pair.0.block, pair.1.block), ([1; 32], [2; 32]));
        pair.0.verify(&CHAIN, &committee).unwrap();
        pair.1.verify(&CHAIN, &committee).unwrap();
    }

    #[test]
    fn nothing_at_stake_a_conflicting_attestation_below_the_checkpoint_is_evidence() {
        let (signing, committee) = keys(4);
        let mut collector = Collector::default();
        collector
            .add(attest(&signing, 1, 9, 5), &CHAIN, &committee, None)
            .unwrap();
        for v in 0..3 {
            collector
                .add(attest(&signing, v, 10, 1), &CHAIN, &committee, None)
                .unwrap();
        }
        assert!(matches!(
            collector
                .add(attest(&signing, 1, 9, 6), &CHAIN, &committee, None)
                .unwrap(),
            Collected::Equivocation(_)
        ));
    }

    #[test]
    fn nothing_at_stake_two_late_attestations_from_a_straggler_are_evidence() {
        // Validator 3 was not part of the checkpoint; both its attestations
        // arrive after it. The first is remembered, never counted.
        let (signing, committee) = keys(4);
        let mut collector = checkpointed_at_ten(&signing, &committee);
        let before = collector.newest().cloned();
        assert_eq!(
            collector
                .add(attest(&signing, 3, 10, 7), &CHAIN, &committee, None)
                .unwrap(),
            Collected::Ignored
        );
        assert_eq!(
            collector.newest().cloned(),
            before,
            "a late one never counts"
        );
        assert!(matches!(
            collector
                .add(attest(&signing, 3, 10, 8), &CHAIN, &committee, None)
                .unwrap(),
            Collected::Equivocation(_)
        ));
    }

    #[test]
    fn nothing_at_stake_a_late_forgery_is_refused_and_one_past_the_window_is_not_verified() {
        let (signing, committee) = keys(4);
        let mut collector = Collector::default();
        for v in 0..3 {
            collector
                .add(
                    attest(&signing, v, 10 + PENDING_HEIGHTS, 1),
                    &CHAIN,
                    &committee,
                    None,
                )
                .unwrap();
        }
        // Inside the evidence window a late attestation is verified, so a
        // forged one is refused rather than remembered as a first signature.
        let mut forged = attest(&signing, 3, 10, 1);
        forged.signature[0] ^= 1;
        assert!(collector.add(forged, &CHAIN, &committee, None).is_err());
        // Below it nothing held could pair with it: dropped unverified, so a
        // flood of ancient frames costs no ML-DSA check.
        let mut ancient = attest(&signing, 3, 9, 1);
        ancient.signature[0] ^= 1;
        assert_eq!(
            collector.add(ancient, &CHAIN, &committee, None).unwrap(),
            Collected::Ignored
        );
    }

    #[test]
    fn nothing_at_stake_a_far_ahead_attestation_does_not_erase_the_evidence_below_it() {
        // One committee member signs a junk block far above the checkpoint —
        // as far as the driver lets in (tip + ATTEST_AHEAD = 64), or just past
        // the pending window. Pruning `seen` against that height dropped every
        // first half below it, and the second block then signed there came
        // back `Ignored`, not evidence.
        //
        // The double sign is at height 9, below the checkpoint at 10, not at
        // 10 itself: a second block at the checkpointed height pairs with the
        // checkpoint's own signatures whatever `seen` holds, so only a height
        // other than the checkpoint's shows whether `seen` survived. Pruning at
        // `ahead - PENDING_HEIGHTS` (10 or 11) drops height 9 and fails this.
        let (signing, committee) = keys(4);
        for ahead in [10 + PENDING_HEIGHTS, 10 + PENDING_HEIGHTS + 1] {
            for tip in [None, Some(10)] {
                let mut collector = Collector::default();
                if let Some(tip) = tip {
                    collector.set_tip(tip);
                }
                assert_eq!(
                    collector
                        .add(attest(&signing, 1, 9, 5), &CHAIN, &committee, None)
                        .unwrap(),
                    Collected::Counted
                );
                for v in 0..3 {
                    collector
                        .add(attest(&signing, v, 10, 1), &CHAIN, &committee, None)
                        .unwrap();
                }
                assert_eq!(collector.newest().map(|c| c.height), Some(10));
                assert_eq!(
                    collector
                        .add(attest(&signing, 3, ahead, 9), &CHAIN, &committee, None)
                        .unwrap(),
                    Collected::Counted
                );
                let Collected::Equivocation(pair) = collector
                    .add(attest(&signing, 1, 9, 6), &CHAIN, &committee, None)
                    .unwrap()
                else {
                    panic!("a double sign at 9 after one at {ahead} (tip {tip:?})");
                };
                assert_eq!((pair.0.block, pair.1.block), ([5; 32], [6; 32]));
            }
        }
    }

    #[test]
    fn evidence_memory_stays_bounded_when_the_checkpoint_stalls() {
        // The checkpoint never moves past 10 while the local tip goes on: the
        // window below the checkpoint gives way to the cap below the tip.
        let (signing, committee) = keys(4);
        let mut collector = checkpointed_at_ten(&signing, &committee);
        let tip = 10 + SEEN_SPAN + 5;
        collector.set_tip(tip);
        collector
            .add(attest(&signing, 3, tip, 9), &CHAIN, &committee, None)
            .unwrap();
        assert!(
            collector.seen.keys().all(|&(_, h, _)| h >= tip - SEEN_SPAN),
            "nothing held more than SEEN_SPAN below the tip"
        );
        assert_eq!(collector.seen.len(), 1);
    }

    #[test]
    fn nothing_at_stake_a_stalled_checkpoint_still_pairs_with_its_own_signatures() {
        // A coalition stalls the checkpoint more than SEEN_SPAN below the tip,
        // so `seen` lets go of the checkpointed height. A signer of that
        // checkpoint then signs another block there: the checkpoint itself
        // holds the first half.
        let (signing, committee) = keys(4);
        let mut collector = checkpointed_at_ten(&signing, &committee);
        let tip = 10 + SEEN_SPAN + 5;
        collector.set_tip(tip);
        collector
            .add(attest(&signing, 3, tip, 9), &CHAIN, &committee, None)
            .unwrap();
        assert!(collector.seen.keys().all(|&(_, h, _)| h > 10));
        let Collected::Equivocation(pair) = collector
            .add(attest(&signing, 0, 10, 2), &CHAIN, &committee, None)
            .unwrap()
        else {
            panic!("a second block at the stalled checkpoint must be evidence");
        };
        assert_eq!((pair.0.block, pair.1.block), ([1; 32], [2; 32]));
        pair.0.verify(&CHAIN, &committee).unwrap();
        // The checkpointed block itself again is a replay, not evidence.
        assert_eq!(
            collector
                .add(attest(&signing, 1, 10, 1), &CHAIN, &committee, None)
                .unwrap(),
            Collected::Ignored
        );
    }

    #[test]
    fn nothing_at_stake_partial_sets_never_outlive_the_evidence_below_the_tip() {
        // Were a partial set kept after `seen` let go of its height, a member
        // could sign one block after another there, each counted as a first.
        let (signing, committee) = keys(4);
        let mut collector = Collector::default();
        collector.set_tip(50);
        assert_eq!(
            collector
                .add(attest(&signing, 3, 50, 5), &CHAIN, &committee, None)
                .unwrap(),
            Collected::Counted
        );
        let tip = 50 + SEEN_SPAN + 22;
        collector.set_tip(tip);
        collector
            .add(attest(&signing, 2, tip - 100, 6), &CHAIN, &committee, None)
            .unwrap();
        assert!(
            collector
                .pending
                .keys()
                .all(|&(_, h, _)| h >= tip - SEEN_SPAN),
            "no partial set below the span"
        );
        // A second block there is dropped unverified, not counted: a forged
        // one is not even an error.
        let mut again = attest(&signing, 3, 50, 7);
        again.signature[0] ^= 1;
        assert_eq!(
            collector.add(again, &CHAIN, &committee, None).unwrap(),
            Collected::Ignored
        );
        assert!(collector.pending.keys().all(|&(_, h, _)| h != 50));
    }

    #[test]
    fn partial_sets_far_behind_the_newest_height_are_forgotten() {
        let (signing, committee) = keys(4);
        let mut collector = Collector::default();
        collector
            .add(attest(&signing, 0, 1, 1), &CHAIN, &committee, None)
            .unwrap();
        collector
            .add(
                attest(&signing, 0, 1 + PENDING_HEIGHTS + 1, 1),
                &CHAIN,
                &committee,
                None,
            )
            .unwrap();
        assert_eq!(
            collector.pending.len(),
            1,
            "height 1 can no longer complete"
        );
    }

    #[test]
    fn a_bound_collector_refuses_a_valid_attestation_of_another_epoch() {
        // The same keys sit at the same indices in both epochs, so an epoch-0
        // attestation verifies against the epoch-1 committee: only the
        // collector's epoch keeps it out.
        let (signing, committee) = keys(4);
        let of_epoch = |epoch: u64, v: u16| {
            Attestation::sign(&signing[usize::from(v)], v, &CHAIN, epoch, 5, [1; 32]).unwrap()
        };
        let mut bound = Collector::for_epoch(1);
        for v in 0..3 {
            assert!(
                bound.add(of_epoch(0, v), &CHAIN, &committee, None).is_err(),
                "an epoch-0 attestation was taken by the epoch-1 collector"
            );
        }
        assert!(bound.newest().is_none());
        assert_eq!(
            bound.add(of_epoch(1, 0), &CHAIN, &committee, None).unwrap(),
            Collected::Counted
        );
        // Unbound (the default) keeps today's behaviour.
        let mut unbound = Collector::default();
        assert_eq!(
            unbound
                .add(of_epoch(0, 0), &CHAIN, &committee, None)
                .unwrap(),
            Collected::Counted
        );
    }

    #[test]
    fn a_replay_of_a_counted_attestation_is_ignored_before_verification() {
        let (signing, committee) = keys(4);
        let mut collector = Collector::default();
        let counted = attest(&signing, 1, 4, 1);
        assert_eq!(
            collector
                .add(counted.clone(), &CHAIN, &committee, None)
                .unwrap(),
            Collected::Counted
        );
        let mut replay = counted;
        replay.signature[0] ^= 1;
        assert_eq!(
            collector.add(replay, &CHAIN, &committee, None).unwrap(),
            Collected::Ignored,
            "a repeat of a counted block must not reach signature verification"
        );
    }

    #[test]
    fn a_forged_attestation_is_never_counted() {
        let (signing, committee) = keys(4);
        let mut collector = Collector::default();
        let mut forged = attest(&signing, 0, 4, 1);
        forged.signature[0] ^= 1;
        assert!(collector.add(forged, &CHAIN, &committee, None).is_err());
        for v in 1..3 {
            collector
                .add(attest(&signing, v, 4, 1), &CHAIN, &committee, None)
                .unwrap();
        }
        assert!(
            collector.newest().is_none(),
            "the forged one must not have counted"
        );
    }

    #[test]
    fn two_voters_beside_a_held_seat_never_make_conflicting_checkpoints() {
        // STK-22 with CON-20: [9000, 5000, 3000, 0], member 3 a held
        // tombstone. {0, 1} and {0, 2} each clear W − f by weight and share
        // only member 0, so weight alone would let member 0 finalize two
        // blocks at one height. Counted over seats (the tombstone holds
        // none), every checkpoint needs all three voters, with or without the
        // tombstone's signature.
        let (signing, committee) = keys(4);
        let votes = CommitteeVotes::every_voter_seated(vec![9_000, 5_000, 3_000, 0]);
        for (signers, block) in [([0u16, 1, 3], 1u8), ([0, 2, 3], 2)] {
            let forged = Checkpoint {
                epoch: 0,
                height: 5,
                block: [block; 32],
                signatures: signers
                    .iter()
                    .map(|v| (*v, attest(&signing, *v, 5, block).signature))
                    .collect(),
            };
            assert!(
                forged.verify(&CHAIN, &committee, Some(&votes)).is_err(),
                "{signers:?} finalized block {block}"
            );
        }
        let all = Checkpoint {
            epoch: 0,
            height: 5,
            block: [1; 32],
            signatures: (0..3)
                .map(|v| (v, attest(&signing, v, 5, 1).signature))
                .collect(),
        };
        all.verify(&CHAIN, &committee, Some(&votes)).unwrap();
    }

    #[test]
    fn stake_on_a_few_seats_never_finalizes_without_two_thirds_of_the_seats() {
        // Eric 2026-11-24 (third round), the dual quorum: one party holds
        // 80% of the weight on four addresses of ten, each at the 20% cap.
        // Its four signatures are a stake quorum and short of the seven
        // seats a quorum needs, so no checkpoint forms and none verifies.
        let (signing, committee) = keys(10);
        let votes =
            CommitteeVotes::every_voter_seated(vec![200, 200, 200, 200, 34, 33, 33, 33, 33, 34]);
        let mut collector = Collector::default();
        let mut four = BTreeMap::new();
        for v in 0..4 {
            let a = attest(&signing, v, 5, 1);
            four.insert(v, a.signature.clone());
            assert!(matches!(
                collector.add(a, &CHAIN, &committee, Some(&votes)).unwrap(),
                Collected::Counted
            ));
        }
        assert!(collector.newest().is_none(), "four seats of ten finalized");
        let forged = Checkpoint {
            epoch: 0,
            height: 5,
            block: [1; 32],
            signatures: four,
        };
        assert!(forged.verify(&CHAIN, &committee, Some(&votes)).is_err());
        // Normal finality: three more seats complete both thresholds.
        let mut made = None;
        for v in 4..7 {
            if let Collected::Checkpoint(c) = collector
                .add(attest(&signing, v, 5, 1), &CHAIN, &committee, Some(&votes))
                .unwrap()
            {
                made = Some(c);
            }
        }
        let c = made.expect("seven seats with the stake are a quorum");
        assert_eq!(c.signatures.len(), 7);
        c.verify(&CHAIN, &committee, Some(&votes)).unwrap();
    }

    /// STK-24 on the checkpoint path: the same 80% party also registered
    /// eleven cheap validators under its four operators. Counted per
    /// validator they gave it 15 of 21 seats and a checkpoint of its own;
    /// counted per operator (the record's seats) it holds 4 of 10.
    #[test]
    fn cheap_validators_under_the_partys_operators_never_make_its_checkpoint() {
        let (signing, committee) = keys(21);
        let mut weights = vec![200, 200, 200, 200, 34, 33, 33, 33, 33, 34];
        weights.extend([1; 11]);
        let seats: Vec<bool> = (0..21).map(|i| i < 10).collect();
        let votes = CommitteeVotes::new(weights.clone(), seats).unwrap();
        let party: Vec<u16> = (0..4).chain(10..21).collect();
        let forged = Checkpoint {
            epoch: 0,
            height: 5,
            block: [1; 32],
            signatures: party
                .iter()
                .map(|v| (*v, attest(&signing, *v, 5, 1).signature))
                .collect(),
        };
        let per_validator = CommitteeVotes::every_voter_seated(weights);
        forged
            .verify(&CHAIN, &committee, Some(&per_validator))
            .expect("the attack the seat rule closes");
        assert!(forged.verify(&CHAIN, &committee, Some(&votes)).is_err());
        let mut collector = Collector::default();
        for v in &party {
            let a = attest(&signing, *v, 5, 1);
            assert!(matches!(
                collector.add(a, &CHAIN, &committee, Some(&votes)).unwrap(),
                Collected::Counted
            ));
        }
        assert!(collector.newest().is_none());
    }

    #[test]
    fn cheap_seats_make_a_head_quorum_but_never_a_stake_quorum() {
        // ADR-040 part 2: three seats bought at 1,000 each against one
        // validator of 10,000. Three of four heads are a quorum; 3,000 of
        // 13,000 stake is not, so a catching-up node on a weighted chain
        // refuses the checkpoint the cheap seats sign.
        let (signing, committee) = keys(4);
        let weights = vec![1_000, 1_000, 1_000, 10_000];
        let votes = CommitteeVotes::every_voter_seated(weights.clone());
        let mut heads = Collector::default();
        let mut stake = Collector::default();
        let mut made = None;
        for v in 0..3 {
            let a = attest(&signing, v, 5, 1);
            if let Collected::Checkpoint(c) =
                heads.add(a.clone(), &CHAIN, &committee, None).unwrap()
            {
                made = Some(c);
            }
            assert!(matches!(
                stake.add(a, &CHAIN, &committee, Some(&votes)).unwrap(),
                Collected::Counted
            ));
        }
        let c = made.expect("three of four heads are a quorum");
        c.verify(&CHAIN, &committee, None).unwrap();
        assert!(c.verify(&CHAIN, &committee, Some(&votes)).is_err());
        assert!(stake.newest().is_none());
        // The heavy validator completes the stake quorum.
        let Collected::Checkpoint(w) = stake
            .add(attest(&signing, 3, 5, 1), &CHAIN, &committee, Some(&votes))
            .unwrap()
        else {
            panic!("the stake majority completes a quorum");
        };
        w.verify(&CHAIN, &committee, Some(&votes)).unwrap();
        // Votes of the wrong length are an error, never a silent head count.
        let short = CommitteeVotes::every_voter_seated(weights[..3].to_vec());
        assert!(w.verify(&CHAIN, &committee, Some(&short)).is_err());
    }

    #[test]
    fn the_book_keeps_each_epochs_newest_checkpoint_and_forgets_old_epochs() {
        let (signing, _) = keys(1);
        let at = |epoch: u64, height: u64| Checkpoint {
            epoch,
            height,
            block: [1; 32],
            signatures: BTreeMap::from([(0, attest(&signing, 0, height, 1).signature)]),
        };
        let mut book = CheckpointBook::default();
        book.offer(&at(0, 10));
        book.offer(&at(0, 8)); // older: ignored
        book.offer(&at(1, 12));
        assert_eq!(book.of_epoch(0).map(|c| c.height), Some(10));
        assert_eq!(book.newest().map(|c| (c.epoch, c.height)), Some((1, 12)));
        for e in 2..2 + KEPT_EPOCHS as u64 {
            book.offer(&at(e, 20 + e));
        }
        assert!(book.of_epoch(0).is_none(), "the oldest epoch is forgotten");
        assert!(book.of_epoch(1).is_none());
        assert!(book.of_epoch(2).is_some());
    }

    fn at_height(signing: &[SigningKey], height: u64) -> Checkpoint {
        Checkpoint {
            epoch: 1,
            height,
            block: [1; 32],
            signatures: BTreeMap::from([(0, attest(signing, 0, height, 1).signature)]),
        }
    }

    #[test]
    fn a_follower_source_serves_its_newest_held_checkpoint() {
        // M-2: a follower whose tip (60) trails the newest checkpoint it has
        // seen (61) serves 60, which it can back with blocks, not 61.
        let (signing, _) = keys(1);
        let mut book = CheckpointBook::default();
        book.offer(&at_height(&signing, 60));
        book.offer(&at_height(&signing, 61));
        assert_eq!(book.newest().map(|c| c.height), Some(61), "tip unknown");
        book.set_tip(60);
        assert_eq!(book.newest().map(|c| c.height), Some(60));
        assert_eq!(book.of_epoch(1).map(|c| c.height), Some(60));
        book.set_tip(61);
        assert_eq!(book.newest().map(|c| c.height), Some(61));
        book.set_tip(59);
        assert!(book.newest().is_none(), "nothing it holds a block for");
    }

    #[test]
    fn the_book_keeps_a_bounded_window_per_epoch() {
        let (signing, _) = keys(1);
        let mut book = CheckpointBook::default();
        let window = HELD_PER_EPOCH as u64;
        for height in 1..=3 * window {
            book.offer(&at_height(&signing, height));
        }
        book.set_tip(2 * window + 1);
        assert_eq!(book.newest().map(|c| c.height), Some(2 * window + 1));
        book.set_tip(2 * window);
        assert!(book.newest().is_none(), "older checkpoints were dropped");
    }
}
