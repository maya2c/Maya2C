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
//! Every attestation also names the rules its signer runs at that height
//! ([`crate::consensus::rules`], hook X12, CON-23): a checkpoint is a quorum
//! under one rules digest, so it says which block, which state (through the
//! block id, which commits to the header's state root) and which rules.
//!
//! Engine-free and transport-free, like the rest of `consensus::bft`'s pure
//! parts: the driver signs and gossips, the node fetches and imports.

use std::collections::BTreeMap;

use maya_dag_bft::Committee;

use crate::consensus::rules::{self, rules_digest_at};
use crate::core::ChainTag;
use crate::crypto::validator_keys::{SIGNATURE_LENGTH, SigningKey, VerifyingKey};
use crate::error::{NodeError, Result};

/// Domain of the bytes an attestation signs, distinct from every vertex,
/// vote and transaction domain so no signature can be replayed as another.
/// Defined by the remote signer, which must sign exactly these bytes.
pub use maya_signer::service::ATTEST_DOMAIN;

/// First byte of an attestation frame on the BFT topic. Engine frames start
/// with `wire::WIRE_VERSION`; this byte differs, so the two never parse as
/// each other.
pub const ATTEST_FRAME: u8 = 0xA7;

/// Encoded length of an attestation frame: kind, epoch, height, block, rules
/// digest, validator, signature.
const FRAME_LEN: usize = 1 + 8 + 8 + 32 + 32 + 2 + SIGNATURE_LENGTH;

/// How many recent heights the collector keeps partial attestation sets
/// for. A block's attestations arrive within a few rounds of it; older
/// partial sets will not complete and only cost memory.
const PENDING_HEIGHTS: u64 = 64;

/// Derive-key context of the attestation digest. Version 2 added the rules
/// digest (CON-23); version 1 is retired and never reused.
const ATTEST_DIGEST_CONTEXT: &str = "maya2c block attestation digest v2";

/// What an attestation commits to:
/// `blake3(chain ‖ epoch ‖ height ‖ block ‖ rules_digest)`, keyed under
/// [`ATTEST_DIGEST_CONTEXT`]. A digest, so the remote signer handles 32
/// bytes per request as it does for vertices and votes (ADR-033), and needs
/// no change to sign under named rules.
#[must_use]
pub fn attestation_digest(
    chain: &ChainTag,
    epoch: u64,
    height: u64,
    block: &[u8; 32],
    rules_digest: &[u8; 32],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key(ATTEST_DIGEST_CONTEXT);
    h.update(chain.as_bytes());
    h.update(&epoch.to_le_bytes());
    h.update(&height.to_le_bytes());
    h.update(block);
    h.update(rules_digest);
    *h.finalize().as_bytes()
}

/// The bytes committee member `validator` signs to attest that block `block`
/// is height `height` of the chain `chain`, in staking epoch `epoch`, under
/// the rules `rules_digest` names:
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
    rules_digest: &[u8; 32],
) -> Vec<u8> {
    maya_dag_bft::slot_message(
        ATTEST_DOMAIN,
        epoch,
        height,
        validator,
        &attestation_digest(chain, epoch, height, block, rules_digest),
    )
}

/// One validator's signature on one block, under the rules it runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attestation {
    /// Staking epoch whose committee the validator belongs to.
    pub epoch: u64,
    /// Height of the block.
    pub height: u64,
    /// The block's id.
    pub block: [u8; 32],
    /// The digest of the rules the validator ran at that height
    /// ([`crate::consensus::rules`]). Carried, not only hashed, so a
    /// mismatch names the rules instead of failing as a bad signature.
    pub rules_digest: [u8; 32],
    /// The validator's index in that epoch's committee.
    pub validator: u16,
    /// ML-DSA-87 validator signature over [`attestation_bytes`].
    pub signature: Vec<u8>,
}

impl Attestation {
    /// Signs block `block` at `height` as committee member `validator`,
    /// under the rules `rules_digest` names.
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
        rules_digest: [u8; 32],
    ) -> Result<Self> {
        let signature = key
            .sign(&attestation_bytes(
                chain,
                epoch,
                height,
                validator,
                &block,
                &rules_digest,
            ))?
            .to_vec();
        Ok(Self {
            epoch,
            height,
            block,
            rules_digest,
            validator,
            signature,
        })
    }

    /// A notice naming this validator and its rules when they are not
    /// `expected`, the rules this node runs at that height; `None` when they
    /// match. Such an attestation is still verified and collected, but under
    /// its own digest, so it never counts toward this node's checkpoint.
    #[must_use]
    pub fn foreign_rules(&self, expected: &[u8; 32]) -> Option<String> {
        (self.rules_digest != *expected).then(|| {
            format!(
                "validator {} attested height {} of epoch {} under rules {}, this node runs {}: \
                 not counted toward this node's checkpoint",
                self.validator,
                self.height,
                self.epoch,
                rules::short(&self.rules_digest),
                rules::short(expected)
            )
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
            &attestation_bytes(
                chain,
                self.epoch,
                self.height,
                self.validator,
                &self.block,
                &self.rules_digest,
            ),
            signature,
        )
    }

    /// The frame gossiped on the BFT topic:
    /// `ATTEST_FRAME ‖ epoch ‖ height ‖ block ‖ rules_digest ‖ validator ‖ signature`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FRAME_LEN);
        out.push(ATTEST_FRAME);
        out.extend_from_slice(&self.epoch.to_le_bytes());
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&self.block);
        out.extend_from_slice(&self.rules_digest);
        out.extend_from_slice(&self.validator.to_le_bytes());
        out.extend_from_slice(&self.signature);
        out
    }

    /// Parses a frame written by [`Attestation::encode`].
    ///
    /// # Errors
    ///
    /// [`NodeError::Decode`] for any other length or first byte.
    pub fn decode(frame: &[u8]) -> Result<Self> {
        if frame.len() != FRAME_LEN || frame[0] != ATTEST_FRAME {
            return Err(NodeError::Decode("not an attestation frame".to_string()));
        }
        let u64_at = |at: usize| {
            let mut b = [0u8; 8];
            b.copy_from_slice(&frame[at..at + 8]);
            u64::from_le_bytes(b)
        };
        let bytes32_at = |at: usize| {
            let mut b = [0u8; 32];
            b.copy_from_slice(&frame[at..at + 32]);
            b
        };
        Ok(Self {
            epoch: u64_at(1),
            height: u64_at(9),
            block: bytes32_at(17),
            rules_digest: bytes32_at(49),
            validator: u16::from_le_bytes([frame[81], frame[82]]),
            signature: frame[83..].to_vec(),
        })
    }
}

/// A block with a quorum of its epoch committee's attestations, all made
/// under one rules digest (CON-24).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    /// Staking epoch of the attesting committee.
    pub epoch: u64,
    /// Height of the block.
    pub height: u64,
    /// The block's id.
    pub block: [u8; 32],
    /// The one rules digest every signature here was made under. A
    /// checkpoint has exactly one: a signature over another digest does not
    /// verify against this field, so a mixed set is refused, never averaged.
    pub rules_digest: [u8; 32],
    /// Signatures by committee index; ordered, so the encoding is canonical.
    pub signatures: BTreeMap<u16, Vec<u8>>,
}

impl Checkpoint {
    /// Refuses a checkpoint made under other rules than this binary runs at
    /// its height. A full node imports blocks on a checkpoint's word; one
    /// signed under rules it does not run vouches for a chain this node
    /// cannot judge, so it stops there, as it would at an unsupported
    /// version, rather than follow it.
    ///
    /// # Errors
    ///
    /// [`NodeError::Network`] naming both digests.
    pub fn check_rules(&self) -> Result<()> {
        let expected = rules_digest_at(self.height);
        if self.rules_digest == expected {
            return Ok(());
        }
        Err(NodeError::Network(format!(
            "the checkpoint at height {} was made under rules {}, this binary runs {}: \
             upgrade, or catch up from another peer",
            self.height,
            rules::short(&self.rules_digest),
            rules::short(&expected)
        )))
    }

    /// Checks that a quorum of distinct `committee` members signed it, the
    /// quorum counted in `weights` (one per member, committee order) on a
    /// stake-weighted chain (ADR-040 part 2), or in heads where `weights` is
    /// `None`. There is no default: a caller that forgets the weights would
    /// count cheap seats as equals. A catching-up node imports blocks on this
    /// quorum alone, so on a weighted chain it must be stake, or cheap
    /// seats could attest a chain of their own making.
    ///
    /// # Errors
    ///
    /// [`NodeError::Decode`] if fewer than a quorum signed or the weights do
    /// not match the committee, or as [`Attestation::verify`] for any one
    /// signature.
    pub fn verify(
        &self,
        chain: &ChainTag,
        committee: &[VerifyingKey],
        weights: Option<&[u64]>,
    ) -> Result<()> {
        if !has_quorum(self.signatures.keys().copied(), committee.len(), weights)? {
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
                rules_digest: self.rules_digest,
                validator,
                signature: signature.clone(),
            }
            .verify(chain, committee)?;
        }
        Ok(())
    }
}

/// Whether `signers` form a quorum of a committee of `size`: n − f heads
/// (ADR-039), or W − f stake when `weights` is given (ADR-040 part 2).
fn has_quorum(
    signers: impl IntoIterator<Item = u16>,
    size: usize,
    weights: Option<&[u64]>,
) -> Result<bool> {
    let committee = match weights {
        Some(w) if w.len() == size => Committee::weighted(w.to_vec()),
        Some(_) => {
            return Err(NodeError::Decode(
                "committee weights do not match the committee".to_string(),
            ));
        }
        None => u16::try_from(size).ok().map(Committee::new),
    }
    .ok_or_else(|| NodeError::Decode("committee larger than u16".to_string()))?;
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
    /// forgets epochs beyond [`KEPT_EPOCHS`]. A checkpoint under rules this
    /// binary does not run at its height is not kept: this node would refuse
    /// to import on it ([`Checkpoint::check_rules`]), so it does not serve it
    /// either. The collector never makes one; this keeps any other caller
    /// from slipping one in.
    pub fn offer(&mut self, checkpoint: &Checkpoint) {
        if checkpoint.check_rules().is_err() {
            return;
        }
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
    /// Already held, or for a height at or below the newest checkpoint.
    Ignored,
    /// It completed a quorum: the newest checkpoint.
    Checkpoint(Checkpoint),
    /// It completed a quorum under rules this node does not run at that
    /// height. Not a checkpoint: this node neither keeps nor serves it, and
    /// stalls there rather than follow rules it cannot judge (CON-24).
    /// Returned once per set, so the operator hears of it once.
    ForeignQuorum {
        /// Staking epoch of the signing committee.
        epoch: u64,
        /// The height the quorum signed.
        height: u64,
        /// The rules the quorum signed under.
        rules_digest: [u8; 32],
    },
    /// The validator signed a second statement at a height it had already
    /// attested (another block, or the same block under other rules):
    /// evidence of a broken or malicious node, kept for staking. An honest
    /// signer never does either; its protection record refuses a second
    /// digest at one height.
    Equivocation(Box<(Attestation, Attestation)>),
}

/// Signatures on one block by committee index.
type Signatures = BTreeMap<u16, Vec<u8>>;

/// What one attestation states: the block, and the rules it was made under.
type Statement = ([u8; 32], [u8; 32]);

/// Gathers attestations into checkpoints and keeps the newest.
#[derive(Debug, Default)]
pub struct Collector {
    /// Partial sets by `(epoch, height, block, rules_digest)`: attestations
    /// under different rules never add up to one quorum (CON-24).
    pending: BTreeMap<(u64, u64, [u8; 32], [u8; 32]), Signatures>,
    /// The first statement each validator signed at each pending height.
    seen: BTreeMap<(u64, u64, u16), Statement>,
    newest: Option<Checkpoint>,
    /// The epoch whose committee this collector is given, when bound. The
    /// driver routes by epoch; binding it here keeps an attestation of
    /// another epoch out even if a caller passes the wrong committee, since
    /// the same keys at the same indices verify in both epochs.
    epoch: Option<u64>,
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

    /// Adds a verified-on-entry attestation from `committee` (the epoch's),
    /// the quorum counted in `weights` on a stake-weighted chain, else heads.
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
        weights: Option<&[u64]>,
    ) -> Result<Collected> {
        if let Some(epoch) = self.epoch.filter(|e| *e != attestation.epoch) {
            return Err(NodeError::Decode(format!(
                "attestation of epoch {} offered to the collector of epoch {epoch}",
                attestation.epoch
            )));
        }
        if self
            .newest
            .as_ref()
            .is_some_and(|c| (attestation.epoch, attestation.height) <= (c.epoch, c.height))
        {
            return Ok(Collected::Ignored);
        }
        let slot = (attestation.epoch, attestation.height, attestation.validator);
        let statement = (attestation.block, attestation.rules_digest);
        // A repeat of the statement already counted is dropped before the
        // ML-DSA check, so replayed frames cost no signature verification.
        if self.seen.get(&slot) == Some(&statement) {
            return Ok(Collected::Ignored);
        }
        attestation.verify(chain, committee)?;
        if let Some(&(block, rules_digest)) = self.seen.get(&slot) {
            let earlier = Attestation {
                block,
                rules_digest,
                signature: self.pending[&(slot.0, slot.1, block, rules_digest)][&slot.2].clone(),
                ..attestation.clone()
            };
            return Ok(Collected::Equivocation(Box::new((earlier, attestation))));
        }
        self.forget_stale(attestation.epoch, attestation.height);
        self.seen.insert(slot, statement);
        let key = (
            attestation.epoch,
            attestation.height,
            attestation.block,
            attestation.rules_digest,
        );
        // A set under rules this node does not run at that height is held so
        // the driver can name it, but it never becomes this node's checkpoint:
        // the node would serve, and its operator would read as final, a
        // quorum its own catch-up refuses (CON-24). Nor does it retire the
        // height, so a checkpoint under this node's rules can still form.
        let ours = key.3 == rules_digest_at(key.1);
        let set = self.pending.entry(key).or_default();
        let had_quorum = !ours && has_quorum(set.keys().copied(), committee.len(), weights)?;
        set.insert(attestation.validator, attestation.signature);
        if !has_quorum(set.keys().copied(), committee.len(), weights)? {
            return Ok(Collected::Counted);
        }
        if !ours {
            // Reported once, by the attestation that completed the set.
            return Ok(if had_quorum {
                Collected::Counted
            } else {
                Collected::ForeignQuorum {
                    epoch: key.0,
                    height: key.1,
                    rules_digest: key.3,
                }
            });
        }
        let checkpoint = Checkpoint {
            epoch: key.0,
            height: key.1,
            block: key.2,
            rules_digest: key.3,
            signatures: set.clone(),
        };
        self.newest = Some(checkpoint.clone());
        self.forget_through(key.0, key.1);
        Ok(Collected::Checkpoint(checkpoint))
    }

    /// Drops partial sets at or below the new checkpoint: they can no
    /// longer make a newer one.
    fn forget_through(&mut self, epoch: u64, height: u64) {
        self.pending
            .retain(|&(e, h, _, _), _| (e, h) > (epoch, height));
        self.seen.retain(|&(e, h, _), _| (e, h) > (epoch, height));
    }

    /// Bounds memory when no quorum forms: partial sets more than
    /// [`PENDING_HEIGHTS`] below the newest height seen will never complete.
    fn forget_stale(&mut self, epoch: u64, height: u64) {
        let floor = height.saturating_sub(PENDING_HEIGHTS);
        let fresh = |e: u64, h: u64| e > epoch || (e == epoch && h >= floor);
        self.pending.retain(|&(e, h, _, _), _| fresh(e, h));
        self.seen.retain(|&(e, h, _), _| fresh(e, h));
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use crate::crypto::validator_keys::signing_key_from_seed;

    const CHAIN: ChainTag = ChainTag::from_genesis([7; 32]);

    /// The CON-21/CON-23 attestation vector, end to end: from the chain tag,
    /// the attestation's fields and the rules digest to the exact bytes an
    /// attester signs. Computed independently (Python `blake3`); an
    /// implementation that matches the layout but derives the digest
    /// differently, or leaves the rules digest out, fails here.
    #[test]
    fn the_attestation_signed_bytes_vector() {
        let bytes = attestation_bytes(
            &ChainTag::from_genesis([0x11; 32]),
            3,
            0x0102_0304_0506_0708,
            0x0A0B,
            &[0x33; 32],
            &[0x44; 32],
        );
        assert_eq!(
            hex::encode(bytes),
            "6d617961326320626c6f636b206174746573746174696f6e207631030000000000000008070605040302010b0a0000b644f37ddcce244fad7a8dc733c98cdf219755334a2448007e283558ffefd6d6"
        );
    }

    #[test]
    fn the_rules_digest_is_signed_and_carried_in_the_frame() {
        let (signing, committee) = keys(4);
        let a = attest(&signing, 1, 7, 3);
        let decoded = Attestation::decode(&a.encode()).unwrap();
        assert_eq!(decoded.rules_digest, RULES);
        decoded.verify(&CHAIN, &committee).unwrap();
        // The same signature claimed under other rules does not verify.
        let relabelled = Attestation {
            rules_digest: [0xEE; 32],
            ..decoded
        };
        assert!(relabelled.verify(&CHAIN, &committee).is_err());
        assert!(
            relabelled
                .foreign_rules(&RULES)
                .is_some_and(|n| n.contains("validator 1"))
        );
        assert_eq!(a.foreign_rules(&RULES), None);
    }

    #[test]
    fn attestations_under_other_rules_never_add_up_to_a_quorum() {
        let (signing, committee) = keys(4);
        let mut collector = Collector::default();
        let patched = |v: u16| {
            Attestation::sign(
                &signing[usize::from(v)],
                v,
                &CHAIN,
                0,
                5,
                [1; 32],
                [0xEE; 32],
            )
            .unwrap()
        };
        for v in 0..2 {
            collector
                .add(attest(&signing, v, 5, 1), &CHAIN, &committee, None)
                .unwrap();
        }
        assert_eq!(
            collector.add(patched(2), &CHAIN, &committee, None).unwrap(),
            Collected::Counted,
            "verified and held, but under its own digest"
        );
        assert!(
            collector.newest().is_none(),
            "two plus one other is not three"
        );
        let Collected::Checkpoint(c) = collector
            .add(attest(&signing, 3, 5, 1), &CHAIN, &committee, None)
            .unwrap()
        else {
            panic!("three under one digest are a quorum");
        };
        assert_eq!(c.rules_digest, RULES);
        assert!(!c.signatures.contains_key(&2));
    }

    #[test]
    fn a_quorum_under_other_rules_is_never_this_nodes_checkpoint() {
        // Three of four sign under rules this node does not run: a quorum,
        // but not one this node may keep, serve or read as final, and it must
        // not retire the height either.
        let (signing, committee) = keys(4);
        let mut collector = Collector::default();
        let patched = |v: u16| {
            Attestation::sign(&signing[usize::from(v)], v, &CHAIN, 0, 5, [1; 32], PATCHED).unwrap()
        };
        for v in 0..2 {
            assert_eq!(
                collector.add(patched(v), &CHAIN, &committee, None).unwrap(),
                Collected::Counted
            );
        }
        assert_eq!(
            collector.add(patched(2), &CHAIN, &committee, None).unwrap(),
            Collected::ForeignQuorum {
                epoch: 0,
                height: 5,
                rules_digest: PATCHED,
            }
        );
        assert!(
            collector.newest().is_none(),
            "a foreign quorum is no checkpoint"
        );
        assert_eq!(
            collector.add(patched(3), &CHAIN, &committee, None).unwrap(),
            Collected::Counted,
            "the foreign quorum is reported once"
        );
        // The height is still open: an honest attestation there is counted,
        // not ignored as at or below a checkpoint.
        let (signing7, committee7) = keys(7);
        let mut seven = Collector::default();
        for v in 0..5u16 {
            let a = Attestation::sign(&signing7[usize::from(v)], v, &CHAIN, 0, 5, [1; 32], PATCHED)
                .unwrap();
            seven.add(a, &CHAIN, &committee7, None).unwrap();
        }
        assert!(seven.newest().is_none());
        let honest = |v: u16| {
            Attestation::sign(&signing7[usize::from(v)], v, &CHAIN, 0, 5, [1; 32], RULES).unwrap()
        };
        assert_eq!(
            seven.add(honest(5), &CHAIN, &committee7, None).unwrap(),
            Collected::Counted
        );
        // And the book refuses the foreign set if anyone offers it.
        let foreign = Checkpoint {
            epoch: 0,
            height: 5,
            block: [1; 32],
            rules_digest: PATCHED,
            signatures: (0..3u16).map(|v| (v, patched(v).signature)).collect(),
        };
        foreign.verify(&CHAIN, &committee, None).unwrap();
        let mut book = CheckpointBook::default();
        book.offer(&foreign);
        assert!(
            book.newest().is_none(),
            "the book serves nothing it would refuse"
        );
    }

    #[test]
    fn one_validator_signing_one_block_under_two_rules_is_equivocation() {
        let (signing, committee) = keys(4);
        let mut collector = Collector::default();
        collector
            .add(attest(&signing, 1, 8, 1), &CHAIN, &committee, None)
            .unwrap();
        let other = Attestation::sign(&signing[1], 1, &CHAIN, 0, 8, [1; 32], [0xEE; 32]).unwrap();
        let Collected::Equivocation(pair) = collector.add(other, &CHAIN, &committee, None).unwrap()
        else {
            panic!("a second statement at one height is evidence");
        };
        assert_eq!(
            (pair.0.rules_digest, pair.1.rules_digest),
            (RULES, [0xEE; 32])
        );
        pair.0.verify(&CHAIN, &committee).unwrap();
        pair.1.verify(&CHAIN, &committee).unwrap();
    }

    #[test]
    fn a_checkpoint_with_mixed_rules_digests_is_refused() {
        let (signing, committee) = keys(4);
        let mut c = Checkpoint {
            epoch: 0,
            height: 3,
            block: [2; 32],
            rules_digest: RULES,
            signatures: BTreeMap::new(),
        };
        for v in 0..3u16 {
            c.signatures.insert(v, attest(&signing, v, 3, 2).signature);
        }
        c.verify(&CHAIN, &committee, None).unwrap();
        let other = Attestation::sign(&signing[2], 2, &CHAIN, 0, 3, [2; 32], [0xEE; 32]).unwrap();
        c.signatures.insert(2, other.signature);
        assert!(
            c.verify(&CHAIN, &committee, None).is_err(),
            "one signature under other rules"
        );
    }

    #[test]
    fn a_checkpoint_under_rules_this_binary_does_not_run_is_refused_by_name() {
        let ours = Checkpoint {
            epoch: 0,
            height: 3,
            block: [2; 32],
            rules_digest: rules_digest_at(3),
            signatures: BTreeMap::new(),
        };
        ours.check_rules().unwrap();
        let theirs = Checkpoint {
            rules_digest: [0xEE; 32],
            ..ours
        };
        let err = theirs.check_rules().unwrap_err().to_string();
        assert!(err.contains("eeeeeeee"), "{err}");
    }

    fn keys(n: u8) -> (Vec<SigningKey>, Vec<VerifyingKey>) {
        let signing: Vec<SigningKey> = (1..=n)
            .map(|i| signing_key_from_seed(&[i; 32]).unwrap())
            .collect();
        let verifying = signing.iter().map(SigningKey::verifying_key).collect();
        (signing, verifying)
    }

    /// The rules every honest test validator runs.
    const RULES: [u8; 32] = rules_digest_at(0);

    /// What a validator built with other rules signs instead.
    const PATCHED: [u8; 32] = [0xEE; 32];

    fn attest(keys: &[SigningKey], v: u16, height: u64, block: u8) -> Attestation {
        Attestation::sign(
            &keys[usize::from(v)],
            v,
            &CHAIN,
            0,
            height,
            [block; 32],
            RULES,
        )
        .unwrap()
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
            rules_digest: RULES,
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
            Attestation::sign(
                &signing[usize::from(v)],
                v,
                &CHAIN,
                epoch,
                5,
                [1; 32],
                RULES,
            )
            .unwrap()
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
    fn cheap_seats_make_a_head_quorum_but_never_a_stake_quorum() {
        // ADR-040 part 2: three seats bought at 1,000 each against one
        // validator of 10,000. Three of four heads are a quorum; 3,000 of
        // 13,000 stake is not, so a catching-up node on a weighted chain
        // refuses the checkpoint the cheap seats sign.
        let (signing, committee) = keys(4);
        let weights = [1_000, 1_000, 1_000, 10_000];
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
                stake.add(a, &CHAIN, &committee, Some(&weights)).unwrap(),
                Collected::Counted
            ));
        }
        let c = made.expect("three of four heads are a quorum");
        c.verify(&CHAIN, &committee, None).unwrap();
        assert!(c.verify(&CHAIN, &committee, Some(&weights)).is_err());
        assert!(stake.newest().is_none());
        // The heavy validator completes the stake quorum.
        let Collected::Checkpoint(w) = stake
            .add(
                attest(&signing, 3, 5, 1),
                &CHAIN,
                &committee,
                Some(&weights),
            )
            .unwrap()
        else {
            panic!("the stake majority completes a quorum");
        };
        w.verify(&CHAIN, &committee, Some(&weights)).unwrap();
        // Weights of the wrong length are an error, never a silent head count.
        assert!(w.verify(&CHAIN, &committee, Some(&weights[..3])).is_err());
    }

    #[test]
    fn the_book_keeps_each_epochs_newest_checkpoint_and_forgets_old_epochs() {
        let (signing, _) = keys(1);
        let at = |epoch: u64, height: u64| Checkpoint {
            epoch,
            height,
            block: [1; 32],
            rules_digest: RULES,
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
            rules_digest: RULES,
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
