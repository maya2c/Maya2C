//! The driver's end of the conflicting-quorum tripwire (ADR-184).
//!
//! Three ways in, one way out. A certificate frame for a slot the engine
//! already holds with another vertex, a checkpoint that names another block
//! than this node's at its height, and a peer's evidence frame that verifies
//! here: each trips [`BftDriver::trip`], which halts this node for good (until
//! an operator clears the flag), keeps the evidence on disk and gossips it.

use std::sync::Arc;

use maya_dag_bft::Certificate;

use super::{ATTEST_AHEAD, BftDriver, Step};
use crate::consensus::Chain;
use crate::consensus::bft::attest::Checkpoint;
use crate::consensus::bft::certsync::verify_certificate;
use crate::consensus::bft::tripwire::{
    self, EVIDENCE_REGOSSIP_MS, Evidence, MAX_GOSSIPED_EVIDENCE,
};
use crate::crypto::validator_keys::VerifyingKey;

/// At most this many checkpoints above the tip are held for judging: one per
/// height of the 64-height `ATTEST_AHEAD` window, and as many again for a
/// second block at a height, which only a captured quorum can produce.
const MAX_HELD_CHECKPOINTS: usize = 128;

/// A committee's keys and, on a stake-weighted chain, its weights.
type CommitteeRef<'a> = (&'a Arc<[VerifyingKey]>, Option<&'a [u64]>);

/// The evidence frame a halted node keeps gossiping, and when next.
#[derive(Default)]
pub(super) struct Regossip {
    frame: Option<Vec<u8>>,
    /// `None` until the first tick after the halt, which sets it: the halt's
    /// own step already carried the frame.
    due_ms: Option<u64>,
}

impl BftDriver {
    /// Whether this node has stopped taking part in finality: a flag on disk
    /// (ADR-184) or an upgrade it does not implement (ADR-082).
    #[must_use]
    pub fn is_halted(&self) -> bool {
        self.halted
    }

    /// Halts this node on `evidence`, which the caller has verified: every
    /// frame of this step is withdrawn, the flag and the evidence are written,
    /// and the evidence is gossiped instead. In memory first, so a disk that
    /// refuses the flag still leaves the node halted until it restarts; that
    /// failure is reported, loudly, never swallowed.
    pub(super) fn trip(&mut self, evidence: &Evidence, step: &mut Step) {
        self.halted = true;
        step.frames.clear();
        match tripwire::record(&self.dir, evidence) {
            Ok(_) => step.notices.push(format!(
                "HALTED: {}. Evidence saved in {}; this node proposes, votes, attests and builds nothing until an operator clears the flag (--clear-halt)",
                evidence.describe(),
                self.dir.display()
            )),
            Err(e) => step.notices.push(format!(
                "HALTED: {}. The halt flag could NOT be saved ({e}); halted until restart only",
                evidence.describe()
            )),
        }
        self.gossip(evidence, step);
    }

    /// Puts `evidence` in `step` in the form that fits the gossip bound (the
    /// compact vote pair when the certificates do not), and keeps that frame
    /// for [`BftDriver::regossip`].
    fn gossip(&mut self, evidence: &Evidence, step: &mut Step) {
        let Some(frame) = evidence.gossip_frame() else {
            step.notices.push(format!(
                "the evidence does not fit the {MAX_GOSSIPED_EVIDENCE}-byte gossip bound even in compact form: kept on disk, not gossiped"
            ));
            return;
        };
        step.frames.push(frame.clone());
        self.regossip = Regossip {
            frame: Some(frame),
            due_ms: None,
        };
    }

    /// On a halted node's tick: its evidence again, once every
    /// [`EVIDENCE_REGOSSIP_MS`]. Nothing for a node with no evidence to give
    /// (the ADR-082 schedule halt, or evidence too large to gossip).
    pub(super) fn regossip(&mut self, now_ms: u64, step: &mut Step) {
        let Some(frame) = &self.regossip.frame else {
            return;
        };
        match self.regossip.due_ms {
            Some(due) if now_ms < due => return,
            Some(_) => step.frames.push(frame.clone()),
            None => {}
        }
        self.regossip.due_ms = Some(now_ms.saturating_add(EVIDENCE_REGOSSIP_MS));
    }

    /// The committee of `epoch` if this driver holds it: this epoch's, or the
    /// one just closed.
    pub(super) fn committee_at(&self, epoch: u64) -> Option<CommitteeRef<'_>> {
        if epoch == self.epoch {
            return Some((&self.committee, self.weights.as_deref()));
        }
        self.closing
            .as_ref()
            .filter(|c| c.epoch == epoch)
            .map(|c| (&c.keys, c.weights.as_deref()))
    }

    /// A certificate for a slot the engine already holds, if it certifies a
    /// different vertex with a quorum of valid signatures: the pair. A
    /// re-broadcast of the held certificate is recognised by its votes and
    /// signatures before any hashing, since a full vertex is megabytes and
    /// re-broadcasts are the common case. A forged copy is no evidence.
    ///
    /// The digest comparison (one hash) comes before any signature check,
    /// and only the incoming certificate is checked: the held copy was
    /// verified when the engine took it, so a re-signed copy of the held
    /// vertex costs a hash, not a quorum of signature checks, and nothing is
    /// cloned until the incoming quorum holds.
    pub(super) fn conflicting_certificate(&self, c: &Certificate) -> Option<Evidence> {
        let (round, author) = (c.vertex.round, c.vertex.author);
        let held = self.engine.dag().get(round, author)?;
        // One slot is one epoch too: a valid certificate of the closing epoch
        // inside this epoch's envelope names another slot, not a conflict.
        if held.vertex.epoch != c.vertex.epoch
            || (held.votes == c.votes && held.signatures == c.signatures)
        {
            return None;
        }
        let held_digest = self.engine.dag().digest_at(round, author)?;
        if held_digest == c.digest() {
            return None;
        }
        let (keys, weights) = self.committee_at(c.vertex.epoch)?;
        verify_certificate(c, c.vertex.epoch, keys, weights, self.tag).ok()?;
        Some(Evidence::Certificates(Box::new((held.clone(), c.clone()))))
    }

    /// A peer's evidence frame: verified against the committee of its epoch
    /// and judged against this node's own chain; it halts this node only if
    /// both hold. Anything else is ignored, like any frame that does not
    /// verify.
    pub(super) fn on_evidence(&mut self, chain: &Chain, bytes: &[u8], step: &mut Step) {
        let Ok(evidence) = Evidence::decode(bytes) else {
            return;
        };
        let Some((keys, weights)) = self.committee_at(evidence.epoch()) else {
            return;
        };
        if evidence.verify(self.tag, keys, weights).is_err() {
            return;
        }
        match evidence {
            // Judged like one this node's collectors formed: now, or when the
            // node reaches its height.
            Evidence::Checkpoint(checkpoint) => self.judge_checkpoint(chain, checkpoint, step),
            pair @ (Evidence::Certificates(_) | Evidence::Votes(_)) => self.trip(&pair, step),
        }
    }

    /// A verified quorum checkpoint, formed here or received as evidence: if
    /// this node's own block at its height is another block, a quorum
    /// finalized a history this node does not have, and it halts rather than
    /// carry on beside it. A height this node has not reached is held and
    /// judged when it gets there ([`BftDriver::judge_held`]).
    pub(super) fn judge_checkpoint(
        &mut self,
        chain: &Chain,
        checkpoint: Checkpoint,
        step: &mut Step,
    ) {
        if checkpoint.height > chain.height() {
            self.hold(chain, checkpoint);
            return;
        }
        let evidence = Evidence::Checkpoint(checkpoint);
        if evidence.conflicts(chain) {
            self.trip(&evidence, step);
        }
    }

    /// Keeps a checkpoint above the tip for later. Only within `ATTEST_AHEAD`
    /// of the tip, the window the collectors count in, and at most
    /// [`MAX_HELD_CHECKPOINTS`] of them: forming one takes a quorum's
    /// signatures, so the bound is against a captured committee filling
    /// memory, not against ordinary peers. A checkpoint past the bound is
    /// dropped, not judged; the one at the nearest height is what a node
    /// reaches first.
    fn hold(&mut self, chain: &Chain, checkpoint: Checkpoint) {
        if checkpoint.height > chain.height().saturating_add(ATTEST_AHEAD) {
            return;
        }
        let key = (checkpoint.height, checkpoint.block);
        if self.held.len() >= MAX_HELD_CHECKPOINTS && !self.held.contains_key(&key) {
            return;
        }
        self.held.entry(key).or_insert(checkpoint);
    }

    /// Judges every held checkpoint this node has now reached, lowest first,
    /// and returns whether it halted. Runs before the node signs anything at
    /// a new height (`attest`) and at the start of every tick and frame, so a
    /// block imported outside the driver (a follower's follow loop, a
    /// catch-up) is judged before the node does anything else.
    pub(super) fn judge_held(&mut self, chain: &Chain, step: &mut Step) -> bool {
        let tip = chain.height();
        while let Some(entry) = self.held.first_entry() {
            if entry.key().0 > tip {
                break;
            }
            let evidence = Evidence::Checkpoint(entry.remove());
            if evidence.conflicts(chain) {
                self.trip(&evidence, step);
                return true;
            }
        }
        false
    }

    /// A running engine adopts a halt flag that something outside it wrote:
    /// the certificate replay a follower's rescue runs (`certsync`) halts the
    /// node on disk, and the engine that keeps running beside it must stop at
    /// once, not at the next restart (ADR-184). Returns what to publish (the
    /// evidence and the HALTED notice) if this call halted the engine; `None`
    /// if it already was halted or no flag is set. An unreadable flag halts:
    /// something wrote it, and a halt that cannot be read is still a halt.
    pub fn adopt_halt(&mut self) -> Option<Step> {
        if self.halted {
            return None;
        }
        let mut step = Step::default();
        if let Err(e) = self.resume_halt(&mut step) {
            self.halted = true;
            step.notices.push(format!(
                "HALTED: the halt flag in {} could not be read ({e}); proposing, voting, attesting and building stay off",
                self.dir.display()
            ));
        }
        self.halted.then_some(step)
    }

    /// At boot: the flag on disk, if any. The node starts halted, says so,
    /// and gossips its evidence again, so a peer that missed it the first
    /// time can still verify it; and again every [`EVIDENCE_REGOSSIP_MS`] of
    /// ticks after that, since at boot there is often no peer to hear it.
    pub(super) fn resume_halt(&mut self, step: &mut Step) -> crate::error::Result<()> {
        let Some(record) = crate::consensus::halt::read(&self.dir)? else {
            return Ok(());
        };
        self.halted = true;
        step.notices.push(format!(
            "HALTED ({}): {}. Proposing, voting, attesting and building stay off until an operator reviews the evidence in {} and runs --clear-halt",
            record.reason,
            record.detail,
            self.dir.display()
        ));
        if let Some(evidence) = tripwire::load(&self.dir, &record) {
            self.gossip(&evidence, step);
        }
        Ok(())
    }
}
