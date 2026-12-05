//! The driver's end of the conflicting-quorum tripwire (ADR-184).
//!
//! Three ways in, one way out. A certificate frame for a slot the engine
//! already holds with another vertex, a checkpoint that names another block
//! than this node's at its height, and a peer's evidence frame that verifies
//! here: each trips [`BftDriver::trip`], which halts this node for good (until
//! an operator clears the flag), keeps the evidence on disk and gossips it.

use std::sync::Arc;

use maya_dag_bft::Certificate;

use super::{BftDriver, Step};
use crate::consensus::Chain;
use crate::consensus::bft::tripwire::{self, Evidence, MAX_GOSSIPED_EVIDENCE};
use crate::crypto::validator_keys::VerifyingKey;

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
        let frame = evidence.encode();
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
        if frame.len() <= MAX_GOSSIPED_EVIDENCE {
            step.frames.push(frame);
        } else {
            step.notices.push(format!(
                "the evidence is {} bytes, over the {MAX_GOSSIPED_EVIDENCE}-byte gossip bound: kept on disk, not gossiped",
                frame.len()
            ));
        }
    }

    /// The committee of `epoch` if this driver holds it: this epoch's, or the
    /// one just closed.
    pub(super) fn committee_at(
        &self,
        epoch: u64,
    ) -> Option<(&Arc<[VerifyingKey]>, Option<&[u64]>)> {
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
    pub(super) fn conflicting_certificate(&self, c: &Certificate) -> Option<Evidence> {
        let (round, author) = (c.vertex.round, c.vertex.author);
        let held = self.engine.dag().get(round, author)?;
        if held.votes == c.votes && held.signatures == c.signatures {
            return None;
        }
        let held_digest = self.engine.dag().digest_at(round, author)?;
        if held_digest == c.digest() {
            return None;
        }
        let evidence = Evidence::Certificates(Box::new((held.clone(), c.clone())));
        let (keys, weights) = self.committee_at(c.vertex.epoch)?;
        evidence.verify(self.tag, keys, weights).ok()?;
        Some(evidence)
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
        if evidence.verify(self.tag, keys, weights).is_ok() && evidence.conflicts(chain) {
            self.trip(&evidence, step);
        }
    }

    /// A checkpoint the collectors just formed: if this node's own block at
    /// its height is another block, a quorum finalized a history this node
    /// does not have, and it halts rather than carry on beside it.
    pub(super) fn judge_checkpoint(
        &mut self,
        chain: &Chain,
        checkpoint: crate::consensus::bft::attest::Checkpoint,
        step: &mut Step,
    ) {
        let evidence = Evidence::Checkpoint(checkpoint);
        if evidence.conflicts(chain) {
            self.trip(&evidence, step);
        }
    }

    /// At boot: the flag on disk, if any. The node starts halted, says so,
    /// and gossips its evidence again, so a peer that missed it the first
    /// time can still verify it.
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
            let frame = evidence.encode();
            if frame.len() <= MAX_GOSSIPED_EVIDENCE {
                step.frames.push(frame);
            }
        }
        Ok(())
    }
}
