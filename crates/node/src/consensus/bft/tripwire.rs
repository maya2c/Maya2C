//! The conflicting-quorum tripwire (ADR-184).
//!
//! With at most f faulty members, quorum intersection makes two certificates
//! for one DAG slot impossible, and two quorum checkpoints for one height
//! likewise. Seeing either is therefore not a fault to tolerate but proof that
//! more than f committee keys sign on both sides: key capture, or a safety bug.
//! Until ADR-184 the node counted such evidence and carried on, so two
//! finalized histories could form while every node stayed up.
//!
//! What a node does instead: it halts (the persistent flag of
//! [`crate::consensus::halt`]), writes the evidence beside the flag, and
//! gossips it, so every node that verifies it for itself halts too. Halting
//! rather than choosing a side is the design decision: a node cannot tell the
//! honest history from the forged one by signatures alone when both carry a
//! quorum, and committing to either is how a fork becomes permanent.
//!
//! Two kinds of evidence:
//!
//! - [`Evidence::Certificates`]: two certificates for one `(epoch, round,
//!   author)` slot with different vertices, each with a quorum of valid
//!   signatures. Self-contained: any node with the epoch's committee can
//!   check it.
//! - [`Evidence::Checkpoint`]: one quorum checkpoint. It halts a node whose
//!   own block at that height is a different block, and nobody else; each
//!   receiver judges it against its own history.

use std::path::Path;
use std::sync::Arc;

use maya_dag_bft::Certificate;

use super::attest::Checkpoint;
use super::certsync::verify_certificate;
use super::wire::{decode_certificate, encode_certificate};
use crate::consensus::halt::{self, HaltReason, HaltRecord};
use crate::consensus::{BlockId, Chain};
use crate::core::ChainTag;
use crate::crypto::validator_keys::{MAX_VALIDATOR_SIGNATURE_LEN, VerifyingKey};
use crate::error::{NodeError, Result};

/// First byte of an evidence frame on the BFT topic. Distinct from the engine
/// envelope's version byte and from [`super::attest::ATTEST_FRAME`], so no
/// frame parses as two kinds.
pub const TRIPWIRE_FRAME: u8 = 0xA9;

/// Largest evidence frame a node gossips: the gossip guard's bound on any
/// DAG-BFT frame (asserted equal at compile time in `network/node/guard.rs`). A pair of
/// near-full vertices exceeds it; such a pair is kept on disk and halts the
/// node that saw it, and its peers halt on the conflicting certificate itself
/// when that reaches them, not on this node's word.
pub const MAX_GOSSIPED_EVIDENCE: usize = 5 * 1024 * 1024;

/// The evidence encoding this binary writes and reads.
const EVIDENCE_VERSION: u8 = 1;
const KIND_CERTIFICATES: u8 = 1;
const KIND_CHECKPOINT: u8 = 2;

/// How far below its tip a node judges a checkpoint against its own history.
/// Finding the block at a height walks back from the tip, and an honest old
/// checkpoint can be replayed by anyone, so the walk is bounded. About 18
/// hours of one-second blocks: far older than any checkpoint a live collector
/// forms, which are within a few blocks of the tip.
pub const MAX_JUDGED_DEPTH: u64 = 1 << 16;

/// Proof that two quorums of one committee signed conflicting things.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Evidence {
    /// Two certificates for one slot, with different vertices: the first is
    /// the one this node held.
    Certificates(Box<(Certificate, Certificate)>),
    /// A quorum checkpoint that names another block than this node's own at
    /// its height.
    Checkpoint(Checkpoint),
}

fn refuse(what: &str) -> NodeError {
    NodeError::Decode(format!("tripwire evidence refused: {what}"))
}

impl Evidence {
    /// The committee epoch the evidence was signed in.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        match self {
            Self::Certificates(pair) => pair.0.vertex.epoch,
            Self::Checkpoint(c) => c.epoch,
        }
    }

    /// One line for logs and the halt record.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::Certificates(pair) => format!(
                "two quorum certificates for round {} author {} of epoch {} with different vertices",
                pair.0.vertex.round, pair.0.vertex.author, pair.0.vertex.epoch
            ),
            Self::Checkpoint(c) => format!(
                "a quorum checkpoint of epoch {} names block {} at height {}, not this node's",
                c.epoch,
                hex::encode(&c.block[..8]),
                c.height
            ),
        }
    }

    /// Checks everything the evidence carries against `keys` (and `weights`
    /// on a stake-weighted chain), the committee of [`Evidence::epoch`]:
    /// for certificates, one slot, two different vertices, each with a
    /// quorum of valid signatures; for a checkpoint, a quorum of valid
    /// attestations. Whether a checkpoint conflicts is [`Evidence::conflicts`],
    /// which needs the receiver's own chain.
    ///
    /// # Errors
    ///
    /// [`NodeError::Decode`] for anything that does not hold.
    pub fn verify(
        &self,
        tag: ChainTag,
        keys: &Arc<[VerifyingKey]>,
        weights: Option<&[u64]>,
    ) -> Result<()> {
        match self {
            Self::Certificates(pair) => {
                let (a, b) = (&pair.0, &pair.1);
                let slot = |c: &Certificate| (c.vertex.epoch, c.vertex.round, c.vertex.author);
                if slot(a) != slot(b) {
                    return Err(refuse("the certificates are for different slots"));
                }
                if a.digest() == b.digest() {
                    return Err(refuse("the certificates certify one vertex"));
                }
                verify_certificate(a, a.vertex.epoch, keys, weights, tag)?;
                verify_certificate(b, b.vertex.epoch, keys, weights, tag)
            }
            Self::Checkpoint(c) => c.verify(&tag, keys, weights),
        }
    }

    /// Whether this verified evidence halts the node holding `chain`. Two
    /// certificates always do. A checkpoint does when the chain holds a
    /// different block at its height, within [`MAX_JUDGED_DEPTH`] of the tip;
    /// a height the chain has not reached, or the same block, does not.
    #[must_use]
    pub fn conflicts(&self, chain: &Chain) -> bool {
        match self {
            Self::Certificates(_) => true,
            Self::Checkpoint(c) => block_at(chain, c.height).is_some_and(|own| own != c.block),
        }
    }

    /// The frame gossiped on the BFT topic, which is also the evidence file's
    /// content.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![TRIPWIRE_FRAME, EVIDENCE_VERSION];
        match self {
            Self::Certificates(pair) => {
                out.push(KIND_CERTIFICATES);
                for c in [&pair.0, &pair.1] {
                    let bytes = encode_certificate(c);
                    out.extend_from_slice(&len_u32(bytes.len()).to_le_bytes());
                    out.extend_from_slice(&bytes);
                }
            }
            Self::Checkpoint(c) => {
                out.push(KIND_CHECKPOINT);
                out.extend_from_slice(&c.epoch.to_le_bytes());
                out.extend_from_slice(&c.height.to_le_bytes());
                out.extend_from_slice(&c.block);
                out.extend_from_slice(&len_u16(c.signatures.len()).to_le_bytes());
                for (index, signature) in &c.signatures {
                    out.extend_from_slice(&index.to_le_bytes());
                    out.extend_from_slice(&len_u16(signature.len()).to_le_bytes());
                    out.extend_from_slice(signature);
                }
            }
        }
        out
    }

    /// Parses a frame written by [`Evidence::encode`]. Every length is
    /// checked before it is used, and nothing may follow the evidence.
    ///
    /// # Errors
    ///
    /// [`NodeError::Decode`] for any other first byte, version or kind, a
    /// truncated or over-long frame, or a certificate that does not decode.
    pub fn decode(frame: &[u8]) -> Result<Self> {
        let mut r = Reader(frame);
        if r.take(1)? != [TRIPWIRE_FRAME] || r.take(1)? != [EVIDENCE_VERSION] {
            return Err(refuse("not a tripwire frame of this version"));
        }
        let evidence = match r.take(1)?[0] {
            KIND_CERTIFICATES => {
                let mut pair = Vec::with_capacity(2);
                for _ in 0..2 {
                    let len = usize::try_from(r.u32()?).map_err(|_| refuse("length"))?;
                    pair.push(decode_certificate(r.take(len)?)?);
                }
                let second = pair.pop().ok_or_else(|| refuse("pair"))?;
                let first = pair.pop().ok_or_else(|| refuse("pair"))?;
                Self::Certificates(Box::new((first, second)))
            }
            KIND_CHECKPOINT => {
                let epoch = r.u64()?;
                let height = r.u64()?;
                let block: [u8; 32] = r.take(32)?.try_into().map_err(|_| refuse("block"))?;
                let count = r.u16()?;
                let mut signatures = std::collections::BTreeMap::new();
                for _ in 0..count {
                    let index = r.u16()?;
                    let len = usize::from(r.u16()?);
                    if len > MAX_VALIDATOR_SIGNATURE_LEN {
                        return Err(refuse("signature too long"));
                    }
                    if signatures.insert(index, r.take(len)?.to_vec()).is_some() {
                        return Err(refuse("a signer appears twice"));
                    }
                }
                Self::Checkpoint(Checkpoint {
                    epoch,
                    height,
                    block,
                    signatures,
                })
            }
            _ => return Err(refuse("unknown kind")),
        };
        if !r.0.is_empty() {
            return Err(refuse("bytes after the evidence"));
        }
        Ok(evidence)
    }
}

fn len_u32(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(u32::MAX)
}

fn len_u16(len: usize) -> u16 {
    u16::try_from(len).unwrap_or(u16::MAX)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.0.len() {
            return Err(refuse("truncated"));
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(
            self.take(2)?.try_into().map_err(|_| refuse("u16"))?,
        ))
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().map_err(|_| refuse("u32"))?,
        ))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().map_err(|_| refuse("u64"))?,
        ))
    }
}

/// The id of the active chain's block at `height`, walking back from the tip
/// at most [`MAX_JUDGED_DEPTH`] blocks; `None` above the tip or deeper.
#[must_use]
pub fn block_at(chain: &Chain, height: u64) -> Option<BlockId> {
    let back = chain.height().checked_sub(height)?;
    if back > MAX_JUDGED_DEPTH {
        return None;
    }
    let mut id = chain.tip();
    for _ in 0..back {
        id = chain.get(&id)?.parent?;
    }
    Some(id)
}

/// The evidence file's name: content-addressed, so the same evidence seen
/// twice is one file.
#[must_use]
pub fn evidence_file_name(frame: &[u8]) -> String {
    format!(
        "halt-evidence-{}.bin",
        hex::encode(&blake3::hash(frame).as_bytes()[..8])
    )
}

/// Writes `evidence` beside the halt flag in `dir`, then sets the flag naming
/// it. Returns whether this call set the flag (an existing one is kept). The
/// evidence goes first, so a flag never names a file that is not there.
///
/// # Errors
///
/// [`NodeError::Storage`] if either cannot be made durable.
pub fn record(dir: &Path, evidence: &Evidence) -> Result<bool> {
    let frame = evidence.encode();
    let name = evidence_file_name(&frame);
    halt::write_durably(dir, &name, &frame)?;
    halt::set(
        dir,
        &HaltRecord::new(
            HaltReason::ConflictingQuorum,
            evidence.describe(),
            Some(name),
        ),
    )
}

/// The evidence a halt record names, if it names one that still decodes: what
/// a restarted node gossips again.
#[must_use]
pub fn load(dir: &Path, record: &HaltRecord) -> Option<Evidence> {
    let name = record.evidence.as_deref()?;
    // A name is only ever one this module wrote; anything with a path in it
    // is not followed.
    if name.contains(['/', '\\']) || name.contains("..") {
        return None;
    }
    Evidence::decode(&std::fs::read(dir.join(name)).ok()?).ok()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use maya_dag_bft::Vertex;

    fn cert(timestamp_ms: u64) -> Certificate {
        Certificate {
            vertex: Vertex {
                epoch: 3,
                round: 4,
                author: 1,
                timestamp_ms,
                parents: vec![[1; 32], [2; 32]],
                batch: vec![vec![9; 5]],
            },
            votes: vec![0, 1, 2],
            signatures: vec![vec![7; 3]; 3],
        }
    }

    #[test]
    fn both_kinds_round_trip_and_reject_trailing_bytes() {
        let pair = Evidence::Certificates(Box::new((cert(1), cert(2))));
        let checkpoint = Evidence::Checkpoint(Checkpoint {
            epoch: 2,
            height: 9,
            block: [5; 32],
            signatures: [(0, vec![1; 4]), (3, vec![2; 4])].into_iter().collect(),
        });
        for evidence in [pair, checkpoint] {
            let frame = evidence.encode();
            assert_eq!(Evidence::decode(&frame).unwrap(), evidence);
            let mut longer = frame.clone();
            longer.push(0);
            assert!(Evidence::decode(&longer).is_err());
            assert!(Evidence::decode(&frame[..frame.len() - 1]).is_err());
        }
    }

    #[test]
    fn a_pair_for_one_vertex_or_two_slots_is_not_evidence() {
        let keys: Arc<[VerifyingKey]> = Vec::new().into();
        let tag = ChainTag([0; 32]);
        let same = Evidence::Certificates(Box::new((cert(1), cert(1))));
        assert!(same.verify(tag, &keys, None).is_err());
        let mut other = cert(2);
        other.vertex.round = 6;
        let apart = Evidence::Certificates(Box::new((cert(1), other)));
        assert!(apart.verify(tag, &keys, None).is_err());
    }

    #[test]
    fn a_halt_record_never_follows_a_path_out_of_its_directory() {
        let dir = tempfile::tempdir().unwrap();
        let record = HaltRecord::new(
            HaltReason::ConflictingQuorum,
            String::new(),
            Some("../elsewhere.bin".to_string()),
        );
        assert_eq!(load(dir.path(), &record), None);
    }
}
