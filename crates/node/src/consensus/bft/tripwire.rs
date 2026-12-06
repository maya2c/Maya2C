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
//! Three kinds of evidence:
//!
//! - [`Evidence::Certificates`]: two certificates for one `(epoch, round,
//!   author)` slot with different vertices, each with a quorum of valid
//!   signatures. Self-contained: any node with the epoch's committee can
//!   check it.
//! - [`Evidence::Votes`]: the same pair without the vertices, as two vertex
//!   digests and the quorums that voted for them. A vote signs the slot and
//!   the digest and nothing else, so this verifies exactly as the full pair
//!   does; it is what a node gossips when the certificates themselves exceed
//!   the gossip bound, which whoever holds the captured keys can arrange by
//!   authoring near-full vertices.
//! - [`Evidence::Checkpoint`]: one quorum checkpoint. It halts a node whose
//!   own block at that height is a different block, and nobody else; each
//!   receiver judges it against its own history.

use std::path::Path;
use std::sync::Arc;

use maya_dag_bft::{Authenticator, Certificate, Committee, Digest, ValidatorId};

use super::attest::Checkpoint;
use super::auth::MlDsaAuthenticator;
use super::certsync::verify_certificate;
use super::wire::{decode_certificate, encode_certificate, id_from_wire};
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
/// near-full vertices exceeds it; such a pair is kept on disk in full and
/// gossiped in its compact form ([`Evidence::gossip_frame`]).
pub const MAX_GOSSIPED_EVIDENCE: usize = 5 * 1024 * 1024;

/// How often a node halted by the tripwire gossips its evidence again, in the
/// driver's milliseconds. One publish is not enough: the binary drops a
/// publish that finds no peer in the mesh without a word, so a node halted at
/// boot, or before its peers connected, would otherwise never pass the
/// evidence on. A minute keeps the cost to a receiver at one verification a
/// minute per halted peer.
pub const EVIDENCE_REGOSSIP_MS: u64 = 60_000;

/// The evidence encoding this binary writes and reads.
const EVIDENCE_VERSION: u8 = 1;
const KIND_CERTIFICATES: u8 = 1;
const KIND_CHECKPOINT: u8 = 2;
const KIND_VOTES: u8 = 3;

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
    /// Two quorums of votes for one slot on different vertex digests: the
    /// compact form of [`Evidence::Certificates`] ([`Evidence::compact`]).
    Votes(Box<VotePair>),
}

/// One side of a [`VotePair`]: a vertex digest and the votes for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumVotes {
    /// The vertex digest the votes sign.
    pub digest: Digest,
    /// Distinct voters, sorted, as in a certificate.
    pub votes: Vec<ValidatorId>,
    /// `signatures[i]` is `votes[i]`'s vote signature over the slot and
    /// `digest`.
    pub signatures: Vec<Vec<u8>>,
}

/// Two quorums for one `(epoch, round, author)` slot on different digests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VotePair {
    /// Committee epoch of the slot.
    pub epoch: u64,
    /// DAG round of the slot.
    pub round: u64,
    /// Author of the slot.
    pub author: ValidatorId,
    /// The two sides; the first is the one this node held.
    pub sides: [QuorumVotes; 2],
}

impl QuorumVotes {
    fn of(c: &Certificate) -> Self {
        Self {
            digest: c.digest(),
            votes: c.votes.clone(),
            signatures: c.signatures.clone(),
        }
    }

    /// The checks [`verify_certificate`] makes on a certificate's votes:
    /// paired, sorted and distinct committee members, a quorum by weight,
    /// every signature valid for the slot and this digest.
    fn verify(
        &self,
        pair: &VotePair,
        committee: &Committee,
        auth: &MlDsaAuthenticator,
    ) -> Result<()> {
        if self.votes.len() != self.signatures.len() {
            return Err(refuse("votes and signatures differ in number"));
        }
        let sorted_distinct = self.votes.windows(2).all(|w| w[0] < w[1]);
        let members = self.votes.iter().all(|v| *v < committee.size());
        if !sorted_distinct || !members || !committee.is_quorum(self.votes.iter().copied()) {
            return Err(refuse("not a quorum of distinct members"));
        }
        for (voter, signature) in self.votes.iter().zip(&self.signatures) {
            if !auth.verify(
                *voter,
                pair.epoch,
                pair.round,
                pair.author,
                &self.digest,
                signature,
            ) {
                return Err(refuse("bad signature"));
            }
        }
        Ok(())
    }
}

/// The committee `keys` (and `weights`) describe, as a certificate is checked
/// against it.
fn committee_of(keys: &Arc<[VerifyingKey]>, weights: Option<&[u64]>) -> Result<Committee> {
    match weights {
        Some(w) => Committee::weighted(w.to_vec()),
        None => u16::try_from(keys.len()).ok().map(Committee::new),
    }
    .ok_or_else(|| refuse("committee size"))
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
            Self::Votes(pair) => pair.epoch,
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
            Self::Votes(pair) => format!(
                "two quorums voted for different vertices at round {} author {} of epoch {}",
                pair.round, pair.author, pair.epoch
            ),
        }
    }

    /// The compact form of a certificate pair: the slot, both digests and
    /// both quorums, without the vertices. `None` for any other evidence.
    #[must_use]
    pub fn compact(&self) -> Option<Self> {
        let Self::Certificates(pair) = self else {
            return None;
        };
        let v = &pair.0.vertex;
        Some(Self::Votes(Box::new(VotePair {
            epoch: v.epoch,
            round: v.round,
            author: v.author,
            sides: [QuorumVotes::of(&pair.0), QuorumVotes::of(&pair.1)],
        })))
    }

    /// The frame to gossip: the evidence itself if it fits
    /// [`MAX_GOSSIPED_EVIDENCE`], else its compact form if that fits, else
    /// nothing (a committee so large that even its votes exceed the bound).
    #[must_use]
    pub fn gossip_frame(&self) -> Option<Vec<u8>> {
        self.gossip_frame_within(MAX_GOSSIPED_EVIDENCE)
    }

    /// [`Evidence::gossip_frame`] under another bound, so a test can reach
    /// the compact path without megabyte vertices.
    #[must_use]
    pub fn gossip_frame_within(&self, bound: usize) -> Option<Vec<u8>> {
        let full = self.encode();
        if full.len() <= bound {
            return Some(full);
        }
        let compact = self.compact()?.encode();
        (compact.len() <= bound).then_some(compact)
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
            Self::Votes(pair) => {
                let [a, b] = &pair.sides;
                if a.digest == b.digest {
                    return Err(refuse("the votes are for one vertex"));
                }
                let committee = committee_of(keys, weights)?;
                if pair.author >= committee.size() {
                    return Err(refuse("the author is not a member"));
                }
                let auth = MlDsaAuthenticator::observer(Arc::clone(keys), tag);
                a.verify(pair, &committee, &auth)?;
                b.verify(pair, &committee, &auth)
            }
        }
    }

    /// Whether this verified evidence halts the node holding `chain`. Two
    /// certificates always do. A checkpoint does when the chain holds a
    /// different block at its height, within [`MAX_JUDGED_DEPTH`] of the tip;
    /// a height the chain has not reached, or the same block, does not.
    #[must_use]
    pub fn conflicts(&self, chain: &Chain) -> bool {
        match self {
            Self::Certificates(_) | Self::Votes(_) => true,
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
                    out.extend_from_slice(&u32::from(*index).to_le_bytes());
                    out.extend_from_slice(&len_u16(signature.len()).to_le_bytes());
                    out.extend_from_slice(signature);
                }
            }
            Self::Votes(pair) => {
                out.push(KIND_VOTES);
                out.extend_from_slice(&pair.epoch.to_le_bytes());
                out.extend_from_slice(&pair.round.to_le_bytes());
                out.extend_from_slice(&u32::from(pair.author).to_le_bytes());
                for side in &pair.sides {
                    out.extend_from_slice(&side.digest);
                    out.extend_from_slice(&len_u16(side.votes.len()).to_le_bytes());
                    for (voter, signature) in side.votes.iter().zip(&side.signatures) {
                        out.extend_from_slice(&u32::from(*voter).to_le_bytes());
                        out.extend_from_slice(&len_u16(signature.len()).to_le_bytes());
                        out.extend_from_slice(signature);
                    }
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
                    let index = r.id()?;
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
            KIND_VOTES => {
                let epoch = r.u64()?;
                let round = r.u64()?;
                let author = r.id()?;
                let first = r.quorum_votes()?;
                let second = r.quorum_votes()?;
                Self::Votes(Box::new(VotePair {
                    epoch,
                    round,
                    author,
                    sides: [first, second],
                }))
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

/// Smallest encoding of one vote in a [`QuorumVotes`]: a four-byte id and a
/// two-byte signature length.
const MIN_VOTE_BYTES: usize = 4 + 2;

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
    /// A validator id: four bytes on the wire like every id on the DAG-BFT
    /// topic, refused when all ones or wider than this build's index
    /// (CON-19), so widening the committee later changes no encoding.
    fn id(&mut self) -> Result<ValidatorId> {
        id_from_wire(self.u32()?)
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
    fn quorum_votes(&mut self) -> Result<QuorumVotes> {
        let digest: Digest = self.take(32)?.try_into().map_err(|_| refuse("digest"))?;
        let count = usize::from(self.u16()?);
        // Each vote takes at least six bytes (a four-byte id and a two-byte
        // signature length), so a count the frame cannot hold is refused
        // before anything is allocated for it.
        if count.saturating_mul(MIN_VOTE_BYTES) > self.0.len() {
            return Err(refuse("truncated"));
        }
        let mut votes = Vec::with_capacity(count);
        let mut signatures = Vec::with_capacity(count);
        for _ in 0..count {
            votes.push(self.id()?);
            let len = usize::from(self.u16()?);
            if len > MAX_VALIDATOR_SIGNATURE_LEN {
                return Err(refuse("signature too long"));
            }
            signatures.push(self.take(len)?.to_vec());
        }
        Ok(QuorumVotes {
            digest,
            votes,
            signatures,
        })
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

const EVIDENCE_FILE_PREFIX: &str = "halt-evidence-";
const EVIDENCE_FILE_SUFFIX: &str = ".bin";
/// Hex digits of the content hash in an evidence file's name.
const EVIDENCE_FILE_HASH_HEX: usize = 16;

/// The evidence file's name: content-addressed, so the same evidence seen
/// twice is one file.
#[must_use]
pub fn evidence_file_name(frame: &[u8]) -> String {
    format!(
        "{EVIDENCE_FILE_PREFIX}{}{EVIDENCE_FILE_SUFFIX}",
        hex::encode(&blake3::hash(frame).as_bytes()[..EVIDENCE_FILE_HASH_HEX / 2])
    )
}

/// Whether `name` has exactly the shape [`evidence_file_name`] writes:
/// prefix, sixteen lowercase hex digits, suffix. An allow-list rather than a
/// search for separators, because Windows also resolves a drive prefix
/// (`C:x`), an alternate data stream (`name:stream`) and device names, none
/// of which contains a slash.
#[must_use]
pub fn is_evidence_file_name(name: &str) -> bool {
    name.strip_prefix(EVIDENCE_FILE_PREFIX)
        .and_then(|rest| rest.strip_suffix(EVIDENCE_FILE_SUFFIX))
        .is_some_and(|hash| {
            hash.len() == EVIDENCE_FILE_HASH_HEX
                && hash
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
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
    // A name is only ever one this module wrote; anything else is not
    // followed.
    if !is_evidence_file_name(name) {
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
        let votes = pair.compact().unwrap();
        for evidence in [pair, checkpoint, votes] {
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

    #[test]
    fn only_the_exact_evidence_name_shape_is_followed() {
        let frame = Evidence::Certificates(Box::new((cert(1), cert(2)))).encode();
        assert!(is_evidence_file_name(&evidence_file_name(&frame)));
        for name in [
            "../halt-evidence-0123456789abcdef.bin",
            "C:halt-evidence-0123456789abcdef.bin",
            "halt-evidence-0123456789abcdef.bin:stream",
            "halt-evidence-0123456789ABCDEF.bin",
            "halt-evidence-0123456789abcde.bin",
            "halt-evidence-0123456789abcdef0.bin",
            "halt-evidence-0123456789abcdeg.bin",
            "halt-evidence-0123456789abcdef.bin ",
            "NUL",
            "",
        ] {
            assert!(!is_evidence_file_name(name), "{name:?} was accepted");
        }
    }

    #[test]
    fn the_compact_form_keeps_the_slot_digests_and_quorums() {
        let (a, b) = (cert(1), cert(2));
        let Some(Evidence::Votes(pair)) =
            Evidence::Certificates(Box::new((a.clone(), b.clone()))).compact()
        else {
            panic!("a certificate pair compacts to votes");
        };
        assert_eq!((pair.epoch, pair.round, pair.author), (3, 4, 1));
        assert_eq!(pair.sides[0].digest, a.digest());
        assert_eq!(pair.sides[1].digest, b.digest());
        assert_eq!(pair.sides[0].votes, a.votes);
        assert_eq!(pair.sides[1].signatures, b.signatures);
    }

    #[test]
    fn gossip_falls_back_to_the_compact_form_only_when_the_pair_does_not_fit() {
        let mut big = cert(2);
        big.vertex.batch = vec![vec![1; 4096]];
        let pair = Evidence::Certificates(Box::new((cert(1), big)));
        let full = pair.encode();
        let compact = pair.compact().unwrap().encode();
        assert!(compact.len() < full.len());
        assert_eq!(pair.gossip_frame_within(full.len()), Some(full.clone()));
        assert_eq!(
            pair.gossip_frame_within(full.len() - 1),
            Some(compact.clone())
        );
        assert_eq!(pair.gossip_frame_within(compact.len() - 1), None);
        // A checkpoint has no compact form.
        let checkpoint = Evidence::Checkpoint(Checkpoint {
            epoch: 2,
            height: 9,
            block: [5; 32],
            signatures: std::collections::BTreeMap::new(),
        });
        assert_eq!(checkpoint.gossip_frame_within(1), None);
    }

    /// Every validator id in an evidence frame is four bytes (CON-19): the
    /// checkpoint signer, the slot author and each voter. All ones and any
    /// value wider than this build's index are refused, as `wire.rs` refuses
    /// them, so a later wider committee changes no encoding and an old node
    /// never misreads a new one's evidence as a narrower id.
    #[test]
    fn evidence_ids_are_four_bytes_and_reserved_or_wide_ids_are_refused() {
        // Offsets: frame byte, version, kind, then the kind's fields.
        const SIGNER_AT: usize = 3 + 8 + 8 + 32 + 2;
        const AUTHOR_AT: usize = 3 + 8 + 8;
        const VOTER_AT: usize = AUTHOR_AT + 4 + 32 + 2;
        let checkpoint = Evidence::Checkpoint(Checkpoint {
            epoch: 2,
            height: 9,
            block: [5; 32],
            signatures: [(3, vec![2; 4])].into_iter().collect(),
        })
        .encode();
        let votes = Evidence::Certificates(Box::new((cert(1), cert(2))))
            .compact()
            .unwrap()
            .encode();
        assert_eq!(checkpoint[SIGNER_AT..SIGNER_AT + 4], 3u32.to_le_bytes());
        assert_eq!(votes[AUTHOR_AT..AUTHOR_AT + 4], 1u32.to_le_bytes());
        assert_eq!(votes[VOTER_AT..VOTER_AT + 4], 0u32.to_le_bytes());
        for (frame, at) in [
            (&checkpoint, SIGNER_AT),
            (&votes, AUTHOR_AT),
            (&votes, VOTER_AT),
        ] {
            for id in [u32::MAX, u32::from(u16::MAX) + 1] {
                let mut bad = frame.clone();
                bad[at..at + 4].copy_from_slice(&id.to_le_bytes());
                let err = Evidence::decode(&bad).unwrap_err();
                assert!(
                    err.to_string().contains("reserved") || err.to_string().contains("wider"),
                    "id {id:#x} at {at}: {err}"
                );
            }
        }
    }

    #[test]
    fn votes_for_one_digest_are_not_evidence() {
        let keys: Arc<[VerifyingKey]> = Vec::new().into();
        let tag = ChainTag([0; 32]);
        let Some(Evidence::Votes(mut pair)) =
            Evidence::Certificates(Box::new((cert(1), cert(2)))).compact()
        else {
            panic!("compacts");
        };
        pair.sides[1].digest = pair.sides[0].digest;
        let err = Evidence::Votes(pair).verify(tag, &keys, None).unwrap_err();
        assert!(err.to_string().contains("one vertex"), "{err}");
    }
}
