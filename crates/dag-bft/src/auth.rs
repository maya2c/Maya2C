//! Who signed what: the one place the engine touches cryptography.
//!
//! The engine stays sans-IO *and* sans-crypto-library: it asks an
//! [`Authenticator`] to sign a vertex digest and to check someone else's
//! signature over one. The node implements it with ML-DSA-87 validator keys (ADR-051 option 3) taken from
//! genesis and the staking set; the simulator uses [`Unauthenticated`], which
//! signs nothing and believes everything, and says so.
//!
//! A proposal's signature and its author's vote are the same object — a
//! signature over the vertex digest — so a certificate proves both that a quorum (n − f) of
//! validators saw the vertex and that its author made it.

#[cfg(test)]
use crate::vertex::Vertex;
use crate::vertex::{Digest, ValidatorId, VertexHeader};

/// Prefixed to every digest a validator signs. The vertex digest already has
/// its own BLAKE3 domain; this one makes the *signature* unusable anywhere
/// else a validator key might sign (a transaction, a peer handshake) even if
/// an operator reused the key, which they should not. Here, not in the node,
/// because a local key and the remote signer (ADR-033) must sign exactly the
/// same bytes: part of the consensus wire format.
pub const VOTE_DOMAIN: &[u8] = b"maya2c/dag-bft/vote/v1";

/// The bytes a validator signs to fill the slot (`epoch`, `round`,
/// `author`) with `digest`:
/// `domain ‖ epoch (u64 LE) ‖ round (u64 LE) ‖ author (u32 LE) ‖ digest`,
/// 32 + 20 bytes after the domain (CON-21, ADR-033 amendments 2026-11-24 and
/// 2026-11-30).
///
/// The epoch is signed because DAG rounds restart at 0 in every staking
/// epoch: without it, `(round, author)` names a different slot in each epoch,
/// and a remote signer that protects slots by what the signature commits to
/// could not tell round 5 of epoch 3 from round 5 of epoch 4 (review of #693,
/// decided 2026-11-30). With it, the signer keys its records by the same
/// triple the signature fills.
///
/// The author is written as four bytes although a [`ValidatorId`] is a
/// `u16`: the certificate and digest encodings name validators at four bytes
/// (ADR-155, #696), and the signed bytes match them, so a committee wider
/// than `u16` changes no signed byte and needs no vote-format hard fork.
///
/// The slot is in the signed bytes, not only in the request that asks for
/// them (audit CT-05). A signer that refuses a second digest for one slot
/// then protects the slot the *signature* fills: a request labelled with a
/// false epoch, round or author yields a signature that verifies for that
/// false slot and for no vertex that exists. Every verifier builds these
/// bytes from the vertex it holds. One function for votes, proposals and
/// attestations, so a local key and the remote signer cannot drift apart.
#[must_use]
pub fn slot_message(
    domain: &[u8],
    epoch: u64,
    round: u64,
    author: ValidatorId,
    digest: &[u8; 32],
) -> Vec<u8> {
    let mut m = Vec::with_capacity(domain.len() + 8 + 8 + 4 + digest.len());
    m.extend_from_slice(domain);
    m.extend_from_slice(&epoch.to_le_bytes());
    m.extend_from_slice(&round.to_le_bytes());
    m.extend_from_slice(&u32::from(author).to_le_bytes());
    m.extend_from_slice(digest);
    m
}

/// What a signature is for (ADR-033). The kind is not signed (a proposal's
/// signature is its author's vote, so both kinds sign the same bytes); the
/// epoch, round and author are, through [`slot_message`]. A remote signer
/// reads all four to apply slashing protection to the `(epoch, round,
/// author)` slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignKind {
    /// This validator's own vertex.
    Proposal,
    /// A vote for `author`'s vertex.
    Vote,
}

/// The slot a signature fills: the one fact slashing protection needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignContext {
    /// Proposal or vote.
    pub kind: SignKind,
    /// The vertex's committee epoch. Rounds restart at 0 in every epoch, so
    /// the round alone does not name a slot.
    pub epoch: u64,
    /// The vertex's round within `epoch`.
    pub round: u64,
    /// The vertex's author (this validator itself for a proposal).
    pub author: ValidatorId,
}

/// Signing with this validator's key and verifying the committee's.
pub trait Authenticator {
    /// This validator's signature over `digest`, which fills the slot `ctx`
    /// names. An empty result means "not signed" and costs this validator
    /// its vote, never safety.
    fn sign(&self, ctx: SignContext, digest: &Digest) -> Vec<u8>;

    /// Whether `signature` is `signer`'s over `digest` for the vertex slot
    /// (`epoch`, `round`, `author`), the vertex's own epoch, round and
    /// author. Must be false for a signer outside the committee.
    fn verify(
        &self,
        signer: ValidatorId,
        epoch: u64,
        round: u64,
        author: ValidatorId,
        digest: &Digest,
        signature: &[u8],
    ) -> bool;
}

/// SIM: no keys. Every signature is empty and every signature verifies.
///
/// Correct for the deterministic simulator, whose adversary is the network
/// (loss, delay, partition, crash), never a forger. Never on a production
/// path: the node constructs its engine only through an authenticator backed
/// by real keys.
#[derive(Clone, Copy, Debug, Default)]
pub struct Unauthenticated;

impl Authenticator for Unauthenticated {
    fn sign(&self, _ctx: SignContext, _digest: &Digest) -> Vec<u8> {
        Vec::new()
    }

    fn verify(
        &self,
        _signer: ValidatorId,
        _epoch: u64,
        _round: u64,
        _author: ValidatorId,
        _digest: &Digest,
        _signature: &[u8],
    ) -> bool {
        true
    }
}

/// Two validly signed vertices by one author for one round: the evidence the
/// staking module slashes on. Certification makes equivocation harmless to
/// safety (only one of the two can gather a quorum) but not free, and this is
/// what makes it cost the author its bond.
///
/// Headers, not vertices: a signature covers [`VertexHeader::digest`], so the
/// header is the whole proof, and evidence stays a few kilobytes however much
/// payload the two vertices carried (NEW-1, ADR-155).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Equivocation {
    /// The header seen first.
    pub first: VertexHeader,
    /// Its author's signature.
    pub first_signature: Vec<u8>,
    /// The conflicting header.
    pub second: VertexHeader,
    /// Its author's signature.
    pub second_signature: Vec<u8>,
}

impl Equivocation {
    /// Whether this is real evidence under `auth`: same author, epoch and
    /// round, different digests, both signatures valid. Checked again by the
    /// state machine before anything is slashed — a validator's own engine
    /// reporting it is not proof.
    pub fn is_valid<A: Authenticator>(&self, auth: &A) -> bool {
        let (a, b) = (&self.first, &self.second);
        let (da, db) = (a.digest(), b.digest());
        a.author == b.author
            && a.epoch == b.epoch
            && a.round == b.round
            && da != db
            && auth.verify(
                a.author,
                a.epoch,
                a.round,
                a.author,
                &da,
                &self.first_signature,
            )
            && auth.verify(
                b.author,
                b.epoch,
                b.round,
                b.author,
                &db,
                &self.second_signature,
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Signs with the id; verifies the id matches. Enough to exercise the
    /// evidence rule without a signature scheme.
    struct ById(ValidatorId);

    impl Authenticator for ById {
        fn sign(&self, _ctx: SignContext, _digest: &Digest) -> Vec<u8> {
            self.0.to_le_bytes().to_vec()
        }

        fn verify(
            &self,
            signer: ValidatorId,
            _epoch: u64,
            _round: u64,
            _author: ValidatorId,
            _digest: &Digest,
            signature: &[u8],
        ) -> bool {
            signature == signer.to_le_bytes()
        }
    }

    fn vertex(author: ValidatorId, round: u64, stamp: u64) -> Vertex {
        let mut v = Vertex::genesis_in(0, author);
        v.round = round;
        v.timestamp_ms = stamp;
        v
    }

    #[test]
    fn equivocation_needs_one_author_one_round_two_digests_two_signatures() {
        let auth = ById(0);
        let sig = |a: ValidatorId| a.to_le_bytes().to_vec();
        let ev = |a: Vertex, b: Vertex, sa, sb| Equivocation {
            first: a.header(),
            first_signature: sa,
            second: b.header(),
            second_signature: sb,
        };
        assert!(ev(vertex(2, 5, 1), vertex(2, 5, 2), sig(2), sig(2)).is_valid(&auth));
        // Same vertex twice is not a conflict.
        assert!(!ev(vertex(2, 5, 1), vertex(2, 5, 1), sig(2), sig(2)).is_valid(&auth));
        // Different rounds or authors are not a conflict.
        assert!(!ev(vertex(2, 5, 1), vertex(2, 6, 2), sig(2), sig(2)).is_valid(&auth));
        assert!(!ev(vertex(2, 5, 1), vertex(3, 5, 2), sig(2), sig(3)).is_valid(&auth));
        // A forged signature is not evidence.
        assert!(!ev(vertex(2, 5, 1), vertex(2, 5, 2), sig(2), sig(1)).is_valid(&auth));
    }

    /// The CON-21 vector: the layout any implementation must reproduce.
    #[test]
    fn the_slot_message_is_domain_epoch_round_author_digest() {
        let m = slot_message(
            b"D",
            0x1112_1314_1516_1718,
            0x0102_0304_0506_0708,
            0x0A0B,
            &[0xEE; 32],
        );
        // The author is four bytes even though ids are u16 today, so a wider
        // committee changes no signed byte (the width #696 hashes it at).
        let mut want = vec![b'D', 0x18, 0x17, 0x16, 0x15, 0x14, 0x13, 0x12, 0x11];
        want.extend_from_slice(&[8, 7, 6, 5, 4, 3, 2, 1, 0x0B, 0x0A, 0, 0]);
        want.extend_from_slice(&[0xEE; 32]);
        assert_eq!(m, want);
        // Another epoch, round or author is another message.
        let e = 0x1112_1314_1516_1718;
        assert_ne!(
            m,
            slot_message(b"D", e + 1, 0x0102_0304_0506_0708, 0x0A0B, &[0xEE; 32])
        );
        assert_ne!(
            m,
            slot_message(b"D", e, 0x0102_0304_0506_0709, 0x0A0B, &[0xEE; 32])
        );
        assert_ne!(
            m,
            slot_message(b"D", e, 0x0102_0304_0506_0708, 0x0A0C, &[0xEE; 32])
        );
    }

    /// Rounds restart at 0 every epoch: round `r` of epoch `e + 1` is a new
    /// slot, never the old one (review of #693, decided 2026-11-30).
    #[test]
    fn the_same_round_and_author_in_two_epochs_are_two_messages() {
        assert_ne!(
            slot_message(VOTE_DOMAIN, 3, 5, 1, &[7; 32]),
            slot_message(VOTE_DOMAIN, 4, 5, 1, &[7; 32])
        );
    }
}
