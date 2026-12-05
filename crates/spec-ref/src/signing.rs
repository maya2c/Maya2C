//! `spec/05-consensus.md` CON-21: the bytes a validator signs.
//!
//! Written from the spec text, not the node: a vote or proposal and a block
//! attestation both sign `domain ‖ epoch ‖ round ‖ author ‖ digest`. The
//! epoch is there because DAG rounds restart at 0 in every staking epoch
//! (decided 2026-11-30, review of #693), so `(round, author)` alone names a
//! different slot in each epoch.

/// CON-21: the domain of a vertex or vote signature.
pub const VOTE_DOMAIN: &[u8] = b"maya2c/dag-bft/vote/v1";
/// CON-21: the domain of a block attestation signature.
pub const ATTEST_DOMAIN: &[u8] = b"maya2c block attestation v1";
/// CON-21: the derive-key context binding a vertex digest to a chain.
const VOTE_CHAIN_CONTEXT: &str = "maya2c dag-bft vote chain v1";
/// CON-23: the derive-key context of an attestation digest. Version 2 added
/// the rules digest; version 1 is retired.
const ATTEST_DIGEST_CONTEXT: &str = "maya2c block attestation digest v2";

/// CON-21: `domain ‖ epoch (u64 LE) ‖ round (u64 LE) ‖ author (u32 LE) ‖ digest`.
#[must_use]
pub fn slot_message(
    domain: &[u8],
    epoch: u64,
    round: u64,
    author: u32,
    digest: &[u8; 32],
) -> Vec<u8> {
    let mut out = domain.to_vec();
    out.extend_from_slice(&epoch.to_le_bytes());
    out.extend_from_slice(&round.to_le_bytes());
    out.extend_from_slice(&author.to_le_bytes());
    out.extend_from_slice(digest);
    out
}

/// CON-21: what a vertex or vote signs, from the chain tag and the vertex's
/// own epoch, round, author and digest.
#[must_use]
pub fn vote_signed_bytes(
    chain_tag: &[u8; 32],
    epoch: u64,
    round: u64,
    author: u32,
    vertex_digest: &[u8; 32],
) -> Vec<u8> {
    let mut material = chain_tag.to_vec();
    material.extend_from_slice(vertex_digest);
    let bound = blake3::derive_key(VOTE_CHAIN_CONTEXT, &material);
    slot_message(VOTE_DOMAIN, epoch, round, author, &bound)
}

/// CON-21 and CON-23: what committee member `validator` signs to attest
/// block `block` at `height` in `epoch`, under the rules `rules_digest`
/// names. The round is the height.
#[must_use]
pub fn attestation_signed_bytes(
    chain_tag: &[u8; 32],
    epoch: u64,
    height: u64,
    validator: u32,
    block: &[u8; 32],
    rules_digest: &[u8; 32],
) -> Vec<u8> {
    let mut material = chain_tag.to_vec();
    material.extend_from_slice(&epoch.to_le_bytes());
    material.extend_from_slice(&height.to_le_bytes());
    material.extend_from_slice(block);
    material.extend_from_slice(rules_digest);
    let digest = blake3::derive_key(ATTEST_DIGEST_CONTEXT, &material);
    slot_message(ATTEST_DOMAIN, epoch, height, validator, &digest)
}
