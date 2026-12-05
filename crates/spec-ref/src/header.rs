//! Header layout, block id and transaction root — `spec/05-consensus.md`
//! CON-1 .. CON-3.

use crate::root::merkle_root;

/// CON-3: the context a transaction's leaf is derived under.
pub const TX_LEAF_CONTEXT: &str = "custom-l1-node tx leaf v2";
/// CON-3: the context a transaction's witness id is derived under.
pub const TX_WITNESS_CONTEXT: &str = "maya2c tx witness v1";

/// A header's fields.
#[derive(Clone, Copy, Debug)]
pub struct Header {
    /// Parent id.
    pub prev_hash: [u8; 32],
    /// Committed state root.
    pub state_root: [u8; 32],
    /// Unix seconds.
    pub timestamp: u64,
    /// Proof-of-work nonce.
    pub nonce: u64,
    /// Difficulty target, big-endian 256-bit.
    pub difficulty_target: [u8; 32],
    /// Root of the block's transaction leaves.
    pub tx_root: [u8; 32],
    /// Header layout version (CON-10): 0.
    pub version: u8,
}

/// CON-1: the 145-byte encoding, fields in declaration order.
#[must_use]
pub fn serialize(h: &Header) -> Vec<u8> {
    let mut out = Vec::with_capacity(145);
    out.extend_from_slice(&h.prev_hash);
    out.extend_from_slice(&h.state_root);
    out.extend_from_slice(&h.timestamp.to_le_bytes());
    out.extend_from_slice(&h.nonce.to_le_bytes());
    out.extend_from_slice(&h.difficulty_target);
    out.extend_from_slice(&h.tx_root);
    out.push(h.version);
    out
}

/// CON-2: BLAKE3 derive-key mode, context `"custom-l1-node header id v1"`.
#[must_use]
pub fn block_id(h: &Header) -> [u8; 32] {
    blake3::derive_key("custom-l1-node header id v1", &serialize(h))
}

/// CON-3: one transaction's leaf, `derive_key("custom-l1-node tx leaf v2",
/// body_id ‖ witness_id)`, the same form for every frame.
#[must_use]
pub fn tx_leaf(body_id: &[u8; 32], witness_id: &[u8; 32]) -> [u8; 32] {
    let mut bytes = body_id.to_vec();
    bytes.extend_from_slice(witness_id);
    blake3::derive_key(TX_LEAF_CONTEXT, &bytes)
}

/// CON-3: ROOT-3's tree over the leaves of `(body_id, witness_id)`, in block
/// order.
#[must_use]
pub fn tx_root(ids: &[([u8; 32], [u8; 32])]) -> [u8; 32] {
    let leaves: Vec<[u8; 32]> = ids
        .iter()
        .map(|(body, witness)| tx_leaf(body, witness))
        .collect();
    merkle_root(&leaves)
}
