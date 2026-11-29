//! Header layout, block id and transaction root — `spec/05-consensus.md`
//! CON-1 .. CON-3.

use crate::root::merkle_root;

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
    /// Root of the block's transaction ids.
    pub tx_root: [u8; 32],
    /// Header layout version (CON-10): 0.
    pub version: u8,
}

/// CON-1: the 177-byte encoding, fields in declaration order, then the
/// reserved 32-byte extension root, all zeros (ADR-155).
#[must_use]
pub fn serialize(h: &Header) -> Vec<u8> {
    let mut out = Vec::with_capacity(177);
    out.extend_from_slice(&h.prev_hash);
    out.extend_from_slice(&h.state_root);
    out.extend_from_slice(&h.timestamp.to_le_bytes());
    out.extend_from_slice(&h.nonce.to_le_bytes());
    out.extend_from_slice(&h.difficulty_target);
    out.extend_from_slice(&h.tx_root);
    out.push(h.version);
    out.extend_from_slice(&[0; 32]);
    out
}

/// CON-1: header bytes are exactly 177 long.
pub const HEADER_LEN: usize = 177;

/// CON-1 and CON-10: where the version byte sits; the reserved extension
/// root is every byte after it.
const VERSION_OFFSET: usize = 144;

/// CON-1, CON-10, CON-16: decode a header, in the order the rules are judged:
/// the length, then the version byte's layout and hash id (which say how the
/// bytes after it are read), then the reserved extension root, which must be
/// all zeros (ADR-155).
///
/// # Errors
///
/// `WrongHeaderLength`, `UnsupportedHeaderVersion`, `UnknownHashId` or
/// `ExtensionRootNotZero`.
pub fn decode(bytes: &[u8]) -> Result<Header, &'static str> {
    if bytes.len() != HEADER_LEN {
        return Err("WrongHeaderLength");
    }
    let arr = |at: usize| -> [u8; 32] {
        let mut out = [0; 32];
        out.copy_from_slice(&bytes[at..at + 32]);
        out
    };
    let u64_at = |at: usize| {
        let mut out = [0; 8];
        out.copy_from_slice(&bytes[at..at + 8]);
        u64::from_le_bytes(out)
    };
    let version = bytes[VERSION_OFFSET];
    crate::consensus::header_version(version)?;
    if bytes[VERSION_OFFSET + 1..].iter().any(|b| *b != 0) {
        return Err("ExtensionRootNotZero");
    }
    Ok(Header {
        prev_hash: arr(0),
        state_root: arr(32),
        timestamp: u64_at(64),
        nonce: u64_at(72),
        difficulty_target: arr(80),
        tx_root: arr(112),
        version,
    })
}

/// CON-2: BLAKE3 derive-key mode, context `"custom-l1-node header id v1"`.
#[must_use]
pub fn block_id(h: &Header) -> [u8; 32] {
    blake3::derive_key("custom-l1-node header id v1", &serialize(h))
}

/// CON-3: ROOT-3's tree over `derive_key("custom-l1-node tx leaf v1", txid)`.
#[must_use]
pub fn tx_root(txids: &[[u8; 32]]) -> [u8; 32] {
    let leaves: Vec<[u8; 32]> = txids
        .iter()
        .map(|id| blake3::derive_key("custom-l1-node tx leaf v1", id))
        .collect();
    merkle_root(&leaves)
}
