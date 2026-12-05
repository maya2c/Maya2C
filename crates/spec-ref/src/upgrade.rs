//! `spec/05-consensus.md` CON-14: the stored `up:v` upgrade record and the
//! rules lineage.
//!
//! Written from the spec text, not the node. The record is
//! `layout = 1 ‖ version (u32 LE) ‖ activation (u64 LE) ‖ features (u128 LE)
//! ‖ binary_hash[32] ‖ rules_digest[32] ‖ vectors_root[32] ‖ vectors_len
//! (u64 LE) ‖ shadow_blocks (u64 LE)`, 141 bytes. A version entry with a zero
//! rules digest, or with a vector root and length of which exactly one is
//! zero, is refused.

/// CON-14: the layout byte of the only `up:v` record shape.
pub const LAYOUT: u8 = 1;
/// CON-14: the record's length in bytes.
pub const RECORD_LEN: usize = 141;
/// CON-14: the derive-key context of one lineage step.
const LINEAGE_CONTEXT: &str = "maya2c rules lineage v1";

/// One version entry, field by field as CON-14 names them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VersionEntry {
    /// The rules epoch.
    pub version: u32,
    /// First height the epoch is in force.
    pub activation_height: u64,
    /// The feature bits the entry switches on.
    pub features: u128,
    /// Hash of the release that implements it; zeros for none.
    pub binary_hash: [u8; 32],
    /// The digest of the rules it runs; never zero.
    pub rules_digest: [u8; 32],
    /// Root of its conformance-vector log; zeros for none.
    pub vectors_root: [u8; 32],
    /// Leaf count of that log; zero exactly when the root is.
    pub vectors_len: u64,
    /// Shadow-run length.
    pub shadow_blocks: u64,
}

/// CON-14: the stored bytes of `e`.
#[must_use]
pub fn encode(e: &VersionEntry) -> Vec<u8> {
    let mut out = vec![LAYOUT];
    out.extend_from_slice(&e.version.to_le_bytes());
    out.extend_from_slice(&e.activation_height.to_le_bytes());
    out.extend_from_slice(&e.features.to_le_bytes());
    out.extend_from_slice(&e.binary_hash);
    out.extend_from_slice(&e.rules_digest);
    out.extend_from_slice(&e.vectors_root);
    out.extend_from_slice(&e.vectors_len.to_le_bytes());
    out.extend_from_slice(&e.shadow_blocks.to_le_bytes());
    out
}

fn take<const N: usize>(bytes: &[u8], at: &mut usize) -> [u8; N] {
    let mut out = [0; N];
    out.copy_from_slice(&bytes[*at..*at + N]);
    *at += N;
    out
}

/// CON-14: the entry `bytes` stores, or `None` when the record is refused:
/// another length or layout, a zero rules digest, or half a vector log.
#[must_use]
pub fn decode(bytes: &[u8]) -> Option<VersionEntry> {
    if bytes.len() != RECORD_LEN || bytes[0] != LAYOUT {
        return None;
    }
    let mut at = 1;
    let e = VersionEntry {
        version: u32::from_le_bytes(take(bytes, &mut at)),
        activation_height: u64::from_le_bytes(take(bytes, &mut at)),
        features: u128::from_le_bytes(take(bytes, &mut at)),
        binary_hash: take(bytes, &mut at),
        rules_digest: take(bytes, &mut at),
        vectors_root: take(bytes, &mut at),
        vectors_len: u64::from_le_bytes(take(bytes, &mut at)),
        shadow_blocks: u64::from_le_bytes(take(bytes, &mut at)),
    };
    let named = e.rules_digest != [0; 32];
    let log_agrees = (e.vectors_root == [0; 32]) == (e.vectors_len == 0);
    (named && log_agrees).then_some(e)
}

/// CON-14: `L_0 = genesis_id`; `L_n = BLAKE3-derive-key("maya2c rules
/// lineage v1", L_{n-1} ‖ rules_digest_n ‖ activation_height_n (u64 LE))`,
/// over the version entries in height order.
#[must_use]
pub fn lineage(genesis_id: &[u8; 32], entries: &[VersionEntry]) -> [u8; 32] {
    let mut ordered = entries.to_vec();
    ordered.sort_by_key(|e| e.activation_height);
    let mut l = *genesis_id;
    for e in &ordered {
        let mut input = l.to_vec();
        input.extend_from_slice(&e.rules_digest);
        input.extend_from_slice(&e.activation_height.to_le_bytes());
        l = blake3::derive_key(LINEAGE_CONTEXT, &input);
    }
    l
}
