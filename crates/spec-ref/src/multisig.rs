//! The v8 (m-of-n multisig) transfer frame, as far as CON-3 needs it: its
//! wire bytes, its id and the two halves of its block leaf —
//! `spec/01-encoding.md` ENC-1, ENC-8 and `spec/05-consensus.md` CON-3.
//!
//! The policy is opaque bytes here (`m ‖ n ‖ (suite ‖ key)*`); this crate
//! checks no signature and parses no key. What it pins is which bytes the id
//! and the leaf cover: the id leaves the approvals out, so any quorum of one
//! spend has one id, and the leaf takes them in, so the header binds which
//! quorum signed.

use crate::Address;
use crate::balance::Balance;

/// ENC-1: the version byte of a multisig frame.
pub const WIRE_VERSION_MULTISIG: u8 = 8;
const TXID_DOMAIN: &[u8] = b"custom-l1-node.txid.v1";
/// ENC-8: the authorization kind a multisig id is hashed under.
const TXID_KIND_MULTISIG: u8 = 8;

/// A v8 transfer with no inputs, its policy and approvals as opaque bytes.
#[derive(Clone, Debug)]
pub struct MultisigFrame {
    /// `(recipient, amount)`; amounts are 256-bit (ADR-046).
    pub outputs: Vec<(Address, Balance)>,
    /// The encoded policy, `m ‖ n ‖ (suite ‖ key)*`.
    pub policy: Vec<u8>,
    /// Replay counter.
    pub nonce: u64,
    /// TX-7: the last height the transaction may execute at; 0 is no expiry.
    pub valid_until: u64,
    /// TX-7: signed flags.
    pub flags: u8,
    /// `(member index, signature)`, in strictly increasing member index — the
    /// only order a frame decodes in.
    pub approvals: Vec<(u8, Vec<u8>)>,
}

/// `io ‖ policy ‖ nonce_le64 ‖ valid_until_le64 ‖ flags`: what every approver
/// signs after the signed header, and what the id covers. A transfer appends
/// no payload.
fn body(frame: &MultisigFrame) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(&(frame.outputs.len() as u64).to_le_bytes());
    for (recipient, amount) in &frame.outputs {
        out.extend_from_slice(&amount.to_le_bytes());
        out.extend_from_slice(recipient);
    }
    out.extend_from_slice(&frame.policy);
    out.extend_from_slice(&frame.nonce.to_le_bytes());
    out.extend_from_slice(&frame.valid_until.to_le_bytes());
    out.push(frame.flags);
    out
}

/// The approvals section as the frame writes it:
/// `count_u8 ‖ (index_u8 ‖ sig_len_u32le ‖ sig)*`.
fn approvals(frame: &MultisigFrame) -> Vec<u8> {
    let mut out = vec![u8::try_from(frame.approvals.len()).expect("at most 16 approvals")];
    for (index, sig) in &frame.approvals {
        out.push(*index);
        out.extend_from_slice(
            &u32::try_from(sig.len())
                .expect("signature fits a u32")
                .to_le_bytes(),
        );
        out.extend_from_slice(sig);
    }
    out
}

/// ENC-1: `8 ‖ body ‖ approvals ‖ has_payload (0)`.
#[must_use]
pub fn encode(frame: &MultisigFrame) -> Vec<u8> {
    let mut out = vec![WIRE_VERSION_MULTISIG];
    out.extend(body(frame));
    out.extend(approvals(frame));
    out.push(0);
    out
}

/// ENC-8: `blake3(txid_domain ‖ 0x08 ‖ body)`. No approval is hashed.
#[must_use]
pub fn txid(frame: &MultisigFrame) -> [u8; 32] {
    body_id(frame)
}

/// CON-3: the id preimage with every signature left out. A v8 id hashes no
/// signature, so its `body_id` is its txid.
#[must_use]
pub fn body_id(frame: &MultisigFrame) -> [u8; 32] {
    let mut bytes = TXID_DOMAIN.to_vec();
    bytes.push(TXID_KIND_MULTISIG);
    bytes.extend(body(frame));
    *blake3::hash(&bytes).as_bytes()
}

/// CON-3: `derive_key("maya2c tx witness v1", 0x00 ‖ 0x00 ‖ approvals)` — no
/// suite section, no hybrid section, then the approvals as the frame writes
/// them.
#[must_use]
pub fn witness_id(frame: &MultisigFrame) -> [u8; 32] {
    let mut bytes = vec![0u8, 0u8];
    bytes.extend(approvals(frame));
    blake3::derive_key(crate::header::TX_WITNESS_CONTEXT, &bytes)
}
