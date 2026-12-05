//! The v5 transfer frame, its signing bytes, its id and the sender address —
//! `spec/01-encoding.md` ENC-1 .. ENC-8 and `spec/02-transactions.md` TX-2, TX-3,
//! TX-7.

use crate::Address;
use crate::balance::Balance;

/// ML-DSA-65 public key (FIPS 204, Table 2).
pub const ML_DSA_65_PK: usize = 1952;
/// ML-DSA-65 signature.
pub const ML_DSA_65_SIG: usize = 3309;
/// SLH-DSA-SHA2-128s public key (FIPS 205, Table 2).
pub const SLH_DSA_128S_PK: usize = 32;
/// SLH-DSA-SHA2-128s signature.
pub const SLH_DSA_128S_SIG: usize = 7856;
/// Hybrid public key: lattice half then hash-based half.
pub const HYBRID_PK: usize = ML_DSA_65_PK + SLH_DSA_128S_PK;
/// Hybrid signature: lattice half then hash-based half.
pub const HYBRID_SIG: usize = ML_DSA_65_SIG + SLH_DSA_128S_SIG;
/// ENC-1: the version byte of a plain transfer.
pub const WIRE_VERSION_TRANSFER: u8 = 5;
/// ENC-6: the largest count a collection prefix may carry.
pub const MAX_COLLECTION_LEN: u64 = 65_536;

const TX_DOMAIN: &[u8] = b"custom-l1-node.tx.v5";
/// TX-6: the suite an untagged (v5/v6) frame signs under, the hybrid `0x30`.
pub const SUITE_HYBRID: u8 = 0x30;
const TXID_DOMAIN: &[u8] = b"custom-l1-node.txid.v1";
/// ENC-8: the authorization kind a plain hybrid transfer's id is hashed under.
const TXID_KIND_HYBRID: u8 = 0;
const ADDRESS_DOMAIN: &[u8] = b"custom-l1-node.address.v3";

/// A transfer's fields, keys and signature as opaque bytes.
#[derive(Clone, Debug)]
pub struct Frame {
    /// `(recipient, amount)`; amounts are 256-bit (ADR-046).
    pub outputs: Vec<(Address, Balance)>,
    /// `HYBRID_PK` bytes.
    pub public_key: Vec<u8>,
    /// Replay counter.
    pub nonce: u64,
    /// TX-7: the last height the transaction may execute at; 0 is no expiry.
    pub valid_until: u64,
    /// TX-7: signed flags; any set bit is refused until an activation.
    pub flags: u8,
    /// `HYBRID_SIG` bytes, or none for an unsigned frame.
    pub signature: Option<Vec<u8>>,
}

/// ENC-3: `u64` count, inputs; `u64` count, then per output `amount_le256 ‖ recipient`.
/// Transfers carry no inputs in the account model.
fn io_section(outputs: &[(Address, Balance)]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(&(outputs.len() as u64).to_le_bytes());
    for (recipient, amount) in outputs {
        out.extend_from_slice(&amount.to_le_bytes());
        out.extend_from_slice(recipient);
    }
    out
}

/// ENC-2: `version ‖ io ‖ public_key ‖ nonce_le64 ‖ valid_until_le64 ‖ flags
/// ‖ signature_flag ‖ [signature]`.
#[must_use]
pub fn encode(frame: &Frame) -> Vec<u8> {
    let mut out = vec![WIRE_VERSION_TRANSFER];
    out.extend(io_section(&frame.outputs));
    out.extend_from_slice(&frame.public_key);
    out.extend_from_slice(&frame.nonce.to_le_bytes());
    out.extend_from_slice(&frame.valid_until.to_le_bytes());
    out.push(frame.flags);
    match &frame.signature {
        Some(sig) => {
            out.push(1);
            out.extend_from_slice(sig);
        }
        None => out.push(0),
    }
    out
}

/// The fields a transfer's signature and id both cover: `io ‖ public_key ‖
/// nonce_le64 ‖ valid_until_le64 ‖ flags` (TX-3, TX-7).
fn body(frame: &Frame) -> Vec<u8> {
    let mut out = io_section(&frame.outputs);
    out.extend_from_slice(&frame.public_key);
    out.extend_from_slice(&frame.nonce.to_le_bytes());
    out.extend_from_slice(&frame.valid_until.to_le_bytes());
    out.push(frame.flags);
    out
}

/// TX-3: what both signatures sign — `domain ‖ chain_tag ‖ version ‖ suite ‖
/// io ‖ public_key ‖ nonce_le64 ‖ valid_until_le64 ‖ flags` (TX-7), where `chain_tag` is the genesis block id of
/// the one chain the signature is valid on (TX-5, ADR-036) and `version ‖
/// suite` is TX-6's signed header (ADR-143).
#[must_use]
pub fn signing_bytes(frame: &Frame, chain_tag: &[u8; 32]) -> Vec<u8> {
    let mut out = TX_DOMAIN.to_vec();
    out.extend_from_slice(chain_tag);
    out.extend_from_slice(&[WIRE_VERSION_TRANSFER, SUITE_HYBRID]);
    out.extend(body(frame));
    out
}

/// ENC-8: a transfer's id is `blake3(txid_domain ‖ 0x00 ‖ io ‖ public_key ‖
/// nonce_le64 ‖ valid_until_le64 ‖ flags ‖ signature)`, the signature omitted
/// when absent. The id names
/// no chain: it only has to be unique within one. Hashing the signature
/// commits the id to one authorization; that is sound only because both
/// schemes sign deterministically, so one payload under one key pair has one id.
#[must_use]
pub fn txid(frame: &Frame) -> [u8; 32] {
    let mut bytes = TXID_DOMAIN.to_vec();
    bytes.push(TXID_KIND_HYBRID);
    bytes.extend(body(frame));
    if let Some(sig) = &frame.signature {
        bytes.extend_from_slice(sig);
    }
    *blake3::hash(&bytes).as_bytes()
}

/// CON-3: what a transfer does, without how it was authorized — ENC-8's
/// preimage with the signature left out.
#[must_use]
pub fn body_id(frame: &Frame) -> [u8; 32] {
    let mut bytes = TXID_DOMAIN.to_vec();
    bytes.push(TXID_KIND_HYBRID);
    bytes.extend(body(frame));
    *blake3::hash(&bytes).as_bytes()
}

/// CON-3: `derive_key("maya2c tx witness v1", suite ‖ hybrid ‖ approvals)`.
/// A v5 frame carries only the hybrid section, `0x01 ‖ signature` or `0x00`;
/// the suite section and the approval count are `0x00`.
#[must_use]
pub fn witness_id(frame: &Frame) -> [u8; 32] {
    let mut bytes = vec![0u8];
    match &frame.signature {
        Some(sig) => {
            bytes.push(1);
            bytes.extend_from_slice(sig);
        }
        None => bytes.push(0),
    }
    bytes.push(0);
    blake3::derive_key(crate::header::TX_WITNESS_CONTEXT, &bytes)
}

/// TX-2: `blake3(address_domain ‖ ml_dsa_pk ‖ slh_dsa_pk)`.
#[must_use]
pub fn address_of(public_key: &[u8]) -> Address {
    let mut bytes = ADDRESS_DOMAIN.to_vec();
    bytes.extend_from_slice(public_key);
    *blake3::hash(&bytes).as_bytes()
}

/// TX-7: the flag bits an activation has turned on. None: bit 0 is reserved
/// for the claim window (spec/11 R11a), so every set bit is refused.
pub const TX_FLAGS_ACTIVE: u8 = 0;

/// TX-7: whether a frame's signed terms let it execute at `height`. The flags
/// come first, because their refusal does not depend on the height; then
/// STF-9 with an optional expiry.
///
/// # Errors
///
/// `"ReservedTxFlags"` for a set bit no activation turned on, else
/// `"Expired"` for a height past a non-zero `valid_until`.
pub fn check_terms(valid_until: u64, flags: u8, height: u64) -> Result<(), &'static str> {
    if flags & !TX_FLAGS_ACTIVE != 0 {
        return Err("ReservedTxFlags");
    }
    crate::stf::check_expiry(valid_until, height, crate::stf::ExpiryRule::Optional)
        .map_err(crate::stf::ExpiryRejection::name)
}
