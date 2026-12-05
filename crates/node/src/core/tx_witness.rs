//! A transaction's witness id: the half of its block leaf that says how it
//! was authorized (CON-3, hook X11, ADR-171).
//!
//! Its own file so `transaction.rs` stays about the frame; the other half,
//! [`Transaction::body_id`], lives beside the txid it shares a preimage with.

use crate::core::transaction::Transaction;

/// Key-derivation context of [`Transaction::witness_id`] (CON-3). Keyed, not a
/// prefix, so no id preimage, which starts with the txid domain, can be read
/// as a witness or the other way round.
pub const TX_WITNESS_CONTEXT: &str = "maya2c tx witness v1";

impl Transaction {
    /// How the transaction was authorized (CON-3): BLAKE3 keyed with
    /// [`TX_WITNESS_CONTEXT`] over the frame's three authorization sections,
    /// each exactly as the wire writes it and `0x00` when the frame has none:
    ///
    /// ```text
    /// suite     = 0x00 | 0x01 ‖ sig_len:u32le ‖ sig              (v7)
    /// hybrid    = 0x00 | 0x01 ‖ ml_dsa_sig ‖ slh_dsa_sig        (v5, v6)
    /// approvals = count:u8 ‖ (index:u8 ‖ sig_len:u32le ‖ sig)*  (v8)
    /// ```
    ///
    /// Unlike the id, this covers a v8 frame's approvals, in the strictly
    /// increasing member order the decoder already enforces: so two quorums
    /// signing one spend share a txid but not a leaf, and a relay cannot file
    /// other approvals under an honest header (invariant 24).
    #[must_use]
    pub fn witness_id(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_derive_key(TX_WITNESS_CONTEXT);
        match self.suite_auth.as_ref().and_then(|a| a.signature.as_ref()) {
            Some(signature) => {
                hasher.update(&[1]);
                hasher.update(&witness_len(signature.len()));
                hasher.update(signature);
            }
            None => {
                hasher.update(&[0]);
            }
        }
        match &self.signature {
            Some(signature) => {
                hasher.update(&[1]);
                hasher.update(&signature.lattice);
                hasher.update(&signature.hash_based);
            }
            None => {
                hasher.update(&[0]);
            }
        }
        let approvals = self.multisig.as_ref().map_or(&[][..], |a| a.approvals());
        // `MultisigAuth` holds the count to the policy's key count (≤ 16).
        hasher.update(&[u8::try_from(approvals.len()).unwrap_or(u8::MAX)]);
        for approval in approvals {
            hasher.update(&[approval.index]);
            hasher.update(&witness_len(approval.signature.len()));
            hasher.update(&approval.signature);
        }
        *hasher.finalize().as_bytes()
    }
}

/// A signature length as the v7 and v8 frames write it. Registry lengths fit
/// in a `u32`; saturating keeps an impossible one from panicking in a hash.
fn witness_len(len: usize) -> [u8; 4] {
    u32::try_from(len).unwrap_or(u32::MAX).to_le_bytes()
}
