//! The random tip a wallet adds to a fee it chooses (hook X6,
//! `docs/wallet-fee-tip.md`).
//!
//! Every builder that puts a fee on a person's own transaction draws its tip
//! here: the command-line wallet (`l1_wallet::guard`), the desktop wallet core
//! (`maya_wallet_core::payment`), the assistant's transfer draft (`maya2c-mcp`)
//! and the swap watcher (`htlc-watcher`, through `l1_wallet::guard`). One
//! definition, so the width cannot drift between them.
//!
//! Adding a uniform value below `2^FEE_TIP_BITS` makes a fee's low
//! `FEE_TIP_BITS` bits uniform whatever the quote was. A later keyed wallet
//! signal can only hide in those bits if every launch-wallet fee has carried
//! random ones from block 1.
//!
//! The tip is not key material and needs no health-tested pool: it is spent in
//! the clear the moment the transaction is published. It must still come from
//! the OS generator, and a failure is an error rather than a fixed tip, because
//! a constant tip would mark the transaction out from every other.

use crate::EntropyError;

/// Width of the tip, in bits. The tip is drawn as one `u32`, so it is below
/// `2^32` base units: under `4.3 x 10^-15` MAYA at 24 decimals (ADR-068).
pub const FEE_TIP_BITS: u32 = u32::BITS;

/// A uniformly random fee tip in `[0, 2^FEE_TIP_BITS)` base units, from the OS.
///
/// # Errors
///
/// [`EntropyError::SourceFailed`] when the OS has no entropy to give.
pub fn fee_tip() -> Result<u32, EntropyError> {
    // One u32: FEE_TIP_BITS is u32::BITS, so the draw and the bound agree.
    let mut bytes = [0u8; size_of::<u32>()];
    getrandom::fill(&mut bytes)
        .map_err(|e| EntropyError::SourceFailed(format!("os, for the fee tip: {e}")))?;
    Ok(u32::from_le_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_width_is_the_width_of_the_draw() {
        assert_eq!(FEE_TIP_BITS, 32);
        assert_eq!(FEE_TIP_BITS, u32::BITS);
    }

    #[test]
    fn draws_vary() {
        // 64 draws of 32 bits all equal has probability 2^-2016: a failure
        // means the source is stuck, not unlucky.
        let first = fee_tip().expect("os entropy");
        assert!((0..64).any(|_| fee_tip().expect("os entropy") != first));
    }
}
