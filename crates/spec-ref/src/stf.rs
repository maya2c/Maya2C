//! The transfer state transition — `spec/03-state.md` STF-1 .. STF-9 and
//! STF-11.

use std::collections::BTreeMap;

use crate::Address;
use crate::balance::Balance;

/// An account record. An address with no record reads as zero balance, zero
/// nonce (STF-7).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Account {
    /// Balance in base units: 256 bits (ADR-046).
    pub balance: Balance,
    /// Transactions sent.
    pub nonce: u64,
}

/// An ASCII tag zero-padded to an address, as spec/03 STF-11 writes the
/// reserves.
const fn tag(text: &[u8]) -> Address {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < text.len() {
        out[i] = text[i];
        i += 1;
    }
    out
}

/// STF-11: the protocol addresses no key controls, which never send. Taken
/// from the spec text, not from the node: the mining reserve, the fee
/// collector, the fee sink (all zeros) and the promise-bond reserve.
pub const KEYLESS: [Address; 4] = [
    tag(b"maya2c/mining/reserve/v1"),
    tag(b"maya2c/fee/collector/v1"),
    [0; 32],
    tag(b"maya2c/promise/bond/v1"),
];

/// A transfer as the state transition sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transfer {
    /// The address the signing keys hash to (TX-2).
    pub sender: Address,
    /// Whether both signatures verify (TX-1). An input, not computed here.
    pub signature_valid: bool,
    /// Replay counter.
    pub nonce: u64,
    /// `(recipient, amount)` in order; amounts are 256-bit (ADR-046).
    pub outputs: Vec<(Address, Balance)>,
}

/// Why a block is invalid. The names are the spec's error kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    /// TX-1.
    BadSignature,
    /// STF-1.
    InvalidNonce,
    /// STF-2, STF-4, STF-5.
    BalanceOverflow,
    /// STF-3.
    InsufficientBalance,
    /// STF-11.
    KeylessSender,
}

impl Rejection {
    /// The spec's name for it.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::BadSignature => "BadSignature",
            Self::InvalidNonce => "InvalidNonce",
            Self::BalanceOverflow => "BalanceOverflow",
            Self::InsufficientBalance => "InsufficientBalance",
            Self::KeylessSender => "KeylessSender",
        }
    }
}

/// Applies one transfer to `state`, in the order the spec fixes.
///
/// # Errors
///
/// The first rule the transfer breaks.
pub fn apply_transfer(
    state: &mut BTreeMap<Address, Account>,
    tx: &Transfer,
) -> Result<(), Rejection> {
    // STF-11 before everything: a keyless sender is refused whatever its
    // nonce and signatures, so a valid signature for one (a broken scheme)
    // still moves nothing.
    if KEYLESS.contains(&tx.sender) {
        return Err(Rejection::KeylessSender); // STF-11
    }
    // STF-1 before TX-1: the nonce is one read, the signatures are two
    // verifications. The accepted set is the same in either order (the node's
    // `stage_transaction` does nonce first, audit finding 3).
    let mut sender = state.get(&tx.sender).copied().unwrap_or_default();
    if tx.nonce != sender.nonce {
        return Err(Rejection::InvalidNonce); // STF-1
    }
    if !tx.signature_valid {
        return Err(Rejection::BadSignature); // TX-1, before any balance rule
    }
    let mut total = Balance::default();
    for (_, amount) in &tx.outputs {
        total = total
            .checked_add(*amount)
            .ok_or(Rejection::BalanceOverflow)?; // STF-2
    }
    // Outputs, their total and balances are all 256-bit (ADR-046).
    let Some(left) = sender.balance.checked_sub(total) else {
        return Err(Rejection::InsufficientBalance); // STF-3
    };
    sender.balance = left;
    sender.nonce = sender
        .nonce
        .checked_add(1)
        .ok_or(Rejection::BalanceOverflow)?; // STF-4
    state.insert(tx.sender, sender); // STF-6: debit lands before any credit
    for (recipient, amount) in &tx.outputs {
        let mut r = state.get(recipient).copied().unwrap_or_default();
        r.balance = r
            .balance
            .checked_add(*amount)
            .ok_or(Rejection::BalanceOverflow)?; // STF-5
        state.insert(*recipient, r);
    }
    Ok(())
}

/// What a signed action's expiry must satisfy besides not having passed
/// (STF-9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpiryRule {
    /// Zero means no expiry: a transaction.
    Optional,
    /// Non-zero, and at most `max_ahead` blocks past the applying height: a
    /// council action.
    Required {
        /// The furthest an expiry may lie past the applying height.
        max_ahead: u64,
    },
}

/// The spec's names for an expiry rejection (STF-9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpiryRejection {
    /// The applying height is past the last height the signer accepted.
    Expired,
    /// A required expiry is zero.
    ExpiryMissing,
    /// A required expiry lies further ahead than permitted.
    ExpiryTooFar,
}

impl ExpiryRejection {
    /// The spec's name for it.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Expired => "Expired",
            Self::ExpiryMissing => "ExpiryMissing",
            Self::ExpiryTooFar => "ExpiryTooFar",
        }
    }
}

/// STF-9, clauses in the spec's order: a required expiry is present, the
/// expiry has not passed, and a required expiry is within its horizon.
///
/// # Errors
///
/// The first clause the expiry breaks.
pub fn check_expiry(
    valid_until: u64,
    height: u64,
    rule: ExpiryRule,
) -> Result<(), ExpiryRejection> {
    let required = matches!(rule, ExpiryRule::Required { .. });
    if valid_until == 0 && required {
        return Err(ExpiryRejection::ExpiryMissing); // STF-9 (1)
    }
    if valid_until != 0 && height > valid_until {
        return Err(ExpiryRejection::Expired); // STF-9 (2)
    }
    if let ExpiryRule::Required { max_ahead } = rule {
        // Compared as `height + max_ahead`, widened so neither side wraps.
        // Measured from the applying height, so it bounds the remaining
        // window, not the age of the signature (spec/03 STF-9 note).
        if u128::from(valid_until) > u128::from(height) + u128::from(max_ahead) {
            return Err(ExpiryRejection::ExpiryTooFar); // STF-9 (3)
        }
    }
    Ok(())
}

/// STF-8: a block applies every transfer in order, or none of them.
///
/// # Errors
///
/// The index and rule of the first transfer that fails; `state` is then
/// returned unchanged because the caller's copy was never touched.
pub fn apply_block(
    state: &BTreeMap<Address, Account>,
    block: &[Transfer],
) -> Result<BTreeMap<Address, Account>, (usize, Rejection)> {
    let mut next = state.clone();
    for (index, tx) in block.iter().enumerate() {
        apply_transfer(&mut next, tx).map_err(|r| (index, r))?;
    }
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_funded_keyless_sender_with_valid_signatures_moves_nothing() {
        for reserve in KEYLESS {
            let mut state = BTreeMap::new();
            let funded = Account {
                balance: Balance::from(1_000u64),
                nonce: 0,
            };
            state.insert(reserve, funded);
            let tx = Transfer {
                sender: reserve,
                signature_valid: true,
                nonce: 0,
                outputs: vec![([7; 32], Balance::from(1u64))],
            };
            assert_eq!(
                apply_transfer(&mut state, &tx),
                Err(Rejection::KeylessSender)
            );
            assert_eq!(state.get(&reserve), Some(&funded));
        }
    }
}
