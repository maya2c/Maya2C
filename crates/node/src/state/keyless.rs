//! Protocol addresses nobody holds a key for, and the rule that none of them
//! ever sends (`spec/03-state.md` STF-11, ADR-157).
//!
//! Each address below holds value the protocol moves by its own rules: the
//! unissued supply, the fee collector, the burn sink, and the promise-bond
//! reserve. None is the hash of a key pair, so today no signature can spend
//! from one. That guarantee rests on the address hash alone, and a hash
//! weakness, a suite added later whose address derivation is careless, or a
//! policy format that lets a sender name its own address would turn it into a
//! spendable account holding the chain's reserves. STF-11 makes the property a
//! rule rather than a consequence: a transaction whose derived sender is on
//! this list is invalid whatever its signatures say.
//!
//! The list is compiled, not stored, so every node refuses the same senders
//! from block 0 and no governance action can remove an entry. Adding one is a
//! consensus change with its own vector.

use crate::error::{NodeError, Result};
use crate::state::account::Address;
use crate::state::fees::FEE_COLLECTOR;
use crate::state::mining::MINING_RESERVE;
use crate::state::shielded::FEE_SINK;

/// An ASCII tag, zero-padded to an address: the same form as
/// [`MINING_RESERVE`] and [`FEE_COLLECTOR`]. A tag longer than an address is a
/// compile error (the index runs past the array in const evaluation).
const fn padded(tag: &[u8]) -> Address {
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < tag.len() {
        out[i] = tag[i];
        i += 1;
    }
    out
}

/// The promise-bond reserve (hook X14). ASCII `maya2c/promise/bond/v1`,
/// zero-padded like the other reserves: readable in an explorer and not the
/// hash of any key pair. Whether genesis funds it, and with how much, is a
/// separate decision; the address never sends either way.
pub const PROMISE_BOND: Address = padded(b"maya2c/promise/bond/v1");

/// Every address that may never be a transaction's sender (STF-11).
pub const KEYLESS: [Address; 4] = [MINING_RESERVE, FEE_COLLECTOR, FEE_SINK, PROMISE_BOND];

/// Whether `address` is one of the [`KEYLESS`] protocol addresses.
#[must_use]
pub fn is_keyless(address: &Address) -> bool {
    KEYLESS.contains(address)
}

/// STF-11: refuses a keyless protocol address as a transaction's sender.
///
/// # Errors
///
/// [`NodeError::KeylessSender`] when `sender` is in [`KEYLESS`].
pub fn check_sender(sender: &Address) -> Result<()> {
    if is_keyless(sender) {
        return Err(NodeError::KeylessSender {
            address: hex::encode(sender),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn promise_bond_is_its_padded_tag() {
        let tag = b"maya2c/promise/bond/v1";
        assert_eq!(&PROMISE_BOND[..tag.len()], tag);
        assert!(PROMISE_BOND[tag.len()..].iter().all(|b| *b == 0));
    }

    #[test]
    fn the_list_has_no_duplicates() {
        for (i, a) in KEYLESS.iter().enumerate() {
            for b in &KEYLESS[i + 1..] {
                assert_ne!(a, b, "two keyless entries are the same address");
            }
        }
    }
}
