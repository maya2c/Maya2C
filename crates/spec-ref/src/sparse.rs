//! The sparse accounts root — `spec/03-state.md` ROOT-6.
//!
//! Written from the spec text, not from `maya-stateless-core`, which the node
//! uses: a bug copied from the thing under test is a bug the vectors cannot
//! see.

use std::collections::BTreeMap;

use crate::Address;
use crate::stf::Account;

/// ROOT-6: the leaf's Blake3 `derive_key` context.
const LEAF_CONTEXT: &str = "maya2c stateless-core leaf v1";
/// ROOT-6: the internal node's Blake3 `derive_key` context.
const INTERNAL_CONTEXT: &str = "maya2c stateless-core internal v1";
/// Bits in an address, and so the deepest level a split can happen at.
const KEY_BITS: usize = 256;

/// ROOT-6: an account's value is ROOT-1's stored record,
/// `balance_u256_le ‖ nonce_u64_le ‖ auth_kind_u8` (41 bytes, ADR-155; kind 0
/// for every account here), and its leaf is
/// `blake3::derive_key(LEAF, address ‖ value)`.
#[must_use]
pub fn leaf(address: &Address, account: &Account) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(LEAF_CONTEXT);
    hasher.update(address);
    hasher.update(&account.balance.to_le_bytes());
    hasher.update(&account.nonce.to_le_bytes());
    hasher.update(&[0x00]);
    *hasher.finalize().as_bytes()
}

/// ROOT-6: `blake3::derive_key(INTERNAL, left ‖ right)`.
#[must_use]
pub fn internal(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(INTERNAL_CONTEXT);
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

/// Bit `depth` of `address`, the most significant bit of byte 0 first.
fn bit(address: &Address, depth: usize) -> bool {
    address[depth / 8] & (0x80 >> (depth % 8)) != 0
}

/// ROOT-6: the root of the subtree at `depth` holding `accounts`. None is 32
/// zero bytes; one is its leaf, at whatever depth; two or more split on bit
/// `depth`, and the node is `internal(left, right)` even when one side is
/// empty, so every level down to the split is hashed.
fn subtree(accounts: &[(&Address, &Account)], depth: usize) -> [u8; 32] {
    match accounts {
        [] => [0; 32],
        [(address, account)] => leaf(address, account),
        _ => {
            debug_assert!(depth < KEY_BITS, "distinct addresses split above 256 bits");
            let (right, left): (Vec<_>, Vec<_>) = accounts
                .iter()
                .copied()
                .partition(|(address, _)| bit(address, depth));
            internal(&subtree(&left, depth + 1), &subtree(&right, depth + 1))
        }
    }
}

/// ROOT-6: the sparse accounts root of `accounts`.
#[must_use]
pub fn accounts_root(accounts: &BTreeMap<Address, Account>) -> [u8; 32] {
    let all: Vec<_> = accounts.iter().collect();
    subtree(&all, 0)
}
