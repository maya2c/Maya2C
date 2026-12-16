//! The hash a block header is computed under (CON-16, ADR-143), named by the
//! high nibble of the header's version byte.
//!
//! A module of its own, not a type inside `block.rs`, so that the code that
//! will define a second hash (a SHA3-256 shadow root, hook X2) imports the id
//! without editing the block layout. The numbers are the hash-id table in
//! `spec/11-registry.md` (R10); `reservation_table_tests.rs` holds this type
//! to that table.

/// Hash id of SHA3-256, reserved for a shadow state root (hook X2,
/// `spec/11-registry.md` R10).
///
/// Named so the number is held here and nowhere else, but not a [`HashId`]
/// variant: [`HashId::from_byte`] refuses it until a build that computes
/// SHA3-256 under a header defines the variant and schedules it. A header
/// naming it before then is a decode error, never a fallback to BLAKE3.
pub const RESERVED_SHA3_256: u8 = 1;

/// The largest value the version byte's high nibble can hold.
pub const MAX_HASH_ID: u8 = 0x0F;

/// The hash a header's block id, proof-of-work seed, `tx_root` and
/// `state_root` are computed under: the high nibble of its version byte.
///
/// Closed, like `SuiteId` (invariant 29): an unknown id is a decode error,
/// never a fallback, because a hash some nodes know and others do not is a
/// fork. A migration off BLAKE3 (`docs/CRYPTO_WATCH.md` §4) defines a new id
/// and schedules it; it never changes what 0 means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum HashId {
    /// BLAKE3, the only hash this build computes.
    Blake3 = 0,
}

impl HashId {
    /// The id named by `byte`.
    ///
    /// # Errors
    ///
    /// The byte itself, when it names no hash this build computes. That
    /// includes [`RESERVED_SHA3_256`] until its activation.
    pub const fn from_byte(byte: u8) -> std::result::Result<Self, u8> {
        match byte {
            0 => Ok(Self::Blake3),
            other => Err(other),
        }
    }

    /// The id's byte value.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        self as u8
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_blake3_is_computed_and_the_sha3_reservation_is_refused() {
        assert_eq!(HashId::from_byte(0), Ok(HashId::Blake3));
        assert_eq!(HashId::from_byte(RESERVED_SHA3_256), Err(RESERVED_SHA3_256));
        for byte in 1..=MAX_HASH_ID {
            assert_eq!(HashId::from_byte(byte), Err(byte));
        }
    }
}
