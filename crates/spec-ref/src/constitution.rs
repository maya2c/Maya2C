//! `spec/11-registry.md` R13 CNS-3: the post-quantum family floor.
//!
//! Written from the spec text, not the node. The suites mainnet permits are
//! the live signing rows of R14 other than Ed25519 (`0x01`, devnet and legacy
//! only). A suite's family is its id's high nibble: `0x1_` lattice, `0x2_`
//! hash-based; hybrids (`0x3_`) count toward neither. A schedule meets the
//! floor when each family keeps a permitted suite that no sunset names. The
//! emergency flag does not count, and the order of the sunsets does not
//! matter.

/// R14: the signature suites mainnet permits at genesis.
pub const MAINNET_SUITES: [u8; 5] = [0x10, 0x11, 0x20, 0x21, 0x30];

/// R14: the high nibbles of the two single-assumption families.
const FAMILIES: [u8; 2] = [0x1, 0x2];

/// CNS-3: whether a schedule whose sunsets name `sunset_suites` (every one
/// counted as in effect) leaves both families a live suite.
#[must_use]
pub fn family_floor_holds(sunset_suites: &[u8]) -> bool {
    FAMILIES.iter().all(|family| {
        MAINNET_SUITES
            .iter()
            .any(|suite| suite >> 4 == *family && !sunset_suites.contains(suite))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_suite_per_family_is_enough_and_none_is_not() {
        assert!(family_floor_holds(&[]));
        assert!(family_floor_holds(&[0x10, 0x20, 0x30]));
        assert!(!family_floor_holds(&[0x20, 0x21]));
        assert!(!family_floor_holds(&[0x11, 0x10]));
        assert!(family_floor_holds(&[0x01]));
    }
}
