//! The launch phase: the format-freeze height, and the one-operator launch it
//! allows (owner decisions 2026-11-30 #1 and #3).
//!
//! A value-bearing chain starts in a launch phase. History is permanent from
//! block zero, but until the format-freeze height a format can still be fixed
//! by a coordinated restart, and the genesis says so by naming the height
//! (CON-22). The height is carried to `ChainConfig::format_freeze_height` so
//! that a rule written later to bind at the freeze reads the committed value.
//!
//! The first consumer is the operator floor (STK-25). Five distinct
//! operators is the fewest at which the 20% operator weight cap can hold
//! (STK-16), and before this a value-bearing genesis had to bond five. A
//! launch run by one operator could only meet that by inventing four more
//! addresses, which would make the genesis lie about who runs the chain. So
//! a genesis whose freeze height is above zero may bond exactly one operator
//! provided it names that operator in `bft.staking.single_operator`, where
//! anyone reading the file sees it.
//!
//! What is enforced, exactly: the genesis is judged at height 0 against its
//! freeze height ([`check_operator_floor`] with `height = 0`). Nothing checks
//! the operator count while the chain runs, so a chain can cross `F` with one
//! operator and no block is refused for it. The in-run check at `F` is NOT
//! BUILT: whether a node halts, refuses blocks or does something else there
//! changes liveness and waits on a written owner decision. The function takes
//! `height` so that check can reuse it.
//!
//! The height is bounded above by [`MAX_FORMAT_FREEZE_HEIGHT`] on a
//! value-bearing chain, so a genesis cannot make the one-operator exception
//! permanent by naming `u64::MAX`.
//!
//! Both values are folded into the genesis id only when set, so every
//! genesis written before keeps the id it always had.

use std::collections::BTreeSet;

use crate::error::{NodeError, Result};
use crate::state::Address;

use super::MIN_VALUE_BEARING_OPERATORS;

/// Highest format-freeze height a value-bearing genesis may name (CON-22).
///
/// It is the schedule horizon every other genesis-committed lever already
/// obeys (`MAX_SCHEDULE_HORIZON_BLOCKS`, about one year at one block per
/// second, ADR-082 H1). A launch phase is the window in which formats can
/// still be repaired by a coordinated restart; one that could run longer than
/// any lever may be scheduled ahead would leave the one-operator exception
/// standing indefinitely. This is a ceiling, not a target: the genesis names
/// the real height, and the owner may set a lower bound (ADR-082 amendment
/// 2026-12-06).
pub const MAX_FORMAT_FREEZE_HEIGHT: u64 = maya_governance::limits::MAX_SCHEDULE_HORIZON_BLOCKS;

// `xtask genesis-check` holds this value as a literal, because xtask does not
// link the node: moving the horizon without moving that copy fails here.
const _: () = assert!(MAX_FORMAT_FREEZE_HEIGHT == 31_536_000);

/// Checks a value-bearing genesis's format-freeze height (CON-22): named
/// (non-zero) and at most [`MAX_FORMAT_FREEZE_HEIGHT`].
///
/// # Errors
///
/// [`NodeError::Decode`] naming the bound that failed.
pub fn check_format_freeze_height(format_freeze_height: u64) -> Result<()> {
    if format_freeze_height == 0 {
        return Err(NodeError::Decode(
            "a value-bearing chain must name format_freeze_height, the height at which its \
             launch phase ends (CON-22)"
                .to_string(),
        ));
    }
    if format_freeze_height > MAX_FORMAT_FREEZE_HEIGHT {
        return Err(NodeError::Decode(format!(
            "format_freeze_height {format_freeze_height} is above {MAX_FORMAT_FREEZE_HEIGHT}: a \
             launch phase may not outlast the schedule horizon (CON-22)"
        )));
    }
    Ok(())
}

/// Whether a genesis leaves the format-freeze height unset (zero), so that
/// the field is neither written nor hashed.
#[allow(clippy::trivially_copy_pass_by_ref)] // serde's `skip_serializing_if` passes a reference
#[must_use]
pub const fn is_unset(format_freeze_height: &u64) -> bool {
    *format_freeze_height == 0
}

/// Whether the operator floor binds at `height` (STK-25): at and after the
/// format-freeze height. A freeze height of zero means the floor binds from
/// genesis, which is the rule every chain ran before the launch phase.
#[must_use]
pub const fn operator_floor_binds(height: u64, format_freeze_height: u64) -> bool {
    height >= format_freeze_height
}

/// Whether `height` falls in a disclosed one-operator launch (STK-25): before
/// the format-freeze height, exactly one distinct operator bonded, and
/// `disclosed` names it. The seat count STK-17 requires of a value-bearing
/// genesis (seven seats, STK-24) is waived exactly here, as the operator floor
/// is: one operator is one party whatever seats the seat floor gives it, so
/// seven seats would protect nothing, and asking for them would only make the
/// genesis invent operators.
#[must_use]
pub fn one_operator_launch(
    height: u64,
    format_freeze_height: u64,
    operators: &BTreeSet<Address>,
    disclosed: Option<&Address>,
) -> bool {
    !operator_floor_binds(height, format_freeze_height)
        && operators.len() == 1
        && disclosed.is_some_and(|named| operators.first() == Some(named))
}

/// Checks a value-bearing chain's distinct bond operators at `height`
/// (STK-25).
///
/// The node calls it once, on the genesis, with `height = 0`
/// (`staking_rules::check_committee`). No caller passes a running height yet;
/// the in-run check at the freeze height is NOT BUILT (module docs).
///
/// At and after `format_freeze_height` at least
/// [`MIN_VALUE_BEARING_OPERATORS`] are required and no single-operator
/// disclosure may stand. Before it, the same holds, or else exactly one
/// operator is bonded and `disclosed` names it.
///
/// # Errors
///
/// [`NodeError::Decode`] naming the rule that failed.
pub fn check_operator_floor(
    height: u64,
    format_freeze_height: u64,
    operators: &BTreeSet<Address>,
    disclosed: Option<&Address>,
) -> Result<()> {
    let refuse = |reason: String| Err(NodeError::Decode(reason));
    let count = operators.len();
    if count >= MIN_VALUE_BEARING_OPERATORS {
        return match disclosed {
            None => Ok(()),
            Some(_) => refuse(format!(
                "bft.staking.single_operator is named but the genesis bonds {count} distinct \
                 operators: the disclosure must describe the chain as it is"
            )),
        };
    }
    if operator_floor_binds(height, format_freeze_height) {
        return refuse(format!(
            "a value-bearing chain bonds at least {MIN_VALUE_BEARING_OPERATORS} distinct operators \
             at and after the format-freeze height {format_freeze_height}, below which the 20% \
             operator weight cap cannot hold; at height {height} it bonds {count}"
        ));
    }
    match (operators.first(), disclosed) {
        (Some(only), Some(named)) if count == 1 && only == named => Ok(()),
        (Some(only), Some(_)) if count == 1 => refuse(format!(
            "bft.staking.single_operator does not name the one bonded operator {}",
            hex::encode(only)
        )),
        _ if count == 1 => refuse(
            "a value-bearing chain bonded by one operator before the format-freeze height must \
             name it in bft.staking.single_operator"
                .to_string(),
        ),
        _ => refuse(format!(
            "before the format-freeze height a value-bearing chain bonds either one disclosed \
             operator or at least {MIN_VALUE_BEARING_OPERATORS} distinct operators; this genesis \
             bonds {count}"
        )),
    }
}

/// Folds the launch phase into the genesis id: the format-freeze height when
/// non-zero, then the disclosed single operator when named. Each is absent
/// from the hash when unset, so earlier ids are unchanged.
#[must_use]
pub fn commitment(
    base: [u8; 32],
    format_freeze_height: u64,
    single_operator: Option<&Address>,
) -> [u8; 32] {
    let base = if format_freeze_height == 0 {
        base
    } else {
        let mut h = blake3::Hasher::new_derive_key("maya2c genesis format freeze height v1");
        h.update(&base);
        h.update(&format_freeze_height.to_le_bytes());
        *h.finalize().as_bytes()
    };
    let Some(operator) = single_operator else {
        return base;
    };
    let mut h = blake3::Hasher::new_derive_key("maya2c genesis single operator v1");
    h.update(&base);
    h.update(operator);
    *h.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    const FREEZE: u64 = 1_000;

    fn ops(n: u8) -> BTreeSet<Address> {
        (1..=n).map(|i| [i; 32]).collect()
    }

    #[test]
    fn one_disclosed_operator_is_accepted_until_the_freeze_height_and_refused_at_it() {
        let one = ops(1);
        let named = [1u8; 32];
        check_operator_floor(FREEZE - 1, FREEZE, &one, Some(&named))
            .expect("one disclosed operator before the freeze");
        check_operator_floor(0, FREEZE, &one, Some(&named)).expect("at genesis");
        let err = check_operator_floor(FREEZE, FREEZE, &one, Some(&named))
            .unwrap_err()
            .to_string();
        assert!(err.contains("at least 5 distinct"), "{err}");
        assert!(check_operator_floor(FREEZE + 1, FREEZE, &one, Some(&named)).is_err());
    }

    #[test]
    fn the_one_operator_launch_holds_before_the_freeze_height_and_ends_at_it() {
        let one = ops(1);
        let named = [1u8; 32];
        assert!(one_operator_launch(0, FREEZE, &one, Some(&named)));
        assert!(one_operator_launch(FREEZE - 1, FREEZE, &one, Some(&named)));
        assert!(!one_operator_launch(FREEZE, FREEZE, &one, Some(&named)));
        assert!(!one_operator_launch(FREEZE + 1, FREEZE, &one, Some(&named)));
        // No launch phase, no disclosure, a wrong name, or more operators.
        assert!(!one_operator_launch(0, 0, &one, Some(&named)));
        assert!(!one_operator_launch(0, FREEZE, &one, None));
        assert!(!one_operator_launch(0, FREEZE, &one, Some(&[9u8; 32])));
        assert!(!one_operator_launch(0, FREEZE, &ops(2), Some(&named)));
    }

    #[test]
    fn a_value_bearing_freeze_height_is_named_and_at_most_the_schedule_horizon() {
        let err = check_format_freeze_height(0).unwrap_err().to_string();
        assert!(err.contains("must name format_freeze_height"), "{err}");
        check_format_freeze_height(1).expect("smallest named height");
        check_format_freeze_height(MAX_FORMAT_FREEZE_HEIGHT).expect("the ceiling itself");
        let err = check_format_freeze_height(MAX_FORMAT_FREEZE_HEIGHT + 1)
            .unwrap_err()
            .to_string();
        assert!(err.contains("schedule horizon"), "{err}");
        // The value that would make the one-operator exception permanent.
        assert!(check_format_freeze_height(u64::MAX).is_err());
    }

    #[test]
    fn five_operators_pass_on_both_sides_of_the_freeze_height() {
        for height in [0, FREEZE - 1, FREEZE, u64::MAX] {
            check_operator_floor(height, FREEZE, &ops(5), None).expect("five operators");
        }
    }

    #[test]
    fn a_freeze_height_of_zero_keeps_the_floor_from_genesis() {
        assert!(operator_floor_binds(0, 0));
        assert!(check_operator_floor(0, 0, &ops(1), Some(&[1u8; 32])).is_err());
    }

    #[test]
    fn the_one_operator_launch_must_name_the_operator_it_bonds() {
        let one = ops(1);
        let err = check_operator_floor(0, FREEZE, &one, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("must name it"), "{err}");
        let err = check_operator_floor(0, FREEZE, &one, Some(&[9u8; 32]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not name"), "{err}");
    }

    #[test]
    fn two_to_four_operators_are_refused_before_the_freeze_too() {
        // Only the honest one-operator launch is excused; a few operators
        // that cannot hold the cap are not, disclosed or not.
        for n in 2..5 {
            assert!(
                check_operator_floor(0, FREEZE, &ops(n), None).is_err(),
                "{n}"
            );
            assert!(
                check_operator_floor(0, FREEZE, &ops(n), Some(&[1u8; 32])).is_err(),
                "{n}"
            );
        }
    }

    #[test]
    fn a_disclosure_beside_five_operators_is_refused() {
        let err = check_operator_floor(0, FREEZE, &ops(5), Some(&[1u8; 32]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("describe the chain as it is"), "{err}");
    }

    #[test]
    fn the_commitment_changes_only_with_what_is_set() {
        let base = [7u8; 32];
        assert_eq!(commitment(base, 0, None), base);
        let frozen = commitment(base, FREEZE, None);
        assert_ne!(frozen, base);
        assert_ne!(commitment(base, FREEZE + 1, None), frozen);
        let named = commitment(base, FREEZE, Some(&[1u8; 32]));
        assert_ne!(named, frozen);
        assert_ne!(commitment(base, FREEZE, Some(&[2u8; 32])), named);
    }
}
