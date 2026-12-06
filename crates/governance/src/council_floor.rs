//! The compiled floor a security-council rotation may never go below (owner
//! decision 18, 2026-11-30).
//!
//! A rotation is approved by the council in force, so a captured or careless
//! quorum could otherwise hand itself a smaller one: a 2-of-3 council rotating
//! to a 1-of-1 key turns a threshold of people into a single key. Three rules,
//! all on numbers, so the check is pure and every node reaches the same verdict
//! from the record and the action alone:
//!
//! - at least [`MIN_COUNCIL_MEMBERS`] members;
//! - a threshold of at least `min(current, genesis)`, so a council that grew
//!   past its genesis size may return to it, and never below it;
//! - a threshold that drops by at most one per rotation, so a large council
//!   steps down one rotation (one rotation lead) at a time.
//!
//! The strict-majority rule (`threshold * 2 > members`) is the node's
//! `check_member_set`, applied to genesis and to every rotation; this module
//! adds only what it cannot see, the previous and the genesis threshold.
//!
//! The decision names the inputs and not where the genesis threshold is kept:
//! wiring the check into the rotation path (`state/council.rs`, on PR #544)
//! needs the genesis threshold in state, which is that PR's to add.

use core::fmt;

/// Fewest members a rotated council may have. With the strict majority this
/// means at least two approvals per action, whoever holds the keys.
pub const MIN_COUNCIL_MEMBERS: usize = 3;

/// Why a rotation breaks the floor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CouncilFloorError {
    /// Fewer than [`MIN_COUNCIL_MEMBERS`] members.
    TooFewMembers {
        /// Members the rotation names.
        members: usize,
    },
    /// The new threshold is below `min(current, genesis)`.
    BelowGenesisFloor {
        /// Threshold the rotation names.
        new: u8,
        /// The floor it had to meet.
        floor: u8,
    },
    /// The new threshold is more than one below the current one.
    DropsTooFast {
        /// Threshold in force.
        current: u8,
        /// Threshold the rotation names.
        new: u8,
    },
}

impl fmt::Display for CouncilFloorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooFewMembers { members } => write!(
                f,
                "a council of {members} members; at least {MIN_COUNCIL_MEMBERS}"
            ),
            Self::BelowGenesisFloor { new, floor } => write!(
                f,
                "threshold {new} is below {floor}, the lower of the current and the genesis threshold"
            ),
            Self::DropsTooFast { current, new } => write!(
                f,
                "threshold {current} -> {new} drops by more than one in one rotation"
            ),
        }
    }
}

/// Whether a rotation to `new_threshold` of `new_members` keeps the floor,
/// given the threshold in force and the one genesis set.
///
/// # Errors
///
/// The first rule the rotation breaks, in the order the module lists them.
pub const fn check_rotation_floor(
    genesis_threshold: u8,
    current_threshold: u8,
    new_threshold: u8,
    new_members: usize,
) -> Result<(), CouncilFloorError> {
    if new_members < MIN_COUNCIL_MEMBERS {
        return Err(CouncilFloorError::TooFewMembers {
            members: new_members,
        });
    }
    let floor = if current_threshold < genesis_threshold {
        current_threshold
    } else {
        genesis_threshold
    };
    if new_threshold < floor {
        return Err(CouncilFloorError::BelowGenesisFloor {
            new: new_threshold,
            floor,
        });
    }
    if new_threshold < current_threshold.saturating_sub(1) {
        return Err(CouncilFloorError::DropsTooFast {
            current: current_threshold,
            new: new_threshold,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_two_of_three_council_cannot_rotate_to_one_key() {
        // The case decision 18 was written for.
        assert_eq!(
            check_rotation_floor(2, 2, 1, 1),
            Err(CouncilFloorError::TooFewMembers { members: 1 })
        );
        // Three members do not rescue a threshold below genesis either.
        assert_eq!(
            check_rotation_floor(2, 2, 1, 3),
            Err(CouncilFloorError::BelowGenesisFloor { new: 1, floor: 2 })
        );
    }

    #[test]
    fn a_council_that_grew_may_step_down_one_at_a_time() {
        // Genesis 2-of-3, grown to 3-of-5: back to 2-of-4 is allowed.
        assert_eq!(check_rotation_floor(2, 3, 2, 4), Ok(()));
        // Genesis 2, grown to 4: 2 in one step is too fast, 3 is not.
        assert_eq!(
            check_rotation_floor(2, 4, 2, 3),
            Err(CouncilFloorError::DropsTooFast { current: 4, new: 2 })
        );
        assert_eq!(check_rotation_floor(2, 4, 3, 5), Ok(()));
    }

    #[test]
    fn a_council_at_its_genesis_threshold_cannot_go_lower() {
        // Genesis 3-of-5: 2-of-4 is one step but below the genesis threshold.
        assert_eq!(
            check_rotation_floor(3, 3, 2, 4),
            Err(CouncilFloorError::BelowGenesisFloor { new: 2, floor: 3 })
        );
        assert_eq!(check_rotation_floor(3, 3, 3, 5), Ok(()));
        // Raising the threshold is always allowed.
        assert_eq!(check_rotation_floor(3, 3, 5, 7), Ok(()));
    }

    #[test]
    fn two_members_are_too_few_whatever_the_threshold() {
        assert_eq!(
            check_rotation_floor(2, 2, 2, 2),
            Err(CouncilFloorError::TooFewMembers { members: 2 })
        );
    }

    #[test]
    fn repeated_rotations_never_reach_one_key() {
        // A captured council rotating every lead from 7-of-13: the threshold
        // walks down one at a time to the genesis value and stops there.
        let genesis = 3;
        let mut current = 7u8;
        while check_rotation_floor(genesis, current, current - 1, 5).is_ok() {
            current -= 1;
        }
        assert_eq!(current, genesis);
        assert!(check_rotation_floor(genesis, current, 1, 1).is_err());
    }
}
