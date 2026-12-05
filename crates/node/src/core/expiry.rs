//! Signed-action expiry: the one rule every signed action with an expiry
//! height obeys (`spec/03-state.md` STF-9).
//!
//! # Why one helper
//!
//! A signature has no age. A transaction or council action signed today and
//! withheld — by a relay, a block producer, or whoever got hold of it — verifies
//! just as well a year from now, against a chain whose balances, prices and
//! council have all moved on. An expiry height inside the signed bytes is the
//! signer's answer to that: "valid until this block, and never after" (owner
//! decisions 2026-11-30 #4 for transactions and #7 for council actions).
//!
//! Transactions, council actions, and the off-chain signed messages reserved
//! for later all need the same comparison. Written once here, the boundary
//! (`height == valid_until` is still valid) cannot drift between callers, and
//! the conformance vectors pin this function rather than each copy of it.
//!
//! # What the rule is
//!
//! - An action applied at `height` is refused when `height > valid_until`. At
//!   `height == valid_until` it is still valid: the field names the last block
//!   the signer accepts, so a wallet that writes "current height + 100" grants
//!   exactly 101 blocks, including the current one.
//! - For a transaction, `valid_until == 0` means "no expiry"
//!   ([`Require::Optional`]). Zero is safe to reserve: no action applies at
//!   height 0 except through genesis, which carries no signed actions.
//! - A council action must carry an expiry ([`Require::NonZero`]): zero is
//!   refused, and so is an expiry more than `max_ahead` blocks past the height
//!   the action applies at. An emergency power that can be pre-signed for an
//!   arbitrary future date is a power that outlives the people who held it.
//!
//! The function is pure: integers in, a verdict out, no clock and no state.
//! It is consensus code (invariant 24 depends on every node agreeing), so it
//! compares block heights only, never wall-clock time.

use thiserror::Error;

/// The expiry value that means "the signer set none", for actions where an
/// expiry is optional.
pub const NO_EXPIRY: u64 = 0;

/// What an action's expiry must satisfy, beyond not having passed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Require {
    /// Zero means no expiry. Transactions (owner decision 2026-11-30 #4).
    Optional,
    /// A non-zero expiry, at most `max_ahead` blocks past the height the
    /// action applies at. Council actions (owner decision 2026-11-30 #7); the
    /// caller passes its compiled horizon, so the bound lives beside the
    /// power it limits rather than here.
    NonZero {
        /// The furthest an expiry may lie past the applying height.
        max_ahead: u64,
    },
}

/// Why a signed action's expiry refuses it. Each variant is one clause of
/// STF-9; [`ExpiryError::name`] is the spec's name for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum ExpiryError {
    /// The last height the signer accepted is behind the applying height.
    #[error("signed action valid until height {valid_until}, applied at {height}")]
    Expired {
        /// Last height the signer accepted.
        valid_until: u64,
        /// Height the action is being applied at.
        height: u64,
    },
    /// The action kind requires an expiry and carries none.
    #[error("signed action carries no expiry, and its kind requires one")]
    Missing,
    /// The expiry lies further ahead than the action kind permits.
    #[error("expiry {valid_until} is more than {max_ahead} blocks past height {height}")]
    TooFar {
        /// The expiry the action carries.
        valid_until: u64,
        /// Height the action is being applied at.
        height: u64,
        /// The furthest the kind permits.
        max_ahead: u64,
    },
}

impl ExpiryError {
    /// The spec's name for the rejection, as `spec/tests/` spells it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Expired { .. } => "Expired",
            Self::Missing => "ExpiryMissing",
            Self::TooFar { .. } => "ExpiryTooFar",
        }
    }
}

/// Checks a signed action's expiry against the height it applies at (STF-9).
///
/// Clauses are checked in a fixed order, so every node names the same one
/// when several fail: a missing required expiry, then a passed one, then one
/// too far ahead.
///
/// # Errors
///
/// [`ExpiryError::Missing`] when `require` is [`Require::NonZero`] and
/// `valid_until` is zero; [`ExpiryError::Expired`] when a non-zero
/// `valid_until` is below `height`; [`ExpiryError::TooFar`] when a bounded
/// expiry lies more than `max_ahead` blocks past `height`.
pub const fn check(valid_until: u64, height: u64, require: Require) -> Result<(), ExpiryError> {
    if valid_until == NO_EXPIRY {
        return match require {
            Require::Optional => Ok(()),
            Require::NonZero { .. } => Err(ExpiryError::Missing),
        };
    }
    if height > valid_until {
        return Err(ExpiryError::Expired {
            valid_until,
            height,
        });
    }
    if let Require::NonZero { max_ahead } = require {
        // `height <= valid_until` here, so the difference cannot underflow.
        if valid_until - height > max_ahead {
            return Err(ExpiryError::TooFar {
                valid_until,
                height,
                max_ahead,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    const H: u64 = 1_000;
    const TTL: Require = Require::NonZero { max_ahead: 50 };

    #[test]
    fn valid_through_its_last_height() {
        assert_eq!(check(H, H, Require::Optional), Ok(()));
        assert_eq!(check(H + 1, H, Require::Optional), Ok(()));
    }

    #[test]
    fn refused_one_block_after() {
        assert_eq!(
            check(H, H + 1, Require::Optional),
            Err(ExpiryError::Expired {
                valid_until: H,
                height: H + 1
            })
        );
        assert_eq!(
            check(1, u64::MAX, Require::Optional).unwrap_err().name(),
            "Expired"
        );
    }

    #[test]
    fn zero_means_never_for_optional() {
        assert_eq!(check(NO_EXPIRY, u64::MAX, Require::Optional), Ok(()));
    }

    #[test]
    fn bounded_refuses_zero() {
        assert_eq!(check(NO_EXPIRY, H, TTL), Err(ExpiryError::Missing));
        assert_eq!(
            check(
                NO_EXPIRY,
                H,
                Require::NonZero {
                    max_ahead: u64::MAX
                }
            ),
            Err(ExpiryError::Missing)
        );
    }

    #[test]
    fn bounded_horizon_is_inclusive() {
        assert_eq!(check(H + 50, H, TTL), Ok(()));
        assert_eq!(
            check(H + 51, H, TTL),
            Err(ExpiryError::TooFar {
                valid_until: H + 51,
                height: H,
                max_ahead: 50
            })
        );
    }

    #[test]
    fn bounded_still_expires() {
        assert_eq!(check(H, H, TTL), Ok(()));
        assert_eq!(check(H, H + 1, TTL).unwrap_err().name(), "Expired");
    }

    #[test]
    fn extremes_do_not_wrap() {
        // u64::MAX as an expiry: never passes, and is far only if the bound says so.
        assert_eq!(check(u64::MAX, u64::MAX, Require::Optional), Ok(()));
        assert_eq!(check(u64::MAX, 0, Require::Optional), Ok(()));
        assert_eq!(check(u64::MAX, 0, TTL).unwrap_err().name(), "ExpiryTooFar");
        assert_eq!(
            check(
                u64::MAX,
                0,
                Require::NonZero {
                    max_ahead: u64::MAX
                }
            ),
            Ok(())
        );
        assert_eq!(check(u64::MAX, u64::MAX - 50, TTL), Ok(()));
    }
}
