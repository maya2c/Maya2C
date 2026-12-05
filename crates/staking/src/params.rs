//! Staking parameters. Consensus: every node must hold the same values, so
//! they come from genesis and change only through governance.

use maya_amount::Amount;

/// Basis points denominator.
pub const BPS: u64 = 10_000;

/// Longest unbonding delay a parameter set may name. Genesis writes it
/// (`bft.staking.rules`), and `epoch + unbonding_epochs` is computed at every
/// unbond and every deferred exit: bounded here, the sum cannot overflow
/// before the epoch counter passes 2⁶⁴ − 2³², which no chain reaches. Mainnet
/// runs 7.
pub const MAX_UNBONDING_EPOCHS: u64 = 1 << 32;

/// Longest downtime jail a parameter set may name, for the same reason:
/// `epoch + 1 + jail_epochs` is computed at every boundary, and an error
/// there refuses every block at that height. Mainnet runs 2.
pub const MAX_JAIL_EPOCHS: u64 = 1 << 32;

/// Longest activation delay a parameter set may name, for the same reason:
/// `epoch + activation_delay_epochs` is computed at every bond.
pub const MAX_ACTIVATION_DELAY_EPOCHS: u64 = 1 << 32;

/// The churn cap (ADR-185), compiled, not a parameter: at most
/// `1 / CHURN_DIVISOR` of the committee's stake may enter per epoch, and
/// separately at most that much may leave by withdrawal. A parameter could be
/// raised by whoever already holds the committee; a constant needs every
/// node's operator to install a new binary.
pub const CHURN_DIVISOR: u64 = 8;

/// Staking parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// Least self bond a validator may register or remain active with.
    pub min_self_bond: Amount,
    /// Least amount one delegation may add.
    pub min_delegation: Amount,
    /// Largest active set. The DAG-BFT engine's committee is a `u16`, and
    /// every validator verifies every other's signatures each round, so this
    /// bounds per-round work, not only governance.
    pub max_validators: u16,
    /// Epochs between an unbond and the funds' release. The window in which
    /// evidence of an earlier offence can still reach the bond.
    pub unbonding_epochs: u64,
    /// Share of total stake slashed for signing two vertices in one slot.
    pub double_sign_slash_bps: u16,
    /// Share slashed for downtime.
    pub downtime_slash_bps: u16,
    /// A validator that authored fewer than this share of an epoch's rounds
    /// is down for the epoch.
    pub downtime_threshold_bps: u16,
    /// Epochs a downtime-jailed validator sits out.
    pub jail_epochs: u64,
    /// Highest commission a validator may set.
    pub max_commission_bps: u16,
    /// Epochs new stake waits before it may count toward the committee
    /// (ADR-185). A value-bearing genesis sets at least `unbonding_epochs`,
    /// so stake bought for an attack is locked at least as long as stake
    /// leaving after one.
    pub activation_delay_epochs: u64,
}

impl Params {
    /// Devnet and test defaults. Not mainnet values: those come from the
    /// economics work (Master Prompt 18) and genesis.
    pub const DEVNET: Self = Self {
        min_self_bond: Amount::from_u64(1_000),
        min_delegation: Amount::from_u64(10),
        max_validators: 100,
        unbonding_epochs: 7,
        double_sign_slash_bps: 5_000,
        downtime_slash_bps: 100,
        downtime_threshold_bps: 5_000,
        jail_epochs: 2,
        max_commission_bps: 2_000,
        activation_delay_epochs: 0,
    };

    /// Whether every basis-point field is at most 100%, the unbonding delay
    /// is at least one epoch, and no delay passes its maximum
    /// ([`MAX_UNBONDING_EPOCHS`], [`MAX_JAIL_EPOCHS`],
    /// [`MAX_ACTIVATION_DELAY_EPOCHS`]). At zero, funds would
    /// leave at the next boundary and the window in which evidence can still
    /// slash them would be empty.
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        (self.double_sign_slash_bps as u64) <= BPS
            && (self.downtime_slash_bps as u64) <= BPS
            && (self.downtime_threshold_bps as u64) <= BPS
            && (self.max_commission_bps as u64) <= BPS
            && self.max_validators > 0
            && self.unbonding_epochs > 0
            && self.unbonding_epochs <= MAX_UNBONDING_EPOCHS
            && self.jail_epochs <= MAX_JAIL_EPOCHS
            && self.activation_delay_epochs <= MAX_ACTIVATION_DELAY_EPOCHS
            && !self.min_self_bond.is_zero()
    }
}

/// `amount × bps / 10 000`, rounded down, through a 512-bit product so it
/// cannot overflow.
#[must_use]
pub(crate) fn bps_of(amount: Amount, bps: u16) -> Amount {
    // `bps ≤ BPS` for every caller (checked by `Params::is_valid`), so the
    // result is at most `amount`; the fallback is unreachable.
    amount
        .mul_div(Amount::from_u64(u64::from(bps)), Amount::from_u64(BPS))
        .unwrap_or(amount)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_evidence_window_is_not_a_valid_parameter_set() {
        assert!(Params::DEVNET.is_valid());
        let mut p = Params::DEVNET;
        p.unbonding_epochs = 0;
        assert!(!p.is_valid());
    }
}
