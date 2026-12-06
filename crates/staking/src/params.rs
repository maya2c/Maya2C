//! Staking parameters. Consensus: every node must hold the same values, so
//! they come from genesis and change only through governance.

use maya_amount::Amount;

/// Basis points denominator.
pub const BPS: u64 = 10_000;

/// Longest unbonding delay a parameter set may name. Genesis writes it
/// (`bft.staking.rules`), and `epoch + unbonding_epochs` is computed at every
/// unbond and every deferred exit: bounded here, the sum cannot overflow
/// before the epoch counter passes 2⁶⁴ − 2³², which no chain reaches. Mainnet
/// runs [`LAUNCH_UNBONDING_EPOCHS`].
pub const MAX_UNBONDING_EPOCHS: u64 = 1 << 32;

/// The unbonding period a value-bearing launch writes into its genesis (owner
/// decision 2026-11-30 #23). It is also the double-sign evidence window
/// (STK-21: evidence of epoch `e` lands in epochs `e ..= e + 832`), so the
/// longer of the two candidates (505 and 833) was taken: shortening a window
/// later is a safe upgrade, lengthening one after stake has left is not. At
/// 3,600-block epochs and one-second blocks that is 2,998,800 blocks, about
/// 34.7 days (arithmetic, not a measurement).
///
/// One constant, read by the genesis ceremony's launch rules, `xtask
/// genesis-check`, the proving rehearsal and the light client's launch
/// trusted period, so those copies cannot drift apart. `Params::DEVNET` keeps
/// its short period: devnets and tests need unbonding to finish.
pub const LAUNCH_UNBONDING_EPOCHS: u64 = 833;

/// Longest downtime jail a parameter set may name, for the same reason:
/// `epoch + 1 + jail_epochs` is computed at every boundary, and an error
/// there refuses every block at that height. Mainnet runs 2.
pub const MAX_JAIL_EPOCHS: u64 = 1 << 32;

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
    };

    /// Whether every basis-point field is at most 100%, the unbonding delay
    /// is at least one epoch, and neither delay passes its maximum
    /// ([`MAX_UNBONDING_EPOCHS`], [`MAX_JAIL_EPOCHS`]). At zero, funds would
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

    #[test]
    fn decision_23_the_launch_unbonding_period_is_833_epochs_and_valid() {
        assert_eq!(LAUNCH_UNBONDING_EPOCHS, 833);
        let launch = Params {
            unbonding_epochs: LAUNCH_UNBONDING_EPOCHS,
            ..Params::DEVNET
        };
        assert!(launch.is_valid());
    }
}
