//! Staking parameters. Consensus: every node must hold the same values, so
//! they come from genesis and change only through governance.

use maya_amount::Amount;

/// Basis points denominator.
pub const BPS: u64 = 10_000;

/// Longest unbonding delay a parameter set may name. Genesis writes it
/// (`bft.staking.rules`), and `epoch + unbonding_epochs` is computed at every
/// unbond and every deferred exit: bounded here, the sum cannot overflow
/// before the epoch counter passes 2⁶⁴ − 2³², which no chain reaches. The
/// mainnet window, [`MAINNET_UNBONDING_BLOCKS`] at one-hour epochs, is 504.
pub const MAX_UNBONDING_EPOCHS: u64 = 1 << 32;

/// Longest downtime jail a parameter set may name, for the same reason:
/// `epoch + 1 + jail_epochs` is computed at every boundary, and an error
/// there refuses every block at that height. The mainnet jail is 24.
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
/// Blocks in a day on mainnet: 86,400 s ÷ 1 s per block. Blocks are measured
/// at about one second (`docs/block-time.md`), and every window below is
/// stated in wall time first and converted at that rate, because a window
/// sized in blocks for the old 15-second target is fifteen times shorter than
/// its comment says.
pub const MAINNET_BLOCKS_PER_DAY: u64 = 86_400;

/// How long unbonded funds stay slashable on mainnet: 21 days × 86,400 blocks
/// = 1,814,400 blocks.
///
/// Evidence of an equivocation is admissible only while the offender's
/// committee record is kept, which is `unbonding_epochs + 1` epochs. The
/// window therefore has to cover the human loop, not the machine one:
/// someone notices the alert, collects both signed vertices, and gets an
/// evidence transaction included, across a weekend and a holiday. Seven hours
/// (the devnet value at one-hour epochs) lets a coalition equivocate and leave
/// with its bond before anybody reads the log. Twenty-one days is the window
/// Cosmos chains settled on for the same reason.
pub const MAINNET_UNBONDING_BLOCKS: u64 = 21 * MAINNET_BLOCKS_PER_DAY;

/// How long a downtime-jailed validator sits out on mainnet: one day =
/// 86,400 blocks. Two hours is shorter than an operator's own incident
/// response, so a validator that is down for a real reason would be back in
/// the committee, and failing its slots again, before anyone had fixed it.
pub const MAINNET_JAIL_BLOCKS: u64 = MAINNET_BLOCKS_PER_DAY;

/// The staking epoch a mainnet genesis is minted with by default: 3,600
/// blocks = one hour at one block per second (`genesis-ceremony
/// --epoch-blocks`, default 3,600).
pub const MAINNET_EPOCH_BLOCKS: u64 = 3_600;

/// The fewest whole epochs that last at least `blocks` blocks when each epoch
/// is `epoch_blocks` long, rounded up so a window never comes out shorter than
/// the duration it was sized for. An `epoch_blocks` of zero is treated as one
/// (genesis refuses a zero epoch, so this only keeps the function total).
#[must_use]
pub const fn epochs_covering(blocks: u64, epoch_blocks: u64) -> u64 {
    let epoch = if epoch_blocks == 0 { 1 } else { epoch_blocks };
    blocks.div_ceil(epoch)
}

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
    /// Devnet and test defaults. Not mainnet values: at one-hour epochs the
    /// unbonding window is seven hours and the jail two. Mainnet's windows are
    /// [`Params::with_mainnet_windows`]; its bonds come from genesis.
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

    /// These parameters with the mainnet unbonding and jail windows, in
    /// epochs of `epoch_blocks` blocks: [`MAINNET_UNBONDING_BLOCKS`] and
    /// [`MAINNET_JAIL_BLOCKS`], rounded up to whole epochs. At the default
    /// [`MAINNET_EPOCH_BLOCKS`] that is 1,814,400 ÷ 3,600 = 504 epochs of
    /// unbonding and 86,400 ÷ 3,600 = 24 epochs of jail.
    ///
    /// Only the two windows change. A mainnet genesis must name these values
    /// in its staking rules (ADR-190), but nothing calls this yet: genesis
    /// still takes [`Params::DEVNET`]'s windows, and wiring it in with a
    /// fail-closed genesis check is an open launch blocker
    /// (`docs/block-time.md` §5). [`Params::DEVNET`] keeps its short windows
    /// so test networks with tiny epochs can still exercise an unbond.
    #[must_use]
    pub const fn with_mainnet_windows(self, epoch_blocks: u64) -> Self {
        Self {
            unbonding_epochs: epochs_covering(MAINNET_UNBONDING_BLOCKS, epoch_blocks),
            jail_epochs: epochs_covering(MAINNET_JAIL_BLOCKS, epoch_blocks),
            ..self
        }
    }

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

    /// Register item one-second-windows-undersized: the mainnet windows are
    /// stated in wall time and converted at one block per second. This pins
    /// the constants only; it does not show that any genesis uses them.
    #[test]
    fn one_second_windows_undersized_mainnet_windows_are_pinned() {
        const SECS_PER_DAY: u64 = 24 * 60 * 60;
        assert_eq!(MAINNET_BLOCKS_PER_DAY, SECS_PER_DAY);
        assert_eq!(MAINNET_UNBONDING_BLOCKS, 1_814_400, "21 days");
        assert_eq!(MAINNET_JAIL_BLOCKS, 86_400, "one day");
        assert_eq!(MAINNET_EPOCH_BLOCKS, 3_600, "one hour");

        let mainnet = Params::DEVNET.with_mainnet_windows(MAINNET_EPOCH_BLOCKS);
        assert_eq!(mainnet.unbonding_epochs, 504);
        assert_eq!(mainnet.jail_epochs, 24);
        assert!(mainnet.is_valid());
        // Nothing but the two windows moves.
        assert_eq!(
            Params {
                unbonding_epochs: Params::DEVNET.unbonding_epochs,
                jail_epochs: Params::DEVNET.jail_epochs,
                ..mainnet
            },
            Params::DEVNET
        );
    }

    #[test]
    fn one_second_windows_undersized_windows_never_round_short() {
        for epoch_blocks in [1, 7, 600, 3_599, 3_600, 3_601, 86_400, 100_000] {
            let p = Params::DEVNET.with_mainnet_windows(epoch_blocks);
            assert!(p.unbonding_epochs * epoch_blocks >= MAINNET_UNBONDING_BLOCKS);
            assert!((p.unbonding_epochs - 1) * epoch_blocks < MAINNET_UNBONDING_BLOCKS);
            assert!(p.jail_epochs * epoch_blocks >= MAINNET_JAIL_BLOCKS);
            assert!((p.jail_epochs - 1) * epoch_blocks < MAINNET_JAIL_BLOCKS);
        }
        // A zero epoch (refused by genesis) does not divide by zero.
        assert_eq!(epochs_covering(MAINNET_JAIL_BLOCKS, 0), MAINNET_JAIL_BLOCKS);
    }

    #[test]
    fn one_second_windows_undersized_devnet_keeps_its_short_windows() {
        // Test networks run tiny epochs and must still see an unbond finish.
        assert_eq!(Params::DEVNET.unbonding_epochs, 7);
        assert_eq!(Params::DEVNET.jail_epochs, 2);
    }
}
