//! The staking state and what operations on it produce.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use maya_amount::Amount;

use crate::params::Params;

/// An account on the ledger (the node's 32-byte address).
pub type Address = [u8; 32];

/// A validator's id: the node's hash of its ML-DSA-65 verifying key.
pub type ValidatorId = [u8; 32];

/// Where a validator stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    /// Bonded and eligible; in the active set if its stake ranks.
    Bonded,
    /// Sitting out after downtime until the epoch named.
    Jailed {
        /// First epoch it is eligible again.
        until: u64,
    },
    /// Signed two vertices for one slot. Never eligible again; its id is
    /// retired so the same key cannot re-register.
    Tombstoned,
}

/// One validator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatorRecord {
    /// The account that bonded it and receives its commission.
    pub operator: Address,
    /// The operator's own stake.
    pub self_bond: Amount,
    /// Sum of all delegations to it.
    pub delegated: Amount,
    /// Commission taken from its rewards before delegators are paid.
    pub commission_bps: u16,
    /// Standing.
    pub status: Status,
}

impl ValidatorRecord {
    /// Self bond plus delegations: what ranks it and what it risks.
    #[must_use]
    pub fn total(&self) -> Amount {
        self.self_bond.saturating_add(self.delegated)
    }
}

/// Funds on their way out, still slashable until released.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unbonding {
    /// Who receives them.
    pub owner: Address,
    /// The validator they were bonded to: evidence against it reaches them.
    pub validator: ValidatorId,
    /// How much.
    pub amount: Amount,
    /// First epoch at which they are credited.
    pub release_epoch: u64,
}

/// A balance movement the node applies to accounts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    /// Take `amount` from the account (the node refuses the operation if the
    /// balance is short).
    Debit(Address, Amount),
    /// Give `amount` to the account.
    Credit(Address, Amount),
    /// Destroy `amount`: slashed stake, reward dust.
    Burn(Amount),
}

/// Why an operation was refused. A refusal changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StakeError {
    /// Parameters out of range.
    InvalidParams,
    /// Below the minimum self bond or delegation.
    BelowMinimum,
    /// Commission over the cap.
    CommissionTooHigh,
    /// The id is registered already, or was tombstoned.
    AlreadyRegistered,
    /// No such validator.
    UnknownValidator,
    /// The caller is not the validator's operator.
    NotOperator,
    /// More than is bonded or delegated.
    InsufficientStake,
    /// The validator is tombstoned.
    Tombstoned,
    /// The validator's whole bond is already waiting to leave (CON-07).
    Leaving,
    /// Registration has not opened: the genesis committee is still the
    /// bootstrap committee (ADR-185 amendment 2026-12-16).
    NotOpen,
    /// Arithmetic would overflow.
    Overflow,
}

/// The staking state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Staking {
    /// Parameters.
    pub params: Params,
    /// Current epoch.
    pub epoch: u64,
    /// Every registered validator.
    pub validators: BTreeMap<ValidatorId, ValidatorRecord>,
    /// Delegations, keyed by (delegator, validator).
    pub delegations: BTreeMap<(Address, ValidatorId), Amount>,
    /// Funds waiting out the unbonding delay, in creation order.
    pub unbonding: Vec<Unbonding>,
    /// The committee for the current epoch, in committee order.
    pub active: Vec<ValidatorId>,
    /// Ids that can never register again.
    pub retired: BTreeSet<ValidatorId>,
    /// Self bond added in the current epoch. Earns nothing until the next
    /// boundary, so bonding in the boundary block buys no share of it.
    pub pending_self: BTreeMap<ValidatorId, Amount>,
    /// Delegations added in the current epoch, same rule as `pending_self`.
    pub pending_delegations: BTreeMap<(Address, ValidatorId), Amount>,
    /// Validators whose operator unbonded the whole self bond while the
    /// eligible set stood at [`crate::MIN_COMMITTEE`] (CON-07). Each stays
    /// bonded, seated and slashable, and its bond starts unbonding at the
    /// first epoch boundary where the set keeps `MIN_COMMITTEE` without it.
    pub exits: BTreeSet<ValidatorId>,
    /// Stake bonded but not yet counted toward the committee (ADR-185), in
    /// queue order. It is in the records above, held and slashable; it only
    /// does not vote.
    pub entering: Vec<Entry>,
    /// Withdrawals waiting for room under the leave cap (ADR-185), in queue
    /// order. Their funds stay bonded, seated and slashable until admitted.
    pub leaving: Vec<Leave>,
    /// Committee stake withdrawn this epoch, against the leave cap.
    pub left: Amount,
    /// Certified time (Unix seconds) of the newest block this state has
    /// seen ([`Self::observe_time`]): what the opening time, the minimum
    /// stake age and the churn budget are measured against. Never falls.
    pub clock: u64,
    /// Certified time of the last epoch boundary: the start of the span the
    /// churn budget is a rate over. Zero until the first time is observed.
    pub epoch_start: u64,
}

/// Stake waiting to count toward the committee (ADR-185).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Who bonded it: the operator for a self bond, else the delegator.
    pub owner: Address,
    /// The validator it is bonded to.
    pub validator: ValidatorId,
    /// How much still waits.
    pub amount: Amount,
    /// First certified time it may count at: the clock when it was bonded
    /// plus `min_stake_age_secs`.
    pub ready_time: u64,
    /// A delegation, not the operator's self bond.
    pub delegation: bool,
}

/// A withdrawal waiting for room under the leave cap (ADR-185).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Leave {
    /// Who withdraws: the operator for a self bond, else the delegator.
    pub owner: Address,
    /// The validator it leaves.
    pub validator: ValidatorId,
    /// How much.
    pub amount: Amount,
    /// A delegation, not the operator's self bond.
    pub delegation: bool,
}

/// One validator's stake as seen by selection and metrics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stake {
    /// The validator.
    pub id: ValidatorId,
    /// Its total stake.
    pub amount: Amount,
}

impl Staking {
    /// An empty staking state.
    ///
    /// # Errors
    ///
    /// [`StakeError::InvalidParams`] if `params` fail [`Params::is_valid`].
    pub fn new(params: Params) -> Result<Self, StakeError> {
        if !params.is_valid() {
            return Err(StakeError::InvalidParams);
        }
        Ok(Self {
            params,
            epoch: 0,
            validators: BTreeMap::new(),
            delegations: BTreeMap::new(),
            unbonding: Vec::new(),
            active: Vec::new(),
            retired: BTreeSet::new(),
            pending_self: BTreeMap::new(),
            pending_delegations: BTreeMap::new(),
            exits: BTreeSet::new(),
            entering: Vec::new(),
            leaving: Vec::new(),
            left: Amount::ZERO,
            clock: 0,
            epoch_start: 0,
        })
    }

    /// Everything the module holds: bonds, delegations, unbonding funds.
    ///
    /// `None` if the sum passes 2²⁵⁶ − 1, which conservation makes
    /// unreachable: everything held was debited from accounts whose total is
    /// at most that. A conservation check treats `None` as a violation.
    #[must_use]
    pub fn held(&self) -> Option<Amount> {
        let bonds = self.validators.values().map(|v| v.self_bond);
        let delegated = self.delegations.values().copied();
        let unbonding = self.unbonding.iter().map(|u| u.amount);
        bonds
            .chain(delegated)
            .chain(unbonding)
            .try_fold(Amount::ZERO, Amount::checked_add)
    }

    /// Every eligible validator's voting stake ([`Self::voting_stake`]),
    /// largest first, ties by id. A validator none of whose stake has entered
    /// yet is not ranked: it is not a member, and the committee floor must not
    /// count it as a replacement (ADR-185).
    #[must_use]
    pub fn ranked(&self) -> Vec<Stake> {
        let queued = self.queued_by_validator();
        let mut ranked: Vec<Stake> = self
            .validators
            .iter()
            .filter(|(_, v)| self.is_eligible(v))
            .map(|(id, v)| Stake {
                id: *id,
                amount: v
                    .total()
                    .saturating_sub(queued.get(id).copied().unwrap_or(Amount::ZERO)),
            })
            .filter(|s| !s.amount.is_zero())
            .collect();
        ranked.sort_by(|a, b| b.amount.cmp(&a.amount).then(a.id.cmp(&b.id)));
        ranked
    }

    pub(crate) fn is_eligible(&self, v: &ValidatorRecord) -> bool {
        let unjailed = match v.status {
            Status::Bonded => true,
            Status::Jailed { until } => until <= self.epoch,
            Status::Tombstoned => false,
        };
        unjailed && v.self_bond >= self.params.min_self_bond
    }
}
