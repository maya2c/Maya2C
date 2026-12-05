//! The churn cap and the activation delay (ADR-185): how fast stake may
//! enter the committee, and how fast it may leave it by withdrawal.
//!
//! Without them, registration is permissionless and new stake counted from
//! the next boundary: a party that bought twice the bonded stake held two
//! thirds of the committee one epoch later, and could then refuse every
//! upgrade that would add a limit. With them, new stake waits
//! `activation_delay_epochs`, and then enters at most `1 / CHURN_DIVISOR` of
//! the committee's stake per epoch, oldest first. Withdrawals from the
//! committee are capped the same way, separately, so honest stake cannot be
//! drained out from under the same party either.
//!
//! Penalties are not capped: a jail, a slash or a tombstone takes effect at
//! once, because a cap on them would protect the offender.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use maya_amount::Amount;

use crate::params::CHURN_DIVISOR;
use crate::types::{Address, Entry, Leave, StakeError, Staking, Status, ValidatorId};

impl Staking {
    /// What `id` votes with and ranks by: its stake less what has not
    /// entered yet. Zero for an unknown validator.
    #[must_use]
    pub fn voting_stake(&self, id: &ValidatorId) -> Amount {
        let queued = self
            .entering
            .iter()
            .filter(|e| e.validator == *id)
            .fold(Amount::ZERO, |sum, e| sum.saturating_add(e.amount));
        self.validators
            .get(id)
            .map_or(Amount::ZERO, |v| v.total().saturating_sub(queued))
    }

    /// Stake still waiting to enter, per validator, in one pass over the
    /// queue, so ranking every validator is not O(validators × queue).
    pub(crate) fn queued_by_validator(&self) -> BTreeMap<ValidatorId, Amount> {
        let mut queued: BTreeMap<ValidatorId, Amount> = BTreeMap::new();
        for e in &self.entering {
            let sum = queued.entry(e.validator).or_insert(Amount::ZERO);
            *sum = sum.saturating_add(e.amount);
        }
        queued
    }

    /// The current committee's voting stake: what the cap is a fraction of.
    #[must_use]
    pub fn committee_stake(&self) -> Amount {
        let queued = self.queued_by_validator();
        self.active
            .iter()
            .filter_map(|id| {
                self.validators.get(id).map(|v| {
                    v.total()
                        .saturating_sub(queued.get(id).copied().unwrap_or(Amount::ZERO))
                })
            })
            .fold(Amount::ZERO, Amount::saturating_add)
    }

    /// How much may enter, and separately leave, per epoch:
    /// `committee_stake / CHURN_DIVISOR` rounded down, at least one unit.
    /// `None` (no cap) while the committee holds no stake: there is nothing
    /// to take over, and a cap of zero would keep the first validators of a
    /// chain without genesis bonds out for ever.
    #[must_use]
    pub fn churn_budget(&self) -> Option<Amount> {
        let stake = self.committee_stake();
        if stake.is_zero() {
            return None;
        }
        let share = stake
            .checked_div(Amount::from_u64(CHURN_DIVISOR))
            .unwrap_or(Amount::ZERO);
        Some(share.max(Amount::from_u64(1)))
    }

    /// The epoch stake bonded now may first count in. Checked at every bond,
    /// so no boundary computes it.
    pub(crate) fn ready_epoch(&self) -> Result<u64, StakeError> {
        self.epoch
            .checked_add(self.params.activation_delay_epochs)
            .ok_or(StakeError::Overflow)
    }

    /// Queues `amount` just bonded by `owner` to `validator`, folded into an
    /// entry with the same owner, validator, kind and ready epoch: those are
    /// indistinguishable, so the queue is bounded by stake positions times
    /// the delay, as the unbonding queue is.
    pub(crate) fn queue_entry(
        &mut self,
        owner: Address,
        validator: ValidatorId,
        amount: Amount,
        delegation: bool,
    ) -> Result<(), StakeError> {
        if amount.is_zero() {
            return Ok(());
        }
        let ready_epoch = self.ready_epoch()?;
        if let Some(e) = self.entering.iter_mut().find(|e| {
            e.owner == owner
                && e.validator == validator
                && e.delegation == delegation
                && e.ready_epoch == ready_epoch
        }) {
            e.amount = e.amount.checked_add(amount).ok_or(StakeError::Overflow)?;
        } else {
            self.entering.push(Entry {
                owner,
                validator,
                amount,
                ready_epoch,
                delegation,
            });
        }
        Ok(())
    }

    /// `owner`'s stake in `validator` that has not entered yet.
    pub(crate) fn entering_of(
        &self,
        owner: Address,
        validator: ValidatorId,
        delegation: bool,
    ) -> Amount {
        self.entering
            .iter()
            .filter(|e| e.owner == owner && e.validator == validator && e.delegation == delegation)
            .fold(Amount::ZERO, |sum, e| sum.saturating_add(e.amount))
    }

    /// Removes up to `amount` of `owner`'s waiting stake in `validator`,
    /// newest first. A withdrawal takes stake that never voted before stake
    /// that did, so it leaves without touching the cap.
    pub(crate) fn drain_entering(
        &mut self,
        owner: Address,
        validator: ValidatorId,
        delegation: bool,
        amount: Amount,
    ) {
        let mut rest = amount;
        for e in self.entering.iter_mut().rev() {
            if rest.is_zero() {
                break;
            }
            if e.owner == owner && e.validator == validator && e.delegation == delegation {
                let take = e.amount.min(rest);
                e.amount = e.amount.saturating_sub(take);
                rest = rest.saturating_sub(take);
            }
        }
        self.entering.retain(|e| !e.amount.is_zero());
    }

    /// At a boundary, after the epoch number advanced: lets waiting stake
    /// count, oldest first, until `budget` is spent; the entry at the limit
    /// enters in part and keeps its place. An entry not yet ready stops the
    /// queue (ready epochs never fall along it). One whose validator cannot
    /// sit now (jailed, tombstoned, below the minimum bond) is passed over
    /// and keeps its place, so stake a validator brings back from jail is
    /// only stake that already entered once.
    pub(crate) fn activate(&mut self, budget: Option<Amount>) {
        let mut room = budget;
        for i in 0..self.entering.len() {
            let e = self.entering[i];
            if e.ready_epoch > self.epoch {
                break;
            }
            match self.validators.get(&e.validator) {
                // Gone with its stake: nothing of this entry is left to count.
                None => {
                    self.entering[i].amount = Amount::ZERO;
                    continue;
                }
                Some(v) if !self.is_eligible(v) => continue,
                Some(_) => {}
            }
            let take = room.map_or(e.amount, |r| e.amount.min(r));
            if take.is_zero() {
                break;
            }
            self.entering[i].amount = e.amount.saturating_sub(take);
            room = room.map(|r| r.saturating_sub(take));
        }
        self.entering.retain(|e| !e.amount.is_zero());
    }

    /// What `owner` holds in `validator`: the self bond for its operator, the
    /// delegation otherwise. What a queue item for that position may claim.
    fn position(&self, owner: Address, validator: ValidatorId, delegation: bool) -> Amount {
        if delegation {
            return self
                .delegations
                .get(&(owner, validator))
                .copied()
                .unwrap_or(Amount::ZERO);
        }
        self.validators
            .get(&validator)
            .filter(|v| v.operator == owner)
            .map_or(Amount::ZERO, |v| v.self_bond)
    }

    /// After a slash of `validator`: no position's waiting stake, and no
    /// waiting withdrawal, may claim more than the position still holds.
    /// The slash cuts each queue item on its own and rounds each down, so two
    /// entries of one position (150 + 150 of a 300 delegation, cut 1%) keep
    /// 298 of a position that kept 297. That unit is never drained by a full
    /// withdrawal, outlives its validator, and a record naming a validator
    /// that is gone does not decode: every later block would be refused.
    /// The excess goes newest first, as a withdrawal takes it.
    pub(crate) fn clamp_queues(&mut self, validator: ValidatorId) {
        let mut keys: Vec<(Address, bool)> = self
            .entering
            .iter()
            .filter(|e| e.validator == validator)
            .map(|e| (e.owner, e.delegation))
            .collect();
        keys.sort_unstable();
        keys.dedup();
        for (owner, delegation) in keys {
            let excess = self
                .entering_of(owner, validator, delegation)
                .saturating_sub(self.position(owner, validator, delegation));
            if !excess.is_zero() {
                self.drain_entering(owner, validator, delegation, excess);
            }
        }
        let caps: Vec<Amount> = self
            .leaving
            .iter()
            .map(|l| {
                if l.validator == validator {
                    self.position(l.owner, l.validator, l.delegation)
                } else {
                    l.amount
                }
            })
            .collect();
        for (l, cap) in self.leaving.iter_mut().zip(caps) {
            l.amount = l.amount.min(cap);
        }
        self.leaving.retain(|l| !l.amount.is_zero());
    }

    /// At a boundary, straight after emptied validators are removed: drops
    /// every queue item whose validator is gone. Not left to `activate`,
    /// whose walk stops at the budget or at an item not yet ready and so may
    /// never reach one; the record encoding refuses an item naming an
    /// unknown validator, so one left behind would halt the chain.
    pub(crate) fn drop_orphaned_queue_items(&mut self) {
        let validators = &self.validators;
        self.entering
            .retain(|e| validators.contains_key(&e.validator));
        self.leaving
            .retain(|l| validators.contains_key(&l.validator));
    }

    /// What `owner` already asked to withdraw from `validator` and is still
    /// waiting: still bonded, so not available to withdraw again.
    pub(crate) fn leaving_of(
        &self,
        owner: Address,
        validator: ValidatorId,
        delegation: bool,
    ) -> Amount {
        self.leaving
            .iter()
            .filter(|l| l.owner == owner && l.validator == validator && l.delegation == delegation)
            .fold(Amount::ZERO, |sum, l| sum.saturating_add(l.amount))
    }

    /// What admitting `l` now removes from the committee's voting stake.
    /// Nothing for a validator outside the committee. Its whole voting stake
    /// when the withdrawal takes the self bond below the minimum: the
    /// validator leaves the committee, and its delegations' weight with it.
    /// Otherwise the amount less what never entered, at most the voting
    /// stake.
    fn leave_cost(&self, l: &Leave) -> Amount {
        if !self.active.contains(&l.validator) {
            return Amount::ZERO;
        }
        let Some(v) = self.validators.get(&l.validator) else {
            return Amount::ZERO;
        };
        let voting = self.voting_stake(&l.validator);
        if !l.delegation && v.self_bond.saturating_sub(l.amount) < self.params.min_self_bond {
            return voting;
        }
        let fresh = self.entering_of(l.owner, l.validator, l.delegation);
        l.amount.saturating_sub(fresh).min(voting)
    }

    /// Whether `cost` fits what is left of `budget` this epoch. The first
    /// withdrawal of an epoch always fits: a whole validator cannot leave in
    /// parts, and one larger than the budget must still be able to leave, so
    /// it leaves alone in its epoch.
    fn fits(&self, cost: Amount, budget: Option<Amount>) -> bool {
        cost.is_zero()
            || budget.is_none_or(|b| {
                self.left.is_zero() || self.left.checked_add(cost).is_some_and(|t| t <= b)
            })
    }

    /// A withdrawal of stake that has entered: starts now when no earlier
    /// one waits and the cap has room (or it costs the committee nothing),
    /// else waits its turn with its funds still bonded. A second withdrawal
    /// by the same position joins the first's place.
    pub(crate) fn request_leave(&mut self, l: Leave) -> Result<(), StakeError> {
        let cost = self.leave_cost(&l);
        if cost.is_zero() || (self.leaving.is_empty() && self.fits(cost, self.churn_budget())) {
            self.left = self.left.checked_add(cost).ok_or(StakeError::Overflow)?;
            return self.admit_leave(l);
        }
        if let Some(w) = self.leaving.iter_mut().find(|w| {
            w.owner == l.owner && w.validator == l.validator && w.delegation == l.delegation
        }) {
            w.amount = w.amount.checked_add(l.amount).ok_or(StakeError::Overflow)?;
        } else {
            self.leaving.push(l);
        }
        Ok(())
    }

    /// At a boundary, before the epoch number advances: admits waiting
    /// withdrawals, oldest first, while the cap has room. Their release
    /// epoch is then `epoch + unbonding_epochs`, as for a withdrawal that
    /// started at once in this epoch.
    pub(crate) fn process_leaves(&mut self, budget: Option<Amount>) -> Result<(), StakeError> {
        let mut admitted = 0;
        while let Some(l) = self.leaving.get(admitted).copied() {
            let cost = self.leave_cost(&l);
            if !self.fits(cost, budget) {
                break;
            }
            self.left = self.left.checked_add(cost).ok_or(StakeError::Overflow)?;
            admitted += 1;
            self.admit_leave(l)?;
        }
        self.leaving.drain(..admitted);
        Ok(())
    }

    /// Starts a withdrawal the cap admitted, against the stake as it is now:
    /// a slash since the request shrank what there is to take, and a
    /// remainder below the minimum goes with it (a position is either at
    /// least the minimum or empty).
    fn admit_leave(&mut self, l: Leave) -> Result<(), StakeError> {
        if l.delegation {
            let Some(current) = self.delegations.get(&(l.owner, l.validator)).copied() else {
                return Ok(());
            };
            let mut amount = l.amount.min(current);
            let rest = current.saturating_sub(amount);
            if !rest.is_zero() && rest < self.params.min_delegation {
                amount = current;
            }
            if amount.is_zero() {
                return Ok(());
            }
            return self.start_undelegate(l.owner, l.validator, amount);
        }
        let Some(v) = self.validators.get(&l.validator) else {
            return Ok(());
        };
        // A tombstone's bond never leaves (`operated_mut`).
        if v.status == Status::Tombstoned {
            return Ok(());
        }
        let bond = v.self_bond;
        let mut amount = l.amount.min(bond);
        if bond.saturating_sub(amount) < self.params.min_self_bond {
            amount = bond;
        }
        if amount.is_zero() {
            return Ok(());
        }
        // CON-07 still holds at admission: a whole exit the floor needs
        // waits for a replacement, whenever it was asked for.
        if amount == bond && self.holds_the_floor(&l.validator) {
            self.exits.insert(l.validator);
            return Ok(());
        }
        self.start_self_unbond(l.owner, l.validator, amount)
    }
}
