//! Operations a transaction or evidence can perform between epochs.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use maya_amount::Amount;

use crate::epoch::MIN_COMMITTEE;
use crate::params::bps_of;
use crate::types::{
    Address, Effect, Leave, StakeError, Staking, Status, Unbonding, ValidatorId, ValidatorRecord,
};

impl Staking {
    /// Registers `id`, bonding `bond` from `operator`.
    ///
    /// # Errors
    ///
    /// Before the opening time, below the minimum, commission over the cap,
    /// or an id already used —
    /// including one retired by a tombstone.
    pub fn register(
        &mut self,
        operator: Address,
        id: ValidatorId,
        bond: Amount,
        commission_bps: u16,
    ) -> Result<Vec<Effect>, StakeError> {
        // Until the genesis opening time the committee is the bootstrap
        // committee: no new seat, whatever the bond (ADR-185 amendment
        // 2026-12-16). Genesis seats its bonds before it sets the time.
        if self.clock < self.params.opening_time {
            return Err(StakeError::NotOpen);
        }
        if bond < self.params.min_self_bond {
            return Err(StakeError::BelowMinimum);
        }
        if commission_bps > self.params.max_commission_bps {
            return Err(StakeError::CommissionTooHigh);
        }
        if self.validators.contains_key(&id) || self.retired.contains(&id) {
            return Err(StakeError::AlreadyRegistered);
        }
        // New stake waits its delay and its turn before it votes (ADR-185).
        self.queue_entry(operator, id, bond, false)?;
        self.validators.insert(
            id,
            ValidatorRecord {
                operator,
                self_bond: bond,
                delegated: Amount::ZERO,
                commission_bps,
                status: Status::Bonded,
            },
        );
        self.pending_self.insert(id, bond);
        Ok(vec![Effect::Debit(operator, bond)])
    }

    /// Adds `amount` to the operator's own bond.
    ///
    /// # Errors
    ///
    /// Unknown, not the operator, tombstoned, or overflow.
    pub fn bond_more(
        &mut self,
        operator: Address,
        id: ValidatorId,
        amount: Amount,
    ) -> Result<Vec<Effect>, StakeError> {
        let v = self.operated_mut(operator, &id)?;
        let bond = v
            .self_bond
            .checked_add(amount)
            .ok_or(StakeError::Overflow)?;
        self.queue_entry(operator, id, amount, false)?;
        if let Some(v) = self.validators.get_mut(&id) {
            v.self_bond = bond;
        }
        add_pending(&mut self.pending_self, id, amount)?;
        Ok(vec![Effect::Debit(operator, amount)])
    }

    /// Starts unbonding `amount` of the operator's own bond. What remains must
    /// be zero or at least the minimum: a validator is either properly bonded
    /// or leaving.
    ///
    /// Stake that has not entered the committee leaves first and at once.
    /// The rest is a withdrawal under the leave cap (ADR-185): it starts now
    /// when the cap has room, else waits its turn still bonded, seated and
    /// slashable, and starts at a later boundary with the release epoch it
    /// would have had then.
    ///
    /// A whole-bond exit that would leave fewer than [`MIN_COMMITTEE`]
    /// eligible validators waits instead (CON-07): the validator stays bonded,
    /// seated and slashable, and its bond starts unbonding at the first epoch
    /// boundary where the set keeps `MIN_COMMITTEE` without it. Nothing is
    /// refused, so no stake is trapped; the exit only waits for a replacement.
    ///
    /// # Errors
    ///
    /// Unknown, not the operator, more than bonded, a remainder below the
    /// minimum, an exit already waiting, or a release epoch past `u64`.
    pub fn unbond(
        &mut self,
        operator: Address,
        id: ValidatorId,
        amount: Amount,
    ) -> Result<Vec<Effect>, StakeError> {
        if amount.is_zero() {
            return Err(StakeError::BelowMinimum);
        }
        let min = self.params.min_self_bond;
        // Already asked for and still waiting: bonded, but not available.
        let waiting = self.leaving_of(operator, id, false);
        let v = self.operated_mut(operator, &id)?;
        let rest = v
            .self_bond
            .saturating_sub(waiting)
            .checked_sub(amount)
            .ok_or(StakeError::InsufficientStake)?;
        if !rest.is_zero() && rest < min {
            return Err(StakeError::BelowMinimum);
        }
        // Everything is leaving at the next boundary that allows it already.
        if self.exits.contains(&id) {
            return Err(StakeError::Leaving);
        }
        if rest.is_zero() && self.holds_the_floor(&id) {
            // Checked now, not first at the boundary that starts the exit: an
            // error there would refuse every block at that height.
            self.release_epoch()?;
            self.exits.insert(id);
            return Ok(Vec::new());
        }
        // Checked now, so admitting the withdrawal at a boundary cannot fail
        // on it.
        self.release_epoch()?;
        let mut amount = amount;
        // A whole exit is one withdrawal: its cost is the validator's whole
        // voting stake, whatever part of the bond never entered.
        if !rest.is_zero() {
            let fresh = amount.min(self.entering_of(operator, id, false));
            if !fresh.is_zero() {
                self.start_self_unbond(operator, id, fresh)?;
                amount = amount.saturating_sub(fresh);
            }
            if amount.is_zero() {
                return Ok(Vec::new());
            }
        }
        self.request_leave(Leave {
            owner: operator,
            validator: id,
            amount,
            delegation: false,
        })?;
        Ok(Vec::new())
    }

    /// Whether `id` is ranked and the ranked set would fall below
    /// [`MIN_COMMITTEE`] without it. A validator none of whose stake has
    /// entered yet (ADR-185) holds no seat, so its exit never waits.
    pub(crate) fn holds_the_floor(&self, id: &ValidatorId) -> bool {
        let ranked = self.ranked();
        ranked.len() <= MIN_COMMITTEE && ranked.iter().any(|s| s.id == *id)
    }

    /// Moves `amount` of `id`'s self bond into the unbonding queue. The caller
    /// has checked the amount against the bond.
    pub(crate) fn start_self_unbond(
        &mut self,
        owner: Address,
        id: ValidatorId,
        amount: Amount,
    ) -> Result<(), StakeError> {
        let release_epoch = self.release_epoch()?;
        let v = self
            .validators
            .get_mut(&id)
            .ok_or(StakeError::UnknownValidator)?;
        v.self_bond = v
            .self_bond
            .checked_sub(amount)
            .ok_or(StakeError::InsufficientStake)?;
        drain_pending(&mut self.pending_self, id, amount);
        self.drain_entering(owner, id, false, amount);
        self.push_unbonding(Unbonding {
            owner,
            validator: id,
            amount,
            release_epoch,
        })
    }

    /// Delegates `amount` from `delegator` to `id`.
    ///
    /// # Errors
    ///
    /// Below the minimum delegation, unknown (or emptied) or tombstoned validator,
    /// overflow.
    pub fn delegate(
        &mut self,
        delegator: Address,
        id: ValidatorId,
        amount: Amount,
    ) -> Result<Vec<Effect>, StakeError> {
        if amount < self.params.min_delegation {
            return Err(StakeError::BelowMinimum);
        }
        let v = self
            .validators
            .get_mut(&id)
            .ok_or(StakeError::UnknownValidator)?;
        if v.status == Status::Tombstoned {
            return Err(StakeError::Tombstoned);
        }
        // An emptied record that only lingers for its unbonding funds is as good
        // as gone: delegating into it would pin it (and its id) for nothing.
        if v.total().is_zero() {
            return Err(StakeError::UnknownValidator);
        }
        let delegated = v
            .delegated
            .checked_add(amount)
            .ok_or(StakeError::Overflow)?;
        self.queue_entry(delegator, id, amount, true)?;
        let entry = self
            .delegations
            .entry((delegator, id))
            .or_insert(Amount::ZERO);
        let new_entry = entry.checked_add(amount).ok_or(StakeError::Overflow)?;
        *entry = new_entry;
        if let Some(v) = self.validators.get_mut(&id) {
            v.delegated = delegated;
        }
        add_pending(&mut self.pending_delegations, (delegator, id), amount)?;
        Ok(vec![Effect::Debit(delegator, amount)])
    }

    /// Starts unbonding `amount` of a delegation. Like [`Self::unbond`], what
    /// remains must be zero or at least the minimum delegation, and so must
    /// `amount` unless it empties the delegation: every unbonding entry is a
    /// row in the staking record, and one-unit undelegations were a free way
    /// to grow that record until no node could decode it.
    ///
    /// # Errors
    ///
    /// No such delegation, more than delegated, or a part below the minimum.
    pub fn undelegate(
        &mut self,
        delegator: Address,
        id: ValidatorId,
        amount: Amount,
    ) -> Result<Vec<Effect>, StakeError> {
        self.release_epoch()?;
        let key = (delegator, id);
        let current = *self
            .delegations
            .get(&key)
            .ok_or(StakeError::InsufficientStake)?;
        // Already asked for and still waiting: delegated, but not available.
        let available = current.saturating_sub(self.leaving_of(delegator, id, true));
        let rest = available
            .checked_sub(amount)
            .ok_or(StakeError::InsufficientStake)?;
        let min = self.params.min_delegation;
        if amount.is_zero() || (!rest.is_zero() && (rest < min || amount < min)) {
            return Err(StakeError::BelowMinimum);
        }
        if !self.validators.contains_key(&id) {
            return Err(StakeError::UnknownValidator);
        }
        // Stake that has not entered leaves first and at once; the rest is a
        // withdrawal under the leave cap (ADR-185), as for `unbond`.
        let fresh = amount.min(self.entering_of(delegator, id, true));
        if !fresh.is_zero() {
            self.start_undelegate(delegator, id, fresh)?;
        }
        let amount = amount.saturating_sub(fresh);
        if !amount.is_zero() {
            self.request_leave(Leave {
                owner: delegator,
                validator: id,
                amount,
                delegation: true,
            })?;
        }
        Ok(Vec::new())
    }

    /// Moves `amount` of a delegation into the unbonding queue. The caller
    /// has checked the amount and the minimums.
    pub(crate) fn start_undelegate(
        &mut self,
        delegator: Address,
        id: ValidatorId,
        amount: Amount,
    ) -> Result<(), StakeError> {
        let release_epoch = self.release_epoch()?;
        let key = (delegator, id);
        let current = self
            .delegations
            .get(&key)
            .copied()
            .ok_or(StakeError::InsufficientStake)?;
        let rest = current
            .checked_sub(amount)
            .ok_or(StakeError::InsufficientStake)?;
        let v = self
            .validators
            .get_mut(&id)
            .ok_or(StakeError::UnknownValidator)?;
        v.delegated = v
            .delegated
            .checked_sub(amount)
            .ok_or(StakeError::InsufficientStake)?;
        if rest.is_zero() {
            self.delegations.remove(&key);
        } else {
            self.delegations.insert(key, rest);
        }
        drain_pending(&mut self.pending_delegations, key, amount);
        self.drain_entering(delegator, id, true, amount);
        self.push_unbonding(Unbonding {
            owner: delegator,
            validator: id,
            amount,
            release_epoch,
        })
    }

    /// Adds `u` to the unbonding queue, folded into the entry with the same
    /// owner, validator and release epoch if there is one. Entries that
    /// release together are indistinguishable, so one row is enough, and the
    /// queue is then bounded by stake positions times the unbonding window.
    fn push_unbonding(&mut self, u: Unbonding) -> Result<(), StakeError> {
        if let Some(e) = self.unbonding.iter_mut().find(|e| {
            e.owner == u.owner && e.validator == u.validator && e.release_epoch == u.release_epoch
        }) {
            e.amount = e.amount.checked_add(u.amount).ok_or(StakeError::Overflow)?;
        } else {
            self.unbonding.push(u);
        }
        Ok(())
    }

    /// Slashes `id` for signing two vertices in one slot and retires it for
    /// good. The node verifies the evidence (two valid signatures by the
    /// validator's key over conflicting digests) before calling this.
    ///
    /// Slashes the self bond, every delegation to it, and every unbonding
    /// entry from it still in the delay window — leaving early does not
    /// escape evidence. Idempotent: a second report of an already tombstoned
    /// validator burns nothing more.
    ///
    /// # Errors
    ///
    /// Unknown validator.
    pub fn slash_double_sign(&mut self, id: ValidatorId) -> Result<Vec<Effect>, StakeError> {
        let bps = self.params.double_sign_slash_bps;
        let v = self
            .validators
            .get(&id)
            .ok_or(StakeError::UnknownValidator)?;
        if v.status == Status::Tombstoned {
            return Ok(Vec::new());
        }
        let burned = self.slash(id, bps)?;
        if let Some(v) = self.validators.get_mut(&id) {
            v.status = Status::Tombstoned;
        }
        self.retired.insert(id);
        self.exits.remove(&id);
        // Its bond can never leave now; delegators still may.
        self.leaving.retain(|l| l.delegation || l.validator != id);
        // CON-07: the slash and the tombstone are immediate, but at the floor
        // the seat is held until a replacement exists (`end_epoch`), so one
        // offence cannot shrink the committee below `MIN_COMMITTEE`. Mid-epoch
        // this may keep two; `next_committee` carries at most one across.
        if self.ranked().len() >= MIN_COMMITTEE {
            self.active.retain(|a| *a != id);
        }
        Ok(vec![Effect::Burn(burned)])
    }

    /// Takes `bps` of everything bonded to `id`, including unbonding funds.
    pub(crate) fn slash(&mut self, id: ValidatorId, bps: u16) -> Result<Amount, StakeError> {
        let mut burned = Amount::ZERO;
        let v = self
            .validators
            .get_mut(&id)
            .ok_or(StakeError::UnknownValidator)?;
        let cut = bps_of(v.self_bond, bps);
        // `bps_of` never exceeds its input today; checked anyway, so a future
        // caller with an unvalidated rate refuses instead of panicking.
        v.self_bond = v.self_bond.checked_sub(cut).ok_or(StakeError::Overflow)?;
        burned = burned.checked_add(cut).ok_or(StakeError::Overflow)?;
        let mut delegated_cut = Amount::ZERO;
        for ((_, validator), amount) in &mut self.delegations {
            if *validator == id {
                let cut = bps_of(*amount, bps);
                *amount = amount.checked_sub(cut).ok_or(StakeError::Overflow)?;
                delegated_cut = delegated_cut.checked_add(cut).ok_or(StakeError::Overflow)?;
            }
        }
        v.delegated = v.delegated.saturating_sub(delegated_cut);
        burned = burned
            .checked_add(delegated_cut)
            .ok_or(StakeError::Overflow)?;
        for u in &mut self.unbonding {
            if u.validator == id {
                let cut = bps_of(u.amount, bps);
                u.amount = u.amount.checked_sub(cut).ok_or(StakeError::Overflow)?;
                burned = burned.checked_add(cut).ok_or(StakeError::Overflow)?;
            }
        }
        self.delegations.retain(|_, a| !a.is_zero());
        // Pending stake is cut at the same rate, so what it earns is unchanged.
        if let Some(p) = self.pending_self.get_mut(&id) {
            let cut = bps_of(*p, bps);
            *p = p.checked_sub(cut).ok_or(StakeError::Overflow)?;
        }
        for ((_, validator), p) in &mut self.pending_delegations {
            if *validator == id {
                let cut = bps_of(*p, bps);
                *p = p.checked_sub(cut).ok_or(StakeError::Overflow)?;
            }
        }
        self.pending_self.retain(|_, a| !a.is_zero());
        self.pending_delegations.retain(|_, a| !a.is_zero());
        // Waiting stake and waiting withdrawals shrink with what they stand
        // for, so neither claims more than is left (ADR-185).
        for e in &mut self.entering {
            if e.validator == id {
                e.amount = e.amount.saturating_sub(bps_of(e.amount, bps));
            }
        }
        for l in &mut self.leaving {
            if l.validator == id {
                l.amount = l.amount.saturating_sub(bps_of(l.amount, bps));
            }
        }
        self.entering.retain(|e| !e.amount.is_zero());
        self.leaving.retain(|l| !l.amount.is_zero());
        self.clamp_queues(id);
        Ok(burned)
    }

    fn release_epoch(&self) -> Result<u64, StakeError> {
        self.epoch
            .checked_add(self.params.unbonding_epochs)
            .ok_or(StakeError::Overflow)
    }

    fn operated_mut(
        &mut self,
        operator: Address,
        id: &ValidatorId,
    ) -> Result<&mut ValidatorRecord, StakeError> {
        let v = self
            .validators
            .get_mut(id)
            .ok_or(StakeError::UnknownValidator)?;
        if v.operator != operator {
            return Err(StakeError::NotOperator);
        }
        if v.status == Status::Tombstoned {
            return Err(StakeError::Tombstoned);
        }
        Ok(v)
    }
}

/// Records stake added this epoch; it earns nothing until the next boundary.
fn add_pending<K: Ord>(
    map: &mut BTreeMap<K, Amount>,
    key: K,
    amount: Amount,
) -> Result<(), StakeError> {
    // Zero is never stored: the record encoding refuses zero entries.
    if amount.is_zero() {
        return Ok(());
    }
    let entry = map.entry(key).or_insert(Amount::ZERO);
    *entry = entry.checked_add(amount).ok_or(StakeError::Overflow)?;
    Ok(())
}

/// Unbonding takes pending stake first, so what is left is the earned part.
fn drain_pending<K: Ord + Copy>(map: &mut BTreeMap<K, Amount>, key: K, amount: Amount) {
    let Some(pending) = map.get(&key).map(|p| p.saturating_sub(amount)) else {
        return;
    };
    if pending.is_zero() {
        map.remove(&key);
    } else {
        map.insert(key, pending);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::params::Params;

    fn id(n: u8) -> ValidatorId {
        [n; 32]
    }

    #[test]
    fn a_slash_cuts_pending_stake_by_the_same_rate_as_earned() {
        let mut s = Staking::new(Params::DEVNET).unwrap();
        s.register([1; 32], id(9), Amount::from_u64(1_000), 0)
            .unwrap();
        // Settle the registration so the first 1_000 counts as earned.
        s.end_epoch(&crate::Participation::default(), Amount::ZERO)
            .unwrap();
        s.bond_more([1; 32], id(9), Amount::from_u64(1_000))
            .unwrap();
        s.slash(id(9), 5_000).unwrap();
        let bond = s.validators[&id(9)].self_bond;
        let pending = s.pending_self[&id(9)];
        assert_eq!(bond.saturating_sub(pending), Amount::from_u64(500));
    }
}
