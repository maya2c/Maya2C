//! The epoch boundary: downtime, rewards, releases, and the next committee.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use maya_amount::Amount;

use crate::params::{BPS, bps_of};
use crate::seats::{MAX_SEATS_PER_OPERATOR, seat_count};
use crate::types::{Address, Effect, StakeError, Staking, Status, ValidatorId};

/// Fewest eligible validators downtime jailing may leave: four seats is the
/// smallest committee that survives one fault (n = 3f + 1, f = 1). The
/// floors count validators (S-033, CON-07); the seat floor (STK-24,
/// [`crate::operator_seats`]) makes four voters four seats however few
/// operators they share, so a floor of four validators is a floor of four
/// seats.
pub const MIN_COMMITTEE: usize = 4;

/// Most tombstoned validators the floor may hold in one committee (CON-07):
/// `f` of the `MIN_COMMITTEE = 3f + 1` members. A held one has zero
/// consensus weight on a stake-weighted chain (STK-22), so it is neither a
/// voter nor a seat (CON-20, STK-24): it keeps only its place in the
/// committee and its leader slot. The other three must then all be online,
/// and one honest outage halts the chain until the offline voter returns,
/// for good if it never does (social re-genesis, S-033): a halted chain
/// cannot land the `Register` of a replacement.
pub const MAX_HELD_TOMBSTONES: usize = (MIN_COMMITTEE - 1) / 3;

/// Most validators that may join a committee in which members of the ending
/// committee holding `seated` seats stay (STK-23): half its seat-fault
/// budget `⌊⌊(seated − 1) ÷ 3⌋ ÷ 2⌋`, at least one so the committee can
/// grow, and enough to refill it to [`MIN_COMMITTEE`].
///
/// `seated` counts seats as the seat measure does (STK-24): at most
/// [`crate::MAX_SEATS_PER_OPERATOR`] per operator, because the faults the
/// dual quorum tolerates are counted in those seats (an operator running
/// twenty validators gives one seat and one seat fault's worth of room, not
/// twenty), and at least `min(MIN_COMMITTEE, members)` by the seat floor.
/// So the refill term counts members: four validators of one operator are
/// four seats and admit one newcomer, where one seat would have admitted
/// three (dual-quorum review 2026-11-29, finding 1). The growth term counts
/// operators.
///
/// Under the dual quorum (CON-20) a third of the seats stops finality, and a
/// chain with no commits reaches no epoch boundary to jail them. Entering at
/// most this many per epoch, seats that never come online are jailed at the
/// next boundary (STK-11) while they still hold at most half the faults the
/// committee tolerates; the other half stays for honest outages. That holds
/// from seven seats up. Below seven the `at least one` term admits a
/// newcomer the fault budget does not cover: it keeps a committee of four to
/// six able to grow and a jailed validator able to return, and it leaves
/// two seats that served one epoch each able to halt four honest ones
/// (disclosed in STK-23; the owner's decision).
#[must_use]
pub const fn entry_limit(seated: usize) -> usize {
    let grow = growth_limit(seated);
    let refill = MIN_COMMITTEE.saturating_sub(seated);
    if refill > grow { refill } else { grow }
}

/// How much each active validator took part in the ending epoch.
///
/// The node counts *anchor slots*: every even round names a leader, and the
/// block header's seal says which anchors committed. A slot whose anchor never
/// committed is a slot its leader missed. Both counts come from block headers,
/// so every node computes the same numbers and a replaying node can check them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Participation {
    /// Slots each validator is judged against when it has no `expected`
    /// entry. The simulator and tests set only this.
    pub rounds: u64,
    /// Slots each validator led, where known.
    pub expected: BTreeMap<ValidatorId, u64>,
    /// Slots whose anchor committed, per validator.
    pub authored: BTreeMap<ValidatorId, u64>,
    /// Validators outside the ending committee with proven liveness
    /// (owner decision 2026-11-30 #22), or `None` where the caller has no
    /// liveness source and STK-23 applies unchanged.
    ///
    /// With `Some`, the refill term of [`entry_limit`] (the slots past its
    /// growth term) is filled only from validators in the set: a newcomer
    /// that never showed it was online can still take a growth slot, which
    /// the fault budget covers from seven seats up, but never one of the
    /// refill slots that once let three never-online newcomers hold three of
    /// four seats. What counts as proof is the caller's. The node passes an
    /// empty set (STK-23, strict): the decision's proof is attesting through
    /// the last epoch, only members attest, and a member is never a
    /// newcomer, so no newcomer has it and every newcomer takes a growth slot
    /// or none. `None` (no gate) is for the simulator and the tests.
    pub proven_live: Option<BTreeSet<ValidatorId>>,
}

/// The growth term of [`entry_limit`]: half the seat-fault budget of
/// `seated` seats, at least one. The refill term is what `entry_limit` adds
/// past it.
#[must_use]
pub const fn growth_limit(seated: usize) -> usize {
    let half_faults = seated.saturating_sub(1) / 3 / 2;
    if half_faults == 0 { 1 } else { half_faults }
}

/// STK-23's admission walk over `ranked`, the eligible validators in rank
/// order (stake descending, ties by id), each with whether it was a member
/// of the ending committee. Members always pass; a newcomer passes while
/// fewer than `entries` newcomers have, and, when it is not in
/// `proven_live`, while fewer than `unproven` such newcomers have (owner
/// decision 2026-11-30 #22). The first `max` that pass form the committee,
/// in rank order. `None` for `proven_live` treats every newcomer as live.
///
/// The node passes `entries = entry_limit(seated)`, `unproven =
/// growth_limit(seated)` and an empty `proven_live` (STK-23); a chain with
/// no committee yet passes `usize::MAX` for both. Public so the conformance
/// vectors (`spec/tests/consensus.json`, `committee_entry`) can be replayed
/// against the walk the node runs.
#[must_use]
pub fn admit(
    ranked: impl IntoIterator<Item = (ValidatorId, bool)>,
    mut entries: usize,
    mut unproven: usize,
    max: usize,
    proven_live: Option<&BTreeSet<ValidatorId>>,
) -> Vec<ValidatorId> {
    ranked
        .into_iter()
        .filter(|(id, member)| {
            if *member {
                return true;
            }
            let live = proven_live.is_none_or(|set| set.contains(id));
            if entries == 0 || (!live && unproven == 0) {
                return false;
            }
            entries -= 1;
            if !live {
                unproven -= 1;
            }
            true
        })
        .take(max)
        .map(|(id, _)| id)
        .collect()
}

/// What an epoch boundary did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EpochOutcome {
    /// Balance movements for the node to apply.
    pub effects: Vec<Effect>,
    /// Validators slashed and jailed for downtime.
    pub jailed: Vec<ValidatorId>,
    /// The next epoch's committee, in committee order.
    pub active: Vec<ValidatorId>,
}

impl Staking {
    /// Ends the current epoch.
    ///
    /// `reward_pool` is what the node set aside for this epoch's rewards (fee
    /// tips, treasury emission — the economics decide). All of it leaves as
    /// credits or, for rounding dust and unearned shares, as a burn: a
    /// reward is never left unassigned.
    ///
    /// # Errors
    ///
    /// Only overflow, which conservation makes unreachable below 2²⁵⁶ − 1
    /// total supply.
    pub fn end_epoch(
        &mut self,
        participation: &Participation,
        reward_pool: Amount,
    ) -> Result<EpochOutcome, StakeError> {
        let mut out = EpochOutcome::default();
        let unpaid = self.punish_downtime(participation, &mut out)?;
        self.pay_rewards(&unpaid, reward_pool, &mut out)?;
        self.pending_self.clear();
        self.pending_delegations.clear();
        // Before the epoch moves on, so an exit that waited releases
        // `unbonding_epochs` after this boundary, like an unbond sent now.
        self.process_exits()?;
        self.epoch = self.epoch.checked_add(1).ok_or(StakeError::Overflow)?;
        self.release(&mut out);
        // A record with funds still unbonding stays, even at zero stake: evidence
        // against it must still find it to slash those funds, and its id must not
        // be registrable again while they wait (self-review 2026-10-25, finding 1).
        // Empty entries (`unbond(0)` is accepted) must not pin one forever.
        let unbonding: BTreeSet<ValidatorId> = self
            .unbonding
            .iter()
            .filter(|u| !u.amount.is_zero())
            .map(|u| u.validator)
            .collect();
        self.validators.retain(|id, v| {
            v.status == Status::Tombstoned || !v.total().is_zero() || unbonding.contains(id)
        });
        self.active = self.next_committee(participation.proven_live.as_ref());
        out.active.clone_from(&self.active);
        Ok(out)
    }

    /// Starts every waiting exit whose validator the floor no longer needs
    /// (CON-07), in id order. An exit by a validator that is not eligible
    /// starts at once: it holds no seat the floor counts.
    fn process_exits(&mut self) -> Result<(), StakeError> {
        if self.exits.is_empty() {
            return Ok(());
        }
        let mut eligible = self.ranked().len();
        for id in core::mem::take(&mut self.exits) {
            let Some(v) = self.validators.get(&id) else {
                continue;
            };
            // A tombstone's bond can never be unbonded (`operated_mut`).
            if v.status == Status::Tombstoned {
                continue;
            }
            let (operator, bond) = (v.operator, v.self_bond);
            if self.is_eligible(v) {
                if eligible <= MIN_COMMITTEE {
                    self.exits.insert(id);
                    continue;
                }
                eligible -= 1;
            }
            if !bond.is_zero() {
                self.start_self_unbond(operator, id, bond)?;
            }
        }
        Ok(())
    }

    /// The top `max_validators` eligible validators by stake, ties by id.
    ///
    /// CON-07: where fewer than [`MIN_COMMITTEE`] are eligible, a member of
    /// the ending committee that was tombstoned keeps its place until a
    /// replacement bonds. At most [`MAX_HELD_TOMBSTONES`] are held. On a
    /// stake-weighted chain the held member has zero weight (STK-22), so it
    /// is neither a voter nor a seat and votes in no quorum: the three voters
    /// beside it must all be online, and one honest outage halts the chain
    /// until the offline voter returns, for good if it never does (social
    /// re-genesis, S-033): a halted chain cannot land the `Register` of a
    /// replacement. The equivocator is never trusted again.
    ///
    /// STK-23: of validators not in the ending committee, at most
    /// [`entry_limit`] join, the highest stakes first. Its argument is the
    /// seats (STK-24, seat floor included) that the ending committee's
    /// still-eligible members hold, whatever their rank, capped at
    /// `max_validators`. The limit never
    /// skips a member of the ending committee; a newcomer it admits can still
    /// outrank one out of a full committee. A chain with no committee yet
    /// seats the top `max_validators` at once.
    ///
    /// With `proven_live` (owner decision 2026-11-30 #22), a newcomer outside
    /// the set is admitted only while fewer than [`growth_limit`] such
    /// newcomers have been: the refill slots go to proven-live validators
    /// only. Admission still walks the ranking once, so which newcomers join
    /// depends only on stake, ids and the set.
    fn next_committee(&self, proven_live: Option<&BTreeSet<ValidatorId>>) -> Vec<ValidatorId> {
        let max = usize::from(self.params.max_validators);
        let ranked = self.ranked();
        let seated = |id: &ValidatorId| self.active.contains(id);
        // (all newcomers, newcomers without proven liveness) still admissible.
        let (entries, unproven) = if self.active.is_empty() {
            (usize::MAX, usize::MAX)
        } else {
            let operators = ranked
                .iter()
                .filter(|s| seated(&s.id))
                .filter_map(|s| self.validators.get(&s.id))
                .map(|v| v.operator);
            let seats = seat_count(operators, MAX_SEATS_PER_OPERATOR).min(max);
            let unproven = if proven_live.is_some() {
                growth_limit(seats)
            } else {
                usize::MAX
            };
            (entry_limit(seats), unproven)
        };
        let mut next = admit(
            ranked.into_iter().map(|s| (s.id, seated(&s.id))),
            entries,
            unproven,
            max,
            proven_live,
        );
        let held = self
            .active
            .iter()
            .filter(|id| {
                !next.contains(id)
                    && self
                        .validators
                        .get(*id)
                        .is_some_and(|v| v.status == Status::Tombstoned && !v.total().is_zero())
            })
            .take(MAX_HELD_TOMBSTONES)
            .copied()
            .collect::<Vec<_>>();
        for id in held {
            if next.len() >= MIN_COMMITTEE.min(max) {
                break;
            }
            next.push(id);
        }
        next
    }

    fn punish_downtime(
        &mut self,
        p: &Participation,
        out: &mut EpochOutcome,
    ) -> Result<Vec<ValidatorId>, StakeError> {
        let mut jailed = Vec::new();
        let mut unpaid = Vec::new();
        let threshold = u128::from(self.params.downtime_threshold_bps);
        let until = self
            .params
            .jail_epochs
            .checked_add(1)
            .and_then(|term| self.epoch.checked_add(term))
            .ok_or(StakeError::Overflow)?;
        // (id, authored, expected) of every validator down this epoch.
        let mut down: Vec<(ValidatorId, u64, u64)> = Vec::new();
        for id in self.active.clone() {
            let authored = p.authored.get(&id).copied().unwrap_or(0);
            let expected = p.expected.get(&id).copied().unwrap_or(p.rounds);
            // authored / expected < threshold / BPS, in integers. No slots, no
            // judgement: a validator cannot miss what it was never given.
            if expected > 0
                && u128::from(authored) * u128::from(BPS) < threshold * u128::from(expected)
            {
                // Seated while still jailed means the empty-committee fallback
                // kept it (`staking_exec::end_epoch`). It is not paid, but it was
                // already slashed and jailed for this outage: slashing again and
                // restarting the term every epoch would punish one offence
                // forever (pre-audit S-030).
                let serving = self.validators.get(&id).is_some_and(
                    |v| matches!(v.status, Status::Jailed { until } if until > self.epoch),
                );
                if serving {
                    unpaid.push(id);
                } else {
                    down.push((id, authored, expected));
                }
            }
        }
        // Pre-audit S-033: jailing may not shrink the eligible set below
        // MIN_COMMITTEE. A halted chain reaches no epoch boundary, so a jailed
        // validator could never return, and a committee jailed down to three
        // seats halts for good on one more failure. The worst participation is
        // jailed first, ties by id, so the floor keeps the best of the down
        // validators that are eligible now.
        down.sort_by(|a, b| {
            (u128::from(a.1) * u128::from(b.2))
                .cmp(&(u128::from(b.1) * u128::from(a.2)))
                .then(a.0.cmp(&b.0))
        });
        let eligible_down: Vec<ValidatorId> = down
            .iter()
            .map(|d| d.0)
            .filter(|id| self.validators.get(id).is_some_and(|v| self.is_eligible(v)))
            .collect();
        let others = self.ranked().len().saturating_sub(eligible_down.len());
        let keep = MIN_COMMITTEE
            .saturating_sub(others)
            .min(eligible_down.len());
        let kept = &eligible_down[eligible_down.len() - keep..];
        for (id, _, _) in down {
            // Rewards skip every down validator, jailed or kept by the floor.
            unpaid.push(id);
            if kept.contains(&id) {
                // ADR-070 amendment 2026-11-21: a kept validator is slashed only
                // if it stays eligible. Mainnet bonds equal `min_self_bond`, so
                // any slash would unseat it and the floor would keep no one.
                if self.slash_keeps_eligible(&id) {
                    let burned = self.slash(id, self.params.downtime_slash_bps)?;
                    out.effects.push(Effect::Burn(burned));
                }
                continue;
            }
            // Jailed: eligible ones beyond the floor, and the ineligible always,
            // so a top-up cannot skip the term.
            let burned = self.slash(id, self.params.downtime_slash_bps)?;
            out.effects.push(Effect::Burn(burned));
            // Never overwrite a tombstone: jailing would let a retired key return.
            if let Some(v) = self.validators.get_mut(&id)
                && v.status != Status::Tombstoned
            {
                v.status = Status::Jailed { until };
            }
            jailed.push(id);
        }
        out.jailed = jailed;
        Ok(unpaid)
    }

    /// Whether the downtime slash leaves `id`'s self bond at or above
    /// `min_self_bond`.
    fn slash_keeps_eligible(&self, id: &ValidatorId) -> bool {
        self.validators.get(id).is_some_and(|v| {
            v.self_bond
                .checked_sub(bps_of(v.self_bond, self.params.downtime_slash_bps))
                .is_some_and(|left| left >= self.params.min_self_bond)
        })
    }

    fn pay_rewards(
        &self,
        jailed: &[ValidatorId],
        pool: Amount,
        out: &mut EpochOutcome,
    ) -> Result<(), StakeError> {
        // Delegations grouped by validator in one pass, so paying every
        // validator is O(delegations), not O(validators × delegations): an
        // attacker who mass-delegates dust must not make every node's epoch
        // boundary quadratic. Grouping keeps each list in delegator order,
        // which is the order the effects were emitted in before.
        let by_validator = self.eligible_delegations();
        let earners = self.earning_stakes(jailed, &by_validator)?;
        let total = earners
            .iter()
            .try_fold(Amount::ZERO, |sum, e| sum.checked_add(e.total))
            .ok_or(StakeError::Overflow)?;
        let mut paid = Amount::ZERO;
        if !total.is_zero() {
            for e in &earners {
                let share = share_of(pool, e.total, total);
                let delegations = by_validator.get(&e.id).map_or(&[][..], Vec::as_slice);
                paid = paid
                    .checked_add(self.pay_validator(e.id, share, e, delegations, out)?)
                    .ok_or(StakeError::Overflow)?;
            }
        }
        let dust = pool.checked_sub(paid).ok_or(StakeError::Overflow)?;
        if !dust.is_zero() {
            out.effects.push(Effect::Burn(dust));
        }
        Ok(())
    }

    /// Each validator's delegations as they earn this epoch: stake added in
    /// this epoch is left out, so bonding in the boundary block earns nothing.
    fn eligible_delegations(&self) -> BTreeMap<ValidatorId, Vec<(Address, Amount)>> {
        let mut by_validator: BTreeMap<ValidatorId, Vec<(Address, Amount)>> = BTreeMap::new();
        for ((delegator, validator), amount) in &self.delegations {
            let pending = self
                .pending_delegations
                .get(&(*delegator, *validator))
                .copied()
                .unwrap_or(Amount::ZERO);
            by_validator
                .entry(*validator)
                .or_default()
                .push((*delegator, amount.saturating_sub(pending)));
        }
        by_validator
    }

    /// The active, unjailed validators with non-zero earning stake, in
    /// committee order. Self bond added this epoch is left out, like
    /// delegations.
    fn earning_stakes(
        &self,
        jailed: &[ValidatorId],
        by_validator: &BTreeMap<ValidatorId, Vec<(Address, Amount)>>,
    ) -> Result<Vec<Earner>, StakeError> {
        let mut earners = Vec::new();
        for id in self.active.iter().filter(|id| !jailed.contains(id)) {
            let Some(v) = self.validators.get(id) else {
                continue;
            };
            // A tombstone the floor holds (CON-07) serves unpaid.
            if v.status == Status::Tombstoned {
                continue;
            }
            let pending = self.pending_self.get(id).copied().unwrap_or(Amount::ZERO);
            let self_bond = v.self_bond.saturating_sub(pending);
            let delegated = by_validator.get(id).map_or(Ok(Amount::ZERO), |ds| {
                ds.iter()
                    .try_fold(Amount::ZERO, |sum, (_, a)| sum.checked_add(*a))
                    .ok_or(StakeError::Overflow)
            })?;
            let total = self_bond
                .checked_add(delegated)
                .ok_or(StakeError::Overflow)?;
            if !total.is_zero() {
                earners.push(Earner {
                    id: *id,
                    self_bond,
                    total,
                });
            }
        }
        Ok(earners)
    }

    /// Splits one validator's reward: commission to the operator, the rest pro
    /// rata over its earning self bond and delegations. Returns what was
    /// credited.
    fn pay_validator(
        &self,
        id: ValidatorId,
        reward: Amount,
        earner: &Earner,
        delegations: &[(Address, Amount)],
        out: &mut EpochOutcome,
    ) -> Result<Amount, StakeError> {
        let Some(v) = self.validators.get(&id) else {
            return Ok(Amount::ZERO);
        };
        let commission = bps_of(reward, v.commission_bps);
        let rest = reward.checked_sub(commission).ok_or(StakeError::Overflow)?;
        let total = earner.total;
        let mut credited = Amount::ZERO;
        let own = commission
            .checked_add(share_of(rest, earner.self_bond, total))
            .ok_or(StakeError::Overflow)?;
        if !own.is_zero() {
            out.effects.push(Effect::Credit(v.operator, own));
            credited = own;
        }
        for (delegator, amount) in delegations {
            let cut = share_of(rest, *amount, total);
            if !cut.is_zero() {
                out.effects.push(Effect::Credit(*delegator, cut));
                credited = credited.checked_add(cut).ok_or(StakeError::Overflow)?;
            }
        }
        Ok(credited)
    }

    fn release(&mut self, out: &mut EpochOutcome) {
        let epoch = self.epoch;
        let (due, waiting): (Vec<_>, Vec<_>) = core::mem::take(&mut self.unbonding)
            .into_iter()
            .partition(|u| u.release_epoch <= epoch);
        self.unbonding = waiting;
        out.effects.extend(
            due.into_iter()
                .filter(|u| !u.amount.is_zero())
                .map(|u| Effect::Credit(u.owner, u.amount)),
        );
    }
}

/// A validator's stake that earns in the ending epoch.
struct Earner {
    id: ValidatorId,
    self_bond: Amount,
    total: Amount,
}

/// `pool × part / whole`, rounded down, through a 512-bit product. `part ≤
/// whole` for every caller, so the result is at most `pool`; zero for an empty
/// `whole`.
fn share_of(pool: Amount, part: Amount, whole: Amount) -> Amount {
    pool.mul_div(part, whole).unwrap_or(Amount::ZERO)
}
