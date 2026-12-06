//! Governance operations against the block-execution overlay.
//!
//! ## Where each thing happens
//!
//! Locks, votes, proposals, and work claims execute in place — they are
//! ordinary transactions with an immediate effect, and one that fails is one
//! somebody built wrong.
//!
//! **Rule changes do not.** Finalizing a closed vote and applying a passed
//! proposal both happen in `StateDB::settle_governance`, once, at the end of
//! the block, in proposal-identifier order. Two reasons, and the first is
//! fatal:
//!
//! 1. A parameter change applied where a transaction sits would mean two
//!    transactions in one block executing under different rules. A node that
//!    ordered them differently would reach a different state.
//! 2. Finalizing depends on the whole block's votes. A tally read halfway
//!    through is a tally that is still being written.
//!
//! ## What governance can and cannot reach
//!
//! It moves values in a table, and [`maya_governance::params`] fixes a hard
//! range for each. It cannot move the quorum floor, the approval floor, the
//! minimum voting period, or the minimum timelock — those are compiled in and
//! reachable by no transaction, because the first move of a hostile majority is
//! to remove the checks that would have let anyone react.
//!
//! It cannot reach native code at all. There is no key whose value is a
//! program.

use maya_governance::Amount;
use maya_governance::error::GovernanceError;
use maya_governance::params::{ALL_KEYS, ParameterChange, ParameterKey, VALIDITY_RULE_LEAD_BLOCKS};
use maya_governance::proposal::{Proposal, ProposalState};
use maya_governance::tally::Choice;
use maya_stateless_core::amount::to_amount;
use primitive_types::U256;

use crate::consensus::difficulty::work_from_target;
use crate::core::governance_payload::{
    Ballot, ProposalSubmission, ScheduleUpgrade, StakeLock, StakeUnlock, WorkClaim,
};
use crate::error::{NodeError, Result};
use crate::governance::record::{
    LockRecord, ParameterTable, PendingParameter, ProposalRecord, Totals,
};
use crate::governance::work::{WorkRecord, narrow_work};
use crate::governance::{
    DUE_PREFIX, MAX_PRUNED_RECORDS_PER_BLOCK, PARAMETERS_KEY, PROPOSAL_PREFIX, PRUNE_PREFIX,
    SETTLED_PROPOSAL_PRUNE_BLOCKS, TIME_DUE_PREFIX, TOTALS_KEY, ballot_key, ballot_prefix,
    derive_proposal_id, due_height_prefix, due_key, lock_key, pending_parameter_key, proposal_key,
    prune_key, time_due_key, time_due_prefix, work_key,
};
use crate::state::account::Address;
use crate::state::context::BlockContext;
use crate::state::db::{Overlay, StateDB};
use crate::state::shielded::FEE_SINK;
use crate::state::upgrades::ScheduleRequest;

/// Most governance transactions one block may carry.
///
/// Thirty-two. Each is at most a signature verification the block already pays
/// for plus a handful of record reads, so this is not a CPU bound — it is a
/// bound on how much governance work one block can add.
pub const MAX_GOVERNANCE_TX_PER_BLOCK: usize = 32;

/// Most proposals the settlement index may hold for one height.
///
/// The end-of-block pass settles every proposal due at its height, and a
/// proposer chooses that height through its voting period and timelock, so
/// without a cap 32 proposals a block for the 17 days of the longest vote
/// could all come due at once. Sixty-four is two full blocks of proposals
/// that chose the same schedule; at the cost measured per due proposal
/// (`reports/sessions/2026-11-13-governance-settle-index.md`) a full height
/// is a small part of a one-second block. A proposal that would overflow a
/// height is refused, and its author moves the voting period or timelock by
/// one block.
pub const MAX_PROPOSALS_DUE_PER_HEIGHT: usize = 64;

/// Most settlement-index keys, height and certified-time indexes together,
/// one block's end-of-block pass reads and settles.
///
/// The per-height cap bounds the height index, but the time index has no
/// per-key cap: proposals whose heights were spread apart can share one
/// certified close time, and a header time can jump many seconds in one
/// block. This bounds the pass itself. Twice the per-height cap, so a full
/// height always settles in its own block with room left for the time index,
/// and the measured cost of 64 executing proposals
/// (`reports/sessions/2026-11-13-governance-settle-index.md`, 1.7 ms) puts a
/// full pass at a few milliseconds. A key past the budget waits for the next
/// block; a proposal settled a block late closes or executes a block late,
/// which errs long, never short.
pub const MAX_SETTLED_PER_BLOCK: usize = 2 * MAX_PROPOSALS_DUE_PER_HEIGHT;

/// The heights at which `proposal` can change state: the first block after
/// its vote closes, and the first it may execute at. Its `expires_after` is
/// not one: a proposal still queued then was already due at
/// `executable_from`.
pub(crate) const fn due_heights(proposal: &Proposal) -> [u64; 2] {
    [
        proposal.schedule.voting_closes.saturating_add(1),
        proposal.schedule.executable_from,
    ]
}

/// The certified times at which `proposal` can change state, the twins of
/// [`due_heights`]: the first second after its vote closes, and the first it
/// may execute at (decision 15, ADR-158).
pub(crate) const fn due_times(proposal: &Proposal) -> [u64; 2] {
    [
        proposal.schedule.voting_closes_at.saturating_add(1),
        proposal.schedule.executable_at,
    ]
}

/// The `(height, time)` at which an unsettled `proposal`'s next transition
/// can happen: its vote's close while it is open, its execution while queued.
/// `None` once it is settled.
const fn next_event(proposal: &Proposal) -> Option<(u64, u64)> {
    let [close_height, execute_height] = due_heights(proposal);
    let [close_time, execute_time] = due_times(proposal);
    match proposal.state {
        ProposalState::Voting => Some((close_height, close_time)),
        ProposalState::Queued => Some((execute_height, execute_time)),
        _ => None,
    }
}

/// The parameters in force when no table has ever been written.
///
/// Every value reads as its compiled default, so a chain that has never
/// governed anything behaves exactly as one built before governance existed.
fn default_table() -> ParameterTable {
    ParameterTable::new()
}

/// Wraps a governance-rule refusal with its message.
fn governance_error(error: GovernanceError) -> NodeError {
    NodeError::Governance {
        reason: error.to_string(),
    }
}

/// The schedule request a passed `ScheduleUpgrade` asks for (ADR-082).
fn schedule_request(upgrade: &ScheduleUpgrade) -> ScheduleRequest {
    ScheduleRequest {
        activation: upgrade.activation_height,
        version: Some(upgrade.version),
        features: upgrade.features,
        sunsets: upgrade.sunsets.clone(),
    }
}

impl StateDB {
    // ---------------------------------------------------------------- reads

    /// The rules currently in force, from committed state.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Storage`] on a read failure.
    pub fn parameters(&self) -> Result<ParameterTable> {
        match self.raw_get(PARAMETERS_KEY)? {
            Some(bytes) => ParameterTable::decode(&bytes),
            None => Ok(default_table()),
        }
    }

    /// One proposal, from committed state.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Storage`] on a read failure.
    pub fn proposal(&self, id: &[u8; 32]) -> Result<Option<ProposalRecord>> {
        match self.raw_get(&proposal_key(id))? {
            Some(bytes) => Ok(Some(ProposalRecord::decode(&bytes)?)),
            None => Ok(None),
        }
    }

    /// One address's locked stake, from committed state.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Storage`] on a read failure.
    pub fn stake_lock(&self, address: &Address) -> Result<LockRecord> {
        match self.raw_get(&lock_key(address))? {
            Some(bytes) => LockRecord::decode(&bytes),
            None => Ok(LockRecord::default()),
        }
    }

    /// One address's work credit as it stands at `height`.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Storage`] on a read failure.
    pub fn work_credit(&self, address: &Address, height: u64) -> Result<u128> {
        match self.raw_get(&work_key(address))? {
            Some(bytes) => Ok(WorkRecord::decode(&bytes)?.value_at(height)),
            None => Ok(0),
        }
    }

    /// One address's total voting weight at `height`.
    ///
    /// Locked stake plus decayed work credit, 256-bit (ADR-046). Saturating,
    /// because a weight past 2^256 − 1 is already more than the tally accepts
    /// and wrapping would hand the wrapper either nothing or everything.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Storage`] on a read failure.
    pub fn voting_power(&self, address: &Address, height: u64) -> Result<U256> {
        let locked = self.stake_lock(address)?.amount;
        Ok(locked.saturating_add(U256::from(self.work_credit(address, height)?)))
    }

    // ------------------------------------------------------- overlay access

    /// Reads the parameter table through the overlay.
    /// The governance default suite once `changes` have applied (H2): a schedule
    /// entry is checked against the default the chain will run under, not the
    /// one it runs under now.
    pub(crate) fn default_after(
        &self,
        overlay: &Overlay,
        changes: &[(u16, maya_dex::Amount)],
    ) -> Result<maya_crypto_pq::suite::SuiteId> {
        let mut table = self.parameters_through(overlay)?;
        for (tag, value) in changes {
            let key = ParameterKey::from_tag(*tag).map_err(governance_error)?;
            table = table.with(key, *value);
        }
        crate::crypto::suites::default_suite(&table)
    }

    pub(crate) fn parameters_through(&self, overlay: &Overlay) -> Result<ParameterTable> {
        match self.record(overlay, PARAMETERS_KEY)? {
            Some(bytes) => ParameterTable::decode(&bytes),
            None => Ok(default_table()),
        }
    }

    /// The value in force for one parameter, read through the overlay.
    ///
    /// Every governed call site goes through this rather than a `const`, which
    /// is what makes the rule a fact about chain state at a height rather than
    /// about the binary.
    pub(crate) fn parameter(
        &self,
        overlay: &Overlay,
        key: ParameterKey,
    ) -> Result<maya_dex::Amount> {
        Ok(self.parameters_through(overlay)?.get(key))
    }

    /// A count-like parameter (a per-block ceiling, a basis-point rate) as `u64`.
    /// Their governance bounds are far below `u64::MAX`, so this never clamps.
    pub(crate) fn parameter_u64(&self, overlay: &Overlay, key: ParameterKey) -> Result<u64> {
        Ok(self.parameter(overlay, key)?.saturating_to_u64())
    }

    fn totals_through(&self, overlay: &Overlay) -> Result<Totals> {
        match self.record(overlay, TOTALS_KEY)? {
            Some(bytes) => Totals::decode(&bytes),
            None => Ok(Totals::default()),
        }
    }

    fn lock_through(&self, overlay: &Overlay, address: &Address) -> Result<LockRecord> {
        match self.record(overlay, &lock_key(address))? {
            Some(bytes) => LockRecord::decode(&bytes),
            None => Ok(LockRecord::default()),
        }
    }

    fn work_through(&self, overlay: &Overlay, address: &Address) -> Result<WorkRecord> {
        match self.record(overlay, &work_key(address))? {
            Some(bytes) => WorkRecord::decode(&bytes),
            None => Ok(WorkRecord::default()),
        }
    }

    fn require_proposal(&self, overlay: &Overlay, id: &[u8; 32]) -> Result<ProposalRecord> {
        match self.record(overlay, &proposal_key(id))? {
            Some(bytes) => ProposalRecord::decode(&bytes),
            None => Err(NodeError::UnknownProposal(hex::encode(id))),
        }
    }

    /// Counts one governance transaction against the per-block ceiling.
    fn charge_governance_slot(overlay: &mut Overlay) -> Result<()> {
        if overlay.governance_actions >= MAX_GOVERNANCE_TX_PER_BLOCK {
            return Err(NodeError::Governance {
                reason: format!(
                    "a block may carry at most {MAX_GOVERNANCE_TX_PER_BLOCK} governance transactions"
                ),
            });
        }
        overlay.governance_actions += 1;
        Ok(())
    }

    // ------------------------------------------------------------- stake

    /// Locks native coin for voting weight.
    pub(crate) fn lock_stake(
        &self,
        overlay: &mut Overlay,
        sender: &Address,
        request: &StakeLock,
        context: BlockContext,
    ) -> Result<()> {
        Self::charge_governance_slot(overlay)?;
        if request.amount.is_zero() {
            return Err(NodeError::Governance {
                reason: "a lock of nothing carries no weight".to_string(),
            });
        }
        if request.unlock_height <= context.height {
            return Err(NodeError::Governance {
                reason: format!(
                    "unlock height {} is not in the future at height {}",
                    request.unlock_height, context.height
                ),
            });
        }

        // The coin leaves the spendable balance now. Weight that could still be
        // spent is weight that costs nothing to hold.
        self.debit_native(overlay, sender, request.amount)?;

        let existing = self.lock_through(overlay, sender)?;
        let record = LockRecord {
            amount: existing
                .amount
                .checked_add(request.amount)
                .ok_or(NodeError::BalanceOverflow)?,
            // Extended, never shortened. Shortening would let a voter reduce
            // their own commitment after voting.
            unlock_height: existing.unlock_height.max(request.unlock_height),
            hold_until: existing.hold_until,
        };
        Self::put_record(overlay, lock_key(sender), record.encode().to_vec());

        let totals = self.totals_through(overlay)?;
        Self::put_record(
            overlay,
            TOTALS_KEY.to_vec(),
            Totals {
                locked: totals
                    .locked
                    .checked_add(request.amount)
                    .ok_or(NodeError::BalanceOverflow)?,
                ..totals
            }
            .encode()
            .to_vec(),
        );
        Ok(())
    }

    /// Withdraws locked coin once its height has passed.
    pub(crate) fn unlock_stake(
        &self,
        overlay: &mut Overlay,
        sender: &Address,
        request: &StakeUnlock,
        context: BlockContext,
    ) -> Result<()> {
        Self::charge_governance_slot(overlay)?;

        let existing = self.lock_through(overlay, sender)?;
        if !existing.is_released(context.height, context.timestamp) {
            if context.height < existing.unlock_height {
                return Err(NodeError::StakeLocked {
                    unlock_height: existing.unlock_height,
                    height: context.height,
                });
            }
            return Err(NodeError::Governance {
                reason: format!(
                    "stake is held by a vote until certified time {}; this block is at {}",
                    existing.hold_until, context.timestamp
                ),
            });
        }

        let remaining = existing.amount.checked_sub(request.amount).ok_or_else(|| {
            NodeError::InsufficientBalance {
                address: hex::encode(sender),
                required: request.amount,
                available: existing.amount,
            }
        })?;

        let key = lock_key(sender);
        if remaining.is_zero() {
            // An absent record and a stored zero must not both be reachable, or
            // two states with identical stake would have different roots.
            Self::delete_record(overlay, key);
        } else {
            Self::put_record(
                overlay,
                key,
                LockRecord {
                    amount: remaining,
                    unlock_height: existing.unlock_height,
                    hold_until: existing.hold_until,
                }
                .encode()
                .to_vec(),
            );
        }

        let totals = self.totals_through(overlay)?;
        Self::put_record(
            overlay,
            TOTALS_KEY.to_vec(),
            Totals {
                locked: totals.locked.saturating_sub(request.amount),
                ..totals
            }
            .encode()
            .to_vec(),
        );

        self.credit_native(overlay, sender, request.amount)
    }

    /// Credits this block's work to the address the miner named.
    pub(crate) fn claim_work(
        &self,
        overlay: &mut Overlay,
        claim: &WorkClaim,
        context: BlockContext,
    ) -> Result<()> {
        if overlay.work_claimed {
            return Err(NodeError::DuplicateWorkClaim);
        }
        overlay.work_claimed = true;
        Self::charge_governance_slot(overlay)?;

        // The difficulty the block was mined against, converted to work by the
        // same function the fork-choice rule uses. Taking it from the header
        // rather than from the claim is what stops a miner naming their own
        // number.
        let work = narrow_work(&work_from_target(&overlay.difficulty_target));

        let record = self
            .work_through(overlay, &claim.beneficiary)?
            .credited(work, context.height);
        Self::put_record(
            overlay,
            work_key(&claim.beneficiary),
            record.encode().to_vec(),
        );

        // The same credit joins the aggregate quorum is measured against.
        let totals = self.totals_through(overlay)?;
        Self::put_record(
            overlay,
            TOTALS_KEY.to_vec(),
            Totals {
                work: totals.work.credited(work, context.height),
                ..totals
            }
            .encode()
            .to_vec(),
        );
        Ok(())
    }

    // --------------------------------------------------------- proposals

    /// Opens a proposal.
    pub(crate) fn propose(
        &self,
        overlay: &mut Overlay,
        sender: &Address,
        nonce: u64,
        submission: &ProposalSubmission,
        context: BlockContext,
    ) -> Result<()> {
        Self::charge_governance_slot(overlay)?;

        // Every change is checked here *and* again at execution. A release
        // between the two moments could tighten a range, and a value that was
        // legal when proposed must not become law after it stopped being legal.
        let sunsets = self.effective_schedule_through(overlay)?.sunsets;
        let mut seen: Vec<ParameterKey> = Vec::with_capacity(submission.changes.len());
        for (tag, value) in &submission.changes {
            let key = ParameterKey::from_tag(*tag).map_err(governance_error)?;
            if seen.contains(&key) {
                return Err(governance_error(GovernanceError::DuplicateParameter {
                    key,
                }));
            }
            seen.push(key);
            ParameterChange { key, value: *value }
                .validate()
                .map_err(governance_error)?;
            crate::crypto::suites::check_parameter(key, *value, &sunsets)?;
        }

        // Both bounds of every window are laid out from this block: its height
        // and its certified time (decision 15, ADR-158).
        let proposal = Proposal::open(
            context.clock(),
            submission.voting_blocks,
            submission.timelock_blocks,
        )
        .map_err(governance_error)?;

        // The lead and the horizon are both measured from `executable_from`,
        // the first height the proposal can execute at (decision 16(b),
        // ADR-158). Measuring the lead from `expires_after` instead added the
        // whole grace period, 17.4 days, to every governance upgrade. Execution
        // re-checks against the same height (`admitted`), so an entry admitted
        // here is not refused later for having been executed late in its grace.
        // The block that closes the vote re-checks the lead from its own height
        // (`lead_runs_from`), which binds only when blocks ran faster than one
        // a second and the time bound held the close back.
        if let Some(upgrade) = &submission.upgrade {
            let schedule = self.effective_schedule_through(overlay)?;
            let request = schedule_request(upgrade);
            let default = self.default_after(overlay, &submission.changes)?;
            schedule.admit(
                &request,
                proposal.schedule.executable_from,
                maya_governance::limits::MIN_UPGRADE_LEAD_BLOCKS,
                default,
            )?;
        }

        let id = derive_proposal_id(sender, nonce);
        if self.record(overlay, &proposal_key(&id))?.is_some() {
            return Err(NodeError::Governance {
                reason: "a proposal with this identifier already exists".to_string(),
            });
        }
        for height in due_heights(&proposal) {
            // Bounded: no height is ever let past the cap, so this reads at
            // most `MAX_PROPOSALS_DUE_PER_HEIGHT` keys.
            if self
                .merged_records(overlay, &due_height_prefix(height))?
                .len()
                >= MAX_PROPOSALS_DUE_PER_HEIGHT
            {
                return Err(NodeError::Governance {
                    reason: format!(
                        "height {height} already has {MAX_PROPOSALS_DUE_PER_HEIGHT} proposals \
                         due; choose a voting period or timelock one block different"
                    ),
                });
            }
        }

        // The deposit is anti-spam, not a barrier: it returns when the proposal
        // settles, whatever the outcome. Charging only for rejection would make
        // proposing an unpopular change expensive, which is the opposite of
        // what a governance system wants.
        // The parameter is a bounded u64 rule (ADR-048); the coin it moves is
        // 256-bit like every balance.
        let deposit = maya_stateless_core::amount::to_u256(
            self.parameter(overlay, ParameterKey::GovernanceProposalDeposit)?,
        );
        self.debit_native(overlay, sender, deposit)?;
        // The storage fee is the part that never returns (decision 17,
        // ADR-158): it pays for the record this proposal leaves in state. Burned
        // to the fee sink, so the supply is unchanged and only circulation
        // falls; never part of `deposit`, so no settlement path can refund it.
        let fee = U256::from(maya_governance::limits::PROPOSAL_STORAGE_FEE);
        self.debit_native(overlay, sender, fee)?;
        self.credit_native(overlay, &FEE_SINK, fee)?;

        for height in due_heights(&proposal) {
            Self::put_record(overlay, due_key(height, &id), Vec::new());
        }
        Self::put_record(
            overlay,
            proposal_key(&id),
            ProposalRecord {
                proposer: *sender,
                deposit,
                proposal,
                changes: submission.changes.clone(),
                upgrade: submission.upgrade.clone(),
            }
            .encode(),
        );
        Ok(())
    }

    /// Casts a vote.
    pub(crate) fn cast_vote(
        &self,
        overlay: &mut Overlay,
        sender: &Address,
        ballot: &Ballot,
        context: BlockContext,
    ) -> Result<()> {
        Self::charge_governance_slot(overlay)?;

        let choice = Choice::from_tag(ballot.choice)
            .ok_or_else(|| NodeError::Decode(format!("unknown vote choice {}", ballot.choice)))?;
        let mut record = self.require_proposal(overlay, &ballot.proposal)?;

        // Presence of the key is what stops a second vote. Checking the tally
        // instead would mean scanning everyone who has voted.
        let ballot_slot = ballot_key(&ballot.proposal, sender);
        if self.record(overlay, &ballot_slot)?.is_some() {
            return Err(governance_error(GovernanceError::AlreadyVoted));
        }

        // The stake must survive to execution, not merely to the close of
        // voting. Without this the cheapest way to decide something is to
        // acquire weight, vote, and be gone before the decision binds anyone.
        let required = record.proposal.lock_required_until();
        let lock = self.lock_through(overlay, sender)?;
        let work = self.work_through(overlay, sender)?.value_at(context.height);
        if !lock.amount.is_zero() && lock.unlock_height < required {
            return Err(governance_error(GovernanceError::LockExpiresTooSoon {
                unlock_height: lock.unlock_height,
                required,
            }));
        }

        // Locked coin is 256-bit (ADR-046); work credit is a u128 count.
        let weight = to_amount(lock.amount).saturating_add(Amount::from_u128(work));
        record.proposal = record
            .proposal
            .vote(choice, weight, context.clock())
            .map_err(governance_error)?;

        // The time half of the guard (decision 15, ADR-158): the stake is held
        // until the execution's certified time too, which blocks faster than
        // one a second reach after its height. Raised, never lowered.
        let hold = record.proposal.hold_required_until();
        if !lock.amount.is_zero() && lock.hold_until < hold {
            Self::put_record(
                overlay,
                lock_key(sender),
                LockRecord {
                    hold_until: hold,
                    ..lock
                }
                .encode()
                .to_vec(),
            );
        }

        Self::put_record(overlay, ballot_slot, vec![choice.tag()]);
        Self::put_record(overlay, proposal_key(&ballot.proposal), record.encode());
        Ok(())
    }

    /// Withdraws a proposal before voting closes.
    pub(crate) fn cancel_proposal(
        &self,
        overlay: &mut Overlay,
        sender: &Address,
        id: &[u8; 32],
        context: BlockContext,
    ) -> Result<()> {
        Self::charge_governance_slot(overlay)?;

        let mut record = self.require_proposal(overlay, id)?;
        if record.proposer != *sender {
            return Err(NodeError::NotProposer {
                proposal: hex::encode(id),
                owner: hex::encode(record.proposer),
                claimant: hex::encode(sender),
            });
        }

        // The state alone is not enough: a vote whose window is over stays
        // `Voting` until the end-of-block pass closes it, which is the end of
        // that block, or later when the pass ran out of budget
        // (`MAX_SETTLED_PER_BLOCK`). Its author must not withdraw a vote that
        // has already been decided.
        if record.proposal.voting_closed(context.clock()) {
            return Err(governance_error(GovernanceError::WrongState {
                action: "cancel after voting closed",
                state: record.proposal.state,
            }));
        }
        record.proposal = record.proposal.cancel().map_err(governance_error)?;
        // A cancelled proposal must not keep holding the per-height cap: the
        // deposit returns now, so a held slot would cost nothing to hold.
        // Cancel requires `Voting`, so neither height key has been consumed
        // (deleting one that has is a no-op); a time key filed for its close
        // goes too.
        Self::release_due_keys_after(overlay, id, &record.proposal, 0);
        Self::release_time_keys(overlay, id, &record.proposal);
        Self::schedule_prune(overlay, id, context.height);
        self.release_deposit(overlay, &mut record)?;
        Self::put_record(overlay, proposal_key(id), record.encode());
        Ok(())
    }

    /// Deletes every certified-time index key `proposal` could hold.
    ///
    /// Both of its due times, whether or not a key was filed at either: a key
    /// is filed only once the height bound has passed, and deleting an absent
    /// key changes no root. Called when a proposal settles, so a stale time
    /// key never settles it twice.
    fn release_time_keys(overlay: &mut Overlay, id: &[u8; 32], proposal: &Proposal) {
        for time in due_times(proposal) {
            Self::delete_record(overlay, time_due_key(time, id));
        }
    }

    /// Files `id` in the prune index at the height its prune window ends
    /// (decision 17, ADR-158). Written from genesis whether or not pruning is
    /// active, so the schedule is in state before the pass reads it.
    fn schedule_prune(overlay: &mut Overlay, id: &[u8; 32], height: u64) {
        let at = height.saturating_add(SETTLED_PROPOSAL_PRUNE_BLOCKS);
        Self::put_record(overlay, prune_key(at, id), Vec::new());
    }

    /// Files an unsettled proposal under the certified time of its next
    /// transition when that transition's height has already come.
    ///
    /// While the height is still ahead, the height index holds a key for it
    /// (written by `propose` and consumed only at that height), so nothing is
    /// filed. Once the height has passed and the time has not (blocks ran
    /// faster than one a second), the time index is the only thing that will
    /// bring it back.
    fn index_next_event(
        overlay: &mut Overlay,
        id: &[u8; 32],
        proposal: &Proposal,
        context: BlockContext,
    ) {
        if let Some((height, time)) = next_event(proposal)
            && context.height >= height
            && context.timestamp < time
        {
            Self::put_record(overlay, time_due_key(time, id), Vec::new());
        }
    }

    /// Deletes the settlement-index keys of `proposal` due above `height`.
    fn release_due_keys_after(
        overlay: &mut Overlay,
        id: &[u8; 32],
        proposal: &Proposal,
        height: u64,
    ) {
        for due in due_heights(proposal) {
            if due > height {
                Self::delete_record(overlay, due_key(due, id));
            }
        }
    }

    /// Returns a settled proposal's deposit, once.
    ///
    /// Zeroing the field is what makes it once: a second call finds nothing to
    /// return, so a proposal that settles and is later re-visited by the
    /// end-of-block pass cannot pay its author twice.
    fn release_deposit(&self, overlay: &mut Overlay, record: &mut ProposalRecord) -> Result<()> {
        if record.deposit.is_zero() {
            return Ok(());
        }
        let amount = record.deposit;
        record.deposit = U256::zero();
        self.credit_native(overlay, &record.proposer, amount)
    }

    // ------------------------------------------------------- end of block

    /// Finalizes closed votes and applies passed proposals that are due, then
    /// prunes settled proposals whose window has run (once pruning is active).
    ///
    /// Runs once per block, after every transaction has been staged. It reads
    /// the settlement index up to this height (`g:due:`) and the certified-time
    /// index up to this block's time (`g:tdue:`), deletes what it read, and
    /// settles those proposals in proposal-identifier order: a property of
    /// the set rather than of the block, so no arrangement of transactions
    /// changes what happens or when. A proposal the indexes do not name would
    /// be a no-op here (`the_indexed_pass_matches_the_full_scan`), so the pass
    /// costs what is due, never what is stored (ADR-082 amendment 2026-11-13).
    pub(crate) fn settle_governance(
        &self,
        overlay: &mut Overlay,
        context: BlockContext,
    ) -> Result<()> {
        // shortcut: a key due at `u64::MAX` is never read; no chain reaches that height.
        let end = due_height_prefix(context.height.saturating_add(1));
        let due = self.merged_records_before(overlay, DUE_PREFIX, &end, MAX_SETTLED_PER_BLOCK)?;
        // A proposal filed under a certified time is due once the block's time
        // reaches it; its height bound had already passed when it was filed.
        // The time index has no per-key cap and a timestamp can jump many
        // seconds at once, so both indexes share one budget: the height index
        // first, in key order, then the time index with what is left. Keys
        // beyond the budget stay where they are and the next block reads them.
        let time_end = time_due_prefix(context.timestamp.saturating_add(1));
        let time_due = self.merged_records_before(
            overlay,
            TIME_DUE_PREFIX,
            &time_end,
            MAX_SETTLED_PER_BLOCK - due.len(),
        )?;
        if !due.is_empty() || !time_due.is_empty() {
            let mut ids: Vec<[u8; 32]> = Vec::with_capacity(due.len() + time_due.len());
            for (prefix, keys) in [(DUE_PREFIX, due), (TIME_DUE_PREFIX, time_due)] {
                for key in keys.into_keys() {
                    let id = key
                        .get(prefix.len() + 8..)
                        .and_then(|tail| <[u8; 32]>::try_from(tail).ok())
                        .ok_or_else(|| {
                            NodeError::Decode("malformed settlement index key".to_string())
                        })?;
                    ids.push(id);
                    Self::delete_record(overlay, key);
                }
            }
            // Both of a proposal's keys are due at once on a replay that skips
            // heights, or under both indexes in one block; it is settled once,
            // exactly as the full scan would.
            ids.sort_unstable();
            ids.dedup();

            let eligible = self.eligible_weight(overlay, context.height)?;
            for id in ids {
                let key = proposal_key(&id);
                if let Some(bytes) = self.record(overlay, &key)? {
                    self.settle_one(overlay, key, &bytes, context, eligible)?;
                }
            }
        }
        if context.governance_prune_active() {
            self.prune_settled(overlay, context)?;
        }
        Ok(())
    }

    /// Deletes settled proposals whose prune window has run, with their
    /// ballots, at most [`MAX_PRUNED_RECORDS_PER_BLOCK`] records a block
    /// (decision 17, ADR-158).
    ///
    /// Reads committed state only. Nothing in this block can have written a
    /// key it deletes: a prune key is filed at least
    /// [`SETTLED_PROPOSAL_PRUNE_BLOCKS`] above the block that settled it, and a
    /// settled proposal takes no further vote. A proposal whose ballots exceed
    /// what is left of the budget keeps its prune key and record, loses the
    /// ballots that fit (smallest key first), and is taken up again by the
    /// next block, so the pass converges and every block costs a bounded
    /// number of deletions. In prune-key order, which is height then
    /// identifier: a property of the set, not of the block.
    fn prune_settled(&self, overlay: &mut Overlay, context: BlockContext) -> Result<()> {
        let mut budget = MAX_PRUNED_RECORDS_PER_BLOCK;
        for (key, _) in self.scan_prefix_page(PRUNE_PREFIX, None, MAX_PRUNED_RECORDS_PER_BLOCK)? {
            let (height, id) = key
                .get(PRUNE_PREFIX.len()..)
                .and_then(|tail| {
                    let (height, id) = tail.split_at_checked(8)?;
                    Some((
                        u64::from_be_bytes(<[u8; 8]>::try_from(height).ok()?),
                        <[u8; 32]>::try_from(id).ok()?,
                    ))
                })
                .ok_or_else(|| NodeError::Decode("malformed prune index key".to_string()))?;
            if height > context.height || budget == 0 {
                break;
            }
            let ballots = self.scan_prefix_page(&ballot_prefix(&id), None, budget)?;
            let finished = ballots.len() < budget;
            budget -= ballots.len();
            for (ballot, _) in ballots {
                Self::delete_record(overlay, ballot);
            }
            if !finished {
                break;
            }
            Self::delete_record(overlay, proposal_key(&id));
            Self::delete_record(overlay, key);
            budget = budget.saturating_sub(1);
        }
        Ok(())
    }

    /// Everyone who can cast a vote: locked stake and decayed work credit,
    /// the same two terms a ballot's weight is made of.
    fn eligible_weight(&self, overlay: &Overlay, height: u64) -> Result<Amount> {
        let totals = self.totals_through(overlay)?;
        Ok(to_amount(
            totals
                .locked
                .saturating_add(U256::from(totals.work.value_at(height))),
        ))
    }

    /// Settles one proposal: closes its vote, applies or expires it, and
    /// returns its deposit once it can change no further.
    fn settle_one(
        &self,
        overlay: &mut Overlay,
        key: Vec<u8>,
        bytes: &[u8],
        context: BlockContext,
        eligible: Amount,
    ) -> Result<()> {
        let mut record = ProposalRecord::decode(bytes)?;
        let before = record.proposal;

        // Close the vote if its window has passed.
        record.proposal = record
            .proposal
            .finalize(
                context.clock(),
                eligible,
                maya_governance::limits::MIN_QUORUM_BPS,
                maya_governance::limits::MIN_APPROVAL_BPS,
            )
            .unwrap_or(record.proposal);

        // The lead runs from the moment the pass is public, and that is this
        // block, the one that closes the vote. Under the height bound alone the
        // close comes before `executable_from`, so the lead `propose` checked
        // from `executable_from` is the binding one. When blocks run faster
        // than one a second the time bound holds the close back, possibly past
        // `executable_from`, and a lead counted from there could leave
        // operators hours instead of the 30 days invariant 34 promises. The
        // activation height is fixed and the close height only grows, so a
        // pass that fails here could never execute: it expires now.
        if before.state == ProposalState::Voting
            && record.proposal.state == ProposalState::Queued
            && !Self::lead_runs_from(&record, context.height)
        {
            record.proposal.state = ProposalState::Expired;
        }

        // Apply it if the timelock has run. A schedule entry whose lead has
        // run out is not applied, and the proposal expires: refusing the
        // block instead would stop the chain on a vote that passed.
        if record.proposal.is_executable(context.clock()) {
            if self.admitted(overlay, &record, context.height)? {
                self.apply_changes(overlay, &record, context.height)?;
                if let Some(upgrade) = &record.upgrade {
                    let (entry, sunsets) = crate::state::upgrades::EffectiveSchedule::entry_for(
                        &schedule_request(upgrade),
                    );
                    Self::stage_schedule(overlay, entry, &sunsets);
                }
                record.proposal = record
                    .proposal
                    .execute(context.clock())
                    .map_err(governance_error)?;
            } else {
                record.proposal.state = ProposalState::Expired;
            }
        } else {
            record.proposal = record.proposal.expire_if_stale(context.clock());
        }

        let id = key
            .get(PROPOSAL_PREFIX.len()..)
            .and_then(|tail| <[u8; 32]>::try_from(tail).ok());
        if record.proposal.state.is_settled() {
            // A proposal settled at its vote close keeps an unconsumed key at
            // `executable_from` that would hold a slot of that height's cap for
            // nothing. Keys at or below this height the pass has consumed.
            if !before.state.is_settled()
                && let Some(id) = &id
            {
                Self::release_due_keys_after(overlay, id, &record.proposal, context.height);
                Self::release_time_keys(overlay, id, &record.proposal);
                Self::schedule_prune(overlay, id, context.height);
            }
            self.release_deposit(overlay, &mut record)?;
        } else if let Some(id) = &id {
            // Its height came before its certified time: file it under the
            // time so the block that reaches it settles it (decision 15).
            Self::index_next_event(overlay, id, &record.proposal, context);
        }

        // Written only when something moved, so a block that touched no
        // proposal writes nothing and its state root is unchanged by the
        // pass having run.
        if record.proposal != before
            || record.deposit.is_zero() && before.state != record.proposal.state
        {
            Self::put_record(overlay, key, record.encode());
        }
        Ok(())
    }

    /// Whether a proposal due to execute still may, against the state it will
    /// land in.
    ///
    /// Both the schedule entry and the parameter changes are checked again
    /// here. A failure expires the proposal: a block that refused it would
    /// stop the chain over a vote that passed (ADR-082).
    ///
    /// The upgrade lead is measured here from `executable_from`, as `propose`
    /// measured it (decision 16(b), ADR-158), and `settle_one` measured it
    /// again from the block that closed the vote ([`Self::lead_runs_from`]).
    /// Together: activation is at least the lead after the later of the two,
    /// so operators always have the full lead from the moment the pass became
    /// public, and a proposal executed late only because certified time had
    /// not caught up does not expire for that alone. The entry must still lie
    /// after the block executing it.
    fn admitted(&self, overlay: &Overlay, record: &ProposalRecord, height: u64) -> Result<bool> {
        let schedule_ok = match &record.upgrade {
            Some(upgrade) => {
                let default = self.default_after(overlay, &record.changes)?;
                let request = schedule_request(upgrade);
                request.activation > height
                    && self
                        .effective_schedule_through(overlay)?
                        .admit(
                            &request,
                            record.proposal.schedule.executable_from,
                            maya_governance::limits::MIN_UPGRADE_LEAD_BLOCKS,
                            default,
                        )
                        .is_ok()
            }
            None => true,
        };
        let sunsets = self.effective_schedule_through(overlay)?.sunsets;
        let changes_ok = record.changes.iter().all(|(tag, value)| {
            // `validate` too: `apply_changes` re-checks the range, and a value
            // a release tightened out of range must expire the proposal here,
            // not fail the block.
            ParameterKey::from_tag(*tag).is_ok_and(|key| {
                ParameterChange { key, value: *value }.validate().is_ok()
                    && crate::crypto::suites::check_parameter(key, *value, &sunsets).is_ok()
            })
        });
        Ok(schedule_ok && changes_ok)
    }

    /// Whether a passed proposal's schedule entry, if it has one, activates at
    /// least [`MIN_UPGRADE_LEAD_BLOCKS`](maya_governance::limits::MIN_UPGRADE_LEAD_BLOCKS)
    /// after `closed_at`, the height whose block closed its vote (invariant 34).
    fn lead_runs_from(record: &ProposalRecord, closed_at: u64) -> bool {
        match &record.upgrade {
            Some(upgrade) => {
                closed_at.saturating_add(maya_governance::limits::MIN_UPGRADE_LEAD_BLOCKS)
                    <= upgrade.activation_height
            }
            None => true,
        }
    }

    /// The pass as it was before the index: every proposal record, every
    /// block. Kept for the equivalence test and the measurement only.
    #[cfg(test)]
    pub(crate) fn settle_governance_full_scan(
        &self,
        overlay: &mut Overlay,
        context: BlockContext,
    ) -> Result<()> {
        let eligible = self.eligible_weight(overlay, context.height)?;
        for (key, bytes) in self.merged_records(overlay, crate::governance::PROPOSAL_PREFIX)? {
            self.settle_one(overlay, key, &bytes, context, eligible)?;
        }
        Ok(())
    }

    /// Writes a passed proposal's changes into the parameter table, or, for a
    /// block-validity rule, into `g:pending:` to bind
    /// [`VALIDITY_RULE_LEAD_BLOCKS`] after `height` (ADR-082 amendment 2026-11-15).
    ///
    /// Every value is range-checked again here. A release between the proposal
    /// and its execution could have tightened a bound, and a value that was
    /// legal when proposed must not become law after it stopped being legal.
    fn apply_changes(
        &self,
        overlay: &mut Overlay,
        record: &ProposalRecord,
        height: u64,
    ) -> Result<()> {
        let sunsets = self.effective_schedule_through(overlay)?.sunsets;
        let mut table = self.parameters_through(overlay)?;
        // Write the table only if a key in force from E + 1 moved, as the
        // promotion pass does; an unchanged table stays unmaterialised.
        let mut changed = false;
        for (tag, value) in &record.changes {
            let key = ParameterKey::from_tag(*tag).map_err(governance_error)?;
            ParameterChange { key, value: *value }
                .validate()
                .map_err(governance_error)?;
            crate::crypto::suites::check_parameter(key, *value, &sunsets)?;
            if key.is_validity_rule() {
                // One waiting change per key: a later decision replaces it.
                let pending = PendingParameter {
                    activation: height.saturating_add(VALIDITY_RULE_LEAD_BLOCKS),
                    value: *value,
                };
                Self::put_record(
                    overlay,
                    pending_parameter_key(*tag),
                    pending.encode().to_vec(),
                );
            } else {
                table = table.with(key, *value);
                changed = true;
            }
        }
        if changed {
            Self::put_record(overlay, PARAMETERS_KEY.to_vec(), table.encode());
        }
        Ok(())
    }

    /// Promotes every waiting validity change whose activation height is the
    /// next block's or earlier into the parameter table.
    ///
    /// Runs at the end of every block, after [`Self::settle_governance`], so
    /// the table committed at the tip is the one the next block is judged by
    /// and a builder never fills a block under a ceiling the importer has
    /// already moved. One point read per validity key, in tag order: no prefix
    /// scan, so the cost per block is fixed. A value a later release no longer
    /// accepts is deleted, not applied, and is not a block error: refusing the
    /// block would stop the chain over a vote that passed. The table is
    /// written only when a value was promoted.
    pub(crate) fn activate_parameters(
        &self,
        overlay: &mut Overlay,
        context: BlockContext,
    ) -> Result<()> {
        let next = context.height.saturating_add(1);
        let mut table: Option<ParameterTable> = None;
        for key in ALL_KEYS
            .iter()
            .copied()
            .filter(|key| key.is_validity_rule())
        {
            let record_key = pending_parameter_key(key.tag());
            let Some(bytes) = self.record(overlay, &record_key)? else {
                continue;
            };
            let pending = PendingParameter::decode(&bytes)?;
            if pending.activation > next {
                continue;
            }
            Self::delete_record(overlay, record_key);
            let sunsets = self.effective_schedule_through(overlay)?.sunsets;
            let accepted = ParameterChange {
                key,
                value: pending.value,
            }
            .validate()
            .is_ok()
                && crate::crypto::suites::check_parameter(key, pending.value, &sunsets).is_ok();
            if accepted {
                let current = match table.take() {
                    Some(current) => current,
                    None => self.parameters_through(overlay)?,
                };
                table = Some(current.with(key, pending.value));
            }
        }
        if let Some(table) = table {
            Self::put_record(overlay, PARAMETERS_KEY.to_vec(), table.encode());
        }
        Ok(())
    }

    /// Whether a proposal has been applied.
    ///
    /// Convenience for tests and explorers; the state is the record's.
    #[must_use]
    pub fn proposal_state(&self, id: &[u8; 32]) -> Option<ProposalState> {
        self.proposal(id).ok().flatten().map(|r| r.proposal.state)
    }
}

impl StateDB {
    /// Moves native coin out of an account's spendable balance.
    ///
    /// The governance subsystem holds coin in lock records and proposal
    /// deposits rather than in an escrow account, so there is no counterparty
    /// to credit — the supply is unchanged and the coin is simply not spendable
    /// while a record accounts for it.
    fn debit_native(&self, overlay: &mut Overlay, address: &Address, amount: U256) -> Result<()> {
        if amount.is_zero() {
            return Ok(());
        }
        let mut account = match overlay.accounts.get(address) {
            Some(existing) => *existing,
            None => self.get_account(address)?,
        };
        let required = amount;
        let available = account.balance;
        account.balance =
            available
                .checked_sub(required)
                .ok_or_else(|| NodeError::InsufficientBalance {
                    address: hex::encode(address),
                    required,
                    available,
                })?;
        overlay.accounts.insert(*address, account);
        Ok(())
    }

    /// Returns native coin to an account's spendable balance.
    fn credit_native(&self, overlay: &mut Overlay, address: &Address, amount: U256) -> Result<()> {
        if amount.is_zero() {
            return Ok(());
        }
        let mut account = match overlay.accounts.get(address) {
            Some(existing) => *existing,
            None => self.get_account(address)?,
        };
        account.balance = account
            .balance
            .checked_add(amount)
            .ok_or(NodeError::BalanceOverflow)?;
        overlay.accounts.insert(*address, account);
        Ok(())
    }
}
