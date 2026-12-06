//! The proposal lifecycle.
//!
//! ```text
//!            ┌──────────► Cancelled          (proposer withdraws, before close)
//!            │
//!  Voting ───┼──────────► Rejected           (quorum missed, or approval missed)
//!            │
//!            └──► Queued ─┬──► Executed      (timelock elapsed, grace not)
//!                         └──► Expired       (grace elapsed, nobody executed)
//! ```
//!
//! # Every transition is a function of the block
//!
//! Nothing here happens because a local clock moved; it happens because a
//! block asked, and the block brings two readings with it: its height and its
//! certified time (the header timestamp, which every node derives from signed
//! vertices — see [`Clock`]). Two nodes replaying the same chain therefore make
//! the same transitions in the same blocks, which is the only property that
//! matters — a proposal that executed on one node and not another is a fork.
//!
//! # Why a window has two bounds
//!
//! Each window (the vote, the timelock, the grace) ends at a height *and* at a
//! certified time, and is over only once both have passed (decision 15,
//! ADR-158). Blocks that come faster than one a second reach the height early
//! and the time holds the window open; a chain that halts and restarts reaches
//! the time early and the height holds it open. A window is never shorter than
//! either reading of it.
//!
//! # Why `Queued` is a state and not a delay
//!
//! A passed proposal does not execute. It becomes executable, later. The gap is
//! the exit window, and its purpose is to give everyone who disagrees time to
//! act before the change binds them: sell, withdraw, fork, or simply decline to
//! run the release. `MIN_TIMELOCK_BLOCKS` is a floor rather than a default for
//! exactly that reason — a governance system whose timelock can reach zero has
//! no dissent mechanism at all.
//!
//! # Why `Expired` exists
//!
//! A proposal that passed and was never executed must not stay executable
//! forever. Otherwise a change nobody remembers wanting lands years later into
//! a chain it was never argued about.

use crate::error::{GovernanceError, Result};
use crate::limits::{
    EXECUTION_GRACE_BLOCKS, is_timelock_valid, is_voting_period_valid, window_seconds,
};
use maya_amount::Amount;

use crate::tally::{Choice, Tally};

/// Where a proposal is in its life.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProposalState {
    /// Open for votes.
    Voting,
    /// Passed, waiting out the timelock.
    Queued,
    /// Applied.
    Executed,
    /// Failed its thresholds.
    Rejected,
    /// Withdrawn by its proposer before voting closed.
    Cancelled,
    /// Passed, but nobody executed it in time.
    Expired,
}

impl ProposalState {
    /// Stable wire tag. Never renumber — it is consensus.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Voting => 1,
            Self::Queued => 2,
            Self::Executed => 3,
            Self::Rejected => 4,
            Self::Cancelled => 5,
            Self::Expired => 6,
        }
    }

    /// Decodes a wire tag.
    #[must_use]
    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::Voting),
            2 => Some(Self::Queued),
            3 => Some(Self::Executed),
            4 => Some(Self::Rejected),
            5 => Some(Self::Cancelled),
            6 => Some(Self::Expired),
            _ => None,
        }
    }

    /// Whether this state can never change again.
    ///
    /// A settled proposal still holds its record — the history is the point —
    /// but nothing further happens to it, and its proposer's deposit is
    /// releasable.
    #[must_use]
    pub const fn is_settled(self) -> bool {
        matches!(
            self,
            Self::Executed | Self::Rejected | Self::Cancelled | Self::Expired
        )
    }

    /// Short label for errors and explorers.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Voting => "open for voting",
            Self::Queued => "queued behind its timelock",
            Self::Executed => "executed",
            Self::Rejected => "rejected",
            Self::Cancelled => "cancelled",
            Self::Expired => "expired unexecuted",
        }
    }
}

/// Where the chain is when a block asks for a transition: its height and its
/// certified time.
///
/// `time` is the block header's timestamp in seconds. Under DAG-BFT it is the
/// median proposal time of the committed sub-DAG's certified vertices, clamped
/// never to run behind the parent: read from signed vertices, so it is the
/// same on every node. The median runs over every certificate in the sub-DAG,
/// several per author, so faulty authors can move it within the range of
/// honest vertex times but not outside it, while honest certificates are a
/// majority of the sub-DAG. It is never a local clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Clock {
    /// Height of the block.
    pub height: u64,
    /// Certified time of the block, in seconds.
    pub time: u64,
}

impl Clock {
    /// A block at `height` whose certified time is `time`.
    #[must_use]
    pub const fn new(height: u64, time: u64) -> Self {
        Self { height, time }
    }

    /// A chain that has run at exactly the nominal block time since time
    /// zero, so both bounds of every window coincide. For tests and models;
    /// a node always reads the time from the header.
    #[must_use]
    pub const fn nominal(height: u64) -> Self {
        Self {
            height,
            time: window_seconds(height),
        }
    }
}

/// The heights and certified times that govern one proposal.
///
/// Computed once at creation and never recomputed. Deriving them at each
/// transition would mean deriving them identically every time, and a schedule
/// that shifted under a proposal is a schedule voters did not agree to.
///
/// Each `*_at` field is the certified-time twin of the height above it: the
/// opening block's time plus the same window, at
/// [`crate::limits::NOMINAL_SECONDS_PER_BLOCK`] per block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Schedule {
    /// Height the proposal was created at.
    pub created: u64,
    /// Last height at which a vote is accepted, inclusive.
    pub voting_closes: u64,
    /// Earliest height a passed proposal may execute at.
    pub executable_from: u64,
    /// Last height a passed proposal may execute at, inclusive.
    pub expires_after: u64,
    /// Certified time of the block that created it.
    pub opened_at: u64,
    /// Last certified time at which a vote is accepted, inclusive.
    pub voting_closes_at: u64,
    /// Earliest certified time a passed proposal may execute at.
    pub executable_at: u64,
    /// Last certified time a passed proposal may execute at, inclusive.
    pub expires_at: u64,
}

impl Schedule {
    /// Whether the vote is over at `at`: past its last height *and* its last
    /// certified time.
    #[must_use]
    pub const fn voting_over(&self, at: Clock) -> bool {
        at.height > self.voting_closes && at.time > self.voting_closes_at
    }

    /// Whether the timelock has run at `at`: at or past its height *and* its
    /// certified time.
    #[must_use]
    pub const fn timelock_over(&self, at: Clock) -> bool {
        at.height >= self.executable_from && at.time >= self.executable_at
    }

    /// Whether the grace period is over at `at`: past its last height *and*
    /// its last certified time.
    #[must_use]
    pub const fn grace_over(&self, at: Clock) -> bool {
        at.height > self.expires_after && at.time > self.expires_at
    }
}

/// A proposal, as the state machine sees it.
///
/// Carries no identifier, no author, and no changes: those are chain records,
/// and this crate is deliberately storage-free. What it carries is everything
/// needed to decide what may happen next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Proposal {
    /// Where it is in its life.
    pub state: ProposalState,
    /// The heights that govern it.
    pub schedule: Schedule,
    /// Votes so far.
    pub tally: Tally,
}

impl Proposal {
    /// Opens a proposal in the block at `at`.
    ///
    /// Each window is laid out twice from the same lengths: in blocks from
    /// `at.height` and in certified seconds from `at.time`.
    ///
    /// # Errors
    ///
    /// Returns [`GovernanceError::ScheduleOutOfRange`] if the voting period or
    /// the timelock is outside what [`crate::limits`] permits. Those bounds are
    /// compiled in and no proposal can move them.
    pub const fn open(at: Clock, voting_blocks: u64, timelock_blocks: u64) -> Result<Self> {
        if !is_voting_period_valid(voting_blocks) {
            return Err(GovernanceError::ScheduleOutOfRange {
                what: "voting period",
                blocks: voting_blocks,
            });
        }
        if !is_timelock_valid(timelock_blocks) {
            return Err(GovernanceError::ScheduleOutOfRange {
                what: "timelock",
                blocks: timelock_blocks,
            });
        }

        // Saturating throughout. A proposal opened near `u64::MAX` would be a
        // proposal whose schedule wrapped to the past and became immediately
        // executable, which is the one arithmetic failure here that is worth
        // anything to an attacker.
        let voting_closes = at.height.saturating_add(voting_blocks);
        let executable_from = voting_closes.saturating_add(timelock_blocks);
        let expires_after = executable_from.saturating_add(EXECUTION_GRACE_BLOCKS);
        let voting_closes_at = at.time.saturating_add(window_seconds(voting_blocks));
        let executable_at = voting_closes_at.saturating_add(window_seconds(timelock_blocks));
        let expires_at = executable_at.saturating_add(window_seconds(EXECUTION_GRACE_BLOCKS));

        Ok(Self {
            state: ProposalState::Voting,
            schedule: Schedule {
                created: at.height,
                voting_closes,
                executable_from,
                expires_after,
                opened_at: at.time,
                voting_closes_at,
                executable_at,
                expires_at,
            },
            tally: Tally::empty(),
        })
    }

    /// The height a voter's stake must remain locked until.
    ///
    /// Execution, not the close of voting. The vote-then-sell guard: without
    /// it, the cheapest way to decide something is to acquire weight, vote, and
    /// be gone before the decision binds anyone who stayed.
    ///
    /// The height half of the guard. The time half is
    /// [`Self::hold_required_until`]: a lock released at this height while
    /// certified time still lags would let the voter sell before execution.
    #[must_use]
    pub const fn lock_required_until(&self) -> u64 {
        self.schedule.executable_from
    }

    /// The certified time a voter's stake must stay held until: the time
    /// bound of execution (decision 15, ADR-158).
    #[must_use]
    pub const fn hold_required_until(&self) -> u64 {
        self.schedule.executable_at
    }

    /// Records a vote.
    ///
    /// # Errors
    ///
    /// - [`GovernanceError::WrongState`] unless the proposal is open.
    /// - [`GovernanceError::OutsideVotingWindow`] once the vote is over: past
    ///   both its last height and its last certified time.
    /// - Whatever [`Tally::add`] returns for the weight.
    pub const fn vote(&self, choice: Choice, weight: Amount, at: Clock) -> Result<Self> {
        if !matches!(self.state, ProposalState::Voting) {
            return Err(GovernanceError::WrongState {
                action: "vote on",
                state: self.state,
            });
        }
        if self.schedule.voting_over(at) {
            return Err(GovernanceError::OutsideVotingWindow {
                height: at.height,
                closes: self.schedule.voting_closes,
            });
        }

        let tally = match self.tally.add(choice, weight) {
            Ok(tally) => tally,
            Err(error) => return Err(error),
        };
        Ok(Self { tally, ..*self })
    }

    /// Whether voting has closed at `at`: past both its last height and its
    /// last certified time.
    #[must_use]
    pub const fn voting_closed(&self, at: Clock) -> bool {
        self.schedule.voting_over(at)
    }

    /// Closes voting and moves to [`ProposalState::Queued`] or
    /// [`ProposalState::Rejected`].
    ///
    /// Idempotent in effect: a proposal already past `Voting` is returned
    /// unchanged rather than refused, because the end-of-block pass that calls
    /// this visits every open proposal and must not fail on one that a
    /// cancellation already settled.
    ///
    /// # Errors
    ///
    /// Returns [`GovernanceError::WrongState`] if called before voting closes.
    /// Finalizing early would decide a vote that is still being cast.
    pub fn finalize(
        &self,
        at: Clock,
        eligible: Amount,
        quorum_bps: u32,
        approval_bps: u32,
    ) -> Result<Self> {
        if !matches!(self.state, ProposalState::Voting) {
            return Ok(*self);
        }
        if !self.voting_closed(at) {
            return Err(GovernanceError::WrongState {
                action: "finalize",
                state: self.state,
            });
        }

        let state = if self.tally.passes(eligible, quorum_bps, approval_bps) {
            ProposalState::Queued
        } else {
            ProposalState::Rejected
        };
        Ok(Self { state, ..*self })
    }

    /// Whether a queued proposal may execute at `at`: its timelock has run
    /// in both height and certified time, and its grace has not run in both.
    #[must_use]
    pub const fn is_executable(&self, at: Clock) -> bool {
        matches!(self.state, ProposalState::Queued)
            && self.schedule.timelock_over(at)
            && !self.schedule.grace_over(at)
    }

    /// Marks a queued proposal executed.
    ///
    /// # Errors
    ///
    /// - [`GovernanceError::WrongState`] unless it is queued.
    /// - [`GovernanceError::TimelockNotElapsed`] before the exit window's
    ///   height, and [`GovernanceError::TimelockTimeNotElapsed`] before its
    ///   certified time.
    /// - [`GovernanceError::Expired`] past the grace period in both.
    pub const fn execute(&self, at: Clock) -> Result<Self> {
        if !matches!(self.state, ProposalState::Queued) {
            return Err(GovernanceError::WrongState {
                action: "execute",
                state: self.state,
            });
        }
        if at.height < self.schedule.executable_from {
            return Err(GovernanceError::TimelockNotElapsed {
                height: at.height,
                earliest: self.schedule.executable_from,
            });
        }
        if at.time < self.schedule.executable_at {
            return Err(GovernanceError::TimelockTimeNotElapsed {
                time: at.time,
                earliest: self.schedule.executable_at,
            });
        }
        if self.schedule.grace_over(at) {
            return Err(GovernanceError::Expired {
                height: at.height,
                deadline: self.schedule.expires_after,
            });
        }

        Ok(Self {
            state: ProposalState::Executed,
            ..*self
        })
    }

    /// Marks a queued proposal expired.
    ///
    /// Returned unchanged unless it is genuinely past its grace period, so the
    /// end-of-block pass can call this on everything queued.
    #[must_use]
    pub const fn expire_if_stale(&self, at: Clock) -> Self {
        if matches!(self.state, ProposalState::Queued) && self.schedule.grace_over(at) {
            return Self {
                state: ProposalState::Expired,
                ..*self
            };
        }
        *self
    }

    /// Withdraws a proposal before voting closes.
    ///
    /// Only while open. A proposal that has passed belongs to everyone who
    /// voted for it, and letting its author retract it afterwards would make
    /// every vote conditional on the author's continued agreement.
    ///
    /// # Errors
    ///
    /// Returns [`GovernanceError::WrongState`] if voting has closed.
    pub const fn cancel(&self) -> Result<Self> {
        if !matches!(self.state, ProposalState::Voting) {
            return Err(GovernanceError::WrongState {
                action: "cancel",
                state: self.state,
            });
        }
        Ok(Self {
            state: ProposalState::Cancelled,
            ..*self
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use crate::limits::{MIN_TIMELOCK_BLOCKS, MIN_VOTING_BLOCKS};

    /// A block at `height` on a chain running at exactly one block a second,
    /// so both bounds of every window coincide.
    const fn at(height: u64) -> Clock {
        Clock::nominal(height)
    }

    fn open() -> Proposal {
        Proposal::open(at(100), MIN_VOTING_BLOCKS, MIN_TIMELOCK_BLOCKS).expect("open")
    }

    /// The first height at which the vote is closed, so finalizing is legal.
    fn after_close() -> Clock {
        at(open().schedule.voting_closes + 1)
    }

    #[test]
    fn a_schedule_below_the_compiled_floors_is_refused() {
        // These floors are the reason governance cannot make itself unsafe, so
        // the first thing worth checking is that they are not advisory.
        assert!(Proposal::open(at(1), MIN_VOTING_BLOCKS - 1, MIN_TIMELOCK_BLOCKS).is_err());
        assert!(Proposal::open(at(1), MIN_VOTING_BLOCKS, MIN_TIMELOCK_BLOCKS - 1).is_err());
        assert!(Proposal::open(at(1), 0, 0).is_err());
        assert!(Proposal::open(at(1), MIN_VOTING_BLOCKS, MIN_TIMELOCK_BLOCKS).is_ok());
    }

    #[test]
    fn a_proposal_opened_near_the_end_of_time_does_not_wrap_into_the_past() {
        // Wrapping would produce a proposal that is executable the moment it is
        // created, which is the one arithmetic failure here worth anything to
        // an attacker.
        let proposal =
            Proposal::open(at(u64::MAX - 1), MIN_VOTING_BLOCKS, MIN_TIMELOCK_BLOCKS).expect("open");

        assert!(proposal.schedule.voting_closes >= proposal.schedule.created);
        assert!(proposal.schedule.executable_from >= proposal.schedule.voting_closes);
        assert!(proposal.schedule.expires_after >= proposal.schedule.executable_from);
        assert!(!proposal.is_executable(at(u64::MAX)));
    }

    #[test]
    fn a_vote_after_the_close_is_refused() {
        let proposal = open();
        let closes = proposal.schedule.voting_closes;

        assert!(
            proposal
                .vote(Choice::For, Amount::from_u64(1), at(closes))
                .is_ok()
        );
        assert_eq!(
            proposal.vote(Choice::For, Amount::from_u64(1), at(closes + 1)),
            Err(GovernanceError::OutsideVotingWindow {
                height: closes + 1,
                closes
            })
        );
    }

    #[test]
    fn finalizing_before_the_close_is_refused() {
        // Finalizing early decides a vote that is still being cast.
        let proposal = open();
        assert!(matches!(
            proposal.finalize(
                at(proposal.schedule.voting_closes),
                Amount::from_u64(1_000),
                1_000,
                5_001
            ),
            Err(GovernanceError::WrongState { .. })
        ));
    }

    #[test]
    fn a_passing_vote_queues_rather_than_executes() {
        // The gap between passing and taking effect is the exit window, and it
        // is the whole reason a timelock exists.
        let proposal = open()
            .vote(Choice::For, Amount::from_u64(800), at(200))
            .expect("vote")
            .finalize(after_close(), Amount::from_u64(1_000), 1_000, 5_001)
            .expect("finalize");

        assert_eq!(proposal.state, ProposalState::Queued);
        assert!(!proposal.is_executable(at(proposal.schedule.voting_closes)));
        assert!(proposal.is_executable(at(proposal.schedule.executable_from)));
    }

    #[test]
    fn executing_before_the_timelock_elapses_is_refused() {
        let queued = open()
            .vote(Choice::For, Amount::from_u64(800), at(200))
            .expect("vote")
            .finalize(after_close(), Amount::from_u64(1_000), 1_000, 5_001)
            .expect("finalize");

        let early = queued.schedule.executable_from - 1;
        assert_eq!(
            queued.execute(at(early)),
            Err(GovernanceError::TimelockNotElapsed {
                height: early,
                earliest: queued.schedule.executable_from,
            })
        );
        assert!(queued.execute(at(queued.schedule.executable_from)).is_ok());
    }

    #[test]
    fn a_proposal_that_misses_quorum_is_rejected_however_unanimous() {
        // Unanimity among three voters is not a mandate when a thousand were
        // eligible.
        let proposal = open()
            .vote(Choice::For, Amount::from_u64(3), at(200))
            .expect("vote")
            .finalize(after_close(), Amount::from_u64(1_000), 1_000, 5_001)
            .expect("finalize");

        assert_eq!(proposal.state, ProposalState::Rejected);
    }

    #[test]
    fn a_proposal_that_misses_approval_is_rejected_however_well_attended() {
        let proposal = open()
            .vote(Choice::For, Amount::from_u64(500), at(200))
            .expect("for")
            .vote(Choice::Against, Amount::from_u64(500), at(200))
            .expect("against")
            .finalize(after_close(), Amount::from_u64(1_000), 1_000, 5_001)
            .expect("finalize");

        assert_eq!(proposal.state, ProposalState::Rejected);
    }

    #[test]
    fn a_passed_proposal_expires_if_nobody_executes_it() {
        // Otherwise a change nobody remembers wanting lands years later into a
        // chain it was never argued about.
        let queued = open()
            .vote(Choice::For, Amount::from_u64(800), at(200))
            .expect("vote")
            .finalize(after_close(), Amount::from_u64(1_000), 1_000, 5_001)
            .expect("finalize");

        let past = queued.schedule.expires_after + 1;
        assert_eq!(
            queued.execute(at(past)),
            Err(GovernanceError::Expired {
                height: past,
                deadline: queued.schedule.expires_after,
            })
        );
        assert_eq!(
            queued.expire_if_stale(at(past)).state,
            ProposalState::Expired
        );
        assert_eq!(
            queued
                .expire_if_stale(at(queued.schedule.expires_after))
                .state,
            ProposalState::Queued
        );
    }

    #[test]
    fn a_proposal_cannot_be_withdrawn_once_it_has_passed() {
        // A passed proposal belongs to everyone who voted for it. Letting its
        // author retract it would make every vote conditional on the author's
        // continued agreement.
        let queued = open()
            .vote(Choice::For, Amount::from_u64(800), at(200))
            .expect("vote")
            .finalize(after_close(), Amount::from_u64(1_000), 1_000, 5_001)
            .expect("finalize");

        assert!(matches!(
            queued.cancel(),
            Err(GovernanceError::WrongState { .. })
        ));
        assert!(open().cancel().is_ok());
    }

    #[test]
    fn a_settled_proposal_admits_nothing_further() {
        let rejected = open()
            .finalize(after_close(), Amount::from_u64(1_000), 1_000, 5_001)
            .expect("finalize");
        assert!(rejected.state.is_settled());

        assert!(
            rejected
                .vote(Choice::For, Amount::from_u64(1), at(200))
                .is_err()
        );
        assert!(rejected.execute(at(100_000)).is_err());
        assert!(rejected.cancel().is_err());
        // Finalizing again is a no-op rather than an error: the end-of-block
        // pass visits every proposal and must not fail on a settled one.
        assert_eq!(
            rejected.finalize(at(2_000), Amount::from_u64(1_000), 1_000, 5_001),
            Ok(rejected)
        );
    }

    #[test]
    fn the_lock_must_outlive_the_timelock_not_merely_the_vote() {
        // The vote-then-sell guard, stated as an equality rather than left to
        // the caller to derive.
        let proposal = open();
        assert_eq!(
            proposal.lock_required_until(),
            proposal.schedule.executable_from
        );
        assert!(proposal.lock_required_until() > proposal.schedule.voting_closes);
    }

    /// Blocks twice as fast as nominal: every height bound arrives at half the
    /// certified time it names. Decision 15: the window must hold open.
    #[test]
    fn a_vote_stays_open_until_its_certified_time_when_blocks_come_fast() {
        let proposal =
            Proposal::open(Clock::new(0, 0), MIN_VOTING_BLOCKS, MIN_TIMELOCK_BLOCKS).expect("open");
        let past_height = proposal.schedule.voting_closes + 1;
        // Two blocks a second: this height is reached at half the window.
        let fast = Clock::new(past_height, past_height / 2);

        assert!(!proposal.voting_closed(fast));
        assert!(
            proposal
                .vote(Choice::For, Amount::from_u64(800), fast)
                .is_ok(),
            "a vote inside the certified window is accepted past the height"
        );
        assert!(matches!(
            proposal.finalize(fast, Amount::from_u64(1_000), 1_000, 5_001),
            Err(GovernanceError::WrongState { .. })
        ));

        let late = Clock::new(past_height, proposal.schedule.voting_closes_at + 1);
        assert!(proposal.voting_closed(late));
    }

    /// Blocks half as fast as nominal: the certified time passes first. The
    /// window still runs to its height, so a restarted or slow chain never
    /// finds a window already over.
    #[test]
    fn a_vote_stays_open_until_its_height_when_blocks_come_slow() {
        let proposal =
            Proposal::open(Clock::new(0, 0), MIN_VOTING_BLOCKS, MIN_TIMELOCK_BLOCKS).expect("open");
        let closes = proposal.schedule.voting_closes;
        let slow = Clock::new(closes, closes * 2);
        assert!(!proposal.voting_closed(slow));
        assert!(proposal.voting_closed(Clock::new(closes + 1, closes * 2)));
    }

    #[test]
    fn the_timelock_runs_in_certified_time_as_well_as_in_blocks() {
        let queued = Proposal::open(Clock::new(0, 0), MIN_VOTING_BLOCKS, MIN_TIMELOCK_BLOCKS)
            .expect("open")
            .vote(Choice::For, Amount::from_u64(800), Clock::new(1, 1))
            .expect("vote")
            .finalize(
                Clock::new(MIN_VOTING_BLOCKS + 1, MIN_VOTING_BLOCKS + 1),
                Amount::from_u64(1_000),
                1_000,
                5_001,
            )
            .expect("finalize");
        let from = queued.schedule.executable_from;
        let time = queued.schedule.executable_at;

        let early = Clock::new(from, time - 1);
        assert!(!queued.is_executable(early));
        assert_eq!(
            queued.execute(early),
            Err(GovernanceError::TimelockTimeNotElapsed {
                time: time - 1,
                earliest: time,
            })
        );
        assert!(queued.execute(Clock::new(from, time)).is_ok());
        assert_eq!(queued.hold_required_until(), time);
    }

    #[test]
    fn grace_ends_only_once_both_bounds_have_passed() {
        let queued = Proposal {
            state: ProposalState::Queued,
            ..Proposal::open(Clock::new(0, 0), MIN_VOTING_BLOCKS, MIN_TIMELOCK_BLOCKS)
                .expect("open")
        };
        let s = queued.schedule;
        let height_only = Clock::new(s.expires_after + 1, s.expires_at);
        let time_only = Clock::new(s.expires_after, s.expires_at + 1);
        let both = Clock::new(s.expires_after + 1, s.expires_at + 1);

        assert!(queued.is_executable(height_only));
        assert!(queued.is_executable(time_only));
        assert!(!queued.is_executable(both));
        assert_eq!(
            queued.expire_if_stale(height_only).state,
            ProposalState::Queued
        );
        assert_eq!(queued.expire_if_stale(both).state, ProposalState::Expired);
    }
}
