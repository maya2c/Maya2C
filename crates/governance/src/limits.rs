//! The bounds governance may never escape.
//!
//! # Why a governed chain needs ungoverned floors
//!
//! Governance that can change anything can break everything, and the first move
//! of a hostile majority is not to steal — it is to remove the checks that would
//! have let anyone react. Set the timelock to zero and the exit window
//! disappears; set the quorum to one and the majority stops needing to be one.
//!
//! So the parameters that protect the process are **not proposable at all**.
//! They are compiled into the binary, they appear in no
//! [`crate::params::ParameterKey`], and there is no transaction that changes
//! them. Changing them is a release and a hard fork, which is to say it is a
//! decision every node operator makes individually by choosing what to run.
//!
//! That is a real limitation and it is the point: a chain whose safety margins
//! can be voted away has margins only until somebody wants them gone.
//!
//! # Everything else is range-checked
//!
//! Parameters that *are* proposable carry a hard `[min, max]` in
//! [`crate::params`], checked when the proposal is made and **again** when it
//! executes. Twice, because a range could be tightened by a release between
//! those two moments, and a value that was legal when proposed must not become
//! law after it stopped being legal.

use maya_amount::Amount;

/// Fewest blocks a proposal must remain open for voting.
///
/// 7,200 blocks: two hours at one block per second (`round_interval_ms` 500,
/// an anchor every two rounds; `docs/block-time.md`). It was 480, which was two
/// hours only at the 15-second PoW spacing and 8 minutes at the real rate. Long
/// enough that a vote cannot be opened and closed between two glances at a
/// block explorer (Eric, 2026-12-05: fixed before genesis).
pub const MIN_VOTING_BLOCKS: u64 = 7_200;

/// Most blocks a proposal may remain open.
///
/// A ceiling as well as a floor, because a proposal open for a year is a
/// proposal whose voters have long since changed their minds and whose locked
/// stake is stranded behind it.
///
/// 1,500,000 blocks, about 17.4 days at one block per second: the wall-clock
/// time the original 100,000 blocks of 15 s meant.
pub const MAX_VOTING_BLOCKS: u64 = 1_500_000;

/// Fewest blocks between a proposal passing and executing.
///
/// The exit window. Its entire purpose is to give everyone who disagrees with a
/// passed proposal time to act before it binds them — sell, withdraw, fork, or
/// simply stop running the release. A timelock of zero is a governance system
/// with no dissent mechanism, which is why this is a floor rather than a
/// default.
///
/// 14,400 blocks: four hours at one block per second. It was 960, which was
/// four hours only at 15-second blocks and 16 minutes at the real rate.
pub const MIN_TIMELOCK_BLOCKS: u64 = 14_400;

/// Most blocks a proposal may wait between passing and executing.
///
/// Bounded so a passed proposal cannot sit indefinitely and execute into a
/// chain that has moved on. Past this it expires unexecuted.
///
/// 3,000,000 blocks, about 34.7 days at one block per second: the original
/// 200,000 blocks of 15 s.
pub const MAX_TIMELOCK_BLOCKS: u64 = 3_000_000;

/// Least turnout, in basis points of eligible stake, for a vote to count.
///
/// Ten percent. Not a claim that ten percent is enough participation to be
/// legitimate — that is a social question — but the point below which a result
/// is plainly an artefact of who happened to be awake.
pub const MIN_QUORUM_BPS: u32 = 1_000;

/// Least turnout, in whole coins, for any vote to count (ADR-180).
///
/// 100,000: the minimum self-bond (1,000 coins) of every seat in a 100-seat
/// committee. [`MIN_QUORUM_BPS`] is relative to whatever is locked, and nothing
/// is locked at genesis, so without an absolute floor the first address to
/// lock anything is the whole electorate and meets the quorum alone. With it,
/// a capture has to lock as much as the whole committee's minimum bonds, past
/// the execution height.
///
/// A defence in depth, not the fix for low-turnout capture. It is a fixed
/// figure that never scales with supply: one holder of 100,000 coins still
/// passes anything alone, and a dominant miner (70% of issuance) can hold that
/// much about 20 days after genesis. Keeping governance off until a height
/// written in the genesis document is the change that closes the hole
/// (ADR-180, "Scope").
///
/// It stops binding once locked weight passes 1,000,000 coins, where ten
/// percent of the denominator is the higher bar. Until about 100,000 coins
/// have been issued (about two weeks after genesis at the first era's rate) no
/// proposal can pass.
pub const MIN_QUORUM_COINS: u128 = 100_000;

/// [`MIN_QUORUM_COINS`] in base units, 10^29: what turnout is compared with.
pub const MIN_QUORUM_WEIGHT: Amount = Amount::from_u128(MIN_QUORUM_COINS * maya_amount::ONE_COIN);

/// Least share of decisive votes, in basis points, needed to pass.
///
/// 5001: a strict majority, and nothing less is ever permitted. A threshold at
/// or below half admits a proposal and its opposite both passing, which is not
/// a close vote — it is two contradictory laws.
pub const MIN_APPROVAL_BPS: u32 = 5_001;

/// Basis-point denominator.
pub const BPS_DENOMINATOR: u32 = 10_000;

/// Most blocks a passed proposal may wait to be executed before expiring.
///
/// Distinct from the timelock: the timelock is how long it *must* wait, this is
/// how long it *may* be executed for afterwards. Without it, a proposal that
/// nobody executed stays executable forever, and a stale change lands years
/// later into a chain nobody expected it in.
///
/// 100,000 blocks, about 27.8 hours at one block per second. Deliberately *not*
/// rescaled with the 2026-12-05 windows (DECISIONS.md): the node's end-of-block
/// pass (`settle_governance`) executes a queued proposal, or expires it, at
/// exactly `executable_from`, so no proposal ever waits inside this window on
/// chain. What the window does do is lengthen every governance upgrade: a
/// `ScheduleUpgrade` lead is measured from `executable_from + EXECUTION_GRACE_BLOCKS`
/// (the last height the proposal could execute at), so each block added here is
/// a block added to the shortest governance upgrade and governance suite sunset.
pub const EXECUTION_GRACE_BLOCKS: u64 = 100_000;

/// Fewest blocks between a scheduled protocol upgrade's execution and its
/// activation, when governance schedules it: 30 days at one block per second.
///
/// Every node has this long to upgrade its binary before the first height a
/// version it does not implement is in force. Compiled in, so no proposal
/// shortens it (ADR-082, invariant 34).
pub const MIN_UPGRADE_LEAD_BLOCKS: u64 = 2_592_000;

/// How far past its creation height a schedule entry may name an activation or
/// a sunset: about one year at one block per second. A far entry would fix the
/// floor every later entry of its kind must clear (ADR-082, H1).
pub const MAX_SCHEDULE_HORIZON_BLOCKS: u64 = 31_536_000;

/// Fewest blocks between the end of one security-council pause of a module and
/// the next council pause of that module, and between two council suite
/// sunsets: one day at one block per second.
///
/// Without it a council renews its own bounded pause back to back and the
/// bound means nothing; with it a module the council pauses is open at least
/// this long between pauses. A council resume ends the pause, so the cooldown
/// runs from the resume. Compiled, so no council action and no proposal
/// shortens it (founder audit Q7, Eric 2026-11-14; ADR-082 amendment).
pub const COUNCIL_RENEWAL_COOLDOWN_BLOCKS: u64 = 86_400;

/// Longest single pause a genesis may give the security council: one day at
/// one block per second, the same as the renewal cooldown.
///
/// The cooldown only bounds the council if one pause is bounded too: with a
/// `max_pause_blocks` of years, one pause never ends in practice. At this
/// bound a module the council pauses is open at least as long as it was shut.
/// The recorded choice (DECISIONS.md, B30) is six hours of blocks, inside it.
pub const MAX_COUNCIL_PAUSE_BLOCKS: u64 = COUNCIL_RENEWAL_COOLDOWN_BLOCKS;

/// Fewest blocks between a council rotation landing and the new member set
/// taking over: one day at one block per second.
///
/// The rotation sits in the council record, in the state root, for this long,
/// so everybody sees the new keys before they can act. Compiled, like the
/// cooldown (founder audit Q8, Eric 2026-11-14; ADR-082 amendment).
pub const COUNCIL_ROTATION_LEAD_BLOCKS: u64 = 86_400;

/// Furthest past the block that applies it a security-council action's expiry
/// height may lie: one day at one block per second.
///
/// A signature has no age, so every council action names the last height it
/// may land at, and that height must be near (owner decision 2026-11-30 #7,
/// STF-9). The bound is on the window left when the action lands, not on the
/// time since it was signed: an action signed for a far height is refused
/// until the chain is within this many blocks of it. The nonce is the other
/// half: any later council action voids every approval for the nonce it used.
/// One day, the same as the cooldown and the rotation lead: long enough to
/// gather a quorum of offline signatures, short enough that a leaked approval
/// is a day's exposure, not a standing one (ADR-197).
pub const MAX_COUNCIL_ACTION_TTL_BLOCKS: u64 = 86_400;

/// Shortest term a security council may hold: 60 days at one block per second,
/// twice [`MIN_UPGRADE_LEAD_BLOCKS`] (owner decision 2026-11-30, hook X16).
///
/// A genesis council's `expires_at_height` is at least this, and a governance
/// renewal leaves at least this much from the height it executes at. Twice the
/// governance lead, so a council chosen at genesis outlives the first upgrade
/// any vote can schedule, and governance has a full lead to renew it or let it
/// lapse (ADR-197).
pub const MIN_COUNCIL_TERM_BLOCKS: u64 = 2 * MIN_UPGRADE_LEAD_BLOCKS;

/// Longest term a security council may hold from the height that sets it:
/// [`MAX_SCHEDULE_HORIZON_BLOCKS`], about one year at one block per second.
///
/// Without a ceiling a genesis or a vote could name `u64::MAX` and the
/// compulsory expiry would be compulsory in name only. One year is the same
/// horizon the schedule allows, so no council power outlives the farthest
/// entry the chain could have planned when it was granted (ADR-197).
pub const MAX_COUNCIL_TERM_BLOCKS: u64 = MAX_SCHEDULE_HORIZON_BLOCKS;

/// Whether an upgrade activation leads its execution by enough, for governance.
#[must_use]
pub const fn is_upgrade_lead_valid(execution: u64, activation: u64) -> bool {
    activation >= execution.saturating_add(MIN_UPGRADE_LEAD_BLOCKS)
}

/// Whether a voting period is permissible.
#[must_use]
pub const fn is_voting_period_valid(blocks: u64) -> bool {
    blocks >= MIN_VOTING_BLOCKS && blocks <= MAX_VOTING_BLOCKS
}

/// Whether a timelock is permissible.
#[must_use]
pub const fn is_timelock_valid(blocks: u64) -> bool {
    blocks >= MIN_TIMELOCK_BLOCKS && blocks <= MAX_TIMELOCK_BLOCKS
}

/// Whether a quorum threshold is permissible.
#[must_use]
pub const fn is_quorum_valid(bps: u32) -> bool {
    bps >= MIN_QUORUM_BPS && bps <= BPS_DENOMINATOR
}

/// Whether an approval threshold is permissible.
#[must_use]
pub const fn is_approval_valid(bps: u32) -> bool {
    bps >= MIN_APPROVAL_BPS && bps <= BPS_DENOMINATOR
}
