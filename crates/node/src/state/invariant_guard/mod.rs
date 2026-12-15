//! The invariant guard: what has to be true of a block before it commits, and
//! what happens when it is not.
//!
//! ## Where it runs
//!
//! [`StateDB::stage_block`] is the single place a block's overlay is produced.
//! Every commit path funnels through it — `apply_block`,
//! `apply_block_journaled`, `apply_block_checked`, and `preview_root` — so one
//! hook at the end of it covers all four. `preview_root` is the one that makes
//! this more than a check: a miner assembling a candidate through
//! [`Chain::candidate_block`](crate::consensus::chain::Chain::candidate_block)
//! runs the same guard, so it refuses to build a block that breaks an invariant
//! rather than minting one the network then rejects.
//!
//! ## The two kinds of check, and why they differ
//!
//! | Kind | Example | Outcome |
//! |---|---|---|
//! | [Conservation](conservation) | a block creates a unit of an asset from nothing | the block is **invalid**; nothing commits |
//! | [Anomaly](anomaly) | a pool is suddenly worth less per share | the block commits and the module is **halted** for [`BREAKER_BLOCKS`](limits::BREAKER_BLOCKS) blocks |
//!
//! A conservation failure has no innocent reading, so it is refused exactly as
//! a wrong state root is refused. An anomaly does have one — a threshold is a
//! judgement about what is unusual, not about what is legal — so the block
//! stands and the affected module stops accepting new work while somebody
//! looks.
//!
//! ## What this guard does not claim to catch
//!
//! The brief that produced it names re-entrancy, integer overflow and
//! flash-loan manipulation. Two of those three attacks have no surface on this
//! chain and the third is not what the phrase usually means, which
//! `tests/exploit_replays.rs` demonstrates rather than asserts:
//!
//! - **Re-entrancy** needs a contract-to-contract call. The VM exposes nine
//!   host functions and none of them calls a contract or moves value, and
//!   `Vm::validate` refuses an unknown import at deploy.
//! - **Integer overflow** is already refused: `ledger-math` is checked
//!   arithmetic, Kani-verified, and every call site turns `None` into
//!   [`BalanceOverflow`](crate::error::NodeError::BalanceOverflow), which
//!   fails the whole block.
//! - **Flash loans** do not exist. `SwapRoute` is self-funded — no borrow, no
//!   callback — and `l2-flash` is a payment-channel network rather than a
//!   lending one.
//!
//! What the guard is actually for is the class underneath all three: value
//! created from nothing by *any* future bug, across transparent accounts, AMM
//! reserves, channel escrow, governance locks and the shielded pool. Each of
//! those five is checked today only by its own local rules, and a bug in one of
//! them is invisible to the other four.
//!
//! ## Invariant 28
//!
//! The guard reads only committed state and the block. No clock, no
//! configuration, no node-local value, ever. A breaker that trips on one node
//! and not another changes which transactions are valid on each, which is a
//! chain split — the same reason invariant 24's state-root check reads only
//! what execution produced.
//!
//! [`StateDB::stage_block`]: crate::state::db::StateDB

pub mod anomaly;
pub mod breaker;
pub mod conservation;
pub mod limits;

use crate::core::TxKind;
use crate::error::Result;
use crate::state::context::BlockContext;
use crate::state::db::{Overlay, StateDB};

pub use breaker::{BreakerRecord, Invariant, guard_key};

/// A part of the chain the breaker can halt independently.
///
/// Deliberately coarser than [`TxKind`]: an operator reading an alert wants to
/// know that "the DEX is halted", and a breaker per transaction kind would let
/// an attacker halt one narrow operation while leaving the rest of a broken
/// subsystem running.
///
/// There is no `Transfer` module, and that is the design rather than an
/// omission. [`TxKind::Transfer`] maps to no module at all, so a plain
/// peer-to-peer payment is ungated by construction and no future edit can
/// accidentally gate it — which is what "maintaining basic peer transfers"
/// has to mean if it is to survive somebody adding a module.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Module {
    /// Payment channels: open, close, dispute, penalty.
    Channels,
    /// Trading: assets, pools, liquidity, swaps, the order book.
    Dex,
    /// The shielded pool.
    Shielded,
    /// Price feeds and the randomness beacon.
    Oracle,
    /// Proposals and votes. Stake locks and mining are their own modules
    /// (F-4): a pause of the vote must never stop block production or the
    /// rewards miners are paid, and must not trap locked coin.
    Governance,
    /// WASM contracts: deploy and call.
    Vm,
    /// The sealed mempool: envelopes and decryption shares.
    Sealed,
    /// Identity: DID registration, rotation, revocation, and the attestations
    /// and revocation bitmaps issuers publish.
    Identity,
    /// Real-world assets: issuance, `DvP`, eligibility, revenue.
    Rwa,
    /// Lattice HTLC **locks**. Claims and refunds belong to no module — see
    /// [`Module::of`].
    Htlc,
    /// Threat-intel attestations.
    ThreatIntel,
    /// `IoT` anchor enrollment and telemetry. Tamper reports, clone evidence and
    /// revocation belong to no module — see [`Module::of`].
    Iot,
    /// Vault configuration, requests and execution (ADR-030). A cancel belongs
    /// to no module — see [`Module::of`].
    Vault,
    /// Mining payouts: shares and work claims. Off the governance breaker
    /// since ADR-190 amendment 2026-12-15.
    Mining,
    /// Governance stake locks: lock and unlock.
    Locks,
}

/// Every module, in tag order. The guard iterates it so a new variant cannot be
/// added without appearing everywhere the set is enumerated.
pub const MODULES: &[Module] = &[
    Module::Channels,
    Module::Dex,
    Module::Shielded,
    Module::Oracle,
    Module::Governance,
    Module::Vm,
    Module::Sealed,
    Module::Identity,
    Module::Rwa,
    Module::Htlc,
    Module::ThreatIntel,
    Module::Iot,
    Module::Vault,
    Module::Mining,
    Module::Locks,
];

impl Module {
    /// Wire tag. Part of the storage key, so these numbers are permanent.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Channels => 0,
            Self::Dex => 1,
            Self::Shielded => 2,
            Self::Oracle => 3,
            Self::Governance => 4,
            Self::Vm => 5,
            Self::Sealed => 6,
            Self::Identity => 7,
            Self::Rwa => 8,
            Self::Htlc => 9,
            Self::ThreatIntel => 10,
            Self::Iot => 11,
            Self::Vault => 12,
            Self::Mining => 13,
            Self::Locks => 14,
        }
    }

    /// The module a tag names.
    #[must_use]
    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::Channels),
            1 => Some(Self::Dex),
            2 => Some(Self::Shielded),
            3 => Some(Self::Oracle),
            4 => Some(Self::Governance),
            5 => Some(Self::Vm),
            6 => Some(Self::Sealed),
            7 => Some(Self::Identity),
            8 => Some(Self::Rwa),
            9 => Some(Self::Htlc),
            10 => Some(Self::ThreatIntel),
            11 => Some(Self::Iot),
            12 => Some(Self::Vault),
            13 => Some(Self::Mining),
            14 => Some(Self::Locks),
            _ => None,
        }
    }

    /// A short name for logs and errors.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Channels => "channels",
            Self::Dex => "dex",
            Self::Shielded => "shielded pool",
            Self::Oracle => "oracle",
            Self::Governance => "governance",
            Self::Vm => "wasm vm",
            Self::Sealed => "sealed mempool",
            Self::Identity => "identity",
            Self::Rwa => "rwa",
            Self::Htlc => "htlc-l locks",
            Self::ThreatIntel => "threat intel",
            Self::Iot => "iot anchor",
            Self::Vault => "vault",
            Self::Mining => "mining",
            Self::Locks => "governance locks",
        }
    }

    /// The module a payload belongs to, or `None` for a payload no breaker
    /// gates.
    ///
    /// Exhaustive on purpose — no wildcard arm — so adding a [`TxKind`] is a
    /// compile error here until somebody decides which module owns it.
    #[must_use]
    pub fn of(kind: &TxKind) -> Option<Self> {
        match kind {
            // A transfer is the one thing that keeps working through every
            // breaker. It is also the one arm that does no work in
            // `apply_kind_for`, so this is a statement of what already is.
            TxKind::Transfer => None,

            TxKind::OpenChannel(_)
            | TxKind::CooperativeClose(_)
            | TxKind::DisputeClose(_)
            | TxKind::PenaltyClaim(_)
            | TxKind::SettleBatch(_)
            | TxKind::FinalizeDispute(_) => Some(Self::Channels),

            TxKind::RegisterAsset(_)
            | TxKind::TransferAsset(_)
            | TxKind::CreatePool(_)
            | TxKind::AddLiquidity(_)
            | TxKind::RemoveLiquidity(_)
            | TxKind::Swap(_)
            | TxKind::SwapRoute(_)
            | TxKind::PlaceOrder(_)
            | TxKind::CancelOrder(_) => Some(Self::Dex),

            TxKind::Shielded(_) => Some(Self::Shielded),

            TxKind::CreateFeed(_)
            | TxKind::SubmitFeed(_)
            | TxKind::RotateAuthorities(_)
            | TxKind::SubmitBeacon(_) => Some(Self::Oracle),

            // Mining shares pay out of the reserve, the same kind of work
            // reward as a claim; one breaker halts both (ADR-044). Not the
            // governance breaker: pausing a vote must not stop miners' pay.
            TxKind::ClaimWork(_) | TxKind::MiningShare(_) => Some(Self::Mining),
            // Locks apart from votes, so a vote pause never traps coin.
            TxKind::LockStake(_) | TxKind::UnlockStake(_) => Some(Self::Locks),
            TxKind::Propose(_) | TxKind::CastVote(_) | TxKind::CancelProposal(_) => {
                Some(Self::Governance)
            }

            TxKind::DeployContract(_) | TxKind::CallContract(_) => Some(Self::Vm),

            TxKind::Seal(_) | TxKind::RevealShare(_) => Some(Self::Sealed),

            TxKind::RegisterDid(_)
            | TxKind::RotateDidKey(_)
            | TxKind::RevokeDid(_)
            | TxKind::AnchorAttestation(_)
            | TxKind::SetRevocationBit(_) => Some(Self::Identity),

            TxKind::IssueRwa(_)
            | TxKind::SettleDvp(_)
            | TxKind::RecordEligibility(_)
            | TxKind::DistributeRevenue(_)
            | TxKind::AttestLegal(_) => Some(Self::Rwa),

            // Only a new lock can be halted. A claim or refund settles value
            // already promised against a deadline the breaker cannot pause:
            // halting claims while the expiry passes would let the refund
            // through and hand the swap to the refunder. The same reasoning
            // that leaves `Transfer` ungated — see `crate::state::htlc_exec`.
            TxKind::HtlcLock(_) => Some(Self::Htlc),
            TxKind::HtlcClaim(_) | TxKind::HtlcRefund(_) => None,

            // Halting new attestations is safe: no value moves, and an
            // indicator already recorded keeps decaying on its own.
            TxKind::AttestAttack(_) => Some(Self::ThreatIntel),

            // New devices and their telemetry can be halted. Tamper reports,
            // clone evidence and revocation cannot: halting them while a key is
            // being abused would protect the abuser — see `crate::state::iot_exec`.
            TxKind::EnrollDevice(_) | TxKind::SubmitTelemetry(_) => Some(Self::Iot),
            TxKind::ReportTamper(_) | TxKind::ProveEquivocation(_) | TxKind::RevokeDevice(_) => {
                None
            }

            // Never halted. Evidence must always land (halting it would
            // protect the equivocator), and unbonding already waits out a
            // delay the breaker cannot shorten.
            TxKind::Staking(_) => None,

            // Never halted: a council that could pause itself could lock
            // itself out of undoing a mistaken pause.
            TxKind::Council(_) => None,

            // A cancel returns escrow to its owner and is the guardian's one
            // defence during the delay: halting it would hand a thief the
            // race. Everything else in a vault can wait for a breaker — held
            // value simply stays escrowed. The HTLC split, for the same reason.
            TxKind::Vault(action) => match **action {
                crate::core::vault_payload::VaultAction::Cancel { .. } => None,
                _ => Some(Self::Vault),
            },
        }
    }
}

impl StateDB {
    /// Runs the guard over a staged block.
    ///
    /// Conservation first: if the block is invalid there is no state to
    /// protect, and writing a breaker record for a block that never commits
    /// would be writing to an overlay that is about to be dropped.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::InvariantViolation`](crate::error::NodeError::InvariantViolation)
    /// for a block that creates or destroys value, or a read or decode failure
    /// from committed state.
    pub(crate) fn check_invariants(
        &self,
        overlay: &mut Overlay,
        context: BlockContext,
    ) -> Result<()> {
        self.check_value_conservation(overlay)?;
        self.check_anomalies(overlay, context.height)
    }
}

#[cfg(test)]
mod tests {
    use super::Module;
    use crate::core::TxKind;
    use crate::core::governance_payload::{Ballot, StakeLock, StakeUnlock, WorkClaim};
    use crate::core::mining_payload::MiningShare;
    use primitive_types::U256;

    /// F-4: a governance pause must never stop mining pay or trap locked coin,
    /// so neither shares the vote's breaker.
    #[test]
    fn mining_and_stake_locks_are_off_the_governance_breaker() {
        let share = TxKind::MiningShare(MiningShare { epoch: 1, nonce: 2 });
        let claim = TxKind::ClaimWork(WorkClaim {
            beneficiary: [1; 32],
        });
        assert_eq!(Module::of(&share), Some(Module::Mining));
        assert_eq!(Module::of(&claim), Some(Module::Mining));

        let lock = TxKind::LockStake(StakeLock {
            amount: U256::one(),
            unlock_height: 9,
        });
        let unlock = TxKind::UnlockStake(StakeUnlock {
            amount: U256::one(),
        });
        assert_eq!(Module::of(&lock), Some(Module::Locks));
        assert_eq!(Module::of(&unlock), Some(Module::Locks));

        let vote = TxKind::CastVote(Ballot {
            proposal: [2; 32],
            choice: 0,
        });
        assert_eq!(Module::of(&vote), Some(Module::Governance));
        assert_eq!(
            Module::of(&TxKind::CancelProposal([3; 32])),
            Some(Module::Governance)
        );
    }
}
