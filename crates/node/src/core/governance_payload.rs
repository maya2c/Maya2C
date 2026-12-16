//! Wire forms of the governance transactions.
//!
//! All six are fixed-width apart from a proposal's change list, so a decoder
//! cannot be told to allocate, and a transaction's size is a function of what
//! it does rather than of who sent it.
//!
//! ## Work claims are refused at every height
//!
//! Nothing in [`WorkClaim`] proves the sender mined anything. The original
//! argument was that a claim is valid only inside a block, at most one per
//! block, and that putting it there required the proof of work the block
//! carries. That does not hold under DAG-BFT: validators, not miners, order
//! blocks, so the block's author did no work and a claim would sell voting
//! weight. Work claims are therefore refused at every height, by the mempool
//! and the executor, until an Accepted ADR binds a claim to a verified share
//! ([`crate::upgrade::WORK_CLAIM_ADR_ACCEPTED`], ADR-044 amendment
//! 2026-11-15). Governance weight at launch is locked stake alone.
//!
//! ## Why a ballot carries no weight
//!
//! The voter's weight is read from chain state at the height the vote lands —
//! their locked stake plus their decayed work credit (zero while work claims
//! are refused). A ballot that carried its
//! own weight would be a ballot whose weight the voter chose.

use crate::core::codec::ByteReader;
use crate::core::mining_payload::WorkKind;
use crate::error::{NodeError, Result};
use crate::state::account::Address;
use crate::state::upgrades::SunsetSpec;
use crate::upgrade::FeatureSet;

/// Reads a flag byte. Only 0 and 1 decode: any other byte would re-encode
/// differently, giving one action two wire forms (and two ids).
pub(crate) fn read_flag(reader: &mut ByteReader<'_>) -> Result<bool> {
    match reader.read_u8()? {
        0 => Ok(false),
        1 => Ok(true),
        b => Err(NodeError::Decode(format!("flag byte {b} is not 0 or 1"))),
    }
}

/// Most rule changes one proposal may carry.
///
/// Mirrors [`maya_governance::params::MAX_CHANGES_PER_PROPOSAL`] so the decoder
/// refuses an over-large proposal before allocating for it, rather than
/// building it and having the state machine reject it afterwards.
pub const MAX_CHANGES: usize = maya_governance::params::MAX_CHANGES_PER_PROPOSAL;

/// Encoded size of one `(tag, value)` change.
pub const CHANGE_SIZE: usize = 2 + 32;

/// Most suite sunsets one schedule entry may carry: one per registered suite.
pub const MAX_SUNSETS: usize = 8;

/// Encoded size of one suite sunset: suite byte, sunset height, emergency flag.
const SUNSET_SIZE: usize = 1 + 8 + 1;

/// A protocol upgrade proposal (ADR-082): a rules epoch at a height, the
/// dark features it switches on, and the suites it retires.
///
/// A proposal carries either parameter changes, this, or both. The schedule is
/// written only if the proposal passes, and only with the lead the compiled
/// limits require (`maya_governance::limits::MIN_UPGRADE_LEAD_BLOCKS`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduleUpgrade {
    /// The rules epoch. Must be the last scheduled version plus one (CON-28).
    pub version: u32,
    /// Height the epoch and its features take effect at.
    pub activation_height: u64,
    /// Dark features the epoch switches on, as a [`FeatureSet`] bitmask.
    pub features: FeatureSet,
    /// BLAKE3 hash of the release that implements the epoch, or zeros when the
    /// proposal names none (ADR-155, G21). Committed; no tool displays or
    /// checks it yet, and its preimage is not yet defined.
    pub binary_hash: [u8; 32],
    /// The digest of the rules the epoch runs (hook X12); required non-zero.
    pub rules_digest: [u8; 32],
    /// Root of the epoch's conformance-vector log (hook X13), zeros for none.
    pub vectors_root: [u8; 32],
    /// Leaf count of `vectors_root`; zero exactly when the root is.
    pub vectors_len: u64,
    /// Shadow-run length; zero (no binary defines a shadow run).
    pub shadow_blocks: u64,
    /// Suites retired at `activation_height`.
    pub sunsets: Vec<SunsetSpec>,
}

impl ScheduleUpgrade {
    /// Appends the fixed-width encoding.
    pub fn encode_into(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.version.to_le_bytes());
        buf.extend_from_slice(&self.activation_height.to_le_bytes());
        buf.extend_from_slice(&self.features.0.to_le_bytes());
        buf.extend_from_slice(&self.binary_hash);
        buf.extend_from_slice(&self.rules_digest);
        buf.extend_from_slice(&self.vectors_root);
        buf.extend_from_slice(&self.vectors_len.to_le_bytes());
        buf.extend_from_slice(&self.shadow_blocks.to_le_bytes());
        buf.extend_from_slice(&(self.sunsets.len() as u64).to_le_bytes());
        for sunset in &self.sunsets {
            buf.push(sunset.suite);
            buf.extend_from_slice(&sunset.sunset_height.to_le_bytes());
            buf.push(u8::from(sunset.emergency));
        }
    }

    /// Decodes an upgrade section.
    ///
    /// # Errors
    ///
    /// [`NodeError::Decode`] if the section is truncated or carries more than
    /// [`MAX_SUNSETS`] sunsets.
    pub fn decode(reader: &mut ByteReader<'_>) -> Result<Self> {
        let version = u32::from_le_bytes(reader.read_array::<4>()?);
        let activation_height = reader.read_u64()?;
        let features = FeatureSet(u128::from_le_bytes(reader.read_array::<16>()?));
        let binary_hash = reader.read_array::<32>()?;
        let rules_digest = reader.read_array::<32>()?;
        let vectors_root = reader.read_array::<32>()?;
        let vectors_len = reader.read_u64()?;
        let shadow_blocks = reader.read_u64()?;
        let count = reader.read_collection_len(SUNSET_SIZE)?;
        if count > MAX_SUNSETS {
            return Err(NodeError::Decode(format!(
                "a schedule entry retiring {count} suites exceeds the maximum {MAX_SUNSETS}"
            )));
        }
        let mut sunsets = Vec::with_capacity(count);
        for _ in 0..count {
            sunsets.push(SunsetSpec {
                suite: reader.read_u8()?,
                sunset_height: reader.read_u64()?,
                emergency: read_flag(reader)?,
            });
        }
        Ok(Self {
            version,
            activation_height,
            features,
            binary_hash,
            rules_digest,
            vectors_root,
            vectors_len,
            shadow_blocks,
            sunsets,
        })
    }
}

/// Crediting a block's work to an address.
///
/// Refused at every height until an Accepted ADR binds a claim to a verified
/// share ([`crate::upgrade::WORK_CLAIM_ADR_ACCEPTED`], ADR-044).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkClaim {
    /// The kind of work credited. [`WorkKind::DagPow`] is the only one.
    pub kind: WorkKind,
    /// Address whose work credit rises by this block's difficulty.
    pub beneficiary: Address,
}

/// Locking native coin for voting weight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StakeLock {
    /// Units to lock.
    pub amount: primitive_types::U256,
    /// Earliest height the whole lock may be withdrawn at.
    ///
    /// A lock already in place is *extended* to the later of the two heights,
    /// never shortened. Shortening would let a voter reduce their own
    /// commitment after voting, which is the vote-then-sell attack with an
    /// extra step.
    pub unlock_height: u64,
}

/// Withdrawing locked coin once its height has passed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StakeUnlock {
    /// Units to withdraw.
    pub amount: primitive_types::U256,
}

/// Opening a proposal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposalSubmission {
    /// Blocks the proposal stays open for votes.
    pub voting_blocks: u64,
    /// Blocks between passing and becoming executable — the exit window.
    pub timelock_blocks: u64,
    /// Rule changes, as `(parameter tag, new value)`.
    pub changes: Vec<(u16, maya_dex::Amount)>,
    /// A protocol upgrade or suite sunset to schedule (ADR-082), if any.
    pub upgrade: Option<ScheduleUpgrade>,
}

/// Casting a vote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ballot {
    /// Proposal being voted on.
    pub proposal: [u8; 32],
    /// Tag of a [`maya_governance::tally::Choice`].
    pub choice: u8,
}

impl WorkClaim {
    /// Appends the fixed-width encoding: kind, beneficiary.
    pub fn encode_into(&self, buf: &mut Vec<u8>) {
        buf.push(self.kind.to_byte());
        buf.extend_from_slice(&self.beneficiary);
    }

    /// Decodes a claim.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Decode`] if the section is truncated or the kind
    /// byte names no [`WorkKind`].
    pub fn decode(reader: &mut ByteReader<'_>) -> Result<Self> {
        Ok(Self {
            kind: WorkKind::decode(reader)?,
            beneficiary: reader.read_array::<32>()?,
        })
    }
}

impl StakeLock {
    /// Appends the fixed-width encoding.
    pub fn encode_into(&self, buf: &mut Vec<u8>) {
        crate::core::codec::put_amount(buf, &self.amount);
        buf.extend_from_slice(&self.unlock_height.to_le_bytes());
    }

    /// Decodes a lock.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Decode`] if the section is truncated.
    pub fn decode(reader: &mut ByteReader<'_>) -> Result<Self> {
        Ok(Self {
            amount: reader.read_amount()?,
            unlock_height: reader.read_u64()?,
        })
    }
}

impl StakeUnlock {
    /// Appends the fixed-width encoding.
    pub fn encode_into(&self, buf: &mut Vec<u8>) {
        crate::core::codec::put_amount(buf, &self.amount);
    }

    /// Decodes an unlock.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Decode`] if the section is truncated.
    pub fn decode(reader: &mut ByteReader<'_>) -> Result<Self> {
        Ok(Self {
            amount: reader.read_amount()?,
        })
    }
}

impl ProposalSubmission {
    /// Appends the encoding.
    pub fn encode_into(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.voting_blocks.to_le_bytes());
        buf.extend_from_slice(&self.timelock_blocks.to_le_bytes());
        buf.extend_from_slice(&(self.changes.len() as u64).to_le_bytes());
        for (tag, value) in &self.changes {
            buf.extend_from_slice(&tag.to_le_bytes());
            buf.extend_from_slice(&value.to_le_bytes());
        }
        match &self.upgrade {
            Some(upgrade) => {
                buf.push(1);
                upgrade.encode_into(buf);
            }
            None => buf.push(0),
        }
    }

    /// Decodes a proposal.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Decode`] if the section is truncated, carries no
    /// changes, or carries more than [`MAX_CHANGES`].
    pub fn decode(reader: &mut ByteReader<'_>) -> Result<Self> {
        let voting_blocks = reader.read_u64()?;
        let timelock_blocks = reader.read_u64()?;

        let count = reader.read_collection_len(CHANGE_SIZE)?;
        if count > MAX_CHANGES {
            return Err(NodeError::Decode(format!(
                "a proposal carrying {count} changes exceeds the maximum {MAX_CHANGES}"
            )));
        }

        let mut changes = Vec::with_capacity(count);
        for _ in 0..count {
            let low = reader.read_u8()?;
            let high = reader.read_u8()?;
            changes.push((
                u16::from(low) | (u16::from(high) << 8),
                maya_dex::Amount::from_le_bytes(reader.read_array::<32>()?),
            ));
        }

        let upgrade = match reader.read_u8()? {
            0 => None,
            1 => Some(ScheduleUpgrade::decode(reader)?),
            flag => return Err(NodeError::Decode(format!("upgrade flag {flag}"))),
        };
        // A proposal that changes nothing and schedules nothing is a vote about
        // nothing, and it would still consume a deposit, a voting window, and
        // everyone's attention.
        if changes.is_empty() && upgrade.is_none() {
            return Err(NodeError::Decode(
                "a proposal must carry a change or a schedule entry".to_string(),
            ));
        }

        Ok(Self {
            voting_blocks,
            timelock_blocks,
            changes,
            upgrade,
        })
    }
}

impl Ballot {
    /// Appends the fixed-width encoding.
    pub fn encode_into(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.proposal);
        buf.push(self.choice);
    }

    /// Decodes a ballot.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Decode`] if the section is truncated.
    pub fn decode(reader: &mut ByteReader<'_>) -> Result<Self> {
        Ok(Self {
            proposal: reader.read_array::<32>()?,
            choice: reader.read_u8()?,
        })
    }
}
