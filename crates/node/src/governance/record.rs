//! What the chain stores about proposals, stake, and the rules in force.

use std::collections::BTreeMap;

use maya_governance::params::{ALL_KEYS, ParameterKey};
use maya_governance::proposal::{Proposal, ProposalState, Schedule};
use maya_governance::tally::Tally;

use maya_governance::Amount;
use primitive_types::U256;

use crate::core::codec::{ByteReader, put_amount};
use crate::core::governance_payload::ScheduleUpgrade;
use crate::error::{NodeError, Result};
use crate::governance::work::{WORK_RECORD_LEN, WorkRecord};
use crate::state::account::Address;

/// Encoded size of a [`LockRecord`].
///
/// A 256-bit amount (ADR-046), a height and a certified time (ADR-158).
pub const LOCK_RECORD_LEN: usize = 32 + 8 + 8;

/// Encoded size of a [`Totals`] record.
///
/// One 256-bit amount (ADR-046).
pub const TOTALS_LEN: usize = 32 + crate::governance::work::WORK_RECORD_LEN;

/// One address's locked stake.
///
/// The unlock height is a **maximum** across every lock the address has taken:
/// locking again while already locked extends the release rather than replacing
/// it. Replacing would let a voter shorten their own commitment after the fact,
/// which is the vote-then-sell attack with an extra step.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LockRecord {
    /// Native coin held.
    pub amount: U256,
    /// Earliest height any of it may be withdrawn.
    pub unlock_height: u64,
    /// Earliest certified time any of it may be withdrawn: the latest
    /// execution time of any proposal it voted on (decision 15, ADR-158).
    ///
    /// The time half of the vote-then-sell guard. `unlock_height` covers the
    /// execution height; when blocks come faster than one a second that
    /// height arrives before the execution's certified time, and without this
    /// the voter could withdraw and sell before the decision binds. Raised by
    /// every vote, never lowered; zero for a lock that never voted.
    pub hold_until: u64,
}

impl LockRecord {
    /// Whether the stake may be withdrawn in the block at `height` whose
    /// certified time is `time`.
    #[must_use]
    pub const fn is_released(&self, height: u64, time: u64) -> bool {
        height >= self.unlock_height && time >= self.hold_until
    }

    /// Encodes the record.
    #[must_use]
    pub fn encode(&self) -> [u8; LOCK_RECORD_LEN] {
        let mut buf = [0u8; LOCK_RECORD_LEN];
        self.amount.to_little_endian(&mut buf[..32]);
        buf[32..40].copy_from_slice(&self.unlock_height.to_le_bytes());
        buf[40..].copy_from_slice(&self.hold_until.to_le_bytes());
        buf
    }

    /// Decodes a stored record.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Decode`] if the record is the wrong size.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut reader = ByteReader::new(bytes);
        let record = Self {
            amount: reader.read_amount()?,
            unlock_height: reader.read_u64()?,
            hold_until: reader.read_u64()?,
        };
        reader.finish()?;
        Ok(record)
    }
}

/// Chain-wide totals that quorum is measured against.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Totals {
    /// Native coin locked across every address.
    ///
    /// Exact rather than derived: locks are explicit, so this is maintained
    /// alongside them. Counting it by scanning would be a walk of every locker
    /// on every proposal that closed.
    pub locked: U256,
    /// Work credit across every address, decayed by the same halving rule as
    /// each address's own.
    ///
    /// Quorum is measured against the electorate that can cast a vote, and
    /// work credit casts votes, so the denominator must hold it too. One
    /// aggregate record, because summing per-address decayed credit would walk
    /// every miner on every proposal that closed. It floors once rather than
    /// once per address, so it is never below the sum of the parts and turnout
    /// from work cannot exceed it by rounding.
    pub work: WorkRecord,
}

impl Totals {
    /// Encodes the record.
    #[must_use]
    pub fn encode(&self) -> [u8; TOTALS_LEN] {
        let mut buf = [0u8; TOTALS_LEN];
        self.locked.to_little_endian(&mut buf[..32]);
        buf[32..].copy_from_slice(&self.work.encode());
        buf
    }

    /// Decodes a stored record.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Decode`] if the record is the wrong size.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut reader = ByteReader::new(bytes);
        let record = Self {
            locked: reader.read_amount()?,
            work: WorkRecord::decode(reader.read_slice(WORK_RECORD_LEN)?)?,
        };
        reader.finish()?;
        Ok(record)
    }
}

/// Encoded size of a [`PendingParameter`]: a height and a 256-bit value.
pub const PENDING_PARAMETER_LEN: usize = 8 + 32;

/// A passed change to a block-validity parameter, waiting for its height.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingParameter {
    /// First height whose block is judged under the new value.
    pub activation: u64,
    /// The value it takes.
    pub value: maya_dex::Amount,
}

impl PendingParameter {
    /// Encodes the record.
    #[must_use]
    pub fn encode(&self) -> [u8; PENDING_PARAMETER_LEN] {
        let mut buf = [0u8; PENDING_PARAMETER_LEN];
        buf[..8].copy_from_slice(&self.activation.to_le_bytes());
        buf[8..].copy_from_slice(&self.value.to_le_bytes());
        buf
    }

    /// Decodes a stored record.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Decode`] if the record is the wrong size.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut reader = ByteReader::new(bytes);
        let record = Self {
            activation: reader.read_u64()?,
            value: maya_dex::Amount::from_le_bytes(reader.read_array::<32>()?),
        };
        reader.finish()?;
        Ok(record)
    }
}

/// The rules currently in force.
///
/// An absent key reads as its compiled default. That is what lets a release add
/// a governable parameter without a migration: a chain whose table predates the
/// key simply reads the default, and the first proposal to move it writes an
/// entry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParameterTable {
    values: BTreeMap<u16, maya_dex::Amount>,
}

impl ParameterTable {
    /// An empty table, in which every parameter reads as its default.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The value in force for `key`.
    #[must_use]
    pub fn get(&self, key: ParameterKey) -> maya_dex::Amount {
        self.values
            .get(&key.tag())
            .copied()
            .unwrap_or_else(|| key.bounds().default)
    }

    /// Sets a parameter, returning a new table.
    ///
    /// The value is **not** checked here. Range checking belongs to
    /// [`maya_governance::params`] and happens twice — when the proposal is
    /// made and again when it executes — so a setter that also checked would be
    /// a third place for the rule to live and a third place for it to drift.
    #[must_use]
    pub fn with(&self, key: ParameterKey, value: maya_dex::Amount) -> Self {
        let mut values = self.values.clone();
        values.insert(key.tag(), value);
        Self { values }
    }

    /// Every parameter and its value, including defaults.
    ///
    /// Ordered by tag, so an explorer or an RPC rendering the table produces
    /// the same output on every node.
    #[must_use]
    pub fn entries(&self) -> Vec<(ParameterKey, maya_dex::Amount)> {
        ALL_KEYS.iter().map(|key| (*key, self.get(*key))).collect()
    }

    /// Encodes the table.
    ///
    /// Only explicit entries are written. A table that serialized its defaults
    /// would change encoding whenever a release changed one, and every stored
    /// table would have to be rewritten to keep the state root stable.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(8 + self.values.len() * 34);
        buf.extend_from_slice(&(self.values.len() as u64).to_le_bytes());
        for (tag, value) in &self.values {
            buf.extend_from_slice(&tag.to_le_bytes());
            // 256-bit (ADR-066): a money parameter is not capped by its type.
            buf.extend_from_slice(&value.to_le_bytes());
        }
        buf
    }

    /// Decodes a stored table.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Decode`] if the record is malformed, or
    /// [`NodeError::Governance`] if it names a parameter this build does not
    /// implement — which means the chain has executed a proposal this binary
    /// cannot reason about, and continuing would be building on a state every
    /// upgraded node disagrees with.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut reader = ByteReader::new(bytes);
        let count = reader.read_collection_len(34)?;

        let mut values = BTreeMap::new();
        for _ in 0..count {
            let tag = u16::from(reader.read_u8()?) | (u16::from(reader.read_u8()?) << 8);
            // Refused, not skipped. See the doc comment above.
            ParameterKey::from_tag(tag).map_err(|error| NodeError::Governance {
                reason: error.to_string(),
            })?;
            values.insert(
                tag,
                maya_dex::Amount::from_le_bytes(reader.read_array::<32>()?),
            );
        }
        reader.finish()?;
        Ok(Self { values })
    }

    /// Hashes the table into a Merkle leaf.
    #[must_use]
    pub fn leaf(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_derive_key("maya-governance parameters leaf v2");
        hasher.update(&self.encode());
        *hasher.finalize().as_bytes()
    }
}

/// A proposal as it is stored: the state machine plus who made it and what it
/// would do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposalRecord {
    /// Address that opened it, and to which the deposit returns.
    pub proposer: Address,
    /// Deposit held for the life of the proposal.
    pub deposit: U256,
    /// The lifecycle state, schedule, and tally.
    pub proposal: Proposal,
    /// Rule changes it would apply, as `(tag, value)` pairs.
    ///
    /// Stored by tag rather than by key so that a record written by a newer
    /// release round-trips through an older one's decoder far enough to be
    /// *reported* — the refusal happens when it is executed, where it can name
    /// the parameter that is not understood.
    pub changes: Vec<(u16, maya_dex::Amount)>,
    /// The schedule entry it would write, if any (ADR-082).
    pub upgrade: Option<ScheduleUpgrade>,
}

impl ProposalRecord {
    /// Encodes the record.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        // Proposer, deposit, state, schedule in heights and in certified time,
        // three 256-bit tallies, count.
        let mut buf = Vec::with_capacity(32 + 32 + 1 + 64 + 96 + 8 + self.changes.len() * 34);
        buf.extend_from_slice(&self.proposer);
        put_amount(&mut buf, &self.deposit);
        buf.push(self.proposal.state.tag());
        buf.extend_from_slice(&self.proposal.schedule.created.to_le_bytes());
        buf.extend_from_slice(&self.proposal.schedule.voting_closes.to_le_bytes());
        buf.extend_from_slice(&self.proposal.schedule.executable_from.to_le_bytes());
        buf.extend_from_slice(&self.proposal.schedule.expires_after.to_le_bytes());
        buf.extend_from_slice(&self.proposal.schedule.opened_at.to_le_bytes());
        buf.extend_from_slice(&self.proposal.schedule.voting_closes_at.to_le_bytes());
        buf.extend_from_slice(&self.proposal.schedule.executable_at.to_le_bytes());
        buf.extend_from_slice(&self.proposal.schedule.expires_at.to_le_bytes());
        buf.extend_from_slice(&self.proposal.tally.for_votes.to_le_bytes());
        buf.extend_from_slice(&self.proposal.tally.against_votes.to_le_bytes());
        buf.extend_from_slice(&self.proposal.tally.abstain_votes.to_le_bytes());
        buf.extend_from_slice(&(self.changes.len() as u64).to_le_bytes());
        for (tag, value) in &self.changes {
            buf.extend_from_slice(&tag.to_le_bytes());
            // 256-bit (ADR-066): a money parameter is not capped by its type.
            buf.extend_from_slice(&value.to_le_bytes());
        }
        match &self.upgrade {
            Some(upgrade) => {
                buf.push(1);
                upgrade.encode_into(&mut buf);
            }
            None => buf.push(0),
        }
        buf
    }

    /// Decodes a stored record.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Decode`] if the record is truncated, carries
    /// trailing bytes, or names a lifecycle state that does not exist.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut reader = ByteReader::new(bytes);
        let proposer = reader.read_array::<32>()?;
        let deposit = reader.read_amount()?;

        let state_tag = reader.read_u8()?;
        let state = ProposalState::from_tag(state_tag)
            .ok_or_else(|| NodeError::Decode(format!("unknown proposal state {state_tag}")))?;

        let schedule = Schedule {
            created: reader.read_u64()?,
            voting_closes: reader.read_u64()?,
            executable_from: reader.read_u64()?,
            expires_after: reader.read_u64()?,
            opened_at: reader.read_u64()?,
            voting_closes_at: reader.read_u64()?,
            executable_at: reader.read_u64()?,
            expires_at: reader.read_u64()?,
        };
        let tally = Tally {
            for_votes: read_weight(&mut reader)?,
            against_votes: read_weight(&mut reader)?,
            abstain_votes: read_weight(&mut reader)?,
        };

        let count = reader.read_collection_len(34)?;
        let mut changes = Vec::with_capacity(count);
        for _ in 0..count {
            let tag = u16::from(reader.read_u8()?) | (u16::from(reader.read_u8()?) << 8);
            changes.push((
                tag,
                maya_dex::Amount::from_le_bytes(reader.read_array::<32>()?),
            ));
        }
        let upgrade = match reader.read_u8()? {
            0 => None,
            1 => Some(ScheduleUpgrade::decode(&mut reader)?),
            flag => return Err(NodeError::Decode(format!("upgrade flag {flag}"))),
        };
        reader.finish()?;

        Ok(Self {
            proposer,
            deposit,
            proposal: Proposal {
                state,
                schedule,
                tally,
            },
            changes,
            upgrade,
        })
    }

    /// Hashes the record into a Merkle leaf.
    #[must_use]
    pub fn leaf(&self, id: &[u8; 32]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_derive_key("maya-governance proposal leaf v2");
        hasher.update(id);
        hasher.update(&self.encode());
        *hasher.finalize().as_bytes()
    }
}

/// Reads a 256-bit vote weight, 32 bytes little-endian (ADR-046).
fn read_weight(reader: &mut ByteReader<'_>) -> Result<Amount> {
    Ok(Amount::from_le_bytes(reader.read_array::<32>()?))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn a_pending_parameter_round_trips_and_refuses_a_short_record() {
        let record = PendingParameter {
            activation: 2_592_003,
            value: Amount::from_u64(512),
        };
        assert_eq!(PendingParameter::decode(&record.encode()).unwrap(), record);
        assert!(PendingParameter::decode(&record.encode()[..PENDING_PARAMETER_LEN - 1]).is_err());
    }

    #[test]
    fn an_absent_parameter_reads_as_its_compiled_default() {
        // What lets a release add a governable parameter without a migration.
        let table = ParameterTable::new();
        for key in ALL_KEYS {
            assert_eq!(table.get(*key), key.bounds().default);
        }
    }

    #[test]
    fn setting_a_parameter_leaves_the_table_it_was_given_alone() {
        let before = ParameterTable::new();
        let after = before.with(ParameterKey::DexProtocolFeeBps, Amount::from_u64(25));

        assert_eq!(
            before.get(ParameterKey::DexProtocolFeeBps),
            Amount::from_u64(0)
        );
        assert_eq!(
            after.get(ParameterKey::DexProtocolFeeBps),
            Amount::from_u64(25)
        );
    }

    #[test]
    fn a_table_round_trips_and_only_carries_what_was_set() {
        let table = ParameterTable::new()
            .with(ParameterKey::DexProtocolFeeBps, Amount::from_u64(25))
            .with(ParameterKey::VmMaxMemoryPages, Amount::from_u64(512));

        let decoded = ParameterTable::decode(&table.encode()).expect("decode");
        assert_eq!(decoded, table);
        // Two explicit entries, whatever the number of keys the build knows.
        assert_eq!(decoded.encode().len(), 8 + 2 * 34);
    }

    #[test]
    fn a_table_naming_a_parameter_this_build_lacks_is_refused() {
        // The chain has executed a proposal this binary cannot reason about.
        // Continuing would mean building on a state every upgraded node
        // disagrees with — a silent fork rather than a stopped node.
        let mut encoded = ParameterTable::new()
            .with(ParameterKey::DexProtocolFeeBps, Amount::from_u64(1))
            .encode();
        encoded[8] = 0xFF;
        encoded[9] = 0xFF;

        assert!(matches!(
            ParameterTable::decode(&encoded),
            Err(NodeError::Governance { .. })
        ));
    }

    #[test]
    fn a_lock_releases_at_its_height_and_not_before() {
        let lock = LockRecord {
            amount: U256::from(100u64),
            unlock_height: 50,
            hold_until: 0,
        };
        assert!(!lock.is_released(49, u64::MAX));
        assert!(lock.is_released(50, 0));
        assert_eq!(LockRecord::decode(&lock.encode()), Ok(lock));
    }

    #[test]
    fn a_held_lock_waits_for_its_certified_time_as_well_as_its_height() {
        let lock = LockRecord {
            amount: U256::from(100u64),
            unlock_height: 50,
            hold_until: 9_000,
        };
        assert!(!lock.is_released(50, 8_999));
        assert!(lock.is_released(50, 9_000));
        assert_eq!(LockRecord::decode(&lock.encode()), Ok(lock));
        assert!(LockRecord::decode(&lock.encode()[..40]).is_err());
    }

    #[test]
    fn a_proposal_record_round_trips_with_its_tally_intact() {
        use maya_governance::limits::{MIN_TIMELOCK_BLOCKS, MIN_VOTING_BLOCKS};
        use maya_governance::tally::Choice;

        use maya_governance::proposal::Clock;
        let proposal = Proposal::open(
            Clock::new(10, 1_756_252_800),
            MIN_VOTING_BLOCKS,
            MIN_TIMELOCK_BLOCKS,
        )
        .expect("open")
        .vote(
            Choice::For,
            Amount::MAX.shr(1),
            Clock::new(20, 1_756_252_810),
        )
        .expect("vote")
        .vote(
            Choice::Abstain,
            maya_ledger_math::Amount::from_u64(7),
            Clock::new(21, 1_756_252_811),
        )
        .expect("vote");

        let record = ProposalRecord {
            proposer: [3u8; 32],
            deposit: U256::from(10_000u64),
            proposal,
            upgrade: None,
            changes: vec![
                (1, maya_dex::Amount::from_u64(25)),
                (6, maya_dex::Amount::from_u64(512)),
            ],
        };

        assert_eq!(ProposalRecord::decode(&record.encode()), Ok(record));
    }
}
