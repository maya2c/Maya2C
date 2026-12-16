//! The circuit breaker: which module is in emergency read-only mode, and
//! until when.
//!
//! ## Why it is consensus state
//!
//! A breaker decides which transactions are valid. If one node halted the DEX
//! and another did not, the two would disagree about whether a block
//! containing a swap is valid, and that is a chain split rather than a
//! difference of local policy. So the breaker is derived from committed state
//! and the block being executed, it is stored in the state root like every
//! other consensus record, and nothing node-local ever reaches it — no clock,
//! no configuration, no flag. That is invariant 28.
//!
//! ## Why it lives under the governance prefix
//!
//! `g:guard:<module>` is under `GOVERNANCE_PREFIX`, so it folds into the
//! `Governance` state-root layer and the generic `records` undo journal already
//! covers it. A new prefix would have needed a new layer, a new entry in
//! `RECORD_LAYERS`, and a new undo section — three places to forget, for a
//! record that is twenty-six bytes. A reorg restores it exactly as it restores a
//! ballot.
//!
//! Both of those are `pub(crate)`, so they are named here rather than linked:
//! an intra-doc link to a private item renders as plain text on a public build
//! anyway, and rustdoc warns about it.
//!
//! ## Why an expired record is not deleted
//!
//! A breaker clears by its height passing, not by a write. The record stays as
//! the chain's own account of what tripped and when, at twenty-six bytes per
//! module and at most one record per module, and a later trip overwrites it.
//! The overwrite folds the old window's halted blocks into `paused_before`,
//! so the record still knows how long the module has been halted in total.
//!
//! ## Why a pause stops the module's clock (ADR-190 amendment 2026-12-15)
//!
//! A pause refuses a module's transactions, so a deadline in that module that
//! kept running would let the pause decide the outcome: a channel dispute
//! window could lapse while the victim's penalty claim was being refused.
//! [`StateDB::module_clock`] is the chain height minus every block the module
//! was halted, and a deadline kept on it waits out the pause. Governance
//! proposals keep chain heights instead and are moved one block per halted
//! block (`settle_governance`), because the voting pass already visits each
//! one every block.
//! Deleting it would cost a write on the block that clears it and lose the only
//! on-chain evidence that anything happened.

use crate::core::codec::ByteReader;
use crate::error::{NodeError, Result};
use crate::governance::GOVERNANCE_PREFIX;
use crate::state::db::{Overlay, StateDB};
use crate::state::invariant_guard::Module;
use crate::state::invariant_guard::limits::BREAKER_BLOCKS;

/// Prefix under which each module's breaker record lives.
pub(crate) const GUARD_PREFIX: &[u8] = b"g:guard:";

/// Serialized length of a [`BreakerRecord`].
const BREAKER_RECORD_LEN: usize = 1 + 1 + 8 + 8 + 8;

/// Which check tripped a breaker.
///
/// Recorded rather than derived, because by the time an operator reads the
/// record the state that fired it has moved on. A tag is one byte and answers
/// the first question anyone will ask.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invariant {
    /// A pool's value per share fell. See
    /// [`POOL_VALUE_TOLERANCE_BPS`](super::limits::POOL_VALUE_TOLERANCE_BPS).
    PoolValuePerShare,
    /// The shielded pool emptied faster than
    /// [`SHIELDED_DRAIN_BPS`](super::limits::SHIELDED_DRAIN_BPS) allows.
    ShieldedDrainRate,
    /// Not a check: a quorum of the security council paused the module
    /// (`state::council`). Bounded and self-expiring like the breaker.
    CouncilPause,
}

impl Invariant {
    /// Wire tag.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::PoolValuePerShare => 0,
            Self::ShieldedDrainRate => 1,
            Self::CouncilPause => 2,
        }
    }

    /// The invariant a tag names.
    #[must_use]
    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::PoolValuePerShare),
            1 => Some(Self::ShieldedDrainRate),
            2 => Some(Self::CouncilPause),
            _ => None,
        }
    }

    /// A short name for logs and errors.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::PoolValuePerShare => "pool value per share",
            Self::ShieldedDrainRate => "shielded drain rate",
            Self::CouncilPause => "security council pause",
        }
    }
}

/// One module's breaker, as it is stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BreakerRecord {
    /// The halted module.
    pub module: Module,
    /// Which check fired.
    pub invariant: Invariant,
    /// Height of the block that tripped it.
    pub tripped_at: u64,
    /// First height at which the module is usable again.
    pub until: u64,
    /// Halted blocks of every earlier window, before `tripped_at`.
    pub paused_before: u64,
}

impl BreakerRecord {
    /// Encodes the record.
    #[must_use]
    pub fn encode(&self) -> [u8; BREAKER_RECORD_LEN] {
        let mut buf = [0u8; BREAKER_RECORD_LEN];
        buf[0] = self.module.tag();
        buf[1] = self.invariant.tag();
        buf[2..10].copy_from_slice(&self.tripped_at.to_le_bytes());
        buf[10..18].copy_from_slice(&self.until.to_le_bytes());
        buf[18..].copy_from_slice(&self.paused_before.to_le_bytes());
        buf
    }

    /// Decodes a stored record.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Decode`] if the record is truncated, carries
    /// trailing bytes, or names a module or invariant that does not exist.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut reader = ByteReader::new(bytes);
        let module_tag = reader.read_u8()?;
        let module = Module::from_tag(module_tag)
            .ok_or_else(|| NodeError::Decode(format!("unknown guard module {module_tag}")))?;
        let invariant_tag = reader.read_u8()?;
        let invariant = Invariant::from_tag(invariant_tag)
            .ok_or_else(|| NodeError::Decode(format!("unknown invariant {invariant_tag}")))?;
        let record = Self {
            module,
            invariant,
            tripped_at: reader.read_u64()?,
            until: reader.read_u64()?,
            paused_before: reader.read_u64()?,
        };
        reader.finish()?;
        Ok(record)
    }

    /// Whether the module is still halted at `height`.
    #[must_use]
    pub const fn holds_at(&self, height: u64) -> bool {
        height < self.until
    }

    /// Halted blocks strictly below `height`, every window counted.
    #[must_use]
    pub const fn paused_below(&self, height: u64) -> u64 {
        let end = if height < self.until {
            height
        } else {
            self.until
        };
        self.paused_before
            .saturating_add(end.saturating_sub(self.tripped_at))
    }
}

/// Storage key for one module's breaker.
#[must_use]
pub fn guard_key(module: Module) -> Vec<u8> {
    let mut key = Vec::with_capacity(GUARD_PREFIX.len() + 1);
    key.extend_from_slice(GUARD_PREFIX);
    key.push(module.tag());
    key
}

// The prefix has to sit under the governance prefix for the fold and the undo
// journal to cover it without a new layer. Asserted rather than assumed,
// because the two constants are declared in different files.
const _: () = assert!(
    GUARD_PREFIX[0] == GOVERNANCE_PREFIX[0] && GUARD_PREFIX[1] == GOVERNANCE_PREFIX[1],
    "the guard prefix must be under the governance prefix, or it is state outside the root"
);

impl StateDB {
    /// Reads a module's breaker through the overlay, falling back to committed
    /// state.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Storage`] on a read failure, or
    /// [`NodeError::Decode`] if the record is malformed.
    pub(crate) fn breaker(
        &self,
        overlay: &Overlay,
        module: Module,
    ) -> Result<Option<BreakerRecord>> {
        match self.record(overlay, &guard_key(module))? {
            Some(bytes) => Ok(Some(BreakerRecord::decode(&bytes)?)),
            None => Ok(None),
        }
    }

    /// Reads a module's breaker from committed state alone.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Storage`] on a read failure, or
    /// [`NodeError::Decode`] if the record is malformed.
    pub fn stored_breaker(&self, module: Module) -> Result<Option<BreakerRecord>> {
        match self.raw_get(&guard_key(module))? {
            Some(bytes) => Ok(Some(BreakerRecord::decode(&bytes)?)),
            None => Ok(None),
        }
    }

    /// Halts `module` for [`BREAKER_BLOCKS`] blocks from `height`.
    ///
    /// Overwrites any existing record, so a module that trips again while
    /// already halted has its window extended from the new block rather than
    /// expiring on the old schedule.
    ///
    /// # Errors
    ///
    /// A read or decode failure of the record it replaces.
    pub(crate) fn trip_breaker(
        &self,
        overlay: &mut Overlay,
        module: Module,
        invariant: Invariant,
        height: u64,
    ) -> Result<BreakerRecord> {
        // Saturating, because a chain that reached `u64::MAX - 100` has
        // stopped being a chain, and a wrapped expiry would silently clear the
        // breaker instead.
        let until = height.saturating_add(BREAKER_BLOCKS);
        self.write_breaker(overlay, module, invariant, height, until)
    }

    /// Writes `module`'s breaker as the window `[from, until)`, folding the
    /// halted blocks of the record it replaces into `paused_before`. Every
    /// write of a breaker goes through here, or [`Self::module_clock`] would
    /// lose the windows an overwrite dropped.
    ///
    /// # Errors
    ///
    /// A read or decode failure of the record it replaces.
    pub(crate) fn write_breaker(
        &self,
        overlay: &mut Overlay,
        module: Module,
        invariant: Invariant,
        from: u64,
        until: u64,
    ) -> Result<BreakerRecord> {
        let paused_before = self
            .breaker(overlay, module)?
            .map_or(0, |old| old.paused_below(from));
        let record = BreakerRecord {
            module,
            invariant,
            tripped_at: from,
            until,
            paused_before,
        };
        StateDB::put_record(overlay, guard_key(module), record.encode().to_vec());
        Ok(record)
    }

    /// `module`'s clock at `height`: the height less every block, this one
    /// included, on which the module is halted. It stands still through a
    /// pause and equals the height for a module never halted.
    ///
    /// # Errors
    ///
    /// A read or decode failure of the record.
    pub(crate) fn module_clock(
        &self,
        overlay: &Overlay,
        module: Module,
        height: u64,
    ) -> Result<u64> {
        Ok(match self.breaker(overlay, module)? {
            Some(record) => height.saturating_sub(record.paused_below(height.saturating_add(1))),
            None => height,
        })
    }

    /// Refuses an operation on a module whose breaker is still running.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::ModuleHalted`] while the breaker holds, or a read
    /// or decode failure from the record.
    pub(crate) fn require_module(
        &self,
        overlay: &Overlay,
        module: Module,
        height: u64,
    ) -> Result<()> {
        match self.breaker(overlay, module)? {
            Some(record) if record.holds_at(height) => Err(NodeError::ModuleHalted {
                module: module.label(),
                invariant: record.invariant.label(),
                tripped_at: record.tripped_at,
                until: record.until,
            }),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use crate::state::invariant_guard::MODULES;

    /// Every invariant, so the round-trip tests cannot silently skip a new one.
    const INVARIANTS: &[Invariant] = &[Invariant::PoolValuePerShare, Invariant::ShieldedDrainRate];

    fn record(module: Module, invariant: Invariant) -> BreakerRecord {
        BreakerRecord {
            module,
            invariant,
            tripped_at: 1_234,
            until: 1_334,
            paused_before: 77,
        }
    }

    fn db() -> (tempfile::TempDir, StateDB) {
        let dir = tempfile::TempDir::new().unwrap();
        let db = StateDB::open(dir.path()).unwrap();
        (dir, db)
    }

    #[test]
    fn every_module_and_invariant_survives_a_round_trip() {
        for &module in MODULES {
            for &invariant in INVARIANTS {
                let original = record(module, invariant);
                let decoded = BreakerRecord::decode(&original.encode())
                    .expect("a record this crate encoded must decode");
                assert_eq!(decoded, original);
            }
        }
    }

    #[test]
    fn every_module_tag_is_distinct_and_names_its_module_back() {
        let mut seen = Vec::new();
        for &module in MODULES {
            let tag = module.tag();
            assert!(!seen.contains(&tag), "tag {tag} is used twice");
            seen.push(tag);
            assert_eq!(Module::from_tag(tag), Some(module));
        }
        // Not `MODULES.len()`: a variant left out of `MODULES` would make that
        // comparison agree with itself. 15 since `Mining` and `Locks` took
        // tags 13 and 14 (ADR-190 amendment 2026-12-15).
        assert_eq!(seen.len(), 15);
        assert_eq!(Module::from_tag(15), None);
    }

    #[test]
    fn every_invariant_tag_names_its_invariant_back() {
        for &invariant in INVARIANTS {
            assert_eq!(Invariant::from_tag(invariant.tag()), Some(invariant));
        }
        // 3, not 2: `CouncilPause` took tag 2. The council commit (4ea0403)
        // left this asserting 2 was free, and the full suite caught it.
        assert_eq!(Invariant::from_tag(3), None);
    }

    #[test]
    fn a_truncated_record_is_refused_rather_than_read_short() {
        let encoded = record(Module::Dex, Invariant::PoolValuePerShare).encode();
        for len in 0..encoded.len() {
            assert!(
                BreakerRecord::decode(&encoded[..len]).is_err(),
                "{len} bytes decoded as a whole record"
            );
        }
    }

    #[test]
    fn a_record_with_trailing_bytes_is_refused() {
        let mut bytes = record(Module::Dex, Invariant::PoolValuePerShare)
            .encode()
            .to_vec();
        bytes.push(0);
        assert!(BreakerRecord::decode(&bytes).is_err());
    }

    #[test]
    fn a_record_naming_a_module_that_does_not_exist_is_refused() {
        let mut bytes = record(Module::Dex, Invariant::PoolValuePerShare).encode();
        bytes[0] = 200;
        assert!(BreakerRecord::decode(&bytes).is_err());
    }

    #[test]
    fn a_record_naming_an_invariant_that_does_not_exist_is_refused() {
        let mut bytes = record(Module::Dex, Invariant::PoolValuePerShare).encode();
        bytes[1] = 200;
        assert!(BreakerRecord::decode(&bytes).is_err());
    }

    #[test]
    fn the_breaker_clears_at_until_and_not_a_block_later() {
        let record = record(Module::Shielded, Invariant::ShieldedDrainRate);
        assert!(record.holds_at(record.tripped_at));
        assert!(record.holds_at(record.until - 1));
        // The off-by-one that would keep a module halted for 101 blocks.
        assert!(!record.holds_at(record.until));
        assert!(!record.holds_at(record.until + 1));
    }

    #[test]
    fn the_window_is_exactly_the_configured_number_of_blocks() {
        let (_dir, db) = db();
        let mut overlay = Overlay::default();
        let record = db
            .trip_breaker(&mut overlay, Module::Dex, Invariant::PoolValuePerShare, 900)
            .unwrap();
        assert_eq!(record.until - record.tripped_at, BREAKER_BLOCKS);
    }

    #[test]
    fn a_breaker_tripped_at_the_end_of_u64_does_not_wrap_itself_clear() {
        let (_dir, db) = db();
        let mut overlay = Overlay::default();
        let record = db
            .trip_breaker(
                &mut overlay,
                Module::Dex,
                Invariant::PoolValuePerShare,
                u64::MAX - 1,
            )
            .unwrap();
        assert_eq!(record.until, u64::MAX);
        assert!(record.holds_at(u64::MAX - 1));
    }

    #[test]
    fn each_module_gets_its_own_key_under_the_guard_prefix() {
        let mut keys = Vec::new();
        for &module in MODULES {
            let key = guard_key(module);
            assert!(key.starts_with(GUARD_PREFIX));
            assert!(!keys.contains(&key), "two modules share a key");
            keys.push(key);
        }
    }

    /// F-4: the clock stands still on every halted block, and an overwrite
    /// (a re-trip while halted, an early resume) keeps the blocks already
    /// halted instead of forgetting them.
    #[test]
    fn the_module_clock_stops_for_every_halted_block_across_overwrites() {
        let (_dir, db) = db();
        let mut o = Overlay::default();
        let clock = |o: &Overlay, h| db.module_clock(o, Module::Channels, h).unwrap();
        assert_eq!(clock(&o, 50), 50, "never halted: the clock is the height");

        // Halted 100..110.
        db.write_breaker(&mut o, Module::Channels, Invariant::CouncilPause, 100, 110)
            .unwrap();
        assert_eq!(clock(&o, 99), 99);
        assert_eq!(clock(&o, 100), 99, "the first halted block does not count");
        assert_eq!(clock(&o, 109), 99);
        assert_eq!(clock(&o, 110), 100, "resumes where it stopped");

        // Re-tripped at 105 while halted, to 120: blocks 100..104 are kept.
        db.write_breaker(&mut o, Module::Channels, Invariant::CouncilPause, 105, 120)
            .unwrap();
        assert_eq!(clock(&o, 119), 99);
        assert_eq!(clock(&o, 120), 100);

        // Resumed early at 112 (an expired record): 100..111 stay counted.
        let resumed = db
            .write_breaker(&mut o, Module::Channels, Invariant::CouncilPause, 112, 112)
            .unwrap();
        assert_eq!(resumed.paused_before, 12);
        assert_eq!(clock(&o, 112), 100);
        assert_eq!(clock(&o, 200), 188);
        // Another module's clock never moved.
        assert_eq!(db.module_clock(&o, Module::Dex, 200).unwrap(), 200);
    }
}
