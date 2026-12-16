//! Protocol versions, feature sets, and the halt-before-fork rule (Master
//! Prompt 15 §4, ADR-082).
//!
//! The chain's upgrade schedule is a list of `(version, activation_height,
//! features)` entries. Versions are the rules epoch and advance by exactly one
//! per entry when admitted (CON-28); heights only ever increase. Each entry names the dark features it switches
//! on ([`FeatureSet`]), so any feature can join any later version. The list is
//! the genesis entries plus the entries governance or the security council
//! writes on chain ([`crate::state::upgrades`]). Nothing is inferred from which
//! binary happens to be running.
//!
//! This binary implements the rules of versions up to
//! [`SUPPORTED_PROTOCOL_VERSION`] and the feature bits in
//! [`FeatureSet::IMPLEMENTED`]. Asked to insert a block at a height where the
//! schedule puts a later version, or an entry carrying a bit outside that set,
//! in force, it refuses with [`NodeError::UpgradeRequired`] instead of
//! validating that block under rules it does not have, which is how a lagging
//! node would otherwise fork itself off silently.
//!
//! Version 1 is the protocol as specified in `spec/` v0.1.0. Version 2 is the
//! first epoch whose binaries implement the dark-feature gates and the
//! on-chain schedule.

use serde::{Deserialize, Serialize};

use crate::core::rwa_payload::RWA_STRICT_ISSUERS_ACTIVATION_HEIGHT;
use crate::error::{NodeError, Result};
use crate::state::context::{
    DVP_ACTIVATION_HEIGHT, HTLC_L_ACTIVATION_HEIGHT, IOT_ACTIVATION_HEIGHT,
    STATELESS_ACTIVATION_HEIGHT, THREAT_INTEL_ACTIVATION_HEIGHT, WORK_CLAIM_ACTIVATION_HEIGHT,
    ZKML_ACTIVATION_HEIGHT,
};

/// The newest protocol version whose rules this binary implements.
pub const SUPPORTED_PROTOCOL_VERSION: u32 = 2;

/// The dark features an upgrade entry can switch on, as a bitmask. The bit
/// positions are consensus: never renumber, only append.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct FeatureSet(pub u64);

impl FeatureSet {
    /// Delivery-versus-payment swaps.
    pub const DVP: u64 = 1 << 0;
    /// `IoT` anchor transactions.
    pub const IOT: u64 = 1 << 1;
    /// Attack attestations.
    pub const THREAT_INTEL: u64 = 1 << 2;
    /// The sparse accounts tree.
    pub const STATELESS: u64 = 1 << 3;
    /// Work-claim credit.
    pub const WORK_CLAIM: u64 = 1 << 4;
    /// Lattice HTLCs.
    pub const HTLC_LATTICE: u64 = 1 << 5;
    /// zkML proof verification.
    pub const ZKML: u64 = 1 << 6;
    /// Strictly ascending RWA issuer lists.
    pub const RWA_STRICT: u64 = 1 << 7;
    /// Every bit this binary defines. A bit outside it names no feature.
    pub const KNOWN: u64 = (1 << 8) - 1;

    /// Every bit this binary can execute: the known bits less zkML, which
    /// stays unimplemented until `zkml::verdict` is a real verifier (M3).
    pub const IMPLEMENTED: u64 = Self::KNOWN & !Self::ZKML;

    /// Whether every bit names a feature this binary defines. An entry
    /// carrying any other bit is still valid: it is unsupported here, and this
    /// binary halts at its height (ADR-082 amendment).
    #[must_use]
    pub const fn is_known(self) -> bool {
        self.0 & !Self::KNOWN == 0
    }

    /// The bits this binary cannot execute: undefined ones, and zkML.
    #[must_use]
    pub const fn unimplemented(self) -> u64 {
        self.0 & !Self::IMPLEMENTED
    }

    /// Whether `bit` is set.
    #[must_use]
    pub const fn contains(self, bit: u64) -> bool {
        self.0 & bit != 0
    }
}

/// The activation height of each dark feature, as a schedule resolves it.
///
/// `Copy`, so it can sit in every block context. Each field is the
/// compiled-in "never" unless an entry this binary supports
/// ([`ProtocolUpgrade::is_supported_by`]: version at or below
/// [`SUPPORTED_PROTOCOL_VERSION`], no bit outside [`FeatureSet::IMPLEMENTED`])
/// activates that feature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeatureActivations {
    /// Delivery-versus-payment swaps.
    pub dvp: u64,
    /// `IoT` anchor transactions.
    pub iot: u64,
    /// Attack attestations.
    pub threat_intel: u64,
    /// The sparse accounts tree.
    pub stateless: u64,
    /// Work-claim credit.
    pub work_claim: u64,
    /// Lattice HTLCs.
    pub htlc_lattice: u64,
    /// zkML proof verification.
    pub zkml: u64,
    /// Strictly ascending RWA issuer lists.
    pub rwa_strict: u64,
}

impl Default for FeatureActivations {
    /// Today's compiled-in heights: every dark feature off.
    fn default() -> Self {
        Self {
            dvp: DVP_ACTIVATION_HEIGHT,
            iot: IOT_ACTIVATION_HEIGHT,
            threat_intel: THREAT_INTEL_ACTIVATION_HEIGHT,
            stateless: STATELESS_ACTIVATION_HEIGHT,
            work_claim: WORK_CLAIM_ACTIVATION_HEIGHT,
            htlc_lattice: HTLC_L_ACTIVATION_HEIGHT,
            zkml: ZKML_ACTIVATION_HEIGHT,
            rwa_strict: RWA_STRICT_ISSUERS_ACTIVATION_HEIGHT,
        }
    }
}

/// One scheduled upgrade: a rules epoch, the height it takes effect, and the
/// dark features it switches on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolUpgrade {
    /// The version that takes effect.
    pub version: u32,
    /// The first height at which it is in force.
    pub activation_height: u64,
    /// Features this entry activates. Empty for a version that only changes
    /// suite sunsets.
    #[serde(default)]
    pub features: FeatureSet,
}

impl ProtocolUpgrade {
    /// Whether a binary implementing versions up to `supported`, with this
    /// binary's feature bits, can execute this entry. An entry with a bit this
    /// binary does not implement is unsupported however low its version.
    /// Support is a property of the binary, never of validity: every binary
    /// admits the same entries, and each halts at the first it cannot execute.
    #[must_use]
    pub const fn is_supported_by(&self, supported: u32) -> bool {
        self.version <= supported && self.features.unimplemented() == 0
    }
}

/// A validated upgrade schedule, ordered by height.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpgradeSchedule {
    upgrades: Vec<ProtocolUpgrade>,
}

impl UpgradeSchedule {
    /// Validates `upgrades`: every version above 1, versions strictly
    /// increasing with strictly increasing heights. Feature bits are not
    /// checked here: a bit this binary cannot execute (undefined, or zkML)
    /// makes the entry unsupported ([`Self::first_unsupported`]), not invalid.
    /// The rule must not depend on the binary, or an older and a newer node
    /// would disagree on the block that writes the entry: a fork at the vote
    /// instead of a halt at activation.
    ///
    /// # Errors
    ///
    /// [`NodeError::Decode`] naming the first entry that breaks a rule.
    pub fn new(mut upgrades: Vec<ProtocolUpgrade>) -> Result<Self> {
        upgrades.sort_by_key(|u| u.activation_height);
        let mut last = ProtocolUpgrade {
            version: 1,
            activation_height: 0,
            features: FeatureSet::default(),
        };
        for u in &upgrades {
            if u.version <= last.version || u.activation_height <= last.activation_height {
                return Err(NodeError::Decode(format!(
                    "protocol upgrade to version {} at height {} does not follow version {} at height {}",
                    u.version, u.activation_height, last.version, last.activation_height
                )));
            }
            last = *u;
        }
        Ok(Self { upgrades })
    }

    /// The entries, in height order.
    #[must_use]
    pub fn entries(&self) -> &[ProtocolUpgrade] {
        &self.upgrades
    }

    /// The highest version scheduled, or 1 for an empty schedule.
    #[must_use]
    pub fn last_version(&self) -> u32 {
        self.upgrades.last().map_or(1, |u| u.version)
    }

    /// The one version the next entry may carry: the last plus one (CON-28,
    /// ER-27). `None` only after `u32::MAX`, which the rule itself makes
    /// unreachable: each entry adds one, and entries are at least a lead apart.
    ///
    /// Only growth was required before, so one entry at `u32::MAX` would have
    /// closed the schedule for good, and one far above this binary's version
    /// would have halted every node with no binary able to follow it.
    #[must_use]
    pub fn next_version(&self) -> Option<u32> {
        self.last_version().checked_add(1)
    }

    /// Refuses a schedule whose versions skip a number: the first entry must
    /// be version 2 and each later one the previous plus one (CON-28).
    ///
    /// Kept out of [`Self::new`] on purpose. `new` also reads the schedule out
    /// of committed state on every block, and a reader that refused what an
    /// older binary had admitted would stop the chain instead of following it.
    /// Admission (genesis and every on-chain writer) is where the rule binds.
    ///
    /// # Errors
    ///
    /// [`NodeError::Decode`] naming the first entry that skips.
    pub fn check_versions_contiguous(&self) -> Result<()> {
        let mut expected: u32 = 2;
        for u in &self.upgrades {
            if u.version != expected {
                return Err(NodeError::Decode(format!(
                    "protocol upgrade at height {} is version {}; the next version is {expected}",
                    u.activation_height, u.version
                )));
            }
            expected = expected.saturating_add(1);
        }
        Ok(())
    }

    /// The protocol version in force at `height`.
    #[must_use]
    pub fn version_at(&self, height: u64) -> u32 {
        self.upgrades
            .iter()
            .rev()
            .find(|u| u.activation_height <= height)
            .map_or(1, |u| u.version)
    }

    /// The height each dark feature activates at: the earliest supported entry
    /// (version at or below [`SUPPORTED_PROTOCOL_VERSION`], no unimplemented bits)
    /// that switches it on. Any other entry contributes nothing, because this binary halts at that entry's
    /// height instead ([`Self::first_unsupported`]).
    #[must_use]
    pub fn features(&self) -> FeatureActivations {
        let at = |bit: u64, default: u64| {
            self.upgrades
                .iter()
                .find(|u| u.is_supported_by(SUPPORTED_PROTOCOL_VERSION) && u.features.contains(bit))
                .map_or(default, |u| u.activation_height)
        };
        let never = FeatureActivations::default();
        FeatureActivations {
            dvp: at(FeatureSet::DVP, never.dvp),
            iot: at(FeatureSet::IOT, never.iot),
            threat_intel: at(FeatureSet::THREAT_INTEL, never.threat_intel),
            stateless: at(FeatureSet::STATELESS, never.stateless),
            work_claim: at(FeatureSet::WORK_CLAIM, never.work_claim),
            htlc_lattice: at(FeatureSet::HTLC_LATTICE, never.htlc_lattice),
            zkml: at(FeatureSet::ZKML, never.zkml),
            rwa_strict: at(FeatureSet::RWA_STRICT, never.rwa_strict),
        }
    }

    /// The first scheduled upgrade this binary does not implement, if any: a
    /// version above [`SUPPORTED_PROTOCOL_VERSION`] or a feature bit outside
    /// [`FeatureSet::IMPLEMENTED`].
    #[must_use]
    pub fn first_unsupported(&self) -> Option<ProtocolUpgrade> {
        self.first_unsupported_by(SUPPORTED_PROTOCOL_VERSION)
    }

    /// [`Self::first_unsupported`] for a binary implementing up to `supported`.
    /// Lets a test model an older binary. The feature bits are always this
    /// binary's, so it cannot model a binary that implements more of them.
    #[must_use]
    pub fn first_unsupported_by(&self, supported: u32) -> Option<ProtocolUpgrade> {
        self.upgrades
            .iter()
            .copied()
            .find(|u| !u.is_supported_by(supported))
    }

    /// Refuses `height` if the first entry this binary does not support
    /// ([`Self::first_unsupported`]: a newer version, or a bit outside
    /// [`FeatureSet::IMPLEMENTED`]) is in force there.
    ///
    /// # Errors
    ///
    /// [`NodeError::UpgradeRequired`] with the height the unsupported entry
    /// activated at, so the message reads "upgrade required before height H".
    pub fn check(&self, height: u64) -> Result<()> {
        refuse_unsupported(self.first_unsupported(), height)
    }
}

/// The halt rule on its own, for callers that hold only the first unsupported
/// entry.
///
/// # Errors
///
/// [`NodeError::UpgradeRequired`] when `height` is at or past `unsupported`.
pub fn refuse_unsupported(unsupported: Option<ProtocolUpgrade>, height: u64) -> Result<()> {
    refuse_unsupported_by(unsupported, height, SUPPORTED_PROTOCOL_VERSION)
}

/// [`refuse_unsupported`] for a node running up to version `supported`, which
/// the error reports.
///
/// # Errors
///
/// [`NodeError::UpgradeRequired`] when `height` is at or past `unsupported`.
pub fn refuse_unsupported_by(
    unsupported: Option<ProtocolUpgrade>,
    height: u64,
    supported: u32,
) -> Result<()> {
    match unsupported {
        Some(u) if height >= u.activation_height => Err(NodeError::UpgradeRequired {
            version: u.version,
            height: u.activation_height,
            supported,
            unimplemented_features: u.features.unimplemented(),
        }),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn up(version: u32, activation_height: u64) -> ProtocolUpgrade {
        ProtocolUpgrade {
            version,
            activation_height,
            features: FeatureSet::default(),
        }
    }

    fn with(version: u32, activation_height: u64, features: u64) -> ProtocolUpgrade {
        ProtocolUpgrade {
            version,
            activation_height,
            features: FeatureSet(features),
        }
    }

    #[test]
    fn an_empty_schedule_is_version_one_forever() {
        let s = UpgradeSchedule::default();
        assert_eq!(s.version_at(u64::MAX), 1);
        assert!(s.check(u64::MAX).is_ok());
        assert_eq!(s.features(), FeatureActivations::default());
    }

    #[test]
    fn an_unsupported_version_halts_exactly_at_its_height() {
        let s = UpgradeSchedule::new(vec![up(SUPPORTED_PROTOCOL_VERSION + 1, 100)]).unwrap();
        assert!(s.check(99).is_ok());
        let err = s.check(100).unwrap_err();
        assert!(
            err.to_string()
                .contains("upgrade required before height 100"),
            "{err}"
        );
        assert!(s.check(101).is_err());
    }

    #[test]
    fn out_of_order_schedules_are_rejected() {
        assert!(UpgradeSchedule::new(vec![up(3, 10), up(2, 20)]).is_err());
        assert!(UpgradeSchedule::new(vec![up(2, 10), up(3, 10)]).is_err());
        assert!(UpgradeSchedule::new(vec![up(1, 10)]).is_err());
        assert!(UpgradeSchedule::new(vec![up(2, 0)]).is_err());
        assert_eq!(
            UpgradeSchedule::new(vec![up(3, 20), up(2, 10)])
                .unwrap()
                .version_at(15),
            2
        );
    }

    #[test]
    fn unknown_feature_bits_make_an_entry_unsupported_not_invalid() {
        let later = with(2, 10, FeatureSet::DVP | (FeatureSet::KNOWN + 1));
        let s = UpgradeSchedule::new(vec![later]).unwrap();
        assert_eq!(s.first_unsupported(), Some(later));
        assert!(s.check(9).is_ok());
        assert!(s.check(10).is_err());
        assert_eq!(s.features(), FeatureActivations::default());
    }

    #[test]
    fn features_resolve_from_the_entry_that_switches_them_on() {
        // Two features join one implemented version; a later version above this
        // binary's contributes nothing (the halt covers it).
        let s = UpgradeSchedule::new(vec![
            with(2, 10, FeatureSet::DVP | FeatureSet::IOT),
            with(SUPPORTED_PROTOCOL_VERSION + 1, 50, FeatureSet::RWA_STRICT),
        ])
        .unwrap();
        let f = s.features();
        assert_eq!((f.dvp, f.iot), (10, 10));
        assert_eq!(f.rwa_strict, u64::MAX);
    }

    #[test]
    fn zkml_on_a_supported_version_is_valid_but_halts_and_never_activates() {
        // M3: zkML has no verifier yet, so this binary cannot execute it. The
        // entry is valid in every binary (no fork at the vote) and halts this
        // one at its height; the feature never switches on here.
        let s = UpgradeSchedule::new(vec![with(2, 10, FeatureSet::ZKML)]).unwrap();
        assert!(s.check(9).is_ok());
        assert!(s.check(10).is_err(), "zkML has no verifier yet (M3)");
        assert_eq!(s.features().zkml, u64::MAX);
    }

    #[test]
    fn an_entry_above_this_binary_contributes_no_features() {
        let future = UpgradeSchedule::new(vec![with(
            SUPPORTED_PROTOCOL_VERSION + 1,
            10,
            FeatureSet::DVP,
        )])
        .unwrap();
        assert_eq!(future.features(), FeatureActivations::default());
    }

    #[test]
    fn an_older_binary_halts_on_a_version_it_does_not_implement() {
        let s = UpgradeSchedule::new(vec![up(SUPPORTED_PROTOCOL_VERSION + 1, 10)]).unwrap();
        assert!(s.first_unsupported_by(SUPPORTED_PROTOCOL_VERSION).is_some());
        assert_eq!(s.first_unsupported_by(SUPPORTED_PROTOCOL_VERSION + 1), None);
    }
}
