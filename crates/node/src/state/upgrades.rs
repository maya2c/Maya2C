//! The on-chain upgrade schedule (ADR-082).
//!
//! The schedule a block executes under is the genesis's entries plus every
//! entry governance or the security council has written since. Genesis seeds
//! its entries into these records, so the state root commits to them and every
//! reader — block context, halt check, suite policy, mempool, RPC — reads one
//! source. No entry is ever removed or moved earlier: a record is written once,
//! a new entry must lie after every existing one, a new version is exactly the
//! last plus one (CON-28), and no height lies past the horizon (CON-29).
//!
//! Records, all under [`UPGRADE_PREFIX`]:
//!
//! - `up:v` + version (big-endian `u32`) → a [`ProtocolUpgrade`]: the rules
//!   epoch, its activation height, the features it switches on, the release
//!   and the rules it names, its vector log and its shadow run (spec/05 CON-14);
//! - `up:s` + suite byte → a [`SuiteSunset`]: the suite's announcement and
//!   sunset heights.
//!
//! Writers call [`EffectiveSchedule::admit`] and then [`StateDB::stage_schedule`].
//! Both governance (`ScheduleUpgrade`) and the security council
//! (`SunsetSuites`) go through them, so the rules are one set.

use crate::crypto::suites::{SuiteSunset, SuiteSunsets};
use crate::error::{NodeError, Result};
use crate::state::constitution::ChainRule;
use crate::state::db::{Overlay, StateDB};
use crate::state::vault::MAX_DELAY_BLOCKS;
use crate::upgrade::{
    FeatureActivations, FeatureSet, ProtocolUpgrade, SUPPORTED_PROTOCOL_VERSION, UpgradeSchedule,
    refuse_unsupported_by,
};
use maya_crypto_pq::agility::{Network, SuitePolicy};
use maya_crypto_pq::suite::SuiteId;
use maya_governance::limits::MAX_SCHEDULE_HORIZON_BLOCKS;

/// The shortest lead a council sunset may carry, derived rather than chosen
/// (H3): a frozen vault must be able to finish a withdrawal that a sunset
/// announcement starts, and the vault's delay is at most `MAX_DELAY_BLOCKS`.
/// Then the migration window, so users can move funds to another suite before
/// the sunset height. There is no emergency window on this path and no exit-only
/// mode: an exit a broken suite could sign would let an attacker exit a victim's
/// funds too, so users migrate by transfer.
///
/// 1,000,000 + 2,592,000 = 3,592,000 blocks, about 41.6 days at one block per
/// second (1,172,800 before the 1 block/s rescale of the migration window).
pub const COUNCIL_SUNSET_LEAD_BLOCKS: u64 =
    MAX_DELAY_BLOCKS + maya_crypto_pq::agility::MIN_MIGRATION_WINDOW;

/// Prefix of every upgrade-schedule record. A committed layer
/// (`StateLayer::UpgradeSchedule`), so it is under the state root (invariant 25).
pub const UPGRADE_PREFIX: &[u8] = b"up:";

const VERSION_KIND: u8 = b'v';
const SUNSET_KIND: u8 = b's';

/// Layout version of a stored `up:v` record, its first byte (ADR-155). A
/// record of another layout version is refused, never read as this one.
const VERSION_RECORD_LAYOUT: u8 = 1;

/// `layout ‖ version ‖ activation height ‖ features (16) ‖ binary hash (32)
/// ‖ rules digest (32) ‖ vectors root (32) ‖ vectors length ‖ shadow blocks`.
///
/// Still layout 1: the record was re-cut once before any chain stored one
/// (hooks X12 and X13 and the shadow-run rider joined ADR-155's cut), so no
/// stored record has another shape.
pub const VERSION_RECORD_LEN: usize = 1 + 4 + 8 + 16 + 32 + 32 + 32 + 8 + 8;
const SUNSET_RECORD_LEN: usize = 8 + 8 + 1;

/// Key of the version entry for `version`.
#[must_use]
pub fn version_key(version: u32) -> Vec<u8> {
    let mut key = UPGRADE_PREFIX.to_vec();
    key.push(VERSION_KIND);
    key.extend_from_slice(&version.to_be_bytes());
    key
}

/// Key of the sunset record for the suite with wire byte `suite`.
#[must_use]
pub fn sunset_key(suite: u8) -> Vec<u8> {
    let mut key = UPGRADE_PREFIX.to_vec();
    key.push(SUNSET_KIND);
    key.push(suite);
    key
}

/// A suite sunset as a governance or council proposal names it. The
/// announcement height is the entry's activation height.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SunsetSpec {
    /// Wire byte of the suite being retired.
    pub suite: u8,
    /// First height at which the suite no longer signs.
    pub sunset_height: u64,
    /// Whether the short emergency window is used.
    pub emergency: bool,
}

/// One entry a proposal asks to schedule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduleRequest {
    /// Height the entry takes effect at (the sunsets are announced there).
    pub activation: u64,
    /// The rules epoch, if the entry carries one. `None` for a sunset-only entry.
    pub version: Option<u32>,
    /// Features the epoch switches on. Must be empty when `version` is `None`.
    pub features: FeatureSet,
    /// Hash of the release that implements the epoch, zeros for none
    /// (ADR-155). Must be zeros when `version` is `None`.
    pub binary_hash: [u8; 32],
    /// The digest of the rules the epoch runs (hook X12). Required non-zero
    /// with a version; zeros when `version` is `None`.
    pub rules_digest: [u8; 32],
    /// Root of the epoch's conformance-vector log (hook X13), zeros for none.
    pub vectors_root: [u8; 32],
    /// Leaf count of `vectors_root`; zero exactly when the root is.
    pub vectors_len: u64,
    /// Shadow-run length; must be zero (no binary defines a shadow run).
    pub shadow_blocks: u64,
    /// Suites the entry retires.
    pub sunsets: Vec<SunsetSpec>,
}

/// The schedule a block executes under, read from state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveSchedule {
    /// Every version entry, validated in height order.
    pub upgrades: UpgradeSchedule,
    /// Every suite sunset, validated against the genesis policy.
    pub sunsets: SuiteSunsets,
    /// The highest activation height of any version. A new version must lie
    /// strictly after it. Zero when no version is scheduled.
    pub last_version_height: u64,
    /// The highest announcement height of any sunset. A new sunset must lie
    /// strictly after it. Zero when no sunset is scheduled.
    pub last_sunset_height: u64,
}

impl EffectiveSchedule {
    /// Dark-feature activation heights.
    #[must_use]
    pub fn features(&self) -> FeatureActivations {
        self.upgrades.features()
    }

    /// Refuses `height` if the first entry this binary does not support is in
    /// force there: a version above [`crate::upgrade::SUPPORTED_PROTOCOL_VERSION`],
    /// or a feature bit outside [`crate::upgrade::FeatureSet::IMPLEMENTED`]
    /// (ADR-082 and its amendment: the halt is driven by committed state).
    ///
    /// # Errors
    ///
    /// [`NodeError::UpgradeRequired`] at or past the unsupported entry's height.
    pub fn check_halt(&self, height: u64) -> Result<()> {
        self.check_halt_for(height, SUPPORTED_PROTOCOL_VERSION)
    }

    /// [`Self::check_halt`] for a node running up to version `supported`
    /// (`Chain::check_upgrade_halt` passes its own; see
    /// `ChainConfig::running_up_to`).
    ///
    /// # Errors
    ///
    /// [`NodeError::UpgradeRequired`] at or past the first entry above
    /// `supported`.
    pub fn check_halt_for(&self, height: u64, supported: u32) -> Result<()> {
        refuse_unsupported_by(
            self.upgrades.first_unsupported_by(supported),
            height,
            supported,
        )
    }

    /// Whether a new entry may be written at `now`.
    ///
    /// Refuses an entry that schedules nothing, a version other than the last
    /// plus one (CON-28), a height that does not lie after every existing one of
    /// its kind, an activation fewer than `min_lead` blocks after `now` or more
    /// than the horizon after it (CON-29), features (known or not) on a
    /// sunset-only entry, and any sunset the genesis policy would refuse (a
    /// duplicate, the default suite, or a window shorter than the minimum).
    ///
    /// On a chain that does not carry value, feature bits this binary does not
    /// implement (undefined ones, and zkML) are admitted on a version entry:
    /// the entry is then unsupported here and [`Self::check_halt`] stops the
    /// node at its activation (ADR-082 amendment). Refusing them would make
    /// every older binary reject the block that schedules a later binary's
    /// feature, a fork at the vote. Governance gains nothing it lacked: it can
    /// already schedule a version this binary does not implement.
    ///
    /// When `rule.value_bearing`, any bit outside the allow-list in force at
    /// `rule.height` ([`crate::state::constitution::mainnet_allowed_at`]) is
    /// refused here instead (owner decision 14, ADR-082 amendment 2026-12-05):
    /// the list is compiled, so every node of a binary applies the same rule,
    /// and widening it takes a new binary before the vote rather than a halt
    /// after it. `rule.height` is the block running the check, which differs
    /// from `now` on the proposal path (`now` is the last execution height).
    ///
    /// # Errors
    ///
    /// [`NodeError::Governance`] naming the first rule the entry breaks.
    pub fn admit(
        &self,
        request: &ScheduleRequest,
        now: u64,
        min_lead: u64,
        default_suite: SuiteId,
        rule: ChainRule,
    ) -> Result<()> {
        self.admit_between(request, now, now, min_lead, default_suite, rule)
    }

    /// [`Self::admit`] for an entry that may be written at any height from
    /// `earliest` to `latest`, as a passed proposal may execute anywhere in its
    /// grace window. The lead is measured from `latest` and the horizon from
    /// `earliest`, so the entry clears both at every height it can land at.
    ///
    /// Measuring the horizon from `latest` instead, as the proposal check once
    /// did, let a proposal through whose activation the execution re-check
    /// (from the executing height) would always refuse: the vote would pass
    /// and then expire.
    ///
    /// # Errors
    ///
    /// As [`Self::admit`], and when `earliest` is after `latest`.
    pub fn admit_between(
        &self,
        request: &ScheduleRequest,
        earliest: u64,
        latest: u64,
        min_lead: u64,
        default_suite: SuiteId,
        rule: ChainRule,
    ) -> Result<()> {
        let refuse = |reason: String| Err(NodeError::Governance { reason });
        if earliest > latest {
            return refuse(format!(
                "a schedule entry's write window {earliest}..={latest} is empty"
            ));
        }
        if request.version.is_none() && request.sunsets.is_empty() {
            return refuse("a schedule entry must schedule a version or a sunset".into());
        }
        if request.version.is_none() && request.features.0 != 0 {
            return refuse("a sunset-only entry cannot switch features on".into());
        }
        if request.version.is_none() && request.binary_hash != [0; 32] {
            return refuse("a sunset-only entry names no release".into());
        }
        if request.version.is_none()
            && (request.rules_digest != [0; 32]
                || request.vectors_root != [0; 32]
                || request.vectors_len != 0)
        {
            return refuse("a sunset-only entry names no rules and no vector log".into());
        }
        // No binary defines a shadow run. One that does admits a non-zero
        // value only from the activation of the version introducing it, when
        // every node still running has that version.
        if request.shadow_blocks != 0 {
            return refuse(format!(
                "shadow_blocks {} is reserved: no shadow run is defined",
                request.shadow_blocks
            ));
        }
        crate::state::constitution::admit_entry(rule, request)?;
        // Heights are bounded above as well as below (CON-29). Without a horizon
        // one far entry would fix the floor for every later entry of its kind.
        let horizon = earliest.saturating_add(MAX_SCHEDULE_HORIZON_BLOCKS);
        if request.activation > horizon {
            return refuse(format!(
                "activation {} is past the {MAX_SCHEDULE_HORIZON_BLOCKS}-block horizon from height {earliest}",
                request.activation
            ));
        }
        if latest.saturating_add(min_lead) > request.activation {
            return refuse(format!(
                "activation {} is under the {min_lead}-block lead from height {latest}",
                request.activation
            ));
        }

        // Versions order among versions only, and sunsets among sunsets only, so
        // a sunset can never fix the height a version must follow (H1).
        if let Some(version) = request.version {
            // One version at a time (CON-28, ER-27). Growth alone let one entry
            // at u32::MAX close the schedule for good, and one far above any
            // binary halt every node with no release able to follow it.
            let next = self.upgrades.next_version();
            if Some(version) != next {
                return refuse(match next {
                    Some(next) => format!("version {version} is not the next version {next}"),
                    None => format!("version {version}: the schedule has no next version"),
                });
            }
            if request.activation <= self.last_version_height {
                return refuse(format!(
                    "version {version} at {} must follow the last version at {}",
                    request.activation, self.last_version_height
                ));
            }
            let mut versions: Vec<ProtocolUpgrade> = self.upgrades.entries().to_vec();
            let entry = Self::version_entry(request, version);
            entry.check_format().map_err(|e| NodeError::Governance {
                reason: e.to_string(),
            })?;
            versions.push(entry);
            UpgradeSchedule::new(versions)?;
        }

        if !request.sunsets.is_empty() && request.activation <= self.last_sunset_height {
            return refuse(format!(
                "sunsets announced at {} must follow the last at {}",
                request.activation, self.last_sunset_height
            ));
        }
        let mut sunsets: Vec<SuiteSunset> = self.sunsets.entries().collect();
        for spec in &request.sunsets {
            let suite = SuiteId::try_from(spec.suite).map_err(|e| NodeError::Governance {
                reason: format!("unknown suite {}: {e}", spec.suite),
            })?;
            if suite == default_suite {
                return refuse(format!(
                    "{suite:?} is the governance default suite; a sunset would empty every block"
                ));
            }
            if !SuitePolicy::genesis(Network::Mainnet).permitted(suite) {
                return refuse(format!("{suite:?} is not permitted on mainnet"));
            }
            if spec.sunset_height < request.activation {
                return refuse(format!(
                    "{suite:?} sunsets at {} before its announcement at {}",
                    spec.sunset_height, request.activation
                ));
            }
            if spec.sunset_height > horizon {
                return refuse(format!(
                    "{suite:?} sunsets at {}, past the horizon at {horizon}",
                    spec.sunset_height
                ));
            }
            sunsets.push(SuiteSunset {
                suite,
                announced_at: request.activation,
                sunset_height: spec.sunset_height,
                emergency: spec.emergency,
            });
        }
        SuiteSunsets::new(&sunsets).map_err(|e| NodeError::Governance {
            reason: e.to_string(),
        })?;
        Ok(())
    }

    /// The `up:v` record `request` writes for `version`.
    fn version_entry(request: &ScheduleRequest, version: u32) -> ProtocolUpgrade {
        ProtocolUpgrade {
            version,
            activation_height: request.activation,
            features: request.features,
            binary_hash: request.binary_hash,
            rules_digest: request.rules_digest,
            vectors_root: request.vectors_root,
            vectors_len: request.vectors_len,
            shadow_blocks: request.shadow_blocks,
        }
    }

    /// Genesis is the schedule's first write, at height 0, so its entries obey
    /// the rules every later write does: versions one at a time from 2
    /// (CON-28), and no activation, announcement or sunset past the horizon
    /// from height 0 (CON-29). Without this a genesis file could carry the very
    /// entry `admit` refuses on chain, and pin or close the schedule from block 0.
    ///
    /// # Errors
    ///
    /// [`NodeError::Decode`] naming the first entry that breaks a rule.
    pub fn check_genesis(upgrades: &UpgradeSchedule, sunsets: &SuiteSunsets) -> Result<()> {
        upgrades.check_versions_contiguous()?;
        let past = |what: &str, height: u64| {
            Err(NodeError::Decode(format!(
                "genesis {what} at height {height} is past the {MAX_SCHEDULE_HORIZON_BLOCKS}-block horizon"
            )))
        };
        if let Some(u) = upgrades
            .entries()
            .iter()
            .find(|u| u.activation_height > MAX_SCHEDULE_HORIZON_BLOCKS)
        {
            return past("protocol upgrade", u.activation_height);
        }
        if let Some(s) = sunsets.entries().find(|s| {
            s.announced_at > MAX_SCHEDULE_HORIZON_BLOCKS
                || s.sunset_height > MAX_SCHEDULE_HORIZON_BLOCKS
        }) {
            return past("suite sunset", s.sunset_height.max(s.announced_at));
        }
        Ok(())
    }

    /// The entry a request writes, as records: the version (if any) and the
    /// sunsets, each announced at the request's activation height.
    #[must_use]
    pub fn entry_for(request: &ScheduleRequest) -> (Option<ProtocolUpgrade>, Vec<SuiteSunset>) {
        let upgrade = request
            .version
            .map(|version| Self::version_entry(request, version));
        // Only suites the spec names are validated by `admit`, so a byte that is
        // not a suite is dropped here rather than written.
        let sunsets = request
            .sunsets
            .iter()
            .filter_map(|spec| {
                SuiteId::try_from(spec.suite).ok().map(|suite| SuiteSunset {
                    suite,
                    announced_at: request.activation,
                    sunset_height: spec.sunset_height,
                    emergency: spec.emergency,
                })
            })
            .collect();
        (upgrade, sunsets)
    }
}

impl StateDB {
    /// The schedule as committed state holds it now.
    ///
    /// # Errors
    ///
    /// Storage failure, or a record the schedule rules refuse.
    pub fn effective_schedule(&self) -> Result<EffectiveSchedule> {
        self.effective_schedule_through(&Overlay::new())
    }

    /// The schedule as it stands with `overlay`'s staged writes applied, so a
    /// block sees the entries it has itself written.
    ///
    /// # Errors
    ///
    /// As [`Self::effective_schedule`].
    pub(crate) fn effective_schedule_through(
        &self,
        overlay: &Overlay,
    ) -> Result<EffectiveSchedule> {
        let mut versions = Vec::new();
        let mut sunsets = Vec::new();
        for (key, value) in self.merged_records(overlay, UPGRADE_PREFIX)? {
            match key.get(UPGRADE_PREFIX.len()) {
                Some(&VERSION_KIND) => versions.push(decode_version(&value)?),
                Some(&SUNSET_KIND) => sunsets.push(decode_sunset(&key, &value)?),
                _ => {
                    return Err(NodeError::Decode(
                        "unknown upgrade-schedule record".to_string(),
                    ));
                }
            }
        }
        let last_version_height = versions
            .iter()
            .map(|u| u.activation_height)
            .max()
            .unwrap_or(0);
        let last_sunset_height = sunsets.iter().map(|s| s.announced_at).max().unwrap_or(0);
        let upgrades = UpgradeSchedule::new(versions)?;
        let sunsets = SuiteSunsets::new(&sunsets)?;
        Ok(EffectiveSchedule {
            upgrades,
            sunsets,
            last_version_height,
            last_sunset_height,
        })
    }

    /// Stages an admitted entry's records. Call only after
    /// [`EffectiveSchedule::admit`] has accepted the request.
    pub(crate) fn stage_schedule(
        overlay: &mut Overlay,
        upgrade: Option<ProtocolUpgrade>,
        sunsets: &[SuiteSunset],
    ) {
        if let Some(upgrade) = upgrade {
            Self::put_record(
                overlay,
                version_key(upgrade.version),
                encode_version(&upgrade),
            );
        }
        for sunset in sunsets {
            Self::put_record(
                overlay,
                sunset_key(sunset.suite.to_byte()),
                encode_sunset(sunset),
            );
        }
    }
}

/// The stored `up:v` record of `u` ([`VERSION_RECORD_LEN`] bytes, layout 1).
#[must_use]
pub fn encode_version(u: &ProtocolUpgrade) -> Vec<u8> {
    let mut out = Vec::with_capacity(VERSION_RECORD_LEN);
    out.push(VERSION_RECORD_LAYOUT);
    out.extend_from_slice(&u.version.to_le_bytes());
    out.extend_from_slice(&u.activation_height.to_le_bytes());
    out.extend_from_slice(&u.features.0.to_le_bytes());
    out.extend_from_slice(&u.binary_hash);
    out.extend_from_slice(&u.rules_digest);
    out.extend_from_slice(&u.vectors_root);
    out.extend_from_slice(&u.vectors_len.to_le_bytes());
    out.extend_from_slice(&u.shadow_blocks.to_le_bytes());
    out
}

/// Decodes a stored `up:v` record. Only the shape is checked here; the
/// schedule rules ([`UpgradeSchedule::new`]) judge the entry.
///
/// # Errors
///
/// [`NodeError::Decode`] for a record of another length or layout.
pub fn decode_version(bytes: &[u8]) -> Result<ProtocolUpgrade> {
    let record: &[u8; VERSION_RECORD_LEN] = bytes
        .try_into()
        .map_err(|_| NodeError::Decode("upgrade version record length".to_string()))?;
    if record[0] != VERSION_RECORD_LAYOUT {
        return Err(NodeError::Decode(format!(
            "upgrade version record layout {}, expected {VERSION_RECORD_LAYOUT}",
            record[0]
        )));
    }
    Ok(ProtocolUpgrade {
        version: u32::from_le_bytes(record[1..5].try_into().unwrap_or_default()),
        activation_height: u64::from_le_bytes(record[5..13].try_into().unwrap_or_default()),
        features: FeatureSet(u128::from_le_bytes(
            record[13..29].try_into().unwrap_or_default(),
        )),
        binary_hash: record[29..61].try_into().unwrap_or_default(),
        rules_digest: record[61..93].try_into().unwrap_or_default(),
        vectors_root: record[93..125].try_into().unwrap_or_default(),
        vectors_len: u64::from_le_bytes(record[125..133].try_into().unwrap_or_default()),
        shadow_blocks: u64::from_le_bytes(record[133..141].try_into().unwrap_or_default()),
    })
}

pub(crate) fn encode_sunset(s: &SuiteSunset) -> Vec<u8> {
    let mut out = Vec::with_capacity(SUNSET_RECORD_LEN);
    out.extend_from_slice(&s.announced_at.to_le_bytes());
    out.extend_from_slice(&s.sunset_height.to_le_bytes());
    out.push(u8::from(s.emergency));
    out
}

fn decode_sunset(key: &[u8], bytes: &[u8]) -> Result<SuiteSunset> {
    let suite_byte = *key
        .get(UPGRADE_PREFIX.len() + 1)
        .ok_or_else(|| NodeError::Decode("upgrade sunset key".to_string()))?;
    let suite = SuiteId::try_from(suite_byte)
        .map_err(|e| NodeError::Decode(format!("upgrade sunset suite: {e}")))?;
    let record: &[u8; SUNSET_RECORD_LEN] = bytes
        .try_into()
        .map_err(|_| NodeError::Decode("upgrade sunset record length".to_string()))?;
    Ok(SuiteSunset {
        suite,
        announced_at: u64::from_le_bytes(record[0..8].try_into().unwrap_or_default()),
        sunset_height: u64::from_le_bytes(record[8..16].try_into().unwrap_or_default()),
        emergency: record[16] != 0,
    })
}

#[cfg(test)]
#[path = "upgrades_tests.rs"]
mod tests;
