//! The on-chain upgrade schedule (ADR-082).
//!
//! The schedule a block executes under is the genesis's entries plus every
//! entry governance or the security council has written since. Genesis seeds
//! its entries into these records, so the state root commits to them and every
//! reader — block context, halt check, suite policy, mempool, RPC — reads one
//! source. No entry is ever removed or moved earlier: a record is written once,
//! and a new entry must lie after every existing one.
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
    FeatureActivations, FeatureSet, ProtocolUpgrade, UpgradeSchedule, refuse_unsupported,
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
        refuse_unsupported(self.upgrades.first_unsupported(), height)
    }

    /// Whether a new entry may be written at `now`.
    ///
    /// Refuses an entry that schedules nothing, a version or a height that does
    /// not lie after every existing one, an activation fewer than `min_lead`
    /// blocks after `now`, features (known or not) on a sunset-only entry,
    /// and any sunset the genesis policy would refuse (a duplicate, the default
    /// suite, or a window shorter than the minimum) or, for an entry that adds
    /// a sunset, the constitution's family floor would refuse (CNS-3,
    /// [`crate::state::constitution::admit_suite_change`]), and any sunset
    /// marked emergency (CON-25: the short window is not for a vote or a
    /// council act; genesis sunsets do not pass through here).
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
        let refuse = |reason: String| Err(NodeError::Governance { reason });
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
        // Heights are bounded above as well as below. Without a horizon one far
        // entry would fix the floor for every later entry of its kind.
        let horizon = now.saturating_add(MAX_SCHEDULE_HORIZON_BLOCKS);
        if request.activation > horizon {
            return refuse(format!(
                "activation {} is past the {MAX_SCHEDULE_HORIZON_BLOCKS}-block horizon from height {now}",
                request.activation
            ));
        }
        if now.saturating_add(min_lead) > request.activation {
            return refuse(format!(
                "activation {} is under the {min_lead}-block lead from height {now}",
                request.activation
            ));
        }

        // Versions order among versions only, and sunsets among sunsets only, so
        // a sunset can never fix the height a version must follow (H1).
        if let Some(version) = request.version {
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
        // CNS-3 over the whole schedule as it would stand, written sunsets
        // included, so no sequence of entries reaches what one could not.
        // Only an entry that adds a sunset is judged: one that adds none
        // cannot move the floor, and refusing it for a schedule it did not
        // write would leave the chain no way forward but a new binary.
        if !request.sunsets.is_empty() {
            crate::state::constitution::admit_suite_change(&sunsets)?;
        }
        SuiteSunsets::new(&sunsets).map_err(|e| NodeError::Governance {
            reason: e.to_string(),
        })?;
        // Last only so that the rules above still name themselves; the verdict
        // does not depend on the order, since every rule here refuses.
        Self::refuse_emergency(request)
    }

    /// CON-25: neither a vote nor a council quorum is evidence that a suite is
    /// broken, so no schedule entry takes the emergency window. It is left to
    /// the keyless canary proof (hook X1, ADR-172).
    fn refuse_emergency(request: &ScheduleRequest) -> Result<()> {
        match request.sunsets.iter().find(|s| s.emergency) {
            Some(spec) => Err(NodeError::Governance {
                reason: format!(
                    "CON-25: the sunset of suite {:#04x} is marked emergency; no vote or \
                     council act takes the emergency window",
                    spec.suite
                ),
            }),
            None => Ok(()),
        }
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
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use crate::crypto::suites::check_parameter;
    use maya_governance::limits::{MAX_SCHEDULE_HORIZON_BLOCKS, MIN_UPGRADE_LEAD_BLOCKS};
    use maya_governance::params::ParameterKey;

    const NOW: u64 = 1_000;
    /// The halt-at-activation model: a chain that carries no value.
    const DEVNET: ChainRule = ChainRule::DEVNET;
    const DEFAULT: SuiteId = SuiteId::MlDsa87;
    const WINDOW: u64 = maya_crypto_pq::agility::MIN_MIGRATION_WINDOW;

    fn empty() -> EffectiveSchedule {
        EffectiveSchedule {
            upgrades: UpgradeSchedule::default(),
            sunsets: SuiteSunsets::EMPTY,
            last_version_height: 0,
            last_sunset_height: 0,
        }
    }

    /// A schedule that already holds one sunset of `suite`, announced at `announced`.
    fn with_sunset(suite: SuiteId, announced: u64) -> EffectiveSchedule {
        let sunsets = SuiteSunsets::new(&[SuiteSunset {
            suite,
            announced_at: announced,
            sunset_height: announced + WINDOW,
            emergency: false,
        }])
        .unwrap();
        EffectiveSchedule {
            sunsets,
            last_sunset_height: announced,
            ..empty()
        }
    }

    const RULES: [u8; 32] = [0x72; 32];

    fn version_at(activation: u64) -> ScheduleRequest {
        ScheduleRequest {
            activation,
            version: Some(SUPPORTED_VERSION_FOR_TESTS),
            features: FeatureSet(FeatureSet::DVP),
            binary_hash: [0; 32],
            rules_digest: RULES,
            vectors_root: [0; 32],
            vectors_len: 0,
            shadow_blocks: 0,
            sunsets: Vec::new(),
        }
    }

    const SUPPORTED_VERSION_FOR_TESTS: u32 = crate::upgrade::SUPPORTED_PROTOCOL_VERSION;

    fn council_sunset(announced: u64, suite: SuiteId) -> ScheduleRequest {
        ScheduleRequest {
            activation: announced,
            version: None,
            features: FeatureSet::default(),
            binary_hash: [0; 32],
            rules_digest: [0; 32],
            vectors_root: [0; 32],
            vectors_len: 0,
            shadow_blocks: 0,
            sunsets: vec![SunsetSpec {
                suite: suite.to_byte(),
                sunset_height: announced + WINDOW,
                emergency: false,
            }],
        }
    }

    /// Asserts `result` is a refusal that names CON-25, so the test cannot pass
    /// on some other rule (the family floor, the default suite, the window).
    fn refused_by_con25(result: Result<()>) {
        match result {
            Err(NodeError::Governance { reason }) => {
                assert!(
                    reason.contains("CON-25"),
                    "refused, but not by CON-25: {reason}"
                );
            }
            other => panic!("expected a CON-25 refusal, got {other:?}"),
        }
    }

    #[test]
    fn no_schedule_entry_takes_the_emergency_window() {
        // CON-25: the short window is not reachable by any vote or council act.
        // One hash-based suite on the emergency window keeps the family floor
        // (the other SLH-DSA suite stays), so only CON-25 can refuse it.
        let emergency = |activation: u64, version: Option<u32>| ScheduleRequest {
            sunsets: vec![SunsetSpec {
                suite: SuiteId::SlhDsaSha2_128s.to_byte(),
                sunset_height: activation + maya_crypto_pq::agility::MIN_EMERGENCY_WINDOW,
                emergency: true,
            }],
            version,
            ..council_sunset(activation, SuiteId::SlhDsaSha2_128s)
        };
        // A governance entry: a version and an emergency sunset.
        let governance = ScheduleRequest {
            rules_digest: RULES,
            features: FeatureSet(FeatureSet::DVP),
            ..emergency(
                NOW + MIN_UPGRADE_LEAD_BLOCKS,
                Some(SUPPORTED_VERSION_FOR_TESTS),
            )
        };
        refused_by_con25(empty().admit(&governance, NOW, MIN_UPGRADE_LEAD_BLOCKS, DEFAULT, DEVNET));
        // A sunset-only entry, as the council's lead would carry it: the
        // council refuses the flag itself first (`stage_council_sunset`), and
        // admission refuses it again, so neither wall depends on the other.
        refused_by_con25(empty().admit(
            &emergency(NOW + COUNCIL_SUNSET_LEAD_BLOCKS, None),
            NOW,
            COUNCIL_SUNSET_LEAD_BLOCKS,
            DEFAULT,
            DEVNET,
        ));
        // The same suite on the ordinary window is admitted on both leads.
        empty()
            .admit(
                &council_sunset(NOW + COUNCIL_SUNSET_LEAD_BLOCKS, SuiteId::SlhDsaSha2_128s),
                NOW,
                COUNCIL_SUNSET_LEAD_BLOCKS,
                DEFAULT,
                DEVNET,
            )
            .expect("an ordinary sunset of the same suite is admitted");
    }

    #[test]
    fn a_far_council_sunset_does_not_block_a_later_governance_upgrade() {
        // H1: the sunset is announced near the horizon; a governance upgrade at
        // its first legal height is before that announcement. The old shared
        // floor refused it. Sunsets and versions order only among themselves.
        let far = NOW + MAX_SCHEDULE_HORIZON_BLOCKS - WINDOW;
        let schedule = with_sunset(SuiteId::MlDsa65, far);
        let first_legal = NOW + MIN_UPGRADE_LEAD_BLOCKS;
        schedule
            .admit(
                &version_at(first_legal),
                NOW,
                MIN_UPGRADE_LEAD_BLOCKS,
                DEFAULT,
                DEVNET,
            )
            .expect("a version after a far sunset is admitted");
    }

    #[test]
    fn a_council_sunset_after_a_pending_upgrade_does_not_veto_a_later_upgrade() {
        // H1: a pending version at `pending` and a sunset announced after it.
        // A version between them is still admitted.
        let pending = NOW + MIN_UPGRADE_LEAD_BLOCKS;
        let sunset_at = pending + 500_000;
        let mut schedule = with_sunset(SuiteId::MlDsa65, sunset_at);
        schedule.upgrades = UpgradeSchedule::new(vec![ProtocolUpgrade {
            features: FeatureSet(FeatureSet::DVP),
            ..ProtocolUpgrade::new(SUPPORTED_VERSION_FOR_TESTS, pending, RULES)
        }])
        .unwrap();
        schedule.last_version_height = pending;
        let between = pending + 1;
        let request = ScheduleRequest {
            version: Some(SUPPORTED_VERSION_FOR_TESTS + 1),
            ..version_at(between)
        };
        schedule
            .admit(&request, NOW, MIN_UPGRADE_LEAD_BLOCKS, DEFAULT, DEVNET)
            .expect("a version between a version and a later sunset is admitted");
    }

    #[test]
    fn a_height_past_the_horizon_is_refused_for_versions_and_sunsets() {
        let beyond = NOW + MAX_SCHEDULE_HORIZON_BLOCKS + 1;
        assert!(
            empty()
                .admit(
                    &version_at(beyond),
                    NOW,
                    MIN_UPGRADE_LEAD_BLOCKS,
                    DEFAULT,
                    DEVNET
                )
                .is_err()
        );
        // A sunset whose sunset height passes the horizon is refused too.
        let late_sunset = NOW + MAX_SCHEDULE_HORIZON_BLOCKS - WINDOW + 1;
        assert!(
            empty()
                .admit(
                    &council_sunset(late_sunset, SuiteId::MlDsa65),
                    NOW,
                    COUNCIL_SUNSET_LEAD_BLOCKS,
                    DEFAULT,
                    DEVNET
                )
                .is_err()
        );
    }

    #[test]
    fn the_governance_default_suite_cannot_be_sunset() {
        // H2: sunsetting the default would make every block refuse its frames.
        // ML-DSA-65 sunset while it is the governance default: refused.
        let sunset = council_sunset(NOW + COUNCIL_SUNSET_LEAD_BLOCKS, SuiteId::MlDsa65);
        assert!(
            empty()
                .admit(
                    &sunset,
                    NOW,
                    COUNCIL_SUNSET_LEAD_BLOCKS,
                    SuiteId::MlDsa65,
                    DEVNET
                )
                .is_err()
        );
        // Once governance has moved the default to ML-DSA-87, it is admitted.
        assert!(
            empty()
                .admit(&sunset, NOW, COUNCIL_SUNSET_LEAD_BLOCKS, DEFAULT, DEVNET)
                .is_ok()
        );
    }

    #[test]
    fn a_default_suite_with_a_schedule_entry_cannot_be_chosen_by_governance() {
        // H2: the governance default may not name a suite already scheduled.
        let value = maya_dex::Amount::from_u64(u64::from(SuiteId::MlDsa65.to_byte()));
        let scheduled = with_sunset(SuiteId::MlDsa65, NOW + COUNCIL_SUNSET_LEAD_BLOCKS);
        assert!(
            check_parameter(
                ParameterKey::DefaultSignatureSuite,
                value,
                &scheduled.sunsets
            )
            .is_err()
        );
        assert!(
            check_parameter(
                ParameterKey::DefaultSignatureSuite,
                value,
                &SuiteSunsets::EMPTY
            )
            .is_ok()
        );
    }

    #[test]
    fn a_suite_the_network_does_not_permit_cannot_be_sunset() {
        // Ed25519 has no post-quantum security and is not permitted on mainnet.
        let request = council_sunset(NOW + COUNCIL_SUNSET_LEAD_BLOCKS, SuiteId::Ed25519);
        assert!(
            empty()
                .admit(&request, NOW, COUNCIL_SUNSET_LEAD_BLOCKS, DEFAULT, DEVNET)
                .is_err()
        );
    }

    #[test]
    fn zkml_is_admitted_but_halts_this_binary_at_its_activation() {
        // M3: this binary cannot verify zkML proofs, so an entry switching it on
        // halts it rather than running unverified proofs. Admission does not
        // refuse it: a later binary with a real verifier writes the same entry,
        // and a refusal here would fork at the vote.
        let activation = NOW + MIN_UPGRADE_LEAD_BLOCKS;
        let request = ScheduleRequest {
            features: FeatureSet(FeatureSet::ZKML),
            binary_hash: [0; 32],
            ..version_at(activation)
        };
        empty()
            .admit(&request, NOW, MIN_UPGRADE_LEAD_BLOCKS, DEFAULT, DEVNET)
            .expect("admitted");
        let (entry, _) = EffectiveSchedule::entry_for(&request);
        let schedule = UpgradeSchedule::new(entry.into_iter().collect()).unwrap();
        assert!(schedule.check(activation - 1).is_ok());
        assert!(schedule.check(activation).is_err());
        assert_eq!(schedule.features().zkml, u64::MAX);
    }

    #[test]
    fn a_sunset_only_entry_that_names_a_release_is_refused() {
        // CON-14: a release hash belongs to a version. `entry_for` writes no
        // `up:v` record for a sunset-only entry, so a hash on one would be
        // committed in the proposal and then silently dropped.
        let announced = NOW + MIN_UPGRADE_LEAD_BLOCKS;
        let named = ScheduleRequest {
            binary_hash: [1; 32],
            ..council_sunset(announced, SuiteId::MlDsa65)
        };
        let err = empty()
            .admit(&named, NOW, MIN_UPGRADE_LEAD_BLOCKS, DEFAULT, DEVNET)
            .expect_err("a sunset-only entry with a release hash is refused");
        assert!(err.to_string().contains("names no release"), "{err}");
        empty()
            .admit(
                &council_sunset(announced, SuiteId::MlDsa65),
                NOW,
                MIN_UPGRADE_LEAD_BLOCKS,
                DEFAULT,
                DEVNET,
            )
            .expect("the same entry with no release hash is admitted");
    }

    #[test]
    fn a_version_entry_names_its_rules_and_carries_no_shadow_run() {
        // Hook X12: a version that cannot say which rules it runs is refused
        // when it is written, on every chain.
        let activation = NOW + MIN_UPGRADE_LEAD_BLOCKS;
        let admit = |request: &ScheduleRequest| {
            empty().admit(request, NOW, MIN_UPGRADE_LEAD_BLOCKS, DEFAULT, DEVNET)
        };
        let unnamed = ScheduleRequest {
            rules_digest: [0; 32],
            ..version_at(activation)
        };
        let err = admit(&unnamed).expect_err("a zero rules digest is refused");
        assert!(err.to_string().contains("no rules digest"), "{err}");
        admit(&version_at(activation)).expect("a named digest is admitted");

        let shadow = ScheduleRequest {
            shadow_blocks: 1,
            ..version_at(activation)
        };
        let err = admit(&shadow).expect_err("a shadow run is refused");
        assert!(err.to_string().contains("shadow_blocks"), "{err}");

        let half_log = ScheduleRequest {
            vectors_len: 3,
            ..version_at(activation)
        };
        assert!(admit(&half_log).is_err(), "a length without a root");
        let log = ScheduleRequest {
            vectors_root: [7; 32],
            vectors_len: 3,
            ..version_at(activation)
        };
        admit(&log).expect("a root and its length are admitted");

        // A sunset-only entry writes no `up:v` record, so a digest or a log
        // on one would be committed in the proposal and then dropped.
        let sunset_with_rules = ScheduleRequest {
            rules_digest: RULES,
            ..council_sunset(activation, SuiteId::MlDsa65)
        };
        assert!(admit(&sunset_with_rules).is_err());
    }

    #[test]
    fn a_value_bearing_chain_refuses_a_bit_outside_the_allow_list_at_admission() {
        // Owner decision 14: on a chain that carries value, the same entries
        // that halt a devnet at activation are refused when they are written.
        let activation = NOW + MIN_UPGRADE_LEAD_BLOCKS;
        for bit in [
            FeatureSet::WORK_CLAIM,
            FeatureSet::DVP,
            FeatureSet::ZKML,
            1 << 63,
        ] {
            let request = ScheduleRequest {
                features: FeatureSet(bit),
                ..version_at(activation)
            };
            assert!(
                empty()
                    .admit(
                        &request,
                        NOW,
                        MIN_UPGRADE_LEAD_BLOCKS,
                        DEFAULT,
                        ChainRule::value_bearing_at(NOW)
                    )
                    .is_err(),
                "bit {bit:#x} on a value-bearing chain"
            );
            assert!(
                empty()
                    .admit(&request, NOW, MIN_UPGRADE_LEAD_BLOCKS, DEFAULT, DEVNET)
                    .is_ok(),
                "bit {bit:#x} on a devnet"
            );
        }
        let allowed = ScheduleRequest {
            features: FeatureSet(crate::state::constitution::MAINNET_ALLOWED),
            ..version_at(activation)
        };
        empty()
            .admit(
                &allowed,
                NOW,
                MIN_UPGRADE_LEAD_BLOCKS,
                DEFAULT,
                ChainRule::value_bearing_at(NOW),
            )
            .expect("the allow-list itself is admitted");
    }
}
