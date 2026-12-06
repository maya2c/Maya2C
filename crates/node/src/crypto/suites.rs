//! The node's side of ADR-007: suite ids, addresses, and the activation gate.
//!
//! The registry, the envelope and the migration engine live in
//! `maya_crypto_pq`; this module is the thin layer that decides *when* the
//! chain accepts them. [`SUITE_ENVELOPE_ACTIVATION_HEIGHT`] is genesis
//! (ADR-013), and every verification path judges under
//! [`verification_policy`], a constant, so no vote and no config file can
//! change which signatures a block's validity rests on.
//!
//! [`SUITE_ENVELOPE_ACTIVATION_HEIGHT`]: crate::state::context::SUITE_ENVELOPE_ACTIVATION_HEIGHT

use maya_crypto_pq::agility::{Network, SuitePolicy};
use maya_crypto_pq::suite::SuiteId;
use maya_governance::params::ParameterKey;

use crate::error::{NodeError, Result};
use crate::governance::ParameterTable;
use crate::state::context::SUITE_ENVELOPE_ACTIVATION_HEIGHT;

/// Domain for the address of a suite-tagged key. Distinct from the hybrid
/// address domain, so a v7 key can never collide with a v5 account.
pub use maya_crypto_pq::suite::SUITE_ADDRESS_DOMAIN;

/// The address a suite-tagged key controls: `BLAKE3-derive-key(suite ‖ pk)`.
///
/// The suite byte is inside the hash, so the same bytes read as a key of
/// another suite name a different account.
#[must_use]
pub fn suite_address(suite: SuiteId, public_key: &[u8]) -> [u8; 32] {
    // One implementation, in `crypto-pq`, so apps that do not link the node
    // (chat, wallet) derive the same address.
    maya_crypto_pq::suite::suite_address(suite, public_key)
}

/// The default suite governance has chosen.
///
/// # Errors
///
/// As [`suite_for_default`].
pub fn default_suite(parameters: &ParameterTable) -> Result<SuiteId> {
    suite_for_default(parameters.get(ParameterKey::DefaultSignatureSuite))
}

/// The suite a `DefaultSignatureSuite` value names, if mainnet permits it.
///
/// The governance crate can only range-check the byte (it has no
/// dependencies, invariant 12), and the range `0x10..=0x30` contains bytes
/// that name no suite. This is the registry half of the check, run at both
/// moments invariant 12 checks — proposal and execution — by
/// [`check_parameter`], and again whenever the table is read.
///
/// # Errors
///
/// [`NodeError::SignatureSuite`] for a value naming no suite, or a suite
/// mainnet does not permit.
pub fn suite_for_default(raw: maya_dex::Amount) -> Result<SuiteId> {
    let byte = raw
        .to_u64()
        .and_then(|v| u8::try_from(v).ok())
        .ok_or_else(|| NodeError::SignatureSuite(format!("default suite {raw} is not a byte")))?;
    let suite = SuiteId::try_from(byte).map_err(|e| NodeError::SignatureSuite(e.to_string()))?;
    // The default rule, not just "permitted": a one-family suite at category
    // 3 or above, or the two-family hybrid (CRY-9).
    if SuitePolicy::genesis(Network::Mainnet).may_be_default(suite) {
        Ok(suite)
    } else {
        Err(NodeError::SignatureSuite(format!(
            "{suite:?} may not be the mainnet default"
        )))
    }
}

/// How many independent signature families a forger of `suite` must break.
///
/// Exhaustive on purpose: a suite added to the registry does not compile here
/// until somebody decides its count, so a new single-family suite cannot slip
/// into the set governance may choose as the default (ADR-180). A hybrid is
/// two because both halves must verify; a lone lattice or hash-based suite is
/// one, and Ed25519 is one with no post-quantum security at all.
#[must_use]
pub const fn signature_families(suite: SuiteId) -> u8 {
    match suite {
        SuiteId::Ed25519
        | SuiteId::MlDsa65
        | SuiteId::MlDsa87
        | SuiteId::SlhDsaSha2_128s
        | SuiteId::SlhDsaShake256f => 1,
        SuiteId::HybridMlDsa65SlhDsa128s => 2,
    }
}

/// Fewest signature families a suite needs before governance may make it the
/// default (ADR-180). The rule is about what a vote may change the default
/// *to*; the compiled default, the hybrid since decision 2, meets it anyway.
pub const MIN_GOVERNED_DEFAULT_FAMILIES: u8 = 2;

/// The node-side half of a parameter change's validation: governance's own
/// range check first, then this for the keys whose meaning the governance
/// crate cannot know.
///
/// # Errors
///
/// [`NodeError::SignatureSuite`] for a `DefaultSignatureSuite` value that
/// names no permitted suite, a suite with fewer than
/// [`MIN_GOVERNED_DEFAULT_FAMILIES`] signature families, or a suite scheduled
/// for sunset.
pub fn check_parameter(
    key: ParameterKey,
    value: maya_dex::Amount,
    sunsets: &SuiteSunsets,
) -> Result<()> {
    match key {
        ParameterKey::DefaultSignatureSuite => {
            let suite = suite_for_default(value)?;
            // A captured majority's cheapest downgrade is the suite every new
            // account is created under. Moving it onto one hardness assumption
            // is a negotiated downgrade (FREAK, Logjam), so a vote may move it
            // only to a suite a forger must break twice (ADR-180). This narrows
            // the downgrade, it does not close it: the compiled default is one
            // family, and a sunset of the two-family suite is a schedule entry
            // this check never sees.
            if signature_families(suite) < MIN_GOVERNED_DEFAULT_FAMILIES {
                return Err(NodeError::SignatureSuite(format!(
                    "{suite:?} has one signature family; a vote may set the default only to a \
                     suite with at least {MIN_GOVERNED_DEFAULT_FAMILIES}"
                )));
            }
            // A default that a schedule entry retires would make every block
            // refuse its transactions, and no later vote could recover it (H2).
            if sunsets.entries().any(|s| s.suite == suite) {
                return Err(NodeError::SignatureSuite(format!(
                    "{suite:?} is scheduled for sunset and may not be the default"
                )));
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// The policy consensus verifies under: the genesis schedule, mainnet rules,
/// at every height and on every network.
///
/// Deliberately *not* a function of state or of configuration. Three reasons,
/// and each one is a fork this avoids:
///
/// - [`SuitePolicy::may_sign`] reads only the deprecation schedule and the
///   height, never the default, so the governance table cannot change whether a
///   signature verifies. A verification rule that moved with a vote would make
///   the validity of a *historical* block depend on a later one.
/// - The network is fixed at `Mainnet` rather than read from config, because
///   [`SuitePolicy::permitted`] is laxer on `Devnet` (it admits `0x01`, which
///   has no post-quantum security at all). A node's own config file must never
///   decide which signatures its chain accepts.
/// - It allocates nothing and reads no column family, so the apply path spends
///   no I/O on it per transaction.
///
/// The consequence is worth stating: Ed25519 (`0x01`) can never sign a
/// suite-tagged frame on any network. It stays in the registry for tooling and
/// for the parity tests, and the audit in [`crate::crypto::suites`] flags it at
/// zero post-quantum bits.
///
/// The deprecation schedule is the genesis's own (ADR-082): empty at launch,
/// so the policy is the genesis policy, and a later upgrade may sunset a broken
/// suite at a height every node agrees on because the schedule is in the id.
///
/// # Errors
///
/// [`NodeError::SignatureSuite`] if the schedule does not apply to the policy.
pub fn verification_policy(sunsets: &SuiteSunsets) -> Result<SuitePolicy> {
    let genesis = SuitePolicy::genesis(Network::Mainnet);
    // `may_sign` never reads the default, so here it is a placeholder. It must
    // not be a suite the schedule retires, or no schedule could ever retire
    // the compiled default (the hybrid, decision 2) whatever broke (G13). The
    // live default is governance's, checked against the schedule in `admit`
    // and in [`policy`].
    let retired = |s: SuiteId| sunsets.entries().any(|e| e.suite == s);
    let mut policy = if retired(genesis.default_suite()) {
        let placeholder = SuiteId::ALL
            .into_iter()
            .find(|s| genesis.may_be_default(*s) && !retired(*s))
            .ok_or_else(|| {
                NodeError::SignatureSuite(
                    "the schedule retires every suite that may be the default".to_string(),
                )
            })?;
        genesis
            .with_default(placeholder)
            .map_err(|e| NodeError::SignatureSuite(e.to_string()))?
    } else {
        genesis
    };
    for sunset in sunsets.entries() {
        if !policy.permitted(sunset.suite) {
            return Err(NodeError::SignatureSuite(format!(
                "{:?} is not permitted on mainnet, so it cannot be sunset",
                sunset.suite
            )));
        }
        let window = sunset
            .sunset_height
            .checked_sub(sunset.announced_at)
            .ok_or_else(|| {
                NodeError::SignatureSuite(format!(
                    "{:?} sunsets at {} before its deprecation at {}",
                    sunset.suite, sunset.sunset_height, sunset.announced_at
                ))
            })?;
        policy = policy
            .with_deprecation(sunset.suite, sunset.announced_at, window, sunset.emergency)
            .map_err(|e| NodeError::SignatureSuite(e.to_string()))?;
    }
    Ok(policy)
}

/// One suite the genesis deprecates (ADR-082).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuiteSunset {
    /// The suite being retired.
    pub suite: SuiteId,
    /// Height the deprecation takes effect.
    pub announced_at: u64,
    /// First height at which the suite no longer signs.
    pub sunset_height: u64,
    /// Whether the short emergency window is used.
    pub emergency: bool,
}

/// The genesis's suite deprecations, fixed-size so that the block context
/// stays `Copy`. At most one entry per registered suite.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SuiteSunsets {
    entries: [Option<SuiteSunset>; SuiteId::ALL.len()],
}

impl SuiteSunsets {
    /// No deprecations: the genesis policy.
    pub const EMPTY: Self = Self {
        entries: [None; SuiteId::ALL.len()],
    };

    /// Validates `sunsets` against the genesis policy and stores them.
    ///
    /// # Errors
    ///
    /// [`NodeError::SignatureSuite`] for more entries than suites, a suite
    /// named twice, a window shorter than the minimum, or the default suite.
    pub fn new(sunsets: &[SuiteSunset]) -> Result<Self> {
        if sunsets.len() > SuiteId::ALL.len() {
            return Err(NodeError::SignatureSuite(format!(
                "at most {} suite deprecations, got {}",
                SuiteId::ALL.len(),
                sunsets.len()
            )));
        }
        let mut entries = [None; SuiteId::ALL.len()];
        for (slot, sunset) in entries.iter_mut().zip(sunsets) {
            *slot = Some(*sunset);
        }
        let stored = Self { entries };
        verification_policy(&stored)?;
        Ok(stored)
    }

    /// The deprecations, in the order the genesis listed them.
    pub fn entries(&self) -> impl Iterator<Item = SuiteSunset> + '_ {
        self.entries.iter().flatten().copied()
    }
}

/// The policy in force: the genesis schedule with governance's default.
///
/// # Errors
///
/// As [`default_suite`].
pub fn policy(parameters: &ParameterTable, sunsets: &SuiteSunsets) -> Result<SuitePolicy> {
    verification_policy(sunsets)?
        .with_default(default_suite(parameters)?)
        .map_err(|e| NodeError::SignatureSuite(e.to_string()))
}

/// Whether a suite-tagged transaction may be verified at all at `height`.
///
/// # Errors
///
/// [`NodeError::SignatureSuite`] before activation, or when `policy` does not
/// let `suite` sign at `height`.
// The activation comparison is always false while the height is 0 (ADR-013),
// and clippy denies a comparison it can prove constant. It stays anyway: the
// constant is the one place activation is decided, and a later ADR that raised
// it — to re-darken the envelope on a fork, say — must take effect without
// anybody remembering to restore a check that had been deleted as dead code.
#[allow(clippy::absurd_extreme_comparisons)]
pub fn check_admissible(policy: &SuitePolicy, suite: SuiteId, height: u64) -> Result<()> {
    if height < SUITE_ENVELOPE_ACTIVATION_HEIGHT {
        return Err(NodeError::SignatureSuite(format!(
            "suite-tagged transactions are not active at height {height}"
        )));
    }
    if !policy.may_sign(suite, height) {
        return Err(NodeError::SignatureSuite(format!(
            "{suite:?} may not sign at height {height}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    const ANNOUNCED: u64 = 100;
    // The shortest ordinary window the policy admits, so the test tracks the floor.
    const WINDOW: u64 = maya_crypto_pq::agility::MIN_MIGRATION_WINDOW;

    fn sunset(suite: SuiteId) -> SuiteSunset {
        SuiteSunset {
            suite,
            announced_at: ANNOUNCED,
            sunset_height: ANNOUNCED + WINDOW,
            emergency: false,
        }
    }

    #[test]
    fn the_empty_schedule_is_the_genesis_policy() {
        let policy = verification_policy(&SuiteSunsets::EMPTY).unwrap();
        assert_eq!(policy, SuitePolicy::genesis(Network::Mainnet));
    }

    #[test]
    fn a_sunset_suite_is_refused_at_its_height_and_accepted_one_block_before() {
        let sunsets = SuiteSunsets::new(&[sunset(SuiteId::MlDsa65)]).unwrap();
        let policy = verification_policy(&sunsets).unwrap();
        let at = ANNOUNCED + WINDOW;
        assert!(check_admissible(&policy, SuiteId::MlDsa65, at - 1).is_ok());
        assert!(check_admissible(&policy, SuiteId::MlDsa65, at).is_err());
        // Other suites are untouched.
        assert!(check_admissible(&policy, SuiteId::MlDsa87, at).is_ok());
    }

    #[test]
    fn a_schedule_cannot_sunset_before_announcement() {
        // The governance default is refused by `admit`, the genesis default by
        // `GenesisConfig::suite_sunsets`; the schedule itself only needs ML-DSA-65
        // to outlive a sunset of ML-DSA-87.
        assert!(SuiteSunsets::new(&[sunset(SuiteId::MlDsa87)]).is_ok());
        let backwards = SuiteSunset {
            sunset_height: ANNOUNCED - 1,
            ..sunset(SuiteId::MlDsa65)
        };
        assert!(SuiteSunsets::new(&[backwards]).is_err());
    }

    #[test]
    fn a_schedule_cannot_retire_every_suite_containing_slh_dsa() {
        // G13 as amended by decision 2, through the path genesis and every
        // upgrade take: the hybrid carries SLH-DSA, so it holds the floor.
        let both = [
            sunset(SuiteId::SlhDsaSha2_128s),
            sunset(SuiteId::SlhDsaShake256f),
        ];
        assert!(SuiteSunsets::new(&both).is_ok());
        let all = [
            sunset(SuiteId::SlhDsaSha2_128s),
            sunset(SuiteId::SlhDsaShake256f),
            sunset(SuiteId::HybridMlDsa65SlhDsa128s),
        ];
        assert!(SuiteSunsets::new(&all).is_err());
    }

    #[test]
    fn a_lattice_break_retires_ml_dsa_by_emergency_and_never_by_schedule() {
        // G13 after a break: the consensus path, not just the policy type,
        // lets an emergency retire both ML-DSA suites, ML-DSA-87 included.
        let emergency = |s| SuiteSunset {
            emergency: true,
            ..sunset(s)
        };
        let broken = SuiteSunsets::new(&[emergency(SuiteId::MlDsa65), emergency(SuiteId::MlDsa87)])
            .expect("an emergency may retire the broken family");
        let policy = verification_policy(&broken).unwrap();
        let after = ANNOUNCED + WINDOW;
        assert!(check_admissible(&policy, SuiteId::MlDsa87, after).is_err());
        assert!(check_admissible(&policy, SuiteId::SlhDsaShake256f, after).is_ok());

        let ordinary = [sunset(SuiteId::MlDsa65), sunset(SuiteId::MlDsa87)];
        assert!(SuiteSunsets::new(&ordinary).is_err());
    }

    #[test]
    fn a_one_family_category_1_suite_may_not_be_the_default() {
        // CRY-9: the default is an allow-list, not the 0x10..=0x30 range. The
        // hybrid is on it at its recorded 128 bits because a forger must break
        // both of its families (decision 2).
        let byte = |s: SuiteId| maya_dex::Amount::from_u64(u64::from(s.to_byte()));
        assert!(suite_for_default(byte(SuiteId::SlhDsaSha2_128s)).is_err());
        for suite in [
            SuiteId::MlDsa65,
            SuiteId::MlDsa87,
            SuiteId::SlhDsaShake256f,
            SuiteId::HybridMlDsa65SlhDsa128s,
        ] {
            assert_eq!(suite_for_default(byte(suite)).unwrap(), suite);
        }
    }

    #[test]
    fn a_schedule_names_each_suite_at_most_once() {
        let twice = [sunset(SuiteId::MlDsa65), sunset(SuiteId::MlDsa65)];
        assert!(SuiteSunsets::new(&twice).is_err());
    }

    #[test]
    fn governance_default_suite_only_a_two_family_suite_may_be_voted_default() {
        // Every registered suite, so a new one is judged here as soon as it
        // exists: one family is refused, two are admitted.
        for suite in SuiteId::ALL {
            let value = maya_dex::Amount::from_u64(u64::from(suite.to_byte()));
            let verdict = check_parameter(
                ParameterKey::DefaultSignatureSuite,
                value,
                &SuiteSunsets::EMPTY,
            );
            if signature_families(suite) >= MIN_GOVERNED_DEFAULT_FAMILIES {
                assert!(verdict.is_ok(), "{suite:?}: {verdict:?}");
            } else {
                assert!(verdict.is_err(), "{suite:?} must be refused");
            }
        }
        assert_eq!(signature_families(SuiteId::HybridMlDsa65SlhDsa128s), 2);
        assert_eq!(signature_families(SuiteId::MlDsa87), 1);
        // The compiled default is read, not voted, and stays readable. It is
        // the two-family hybrid (decision 2), so no vote is needed to reach
        // the only suite a vote may choose.
        assert_eq!(
            default_suite(&ParameterTable::new()).unwrap(),
            SuiteId::HybridMlDsa65SlhDsa128s
        );
    }
}
