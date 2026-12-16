//! Schedule admission (ADR-082): ordering, horizon, lead, suites, and the
//! next-version rule (CON-28, CON-29).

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
    // `admit` takes the default as an argument, so this pins the rule for
    // any default. Since ADR-180 no vote can make ML-DSA-65 (one family)
    // the default; ML-DSA-65 stands in for a default reached any other way.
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
    // With the compiled default ML-DSA-87 in force, it is admitted.
    assert!(
        empty()
            .admit(&sunset, NOW, COUNCIL_SUNSET_LEAD_BLOCKS, DEFAULT, DEVNET)
            .is_ok()
    );
}

#[test]
fn a_default_suite_with_a_schedule_entry_cannot_be_chosen_by_governance() {
    // H2: the governance default may not name a suite already scheduled.
    // The hybrid, because since ADR-180 it is the only suite a vote may
    // make the default at all; with no schedule entry it is admitted.
    let suite = SuiteId::HybridMlDsa65SlhDsa128s;
    let value = maya_dex::Amount::from_u64(u64::from(suite.to_byte()));
    let scheduled = with_sunset(suite, NOW + COUNCIL_SUNSET_LEAD_BLOCKS);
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

/// A schedule that already holds `entries` as `(version, activation)`.
fn with_versions(entries: &[(u32, u64)]) -> EffectiveSchedule {
    let upgrades = UpgradeSchedule::new(
        entries
            .iter()
            .map(|&(version, activation_height)| {
                ProtocolUpgrade::new(version, activation_height, RULES)
            })
            .collect(),
    )
    .unwrap();
    EffectiveSchedule {
        last_version_height: entries.iter().map(|e| e.1).max().unwrap_or(0),
        upgrades,
        ..empty()
    }
}

fn version_request(version: u32, activation: u64) -> ScheduleRequest {
    ScheduleRequest {
        version: Some(version),
        features: FeatureSet::default(),
        ..version_at(activation)
    }
}

#[test]
fn the_first_version_on_an_empty_schedule_is_two_and_nothing_else() {
    // CON-28 / ER-27: one version at a time. A jump, and the closing entry
    // at u32::MAX that growth alone used to admit, are refused.
    let at = NOW + MIN_UPGRADE_LEAD_BLOCKS;
    for version in [0, 1, 3, 4, u32::MAX - 1, u32::MAX] {
        let refused = empty()
            .admit(
                &version_request(version, at),
                NOW,
                MIN_UPGRADE_LEAD_BLOCKS,
                DEFAULT,
                DEVNET,
            )
            .expect_err("only version 2 follows an empty schedule");
        assert!(refused.to_string().contains("next version 2"), "{refused}");
    }
    empty()
        .admit(
            &version_request(2, at),
            NOW,
            MIN_UPGRADE_LEAD_BLOCKS,
            DEFAULT,
            DEVNET,
        )
        .expect("version 2 is the next version");
}

#[test]
fn a_version_after_an_entry_is_exactly_the_last_plus_one() {
    let pending = NOW + MIN_UPGRADE_LEAD_BLOCKS;
    let schedule = with_versions(&[(2, pending - 1), (3, pending)]);
    let at = pending + 1;
    for version in [2, 3, 5, u32::MAX] {
        assert!(
            schedule
                .admit(
                    &version_request(version, at),
                    NOW,
                    MIN_UPGRADE_LEAD_BLOCKS,
                    DEFAULT,
                    DEVNET
                )
                .is_err(),
            "version {version} after version 3"
        );
    }
    schedule
        .admit(
            &version_request(4, at),
            NOW,
            MIN_UPGRADE_LEAD_BLOCKS,
            DEFAULT,
            DEVNET,
        )
        .expect("version 4 follows version 3");
    assert_eq!(schedule.upgrades.next_version(), Some(4));
}

#[test]
fn after_any_single_admitted_entry_an_honest_next_entry_is_still_admissible() {
    // F-7: no single entry closes or pins the schedule past the horizon.
    // Whatever activation the first entry takes (the lead, mid-range, the
    // horizon itself), the next version is admissible one block later, at
    // an activation no further out than one horizon from that block.
    let lead = MIN_UPGRADE_LEAD_BLOCKS;
    let first_activations = [
        NOW + lead,
        NOW + MAX_SCHEDULE_HORIZON_BLOCKS / 2,
        NOW + MAX_SCHEDULE_HORIZON_BLOCKS,
    ];
    for a in first_activations {
        empty()
            .admit(&version_request(2, a), NOW, lead, DEFAULT, DEVNET)
            .expect("the first entry is admitted");
        let schedule = with_versions(&[(2, a)]);
        let later = NOW + 1;
        let b = (a + 1).max(later + lead);
        assert!(b <= later + MAX_SCHEDULE_HORIZON_BLOCKS);
        schedule
            .admit(&version_request(3, b), later, lead, DEFAULT, DEVNET)
            .unwrap_or_else(|e| panic!("after an entry at {a}: {e}"));
    }
    // A far council sunset fixes nothing for versions (H1): the next
    // version is admissible at the same height.
    let far = with_sunset(SuiteId::MlDsa65, NOW + MAX_SCHEDULE_HORIZON_BLOCKS - WINDOW);
    far.admit(&version_request(2, NOW + lead), NOW, lead, DEFAULT, DEVNET)
        .expect("a far sunset does not pin versions");
}

#[test]
fn the_horizon_is_measured_from_the_earliest_write_and_the_lead_from_the_latest() {
    // A proposal may execute anywhere from `executable_from` to
    // `expires_after`. An activation one block past the horizon from the
    // earliest height would be refused at execution, so it is refused at
    // the proposal too, even though it is inside the horizon from the latest.
    let earliest = NOW;
    let latest = NOW + 100_000;
    let lead = MIN_UPGRADE_LEAD_BLOCKS;
    let at_horizon = earliest + MAX_SCHEDULE_HORIZON_BLOCKS;
    empty()
        .admit_between(
            &version_request(2, at_horizon),
            earliest,
            latest,
            lead,
            DEFAULT,
            DEVNET,
        )
        .expect("the horizon from the earliest height is admitted");
    assert!(
        empty()
            .admit_between(
                &version_request(2, at_horizon + 1),
                earliest,
                latest,
                lead,
                DEFAULT,
                DEVNET
            )
            .is_err(),
        "one past the horizon from the earliest height"
    );
    assert!(
        empty()
            .admit_between(
                &version_request(2, latest + lead - 1),
                earliest,
                latest,
                lead,
                DEFAULT,
                DEVNET
            )
            .is_err(),
        "one short of the lead from the latest height"
    );
    assert!(
        empty()
            .admit_between(
                &version_request(2, latest + lead),
                latest,
                earliest,
                lead,
                DEFAULT,
                DEVNET
            )
            .is_err(),
        "an empty write window"
    );
}

#[test]
fn a_genesis_schedule_obeys_the_next_version_and_horizon_rules() {
    let ok = with_versions(&[(2, 10), (3, 20)]);
    EffectiveSchedule::check_genesis(&ok.upgrades, &SuiteSunsets::EMPTY)
        .expect("versions 2 then 3");
    for entries in [&[(3, 10)][..], &[(2, 10), (4, 20)], &[(u32::MAX, 10)]] {
        let gappy = with_versions(entries);
        assert!(
            EffectiveSchedule::check_genesis(&gappy.upgrades, &SuiteSunsets::EMPTY).is_err(),
            "{entries:?}"
        );
    }
    let at_horizon = with_versions(&[(2, MAX_SCHEDULE_HORIZON_BLOCKS)]);
    EffectiveSchedule::check_genesis(&at_horizon.upgrades, &SuiteSunsets::EMPTY)
        .expect("an activation at the horizon from height 0");
    let past = with_versions(&[(2, MAX_SCHEDULE_HORIZON_BLOCKS + 1)]);
    assert!(EffectiveSchedule::check_genesis(&past.upgrades, &SuiteSunsets::EMPTY).is_err());
    let late_sunset = with_sunset(SuiteId::MlDsa65, MAX_SCHEDULE_HORIZON_BLOCKS - WINDOW + 1);
    assert!(
        EffectiveSchedule::check_genesis(&UpgradeSchedule::default(), &late_sunset.sunsets)
            .is_err(),
        "a sunset height past the horizon from height 0"
    );
    let sunset = with_sunset(SuiteId::MlDsa65, MAX_SCHEDULE_HORIZON_BLOCKS - WINDOW);
    EffectiveSchedule::check_genesis(&UpgradeSchedule::default(), &sunset.sunsets)
        .expect("a sunset at the horizon from height 0");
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
