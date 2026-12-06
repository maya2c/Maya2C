//! The compiled constitution (spec/11 R13, CNS-1..CNS-5, invariant 35): each
//! promise refuses a crafted schedule entry, parameter change or council
//! action that would break it.
//!
//! Every check is pure, so these tests call the admission functions directly
//! and, where a promise is enforced on a live path, through that path
//! (`EffectiveSchedule::admit`, which both governance and the council use).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use custom_l1_node::crypto::suites::{SuiteSunset, SuiteSunsets, check_parameter};
use custom_l1_node::error::NodeError;
use custom_l1_node::state::constitution::{
    ChainRule, MAINNET_ALLOWED, MAX_COUNCIL_TERM_BLOCKS, MIN_COUNCIL_TERM_BLOCKS,
    admit_council_action, admit_council_term, admit_entry, admit_param_change, admit_suite_change,
    is_classical_only, is_value_bearing,
};
use custom_l1_node::state::upgrades::{EffectiveSchedule, ScheduleRequest, SunsetSpec};
use custom_l1_node::upgrade::{FeatureSet, SUPPORTED_PROTOCOL_VERSION, UpgradeSchedule};
use maya_crypto_pq::agility::{MIN_EMERGENCY_WINDOW, MIN_MIGRATION_WINDOW, Network, SuitePolicy};
use maya_crypto_pq::suite::SuiteId;
use maya_dex::Amount;
use maya_governance::limits::{MAX_SCHEDULE_HORIZON_BLOCKS, MIN_UPGRADE_LEAD_BLOCKS};
use maya_governance::params::{ALL_KEYS, ParameterKey};

const NOW: u64 = 1_000;
const ACTIVATION: u64 = NOW + MIN_UPGRADE_LEAD_BLOCKS;

fn empty_schedule() -> EffectiveSchedule {
    EffectiveSchedule {
        upgrades: UpgradeSchedule::new(Vec::new()).unwrap(),
        sunsets: SuiteSunsets::new(&[]).unwrap(),
        last_version_height: 0,
        last_sunset_height: 0,
    }
}

fn spec(suite: SuiteId, emergency: bool) -> SunsetSpec {
    let window = if emergency {
        MIN_EMERGENCY_WINDOW
    } else {
        MIN_MIGRATION_WINDOW
    };
    SunsetSpec {
        suite: suite.to_byte(),
        sunset_height: ACTIVATION + window,
        emergency,
    }
}

fn sunsets(specs: Vec<SunsetSpec>) -> ScheduleRequest {
    ScheduleRequest {
        activation: ACTIVATION,
        version: None,
        features: FeatureSet(0),
        binary_hash: [0; 32],
        rules_digest: [0; 32],
        vectors_root: [0; 32],
        vectors_len: 0,
        shadow_blocks: 0,
        sunsets: specs,
    }
}

fn admit(
    schedule: &EffectiveSchedule,
    request: &ScheduleRequest,
    default: SuiteId,
) -> Result<(), NodeError> {
    schedule.admit(
        request,
        NOW,
        MIN_UPGRADE_LEAD_BLOCKS,
        default,
        ChainRule::value_bearing_at(NOW),
    )
}

/// The refusal names the promise, so a test cannot pass on an unrelated error.
fn refused_by(result: Result<(), NodeError>, rule: &str) {
    match result {
        Err(NodeError::Governance { reason }) => {
            assert!(
                reason.contains(rule),
                "refused, but not by {rule}: {reason}"
            );
        }
        other => panic!("expected a {rule} refusal, got {other:?}"),
    }
}

// --- CNS-3: no sunset, emergency or not, leaves a post-quantum family
// without a live suite. ---

#[test]
fn cns3_an_ordinary_entry_cannot_retire_every_hash_based_suite() {
    let request = sunsets(vec![
        spec(SuiteId::SlhDsaSha2_128s, false),
        spec(SuiteId::SlhDsaShake256f, false),
    ]);
    refused_by(
        admit(&empty_schedule(), &request, SuiteId::MlDsa87),
        "CNS-3",
    );
}

#[test]
fn cns3_an_ordinary_entry_cannot_retire_every_lattice_suite() {
    // The default is moved off the lattice family first, so only the
    // constitution stands between the entry and a chain with no ML-DSA.
    let request = sunsets(vec![
        spec(SuiteId::MlDsa65, false),
        spec(SuiteId::MlDsa87, false),
    ]);
    refused_by(
        admit(&empty_schedule(), &request, SuiteId::SlhDsaShake256f),
        "CNS-3",
    );
}

#[test]
fn cns3_the_floor_counts_sunsets_already_written() {
    // One SLH-DSA suite was retired by an earlier entry; an ordinary entry
    // retiring the other is the one that empties the family.
    let earlier = SuiteSunset {
        suite: SuiteId::SlhDsaSha2_128s,
        announced_at: 500,
        sunset_height: 500 + MIN_MIGRATION_WINDOW,
        emergency: false,
    };
    let schedule = EffectiveSchedule {
        sunsets: SuiteSunsets::new(&[earlier]).unwrap(),
        last_sunset_height: 500,
        ..empty_schedule()
    };
    let request = sunsets(vec![spec(SuiteId::SlhDsaShake256f, false)]);
    refused_by(admit(&schedule, &request, SuiteId::MlDsa87), "CNS-3");
}

#[test]
fn cns3_no_entry_retires_both_families_even_by_emergency() {
    let request = sunsets(vec![
        spec(SuiteId::MlDsa65, true),
        spec(SuiteId::MlDsa87, true),
        spec(SuiteId::SlhDsaSha2_128s, true),
        spec(SuiteId::SlhDsaShake256f, true),
    ]);
    refused_by(
        admit(
            &empty_schedule(),
            &request,
            SuiteId::HybridMlDsa65SlhDsa128s,
        ),
        "CNS-3",
    );
}

#[test]
fn cns3_one_suite_of_a_family_may_go_on_an_ordinary_window() {
    let request = sunsets(vec![spec(SuiteId::SlhDsaSha2_128s, false)]);
    admit(&empty_schedule(), &request, SuiteId::MlDsa87).unwrap();
}

#[test]
fn cns3_a_vote_marking_its_sunsets_emergency_still_cannot_retire_a_family() {
    // Nothing in a vote proves a family is broken, so the flag does not lift
    // the floor, in either family. Since CON-25 no entry may carry the flag at
    // all, so even an emergency of one suite that keeps the floor is refused,
    // and by CON-25 rather than by the floor.
    let hash_based = sunsets(vec![
        spec(SuiteId::SlhDsaSha2_128s, true),
        spec(SuiteId::SlhDsaShake256f, true),
    ]);
    refused_by(
        admit(&empty_schedule(), &hash_based, SuiteId::MlDsa87),
        "CNS-3",
    );
    // The attack the review named: move the default off ML-DSA, then
    // emergency-sunset both ML-DSA suites in one entry.
    let lattice = sunsets(vec![
        spec(SuiteId::MlDsa65, true),
        spec(SuiteId::MlDsa87, true),
    ]);
    refused_by(
        admit(&empty_schedule(), &lattice, SuiteId::SlhDsaShake256f),
        "CNS-3",
    );
    let one = sunsets(vec![spec(SuiteId::SlhDsaSha2_128s, true)]);
    refused_by(admit(&empty_schedule(), &one, SuiteId::MlDsa87), "CON-25");
    let ordinary = sunsets(vec![spec(SuiteId::SlhDsaSha2_128s, false)]);
    admit(&empty_schedule(), &ordinary, SuiteId::MlDsa87).unwrap();
}

#[test]
fn cns3_an_entry_that_adds_no_sunset_is_not_judged_by_the_floor() {
    // A written schedule that already breaks the floor (no path writes one
    // now, since genesis and every sunset entry are checked, but a node must
    // not depend on that) never blocks a plain version upgrade: that entry
    // cannot move the floor, and refusing it would leave a new binary as the
    // chain's only way forward.
    let written = |suite| SuiteSunset {
        suite,
        announced_at: 500,
        sunset_height: 500 + MIN_MIGRATION_WINDOW,
        emergency: false,
    };
    let broken = [
        written(SuiteId::SlhDsaSha2_128s),
        written(SuiteId::SlhDsaShake256f),
    ];
    assert!(admit_suite_change(&broken).is_err());
    let schedule = EffectiveSchedule {
        sunsets: SuiteSunsets::new(&broken).unwrap(),
        last_sunset_height: 500,
        ..empty_schedule()
    };
    admit(&schedule, &version_entry(0), SuiteId::MlDsa87).unwrap();
    // An entry that adds a sunset is still judged against all of it.
    let more = sunsets(vec![spec(SuiteId::MlDsa65, false)]);
    refused_by(admit(&schedule, &more, SuiteId::MlDsa87), "CNS-3");
}

#[test]
fn cns3_the_check_alone_refuses_what_admission_refuses() {
    // The pure function, for callers that are not the schedule (L5.5's canary
    // path, the agility layer): one hash-based suite left is enough.
    let at = |suite, emergency| SuiteSunset {
        suite,
        announced_at: ACTIVATION,
        sunset_height: ACTIVATION + MIN_MIGRATION_WINDOW,
        emergency,
    };
    admit_suite_change(&[]).unwrap();
    admit_suite_change(&[at(SuiteId::SlhDsaShake256f, false)]).unwrap();
    // Refused although the hybrid 0x30 is still live: it stands on both
    // assumptions at once, so it keeps neither family alive.
    refused_by(
        admit_suite_change(&[
            at(SuiteId::SlhDsaShake256f, false),
            at(SuiteId::SlhDsaSha2_128s, false),
        ]),
        "CNS-3",
    );
    // Retiring a suite mainnet never permitted changes nothing.
    admit_suite_change(&[at(SuiteId::Ed25519, false)]).unwrap();
}

// --- CNS-1: the compiled mainnet allow-list, and the devnet path ---

fn version_entry(features: u128) -> ScheduleRequest {
    ScheduleRequest {
        version: Some(SUPPORTED_PROTOCOL_VERSION),
        features: FeatureSet(features),
        rules_digest: [0x72; 32],
        ..sunsets(Vec::new())
    }
}

#[test]
fn cns1_a_value_bearing_chain_refuses_dvp_at_scheduling() {
    assert!(is_value_bearing("maya2c-mainnet"));
    assert_eq!(MAINNET_ALLOWED & FeatureSet::DVP, 0);
    let entry = version_entry(FeatureSet::DVP);
    refused_by(
        admit_entry(ChainRule::value_bearing_at(NOW), &entry),
        "CNS-1",
    );
    refused_by(admit(&empty_schedule(), &entry, SuiteId::MlDsa87), "CNS-1");
}

#[test]
fn cns1_a_chain_that_carries_no_value_may_schedule_dvp() {
    // The devnet path: the halt-at-activation model, no allow-list.
    assert!(!is_value_bearing("maya-devnet"));
    let entry = version_entry(FeatureSet::DVP);
    admit_entry(ChainRule::DEVNET, &entry).unwrap();
    empty_schedule()
        .admit(
            &entry,
            NOW,
            MIN_UPGRADE_LEAD_BLOCKS,
            SuiteId::MlDsa87,
            ChainRule::DEVNET,
        )
        .unwrap();
}

// --- CNS-2: no classical-only signature path ---

#[test]
fn cns2_no_suite_mainnet_permits_is_classical_only() {
    let policy = SuitePolicy::genesis(Network::Mainnet);
    for suite in SuiteId::ALL {
        if policy.permitted(suite) {
            assert!(!is_classical_only(suite), "{suite:?}");
        }
    }
    assert!(is_classical_only(SuiteId::Ed25519));
    assert!(!policy.permitted(SuiteId::Ed25519));
    // Consensus keys are ML-DSA-87 (CRY-4).
    assert!(!is_classical_only(SuiteId::MlDsa87));
}

#[test]
fn cns2_a_vote_cannot_make_a_classical_suite_the_default() {
    for byte in 0x00..=0x0f_u64 {
        refused_by(
            admit_param_change(ParameterKey::DefaultSignatureSuite, Amount::from_u64(byte)),
            "CNS-2",
        );
        // Through the one node-side check every parameter change passes, at
        // proposal and at execution.
        refused_by(
            check_parameter(
                ParameterKey::DefaultSignatureSuite,
                Amount::from_u64(byte),
                &SuiteSunsets::EMPTY,
            ),
            "CNS-2",
        );
    }
    for suite in [
        SuiteId::MlDsa65,
        SuiteId::MlDsa87,
        SuiteId::SlhDsaShake256f,
        SuiteId::HybridMlDsa65SlhDsa128s,
    ] {
        admit_param_change(
            ParameterKey::DefaultSignatureSuite,
            Amount::from_u64(u64::from(suite.to_byte())),
        )
        .unwrap();
    }
}

// --- CNS-4: no governable parameter mints ---

#[test]
fn cns4_every_governable_parameter_is_classified_and_none_mints() {
    // No key this binary defines touches issuance, so the promise holds by
    // construction and no crafted value of a defined key can break it. What
    // can break it is a new key nobody classified, which the constitution
    // refuses; this test fails as soon as such a key joins `ALL_KEYS`.
    for key in ALL_KEYS {
        let bounds = key.bounds();
        for value in [bounds.min, bounds.default, bounds.max] {
            admit_param_change(*key, value).unwrap_or_else(|e| panic!("{}: {e}", key.label()));
        }
    }
}

// --- CNS-5: council powers expire ---

#[test]
fn cns5_a_council_power_must_carry_an_expiry_within_the_term_bounds() {
    const GRANTED: u64 = 7;
    assert_eq!(MIN_COUNCIL_TERM_BLOCKS, 2 * MIN_UPGRADE_LEAD_BLOCKS);
    assert_eq!(MAX_COUNCIL_TERM_BLOCKS, MAX_SCHEDULE_HORIZON_BLOCKS);
    refused_by(admit_council_term(GRANTED, 0), "CNS-5");
    refused_by(
        admit_council_term(GRANTED, GRANTED + MIN_COUNCIL_TERM_BLOCKS - 1),
        "CNS-5",
    );
    refused_by(
        admit_council_term(GRANTED, GRANTED + MAX_COUNCIL_TERM_BLOCKS + 1),
        "CNS-5",
    );
    refused_by(admit_council_term(GRANTED, u64::MAX), "CNS-5");
    admit_council_term(GRANTED, GRANTED + MIN_COUNCIL_TERM_BLOCKS).unwrap();
    admit_council_term(GRANTED, GRANTED + MAX_COUNCIL_TERM_BLOCKS).unwrap();
}

#[test]
fn cns5_a_council_act_at_or_after_the_expiry_is_refused() {
    const EXPIRES: u64 = 5_000_000;
    admit_council_action(EXPIRES, EXPIRES - 1).unwrap();
    refused_by(admit_council_action(EXPIRES, EXPIRES), "CNS-5");
    refused_by(admit_council_action(EXPIRES, EXPIRES + 1), "CNS-5");
    refused_by(admit_council_action(EXPIRES, u64::MAX), "CNS-5");
    refused_by(admit_council_action(0, 0), "CNS-5");
}
