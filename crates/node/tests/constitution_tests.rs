//! The compiled constitution (spec/11 R13, CNS-1..CNS-5, invariant 35): each
//! promise refuses a crafted schedule entry, parameter change or council
//! action that would break it.
//!
//! Every check is pure, so these tests call the admission functions directly
//! and, where a promise is enforced on a live path, through that path
//! (`EffectiveSchedule::admit`, which both governance and the council use).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use custom_l1_node::crypto::suites::{SuiteSunset, SuiteSunsets};
use custom_l1_node::error::NodeError;
use custom_l1_node::state::constitution::ChainRule;
use custom_l1_node::state::upgrades::{EffectiveSchedule, ScheduleRequest, SunsetSpec};
use custom_l1_node::upgrade::{FeatureSet, UpgradeSchedule};
use maya_crypto_pq::agility::{MIN_EMERGENCY_WINDOW, MIN_MIGRATION_WINDOW};
use maya_crypto_pq::suite::SuiteId;
use maya_governance::limits::MIN_UPGRADE_LEAD_BLOCKS;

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

// --- CNS-3: a sunset never leaves a post-quantum family without a live suite,
// except an emergency that retires the broken one while the other lives. ---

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
fn cns3_an_emergency_may_retire_the_broken_family_while_the_other_lives() {
    // A break of the hash-based assumption is answered at once; ML-DSA stays.
    let request = sunsets(vec![
        spec(SuiteId::SlhDsaSha2_128s, true),
        spec(SuiteId::SlhDsaShake256f, true),
    ]);
    admit(&empty_schedule(), &request, SuiteId::MlDsa87).unwrap();
}
