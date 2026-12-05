//! Genesis configuration tests.
//!
//! The property that matters for a multi-node deployment is reproducibility:
//! the same config must yield the same genesis block and state root on every
//! machine, regardless of how the JSON happens to be ordered or formatted.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use primitive_types::U256;
use std::sync::Arc;

use custom_l1_node::consensus::{Chain, ChainConfig};
use custom_l1_node::genesis::{Allocation, GenesisConfig, SuiteDeprecationGenesis};
use custom_l1_node::state::{Account, StateDB};
use custom_l1_node::upgrade::{FeatureSet, ProtocolUpgrade};

use tempfile::TempDir;

fn allocation(byte: u8, balance: u64) -> Allocation {
    Allocation {
        address: hex::encode([byte; 32]),
        balance: primitive_types::U256::from(balance),
    }
}

fn config() -> GenesisConfig {
    GenesisConfig {
        chain_id: "l1-testnet-1".to_string(),
        timestamp: 1_756_252_800,
        difficulty_bits: 12,
        pow_limit_bits: 12,
        allocations: vec![allocation(1, 1_000_000), allocation(2, 500_000)],
        // No oracle: these tests pin the state root a network without one has,
        // which is exactly the property the oracle layer must not disturb.
        oracle: None,
        // Nor a sealed-mempool committee, for the same reason: a chain without
        // one must have the state root it had before the subsystem existed.
        sealed: None,
        // Nor a treasury. Same reason again, and it is the reason these tests
        // are worth having: the state root pinned below is the one a chain
        // configured without any of these three has, and every one of them
        // must be able to be absent without disturbing it.
        treasury: None,
        protocol_upgrades: Vec::new(),
        suite_deprecations: Vec::new(),
        security_council: None,
        shielded_activation_height: None,
        bft: None,
    }
}

fn open_state() -> (Arc<StateDB>, TempDir) {
    let dir = TempDir::new().expect("temp dir");
    let db = StateDB::open(dir.path()).expect("open state");
    (Arc::new(db), dir)
}

// ---------------------------------------------------------------------------
// reproducibility
// ---------------------------------------------------------------------------

#[test]
fn allocation_order_does_not_affect_the_genesis_block() {
    let forward = config();
    let mut reversed = config();
    reversed.allocations.reverse();

    // Operators edit this file by hand; ordering must not matter.
    assert_eq!(
        forward.state_root().expect("root"),
        reversed.state_root().expect("root")
    );
    assert_eq!(
        forward.genesis_block().expect("block").header.id(),
        reversed.genesis_block().expect("block").header.id()
    );
}

#[test]
fn json_round_trip_preserves_the_genesis_block() {
    let original = config();
    let json = original.to_json().expect("serialize");
    let parsed = GenesisConfig::from_json(&json).expect("parse");

    assert_eq!(parsed, original);
    assert_eq!(
        parsed.genesis_block().expect("block").header.id(),
        original.genesis_block().expect("block").header.id()
    );
}

#[test]
fn different_chain_ids_produce_different_genesis_blocks() {
    let first = config();
    let mut second = config();
    second.chain_id = "l1-testnet-2".to_string();

    // Identical allocations and timestamp; only the chain id differs. The two
    // networks must not share a genesis block.
    assert_eq!(
        first.state_root().expect("root"),
        second.state_root().expect("root"),
        "state is identical"
    );
    assert_ne!(
        first.genesis_block().expect("block").header.id(),
        second.genesis_block().expect("block").header.id(),
        "chain id must be bound into the genesis hash"
    );
}

#[test]
fn a_genesis_that_names_no_shielded_activation_keeps_the_pool_off() {
    // P4 (Eric 2026-11-24): the pool runs only where a genesis turns it on by
    // name. A genesis file that lost the field, or a tool that never wrote it,
    // fails closed: no join-split executes at any height.
    let unnamed = config();
    assert_eq!(unnamed.shielded_activation_height, None);
    assert_eq!(
        unnamed.shielded_activation(),
        custom_l1_node::state::context::SHIELDED_NEVER
    );
    let context = custom_l1_node::state::context::BlockContext::at_height(1)
        .with_shielded_activation(unnamed.shielded_activation());
    assert!(!context.shielded_active(), "an unnamed pool must not run");
}

#[test]
fn the_shielded_activation_is_bound_into_the_genesis_only_when_named() {
    // ADR-037. Absent, the id is what it was before the field existed, so
    // the running testnet keeps its genesis; named, it is committed, so two
    // operators who disagree about the pool disagree about block zero.
    let id = |c: &GenesisConfig| c.genesis_block().expect("block").header.id();
    let unnamed = config();
    let mut zero = config();
    zero.shielded_activation_height = Some(0);
    let mut never = config();
    never.shielded_activation_height = Some(u64::MAX);

    assert_eq!(zero.shielded_activation(), 0);
    assert_eq!(never.shielded_activation(), u64::MAX);
    assert_ne!(id(&unnamed), id(&never));
    assert_ne!(id(&zero), id(&never));
    assert_ne!(
        id(&unnamed),
        id(&zero),
        "naming it at all is a different genesis"
    );

    // And it survives the JSON a genesis ceremony writes.
    let json = serde_json::to_string(&never).expect("json");
    let parsed: GenesisConfig = serde_json::from_str(&json).expect("parse");
    assert_eq!(id(&parsed), id(&never));
    assert!(
        !serde_json::to_string(&unnamed)
            .expect("json")
            .contains("shielded")
    );
}

#[test]
fn changing_an_allocation_changes_the_genesis_block() {
    let base = config();
    let mut altered = config();
    altered.allocations[0].balance += primitive_types::U256::from(1);

    assert_ne!(
        base.state_root().expect("root"),
        altered.state_root().expect("root")
    );
    assert_ne!(
        base.genesis_block().expect("block").header.id(),
        altered.genesis_block().expect("block").header.id()
    );
}

// ---------------------------------------------------------------------------
// validation
// ---------------------------------------------------------------------------

#[test]
fn a_difficulty_floor_harder_than_genesis_is_rejected() {
    let mut invalid = config();
    // A floor of 20 bits with a 12-bit start would make genesis itself violate
    // the network's own rules.
    invalid.pow_limit_bits = 20;
    assert!(invalid.validate().is_err());
}

#[test]
fn a_dag_bft_genesis_with_any_difficulty_is_rejected() {
    // Each DAG-BFT block adds 2^difficulty_bits of work and nothing verifies
    // it, so a hard target only brings total work closer to saturation, the
    // failure that halted maya-testnet-1 (ADR-035).
    let bft = serde_json::from_value(serde_json::json!({ "validators": [] })).unwrap();
    let mut invalid = config();
    invalid.bft = Some(bft);
    let error = invalid
        .validate()
        .expect_err("12-bit DAG-BFT genesis accepted");
    assert!(error.to_string().contains("difficulty_bits"), "{error}");

    // At zero the difficulty rule has nothing to say; any other complaint
    // (here, the empty committee) is not about difficulty.
    invalid.difficulty_bits = 0;
    invalid.pow_limit_bits = 0;
    if let Err(other) = invalid.validate() {
        assert!(!other.to_string().contains("difficulty_bits"), "{other}");
    }
}

#[test]
fn duplicate_allocations_are_rejected() {
    let mut invalid = config();
    invalid.allocations.push(allocation(1, 42));
    // Two entries for one address would make the balance order-dependent.
    assert!(invalid.validate().is_err());
}

#[test]
fn a_malformed_address_is_rejected() {
    let mut invalid = config();
    invalid.allocations[0].address = "not-hex".to_string();
    assert!(invalid.validate().is_err());

    let mut short = config();
    short.allocations[0].address = "aabb".to_string();
    assert!(short.validate().is_err());
}

#[test]
fn an_empty_chain_id_is_rejected() {
    let mut invalid = config();
    invalid.chain_id = String::new();
    assert!(invalid.validate().is_err());
}

#[test]
fn an_overflowing_total_allocation_is_rejected() {
    let mut invalid = config();
    // ADR-046: allocations are 256-bit; the total overflows past 2^256 - 1.
    let mut max = allocation(1, 0);
    max.balance = primitive_types::U256::MAX;
    invalid.allocations = vec![max, allocation(2, 1)];
    assert!(invalid.validate().is_err());
}

#[test]
fn malformed_json_is_rejected() {
    assert!(GenesisConfig::from_json("{").is_err());
    assert!(GenesisConfig::from_json("{}").is_err());
}

// ---------------------------------------------------------------------------
// seeding
// ---------------------------------------------------------------------------

#[test]
fn seeding_writes_allocations_and_matches_the_declared_root() {
    let (state, _dir) = open_state();
    let config = config();

    let root = config.seed_state(&state).expect("seed");

    assert_eq!(root, config.state_root().expect("root"));
    assert_eq!(
        state.get_account(&[1u8; 32]),
        Ok(Account {
            balance: U256::from(1_000_000),
            nonce: 0
        })
    );
    assert_eq!(
        state.get_account(&[2u8; 32]),
        Ok(Account {
            balance: U256::from(500_000),
            nonce: 0
        })
    );
}

#[test]
fn seeding_is_idempotent_across_restarts() {
    let (state, _dir) = open_state();
    let config = config();

    let first = config.seed_state(&state).expect("first seed");
    // A node restart re-runs seeding; it must not double-credit anyone.
    let second = config.seed_state(&state).expect("second seed");

    assert_eq!(first, second);
    assert_eq!(
        state
            .get_account(&[1u8; 32])
            .map(|a| u64::try_from(a.balance).expect("fits u64")),
        Ok(1_000_000)
    );
}

#[test]
fn an_empty_allocation_set_is_valid() {
    let mut empty = config();
    empty.allocations.clear();

    assert!(empty.validate().is_ok());
    assert_eq!(empty.state_root().expect("root"), [0u8; 32]);
}

// ---------------------------------------------------------------------------
// integration with the chain
// ---------------------------------------------------------------------------

#[test]
fn a_chain_built_from_genesis_starts_at_height_zero() {
    let (state, _dir) = open_state();
    let config = config();
    config.seed_state(&state).expect("seed");

    let genesis_block = config.genesis_block().expect("block");
    let genesis_id = genesis_block.header.id();

    let chain = Chain::open(
        Arc::clone(&state),
        genesis_block,
        ChainConfig::with_pow_limit(config.pow_limit()),
    )
    .expect("open chain");

    assert_eq!(chain.height(), 0);
    assert_eq!(chain.tip(), genesis_id);
    assert_eq!(chain.genesis(), genesis_id);

    // The header commits to the state actually on disk.
    assert_eq!(
        chain.get(&genesis_id).expect("record").header.state_root,
        state.state_root().expect("root")
    );
}

#[test]
fn the_next_target_after_genesis_is_the_genesis_target() {
    let (state, _dir) = open_state();
    let config = config();
    config.seed_state(&state).expect("seed");

    let genesis_block = config.genesis_block().expect("block");
    let expected = genesis_block.header.difficulty_target;
    let chain = Chain::open(
        state,
        genesis_block,
        ChainConfig::with_pow_limit(config.pow_limit()),
    )
    .expect("open chain");

    // Difficulty is inherited until the first retarget height.
    assert_eq!(chain.next_target(&chain.tip()), Ok(expected));
}

#[test]
fn a_chain_runs_every_block_under_its_genesis_shielded_activation() {
    use custom_l1_node::consensus::chain::{Chain, ChainConfig};

    let mut never = config();
    never.shielded_activation_height = Some(u64::MAX);
    let (state, _dir) = open_state();
    never.seed_state(&state).expect("seed");
    let chain = Chain::open(
        state,
        never.genesis_block().expect("block"),
        ChainConfig::without_pow_verification()
            .with_shielded_activation(never.shielded_activation()),
    )
    .expect("open");
    for height in [1, 1_000, u64::MAX - 1] {
        assert!(
            !chain.context_at(height).expect("context").shielded_active(),
            "height {height}"
        );
    }
}

#[test]
fn a_bft_genesis_keeps_the_fixed_target_and_its_shielded_activation() {
    // The node and the CLI both take their rules from `chain_config`. A merge
    // once nearly replaced ADR-035's fixed target with plain
    // `without_pow_verification` there, which would have brought back the
    // total-work saturation that halted maya-testnet-1 at 12,530.
    let mut bft = config();
    bft.bft = Some(serde_json::from_str(r#"{"validators": []}"#).expect("bft section"));
    bft.shielded_activation_height = Some(u64::MAX);
    let rules = bft.chain_config().expect("rules");
    assert!(rules.fixed_target, "DAG-BFT must keep the genesis target");
    assert!(!rules.verify_pow);
    assert_eq!(rules.shielded_activation, u64::MAX);

    let pow = config().chain_config().expect("rules");
    assert!(!pow.fixed_target && pow.verify_pow);
}

// ---------------------------------------------------------------------------
// upgrade levers in the genesis id (ADR-082)
// ---------------------------------------------------------------------------

fn genesis_id(config: &GenesisConfig) -> [u8; 32] {
    config.genesis_block().expect("block").header.id()
}

#[test]
fn the_upgrade_schedule_suite_deprecations_and_pow_floor_each_change_the_id() {
    let plain = config();
    let mut scheduled = config();
    scheduled.protocol_upgrades = vec![ProtocolUpgrade {
        version: 2,
        features: FeatureSet::default(),
        binary_hash: [0; 32],
        rules_digest: [0x72; 32],
        vectors_root: [0; 32],
        vectors_len: 0,
        shadow_blocks: 0,
        activation_height: 100,
    }];
    let mut sunset = config();
    sunset.suite_deprecations = vec![SuiteDeprecationGenesis {
        suite: 0x10,
        announced_at: 100,
        sunset_height: 1_000_100,
        emergency: false,
    }];
    let mut floor = config();
    floor.pow_limit_bits = 8;
    // The release an upgrade names is part of what genesis commits to (ADR-155).
    let mut named = scheduled.clone();
    named.protocol_upgrades[0].binary_hash = [0x5a; 32];

    let ids = [
        genesis_id(&plain),
        genesis_id(&scheduled),
        genesis_id(&sunset),
        genesis_id(&floor),
        genesis_id(&named),
    ];
    for (i, a) in ids.iter().enumerate() {
        for b in &ids[i + 1..] {
            assert_ne!(a, b, "two levers gave the same genesis id");
        }
    }
}

#[test]
fn every_field_of_a_genesis_upgrade_changes_the_id() {
    // The `up:v` re-cut (hooks X12, X13 and the shadow-run rider): the rules
    // digest and the vector log are committed from block 0. A field the id
    // left out could differ between two nodes that agree on the genesis.
    let mut base = config();
    base.protocol_upgrades = vec![ProtocolUpgrade::new(2, 100, [0x72; 32])];
    let variants: Vec<(&str, ProtocolUpgrade)> = {
        let u = base.protocol_upgrades[0];
        vec![
            ("version", ProtocolUpgrade { version: 3, ..u }),
            (
                "activation_height",
                ProtocolUpgrade {
                    activation_height: 101,
                    ..u
                },
            ),
            (
                "features",
                ProtocolUpgrade {
                    features: FeatureSet(FeatureSet::DVP),
                    ..u
                },
            ),
            (
                "binary_hash",
                ProtocolUpgrade {
                    binary_hash: [0x5a; 32],
                    ..u
                },
            ),
            (
                "rules_digest",
                ProtocolUpgrade {
                    rules_digest: [0x73; 32],
                    ..u
                },
            ),
            (
                "vectors_root and vectors_len",
                ProtocolUpgrade {
                    vectors_root: [0x11; 32],
                    vectors_len: 221,
                    ..u
                },
            ),
            (
                "vectors_len",
                ProtocolUpgrade {
                    vectors_root: [0x11; 32],
                    vectors_len: 222,
                    ..u
                },
            ),
        ]
    };
    let mut ids = vec![("base", genesis_id(&base))];
    for (field, upgrade) in variants {
        let mut changed = base.clone();
        changed.protocol_upgrades = vec![upgrade];
        ids.push((field, genesis_id(&changed)));
    }
    for (i, (a_name, a)) in ids.iter().enumerate() {
        for (b_name, b) in &ids[i + 1..] {
            assert_ne!(a, b, "{a_name} and {b_name} gave the same genesis id");
        }
    }
    // `shadow_blocks`: a genesis carrying a non-zero value is refused before
    // a block is built, so it is pinned on the commitment the genesis id is
    // built from, which hashes without validating. An id that ignored it
    // would let two nodes disagree on a field the id claims to cover.
    let mut shadow = base.clone();
    shadow.protocol_upgrades = vec![ProtocolUpgrade {
        shadow_blocks: 1,
        ..base.protocol_upgrades[0]
    }];
    assert!(
        shadow.genesis_block().is_err(),
        "a shadow run is refused at genesis"
    );
    assert_ne!(
        base.chain_id_commitment(),
        shadow.chain_id_commitment(),
        "shadow_blocks left the genesis commitment unchanged"
    );
}

#[test]
fn a_genesis_upgrade_without_a_rules_digest_or_with_a_shadow_run_is_refused() {
    let mut unnamed = config();
    unnamed.protocol_upgrades = vec![ProtocolUpgrade::new(2, 100, [0; 32])];
    let err = unnamed
        .validate()
        .expect_err("a zero rules digest is refused");
    assert!(err.to_string().contains("no rules digest"), "{err}");

    let mut shadow = config();
    shadow.protocol_upgrades = vec![ProtocolUpgrade {
        shadow_blocks: 10,
        ..ProtocolUpgrade::new(2, 100, [0x72; 32])
    }];
    let err = shadow.validate().expect_err("a shadow run is refused");
    assert!(err.to_string().contains("shadow run"), "{err}");

    let mut half_log = config();
    half_log.protocol_upgrades = vec![ProtocolUpgrade {
        vectors_root: [0x11; 32],
        ..ProtocolUpgrade::new(2, 100, [0x72; 32])
    }];
    assert!(half_log.validate().is_err(), "a root without a length");
}

#[test]
fn the_upgrade_schedule_is_bound_in_whatever_order_the_file_lists_it() {
    let upgrade = |version, activation_height| ProtocolUpgrade {
        version,
        activation_height,
        features: FeatureSet::default(),
        binary_hash: [0; 32],
        rules_digest: [0x72; 32],
        vectors_root: [0; 32],
        vectors_len: 0,
        shadow_blocks: 0,
    };
    let mut forward = config();
    forward.protocol_upgrades = vec![upgrade(2, 10), upgrade(3, 20)];
    let mut reversed = config();
    reversed.protocol_upgrades = vec![upgrade(3, 20), upgrade(2, 10)];
    assert_eq!(genesis_id(&forward), genesis_id(&reversed));
}

#[test]
fn a_genesis_names_only_valid_suite_deprecations() {
    let mut config = config();
    config.suite_deprecations = vec![SuiteDeprecationGenesis {
        suite: 0x02,
        announced_at: 100,
        sunset_height: 1_000_100,
        emergency: false,
    }];
    assert!(config.validate().is_err(), "unknown suite byte");
    config.suite_deprecations[0].suite = 0x10;
    config.suite_deprecations[0].sunset_height = 50;
    assert!(config.validate().is_err(), "sunset before announcement");
    config.suite_deprecations[0].sunset_height = 1_000_100;
    assert!(config.validate().is_ok());

    assert_eq!(
        config.suite_sunsets().expect("sunsets").entries().count(),
        1
    );
}

#[test]
fn a_genesis_that_retires_a_whole_family_is_refused() {
    // CNS-3 on the genesis path. Every later schedule entry is judged against
    // the sunsets genesis seeds, so a genesis that already broke the family
    // floor would leave governance no sunset it could ever add.
    let mut config = config();
    let sunset = |suite: u8, emergency: bool| SuiteDeprecationGenesis {
        suite,
        announced_at: 100,
        sunset_height: 1_000_100,
        emergency,
    };
    config.suite_deprecations = vec![sunset(0x20, false), sunset(0x21, false)];
    let refused = config.validate().expect_err("both SLH-DSA suites retired");
    assert!(refused.to_string().contains("CNS-3"), "{refused}");
    assert!(config.suite_sunsets().is_err());
    // The emergency flag does not lift the floor either.
    config.suite_deprecations = vec![sunset(0x20, true), sunset(0x21, true)];
    assert!(config.validate().is_err(), "emergency sunsets of a family");
    // One suite of the family may go.
    config.suite_deprecations = vec![sunset(0x20, false)];
    config.validate().expect("one SLH-DSA suite left");
}

#[test]
fn a_genesis_names_only_implemented_feature_bits() {
    // Admission and stored records accept bits this binary cannot execute
    // (ADR-082 amendment), but a genesis is written for this binary: an entry
    // naming one is a mistake, refused at boot rather than halting later.
    let entry = |features| ProtocolUpgrade {
        version: 2,
        activation_height: 100,
        features: FeatureSet(features),
        binary_hash: [0; 32],
        rules_digest: [0x72; 32],
        vectors_root: [0; 32],
        vectors_len: 0,
        shadow_blocks: 0,
    };
    for bad in [
        FeatureSet::ZKML,
        1 << 63,
        1 << 127,
        FeatureSet::IOT | FeatureSet::ZKML,
    ] {
        let mut config = config();
        config.protocol_upgrades = vec![entry(bad)];
        assert!(config.validate().is_err(), "{bad:#x} validated");
        assert!(config.seeded_records().is_err(), "{bad:#x} seeded");
    }
    let mut config = config();
    config.protocol_upgrades = vec![entry(FeatureSet::IMPLEMENTED)];
    assert!(config.validate().is_ok());
    assert!(config.seeded_records().is_ok());
}

/// Genesis id of a DAG-BFT genesis with no upgrade levers (ADR-082). A golden
/// value: a change here means every existing BFT genesis changed identity.
const PINNED_BFT_EMPTY_LEVERS_ID: &str =
    "fb6a41f4e8bd082cb6f4cff551cb31676e06a73796da0515e982c34d820f498e";

#[test]
fn a_bft_genesis_with_empty_levers_has_its_pinned_id() {
    let mut bft = config();
    bft.difficulty_bits = 0;
    bft.pow_limit_bits = 0;
    bft.bft = Some(serde_json::from_str(r#"{"validators": []}"#).expect("bft section"));
    assert!(bft.protocol_upgrades.is_empty() && bft.suite_deprecations.is_empty());
    assert_eq!(hex::encode(genesis_id(&bft)), PINNED_BFT_EMPTY_LEVERS_ID);
}
