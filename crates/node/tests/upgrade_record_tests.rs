//! The upgrade record has room to grow (ADR-155, G21 and NEW-3): an upgrade
//! names the hash of the release that implements it, and the feature set is
//! 128 bits wide, so features past bit 63 need no new record kind.
//!
//! The one re-cut before genesis (spec/05 CON-14, ADR-155 amendment
//! 2026-12-06) adds the rules digest (hook X12), the conformance-vector log
//! (hook X13) and the shadow-run length (the shadow-run rider): 141 bytes,
//! still layout 1.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use custom_l1_node::core::codec::ByteReader;
use custom_l1_node::core::governance_payload::ScheduleUpgrade;
use custom_l1_node::state::StateDB;
use custom_l1_node::state::upgrades::{
    UPGRADE_PREFIX, VERSION_RECORD_LEN, decode_version, encode_version, version_key,
};
use custom_l1_node::upgrade::{FeatureSet, ProtocolUpgrade};
use tempfile::TempDir;

mod common;

const RELEASE: [u8; 32] = [0x5a; 32];
const RULES: [u8; 32] = [0x72; 32];
const VECTORS: [u8; 32] = [0x11; 32];

/// An entry with every field set to a distinct, non-zero value.
fn full_entry() -> ProtocolUpgrade {
    ProtocolUpgrade {
        version: 2,
        activation_height: 500,
        features: FeatureSet(1 << 90),
        binary_hash: RELEASE,
        rules_digest: RULES,
        vectors_root: VECTORS,
        vectors_len: 221,
        shadow_blocks: 0,
    }
}

#[test]
fn a_feature_set_holds_bits_past_sixty_three() {
    let wide = FeatureSet(FeatureSet::DVP | 1 << 100);
    assert!(wide.contains(1 << 100));
    assert!(!wide.is_known(), "bit 100 names no feature in this build");
    assert_eq!(wide.unimplemented(), 1 << 100);
}

#[test]
fn a_scheduled_upgrade_names_its_release_and_rules_and_round_trips() {
    let upgrade = ScheduleUpgrade {
        version: 3,
        activation_height: 1_000_000,
        features: FeatureSet(FeatureSet::DVP | 1 << 127),
        binary_hash: RELEASE,
        rules_digest: RULES,
        vectors_root: VECTORS,
        vectors_len: 221,
        shadow_blocks: 7,
        sunsets: vec![],
    };
    let mut bytes = Vec::new();
    upgrade.encode_into(&mut bytes);
    // version, height, 16-byte features, release hash, rules digest, vector
    // root, vector length, shadow blocks, sunset count.
    assert_eq!(bytes.len(), 4 + 8 + 16 + 32 + 32 + 32 + 8 + 8 + 8);
    let mut reader = ByteReader::new(&bytes);
    assert_eq!(ScheduleUpgrade::decode(&mut reader).unwrap(), upgrade);
    reader.finish().unwrap();
    // A proposal cut before the re-cut is short and refused, never read as
    // one with zero fields.
    let old = &bytes[..4 + 8 + 16 + 32 + 8];
    assert!(ScheduleUpgrade::decode(&mut ByteReader::new(old)).is_err());
}

#[test]
fn a_genesis_upgrade_reads_its_hashes_as_hex_and_defaults_to_none() {
    let named: ProtocolUpgrade = serde_json::from_str(&format!(
        r#"{{"version": 2, "activation_height": 10, "features": 1, "binary_hash": "{}",
            "rules_digest": "{}", "vectors_root": "{}", "vectors_len": 221}}"#,
        hex::encode(RELEASE),
        hex::encode(RULES),
        hex::encode(VECTORS),
    ))
    .unwrap();
    assert_eq!(named.binary_hash, RELEASE);
    assert_eq!(named.rules_digest, RULES);
    assert_eq!(named.vectors_root, VECTORS);
    assert_eq!(named.vectors_len, 221);
    assert_eq!(named.shadow_blocks, 0);
    assert_eq!(named.features, FeatureSet(FeatureSet::DVP));
    let unnamed: ProtocolUpgrade =
        serde_json::from_str(r#"{"version": 2, "activation_height": 10}"#).unwrap();
    assert_eq!(unnamed.binary_hash, [0; 32], "zero: no release named");
    assert_eq!(
        unnamed.rules_digest, [0; 32],
        "absent reads as zero, which the schedule then refuses"
    );
    assert!(unnamed.check_format().is_err());
    let wide: ProtocolUpgrade = serde_json::from_str(
        r#"{"version": 2, "activation_height": 10, "features": 340282366920938463463374607431768211455}"#,
    )
    .unwrap();
    assert_eq!(wide.features, FeatureSet(u128::MAX));
}

#[test]
fn a_stored_record_round_trips_and_one_of_another_layout_is_refused() {
    let entry = full_entry();
    let dir = TempDir::new().unwrap();
    let state = StateDB::open(dir.path()).unwrap();
    let record = common::version_record(&entry);
    assert_eq!(record.len(), 141, "1 + 4 + 8 + 16 + 32 + 32 + 32 + 8 + 8");
    assert_eq!(VERSION_RECORD_LEN, 141);
    assert_eq!(
        encode_version(&entry),
        record,
        "the node writes the layout spec/05 CON-14 states"
    );
    assert_eq!(decode_version(&record).unwrap(), entry);
    state.raw_put_for_test(&version_key(2), &record).unwrap();
    assert_eq!(
        state.effective_schedule().unwrap().upgrades.entries(),
        &[entry],
        "every field and the high bit survive the store"
    );
    let mut other_layout = record.clone();
    other_layout[0] = 2;
    state
        .raw_put_for_test(&version_key(2), &other_layout)
        .unwrap();
    assert!(state.effective_schedule().is_err());
    // The 61-byte record of the first cut is refused, never read as this one.
    state
        .raw_put_for_test(&version_key(2), &record[..61])
        .unwrap();
    assert!(state.effective_schedule().is_err());
}

#[test]
fn a_stored_version_entry_with_a_zero_rules_digest_is_refused() {
    let unnamed = ProtocolUpgrade {
        rules_digest: [0; 32],
        ..full_entry()
    };
    let dir = TempDir::new().unwrap();
    let state = StateDB::open(dir.path()).unwrap();
    state
        .raw_put_for_test(&version_key(2), &common::version_record(&unnamed))
        .unwrap();
    let err = state.effective_schedule().unwrap_err();
    assert!(err.to_string().contains("no rules digest"), "{err}");
}

#[test]
fn every_field_reaches_the_stored_bytes() {
    let base = encode_version(&full_entry());
    let changed = [
        ProtocolUpgrade {
            version: 3,
            ..full_entry()
        },
        ProtocolUpgrade {
            activation_height: 501,
            ..full_entry()
        },
        ProtocolUpgrade {
            features: FeatureSet(1 << 91),
            ..full_entry()
        },
        ProtocolUpgrade {
            binary_hash: [0x5b; 32],
            ..full_entry()
        },
        ProtocolUpgrade {
            rules_digest: [0x73; 32],
            ..full_entry()
        },
        ProtocolUpgrade {
            vectors_root: [0x12; 32],
            ..full_entry()
        },
        ProtocolUpgrade {
            vectors_len: 222,
            ..full_entry()
        },
        ProtocolUpgrade {
            shadow_blocks: 1,
            ..full_entry()
        },
    ];
    for entry in changed {
        let bytes = encode_version(&entry);
        assert_ne!(bytes, base, "{entry:?}");
        assert_eq!(decode_version(&bytes).unwrap(), entry);
    }
}

#[test]
fn a_reserved_upgrade_kind_in_state_is_a_decode_error_never_a_sunset() {
    // F3: the schedule reader dispatches on the byte after `up:`. `e`
    // (erratum, X13) and `x` (successor, X17) are reserved in spec/11 R7 and
    // no binary writes them; a key under either must stop the reader, never
    // be read as a sunset record, which a key such as `up:succ` would be.
    for kind in [b'e', b'x'] {
        let dir = TempDir::new().unwrap();
        let state = StateDB::open(dir.path()).unwrap();
        let mut key = UPGRADE_PREFIX.to_vec();
        key.push(kind);
        key.extend_from_slice(b"ucc");
        // Bytes a sunset decoder would accept (17 bytes), so only the kind
        // dispatch can refuse them.
        state.raw_put_for_test(&key, &[0; 17]).unwrap();
        let err = state.effective_schedule().unwrap_err();
        assert!(
            err.to_string().contains("unknown upgrade-schedule record"),
            "kind {}: {err}",
            char::from(kind)
        );
    }
}
