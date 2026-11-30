//! The reservation registry (`spec/11-registry.md`, ADR-156) against the
//! decoders that read each number space.
//!
//! The registry lists every value of every space with a status. These tests
//! parse it and require the decoder on this branch to accept exactly the
//! `live` values and refuse every other one (REG-1, REG-5), the rows to cover
//! each space once (REG-2), domain strings to be distinct (REG-3), and
//! reserved prefixes to stay clear of every live or claimed one (REG-4).
//!
//! A PR that makes a value live flips its row in the same commit; one that
//! takes a number without touching the registry fails here. Spaces whose
//! decoder is not on master yet (authorization kinds, evidence kinds, hash
//! ids) are checked for coverage only, and the PR that lands each decoder
//! adds its check below.
//!
//! The refusal checks match on error text, because every decoder here returns
//! `NodeError::Decode(String)`: an unknown value and a truncated frame are the
//! same variant, and the message is what tells them apart.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::PathBuf;

use custom_l1_node::core::codec::ByteReader;
use custom_l1_node::core::{Transaction, TxKind};
use custom_l1_node::state::StateDB;
use custom_l1_node::state::commitments::{LOCAL_ONLY_PREFIXES, committed_prefixes};
use custom_l1_node::state::proof::{LAYER_ORDER, StateLayer};
use custom_l1_node::state::upgrades::UPGRADE_PREFIX;
use custom_l1_node::upgrade::FeatureSet;
use tempfile::TempDir;

const STATUSES: &[&str] = &[
    "live",
    "pending",
    "claimed",
    "reserved",
    "released",
    "retired",
    "never",
    "unassigned",
];

/// Column holding the status in every registry table.
const STATUS: usize = 2;

fn registry_text() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/11-registry.md");
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// The body rows of the table introduced by `<!-- registry:<name> -->`, each
/// cell trimmed and stripped of backticks.
fn table(name: &str) -> Vec<Vec<String>> {
    let text = registry_text();
    let marker = format!("<!-- registry:{name} -->");
    let mut lines = text.lines().skip_while(|l| l.trim() != marker);
    assert!(
        lines.next().is_some(),
        "no `{marker}` in spec/11-registry.md"
    );
    let header = lines.next().expect("table header");
    assert!(
        header.starts_with('|'),
        "{marker} is not followed by a table"
    );
    let separator = lines.next().expect("table separator");
    assert!(separator.starts_with("|---"), "{marker}: no separator row");
    let rows: Vec<Vec<String>> = lines
        .take_while(|l| l.starts_with('|'))
        .map(|l| {
            l.trim()
                .trim_matches('|')
                .split('|')
                .map(|c| c.trim().replace('`', ""))
                .collect()
        })
        .collect();
    assert!(!rows.is_empty(), "{marker}: empty table");
    for row in &rows {
        assert!(
            STATUSES.contains(&row[STATUS].as_str()),
            "{marker}: unknown status {:?} in {row:?}",
            row[STATUS]
        );
    }
    rows
}

/// `"54"` or `"55-68"` as an inclusive range.
fn range(cell: &str) -> (u32, u32) {
    let parse = |s: &str| {
        s.trim()
            .parse::<u32>()
            .unwrap_or_else(|_| panic!("not a number or range: {cell:?}"))
    };
    match cell.split_once('-') {
        Some((lo, hi)) => {
            let (lo, hi) = (parse(lo), parse(hi));
            assert!(lo <= hi, "descending range {cell:?}");
            (lo, hi)
        }
        None => {
            let v = parse(cell);
            (v, v)
        }
    }
}

/// Every value of a numeric table with its status, after checking that the
/// rows cover `0..=max` with each value exactly once (REG-2).
fn statuses(name: &str, max: u32) -> Vec<(u32, String, Vec<String>)> {
    let mut seen = vec![false; usize::try_from(max).unwrap() + 1];
    let mut out = Vec::new();
    for row in table(name) {
        let (lo, hi) = range(&row[0]);
        assert!(
            hi <= max,
            "registry:{name}: {} is outside 0..={max}",
            row[0]
        );
        for v in lo..=hi {
            let slot = &mut seen[usize::try_from(v).unwrap()];
            assert!(!*slot, "registry:{name}: value {v} is held by two rows");
            *slot = true;
            out.push((v, row[STATUS].clone(), row.clone()));
        }
    }
    let missing: Vec<usize> = (0..seen.len()).filter(|&i| !seen[i]).collect();
    assert!(
        missing.is_empty(),
        "registry:{name}: no row for {missing:?}"
    );
    out
}

#[test]
fn every_numeric_table_covers_its_space_once() {
    for (name, max) in [
        ("txkind", 255),
        ("layer", 255),
        ("feature", 127),
        ("wire", 255),
        ("txid", 255),
        ("auth", 255),
        ("evidence", 255),
        ("hashid", 15),
        ("annex", 255),
    ] {
        statuses(name, max);
    }
}

#[test]
fn payload_tags_decode_exactly_when_live() {
    for (tag, status, _) in statuses("txkind", 255) {
        let byte = [u8::try_from(tag).unwrap()];
        let refused = match TxKind::decode(&mut ByteReader::new(&byte)) {
            Ok(_) => false,
            Err(e) => format!("{e}").contains("unknown transaction payload tag"),
        };
        assert_eq!(
            refused,
            status != "live",
            "payload tag {tag} is `{status}` in the registry but the decoder {}",
            if refused { "refuses it" } else { "knows it" }
        );
    }
}

#[test]
fn state_layers_decode_exactly_when_live_with_the_listed_domain() {
    let mut live = 0;
    for (tag, status, row) in statuses("layer", 255) {
        let decoded = StateLayer::from_tag(u8::try_from(tag).unwrap());
        if status == "live" {
            live += 1;
            let layer = decoded.unwrap_or_else(|| panic!("layer {tag} is live but unknown"));
            assert_eq!(u32::from(layer.tag()), tag, "layer {tag} round trip");
            assert_eq!(format!("{layer:?}"), row[1], "layer {tag} name");
            assert_eq!(layer.domain(), row[3], "layer {tag} fold domain");
        } else {
            assert!(
                decoded.is_none(),
                "layer {tag} is `{status}` but from_tag decodes it"
            );
        }
    }
    assert_eq!(live, LAYER_ORDER.len(), "every live layer is folded");
}

#[test]
fn feature_bits_are_known_exactly_when_live() {
    // 64 bits on master, 128 once the versioned upgrade record lands: the
    // width follows the compiled type, so that PR needs no edit here.
    let width = u32::try_from(std::mem::size_of::<FeatureSet>() * 8).unwrap();
    assert!(width >= 64);
    for (bit, status, _) in statuses("feature", 127) {
        if bit >= width {
            assert_ne!(
                status, "live",
                "bit {bit} is live but the set has {width} bits"
            );
            continue;
        }
        let known = FeatureSet(1 << bit).is_known();
        assert_eq!(
            known,
            status == "live",
            "feature bit {bit} is `{status}` but is_known says {known}"
        );
    }
}

#[test]
fn wire_versions_decode_exactly_when_live() {
    for (version, status, _) in statuses("wire", 255) {
        let frame = [u8::try_from(version).unwrap()];
        let message = match Transaction::from_bytes(&frame) {
            Ok(_) => String::new(),
            Err(e) => format!("{e}"),
        };
        // A live version gets past the version byte and fails on the missing
        // body; every other one is refused at the version byte itself.
        let refused = message.contains("wire version");
        assert_eq!(
            refused,
            status != "live",
            "wire version {version} is `{status}`; decoder said {message:?}"
        );
        if status == "retired" {
            assert!(message.contains("predates"), "v{version}: {message}");
        }
    }
}

/// Whether the schedule reader refuses a record under `up:<kind>` as an
/// unknown kind (REG-5). A record of a live kind with a junk body may fail
/// too, but on its body, never as unknown.
fn schedule_refuses_kind(kind: u8) -> bool {
    let dir = TempDir::new().unwrap();
    let db = StateDB::open(dir.path()).unwrap();
    let mut key = UPGRADE_PREFIX.to_vec();
    key.extend_from_slice(&[kind, 0x30]);
    db.raw_put_for_test(&key, &[0u8; 20]).unwrap();
    match db.effective_schedule() {
        Ok(_) => false,
        Err(e) => format!("{e}").contains("unknown upgrade-schedule record"),
    }
}

#[test]
fn upgrade_record_kinds_are_read_exactly_when_live() {
    let rows = table("upkind");
    let mut listed = BTreeSet::new();
    for row in &rows {
        let bytes = row[0].as_bytes();
        assert_eq!(bytes.len(), 1, "an up: kind is one byte: {:?}", row[0]);
        assert!(
            listed.insert(bytes[0]),
            "up: kind {:?} listed twice",
            row[0]
        );
        assert_eq!(
            schedule_refuses_kind(bytes[0]),
            row[STATUS] != "live",
            "up: kind {:?} is `{}`",
            row[0],
            row[STATUS]
        );
    }
    // A sample of the unlisted bytes, which the registry calls unassigned.
    for kind in [0u8, b'a', b'z', 0xff] {
        assert!(!listed.contains(&kind));
        assert!(schedule_refuses_kind(kind), "unassigned up: kind {kind}");
    }
}

#[test]
fn every_domain_string_is_distinct() {
    let mut all = Vec::new();
    for row in table("layer") {
        if row[3] != "—" {
            all.push(row[3].clone());
        }
    }
    for row in table("domain") {
        all.push(row[0].clone());
    }
    let mut seen = BTreeSet::new();
    for domain in &all {
        assert!(!domain.is_empty());
        assert!(
            seen.insert(domain.as_str()),
            "domain {domain:?} appears twice"
        );
    }
    // A reserved layer domain must differ from every compiled one too, even
    // a compiled one the table has missed.
    for layer in LAYER_ORDER {
        assert!(seen.contains(layer.domain()), "{layer:?} domain not listed");
    }
}

#[test]
fn reserved_prefixes_clear_every_live_and_claimed_prefix() {
    // A prefix may be listed twice (under its layer in R2 and in R3); the
    // sets fold that. One listed as both reserved and held is a collision.
    let mut reserved = BTreeSet::new();
    let mut held: BTreeSet<String> = committed_prefixes()
        .chain(LOCAL_ONLY_PREFIXES.iter().copied())
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .collect();
    let listed = table("prefix")
        .into_iter()
        .map(|row| (row[0].clone(), row[STATUS].clone()))
        .chain(
            table("layer")
                .into_iter()
                .filter(|row| row[4] != "—")
                .map(|row| (row[4].clone(), row[STATUS].clone())),
        );
    for (prefix, status) in listed {
        match status.as_str() {
            "reserved" => reserved.insert(prefix),
            "claimed" | "live" | "pending" => held.insert(prefix),
            _ => false,
        };
    }
    assert!(!reserved.is_empty());
    for r in &reserved {
        for p in held.iter().chain(reserved.iter().filter(|p| *p != r)) {
            assert!(
                !r.starts_with(p.as_str()) && !p.starts_with(r.as_str()),
                "reserved prefix {r:?} collides with {p:?}"
            );
        }
    }
}
