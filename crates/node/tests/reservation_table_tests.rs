//! The reservation registry (`spec/11-registry.md`, ADR-156) against the
//! decoders that read each number space.
//!
//! The registry lists every value of every space with a status. These tests
//! parse it and require the decoder on this branch to accept exactly the
//! `live` values and refuse every other one (REG-1, REG-5), the rows to cover
//! each space once (REG-2), domain strings to be distinct, prefix-free and
//! in step with the domain literals in the code (REG-3), and reserved
//! prefixes to stay clear of every live or claimed one (REG-4).
//!
//! A PR that makes a value live flips its row in the same commit; one that
//! takes a number without touching the registry fails here. Spaces whose
//! decoder is not on master yet (single-voice key kinds) are
//! checked for coverage only, and the PR that lands each decoder adds its
//! check below.
//!
//! The refusal checks match on error text, because every decoder here returns
//! `NodeError::Decode(String)`: an unknown value and a truncated frame are the
//! same variant, and the message is what tells them apart.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use custom_l1_node::core::block::HashId;
use custom_l1_node::core::codec::ByteReader;
use custom_l1_node::core::staking_payload::StakingAction;
use custom_l1_node::core::{Transaction, TxKind};
use custom_l1_node::state::commitments::{LOCAL_ONLY_PREFIXES, committed_prefixes};
use custom_l1_node::state::proof::{LAYER_ORDER, StateLayer};
use custom_l1_node::state::upgrades::UPGRADE_PREFIX;
use custom_l1_node::state::{ACCOUNT_LEN, Account, StateDB};
use custom_l1_node::upgrade::FeatureSet;
use maya_crypto_pq::kem_suite::KemId;
use maya_crypto_pq::suite::SuiteId;
use tempfile::TempDir;

const STATUSES: &[&str] = &[
    "live",
    "dormant",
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
/// R14 writes its bytes in hex (`0x31`), the other tables in decimal.
fn range(cell: &str) -> (u32, u32) {
    let parse = |s: &str| {
        let s = s.trim();
        match s.strip_prefix("0x") {
            Some(hex) => u32::from_str_radix(hex, 16),
            None => s.parse::<u32>(),
        }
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
        ("voicekey", 255),
        ("hashid", 15),
        ("txflag", 7),
        ("annex", 255),
        ("extension", 255),
        ("suite", 255),
        ("kem", 255),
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

/// Staking sub-tag of an evidence action (`core::staking_payload`).
const EVIDENCE_ACTION: u8 = 5;

#[test]
fn evidence_kinds_decode_exactly_when_live() {
    // Every kind gets the body kind 0 takes, two empty length-prefixed
    // frames, so a refusal can only come from the kind byte.
    for (kind, status, _) in statuses("evidence", 255) {
        let mut frame = vec![EVIDENCE_ACTION, u8::try_from(kind).unwrap()];
        frame.extend_from_slice(&[0; 16]);
        let mut r = ByteReader::new(&frame);
        let message = match StakingAction::decode(&mut r) {
            Ok(_) => {
                r.finish().unwrap();
                String::new()
            }
            Err(e) => format!("{e}"),
        };
        let refused = message.contains("evidence kind");
        assert_eq!(
            refused,
            status != "live",
            "evidence kind {kind} is `{status}`; decoder said {message:?}"
        );
        assert!(refused || message.is_empty(), "kind {kind}: {message}");
    }
}

/// The value a named constant holds, looked up in its table: the row's status
/// and the cell in `column`.
fn row_of(name: &str, max: u32, value: u8, column: usize) -> (String, String) {
    let (_, status, row) = statuses(name, max)
        .into_iter()
        .find(|(v, _, _)| *v == u32::from(value))
        .unwrap_or_else(|| panic!("registry:{name} has no row for {value}"));
    (status, row[column].clone())
}

/// The numbers the code names as reservations are the ones the registry
/// holds for them, so a constant and its row cannot drift apart.
#[test]
fn named_reservations_in_the_code_match_their_rows() {
    use custom_l1_node::core::hash_id::{MAX_HASH_ID, RESERVED_SHA3_256};
    use custom_l1_node::core::transaction::{WIRE_VERSION_ACCESS_LIST, WIRE_VERSION_ANNEX};

    let (status, function) = row_of("hashid", u32::from(MAX_HASH_ID), RESERVED_SHA3_256, 1);
    assert_eq!(
        (status.as_str(), function.as_str()),
        ("reserved", "SHA3-256")
    );

    let (status, frame) = row_of("wire", 255, WIRE_VERSION_ACCESS_LIST, 1);
    assert_eq!(
        (status.as_str(), frame.as_str()),
        ("dormant", "access list")
    );
    let (status, frame) = row_of("wire", 255, WIRE_VERSION_ANNEX, 1);
    assert_eq!(
        (status.as_str(), frame.as_str()),
        ("reserved", "annex frame")
    );

    // A frame the code refuses by name says which frame holds the number.
    for (version, word) in [
        (WIRE_VERSION_ACCESS_LIST, "access-list"),
        (WIRE_VERSION_ANNEX, "annex"),
    ] {
        let refused = Transaction::from_bytes(&[version]).unwrap_err().to_string();
        assert!(refused.contains(word), "wire {version}: {refused}");
    }
}

/// The header's extension root stays zero until an activation defines the
/// record it commits to (ADR-155 §4); the registry names that record's
/// entries now, and none of them is live, because the header decoder refuses
/// every non-zero root.
#[test]
fn no_header_extension_entry_is_live_while_the_root_must_be_zero() {
    let entries = statuses("extension", 255);
    assert!(
        entries.iter().all(|(_, status, _)| status != "live"),
        "an extension entry is live but BlockHeader::from_bytes refuses any non-zero root"
    );
    let named: Vec<String> = entries
        .iter()
        .filter(|(_, status, _)| status == "reserved" || status == "claimed")
        .map(|(_, _, row)| row[1].clone())
        .collect();
    for root in ["snapshot root", "witness-proof root", "history shard root"] {
        assert!(
            named.iter().any(|n| n == root),
            "no entry for {root}: {named:?}"
        );
    }
}

#[test]
fn auth_kinds_decode_exactly_when_live() {
    for (kind, status, _) in statuses("auth", 255) {
        let mut record = Account::default().encode();
        assert_eq!(record.len(), ACCOUNT_LEN);
        record[ACCOUNT_LEN - 1] = u8::try_from(kind).unwrap();
        let message = match Account::decode(&record) {
            Ok(_) => String::new(),
            Err(e) => format!("{e}"),
        };
        let refused = message.contains("auth kind");
        assert_eq!(
            refused,
            status != "live",
            "auth kind {kind} is `{status}`; decoder said {message:?}"
        );
        assert!(refused || message.is_empty(), "kind {kind}: {message}");
    }
}

#[test]
fn suite_bytes_decode_exactly_when_live() {
    for (byte, status, row) in statuses("suite", 255) {
        let byte = u8::try_from(byte).unwrap();
        match SuiteId::try_from(byte) {
            Ok(suite) => {
                assert_eq!(
                    status, "live",
                    "suite 0x{byte:02x} decodes but is `{status}` in R14"
                );
                assert_eq!(suite.to_byte(), byte, "suite 0x{byte:02x} round trip");
            }
            Err(_) => assert_ne!(
                status, "live",
                "suite 0x{byte:02x} ({}) is live in R14 but does not decode",
                row[1]
            ),
        }
    }
}

/// Every `KemId`.
const EVERY_KEM: [KemId; 7] = [
    KemId::MlKem768,
    KemId::MlKem1024,
    KemId::Hqc128,
    KemId::Hqc256,
    KemId::XWing,
    KemId::DualKem768Hqc128,
    KemId::DualKem1024Hqc256,
];

/// No wildcard: a new `KemId` variant stops this file compiling until it is
/// added here, beside [`EVERY_KEM`].
const _: fn(KemId) = |id| match id {
    KemId::MlKem768
    | KemId::MlKem1024
    | KemId::Hqc128
    | KemId::Hqc256
    | KemId::XWing
    | KemId::DualKem768Hqc128
    | KemId::DualKem1024Hqc256 => {}
};

#[test]
fn kem_ids_are_exactly_the_live_rows() {
    // There is no byte decoder for `KemId` in crypto-pq; its variants are the
    // whole space, so the set of their bytes must equal the live rows.
    let compiled: BTreeSet<u8> = EVERY_KEM.iter().map(|id| id.to_byte()).collect();
    assert_eq!(
        compiled.len(),
        EVERY_KEM.len(),
        "two KemId variants share a byte"
    );
    let live: BTreeSet<u8> = statuses("kem", 255)
        .into_iter()
        .filter(|(_, status, _)| status == "live")
        .map(|(byte, _, _)| u8::try_from(byte).unwrap())
        .collect();
    assert_eq!(
        compiled, live,
        "KemId variants and R14's live KEM rows differ"
    );
}

/// Probes the schedule reader with one record under `up:<kind>` for every
/// kind byte, on one database, and returns the bytes it refuses as an
/// unknown kind (REG-5).
///
/// There is no public delete, so earlier probes stay in the database. The
/// kinds go in descending order, which makes each new record the smallest key
/// under `up:` and the first one the reader visits. Its body is empty, which
/// no record decodes, so the reader stops on that record: a known kind fails
/// on its body, an unknown kind fails as unknown, and the records left by
/// earlier probes are never reached.
fn kinds_the_schedule_refuses() -> BTreeSet<u8> {
    let dir = TempDir::new().unwrap();
    let db = StateDB::open(dir.path()).unwrap();
    let mut refused = BTreeSet::new();
    for kind in (0..=u8::MAX).rev() {
        let mut key = UPGRADE_PREFIX.to_vec();
        key.extend_from_slice(&[kind, 0x30]);
        db.raw_put_for_test(&key, &[]).unwrap();
        let err = db
            .effective_schedule()
            .expect_err("an empty record body decodes as nothing");
        if format!("{err}").contains("unknown upgrade-schedule record") {
            refused.insert(kind);
        }
    }
    refused
}

#[test]
fn upgrade_record_kinds_are_read_exactly_when_live() {
    let mut live = BTreeSet::new();
    let mut listed = BTreeSet::new();
    for row in table("upkind") {
        let bytes = row[0].as_bytes();
        assert_eq!(bytes.len(), 1, "an up: kind is one byte: {:?}", row[0]);
        assert!(
            listed.insert(bytes[0]),
            "up: kind {:?} listed twice",
            row[0]
        );
        if row[STATUS] == "live" {
            live.insert(bytes[0]);
        }
    }
    // Every byte the registry does not call live, listed or not, must be
    // refused as unknown; every live one must get past the kind dispatch.
    let refused = kinds_the_schedule_refuses();
    for kind in 0..=u8::MAX {
        assert_eq!(
            refused.contains(&kind),
            !live.contains(&kind),
            "up: kind {:?} ({kind}) is {} in the registry but the reader {}",
            char::from(kind),
            if live.contains(&kind) {
                "live"
            } else {
                "not live"
            },
            if refused.contains(&kind) {
                "refuses it"
            } else {
                "reads it"
            }
        );
    }
}

/// Source trees whose domain literals R11 lists, relative to `crates/`. The
/// SDKs and wallets are in it because they are where a key signs anything
/// that is not a transaction, such as a message or a successor claim.
const DOMAIN_SOURCE_TREES: &[&str] = &[
    "node/src",
    "crypto-pq/src",
    "signer/src",
    "dag-bft/src",
    "../sdks/sdk-ffi/src",
    "../sdks/sdk-wasm/src",
    "../sdks/rust/src",
    "../bins/l1-wallet/src",
    "../apps/wallet-gui/src-tauri/src",
];

/// A literal's domain: itself, less a trailing `\0` escape that some
/// signers append as a terminator and R11 does not list.
fn domain_of(literal: &str) -> &str {
    literal.strip_suffix("\\0").unwrap_or(literal)
}

/// Whether `s` has the shape of a domain string: it begins `maya` or
/// `custom-l1-node` and ends in a version `v<n>` after a space, dot, slash or
/// dash, optionally followed by `:`.
fn is_domain_literal(s: &str) -> bool {
    if !(s.starts_with("maya") || s.starts_with("custom-l1-node")) || s.contains('\\') {
        return false;
    }
    let body = s.strip_suffix(':').unwrap_or(s);
    let stem = body.trim_end_matches(|c: char| c.is_ascii_digit());
    if stem.len() == body.len() {
        return false;
    }
    stem.strip_suffix('v')
        .is_some_and(|head| head.ends_with([' ', '.', '/', '-']))
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(dir).unwrap_or_else(|e| panic!("read {}: {e}", dir.display()));
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Every domain literal in [`DOMAIN_SOURCE_TREES`], outside `//` comment
/// lines, with the first file it appears in.
fn domains_in_code() -> BTreeMap<String, PathBuf> {
    let crates = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for tree in DOMAIN_SOURCE_TREES {
        rust_files(&crates.join(tree), &mut files);
    }
    files.sort();
    let mut found = BTreeMap::new();
    for file in files {
        let text = std::fs::read_to_string(&file).unwrap();
        for line in text.lines().filter(|l| !l.trim_start().starts_with("//")) {
            // The odd pieces of a split on `"` are the string literals.
            for literal in line.split('"').skip(1).step_by(2).map(domain_of) {
                if is_domain_literal(literal) {
                    found
                        .entry(literal.to_string())
                        .or_insert_with(|| file.clone());
                }
            }
        }
    }
    found
}

#[test]
fn the_domain_scan_recognises_domain_shapes() {
    for yes in [
        "custom-l1-node.tx.v4",
        "maya2c/dag-bft/vote/v1",
        "maya-rwa-asset-v1:",
        "maya staking state root v1",
    ] {
        assert!(is_domain_literal(yes), "{yes}");
    }
    assert_eq!(
        domain_of("maya2c.sdk-ffi.signed-message.v1\\0"),
        "maya2c.sdk-ffi.signed-message.v1"
    );
    assert!(is_domain_literal(domain_of(
        "maya2c.sdk-ffi.signed-message.v1\\0"
    )));
    for no in [
        "maya2c",
        "maya2c v",
        "custom-l1-node",
        "mayav1",
        "other.v1",
        "maya x v1x",
    ] {
        assert!(!is_domain_literal(no), "{no}");
    }
}

#[test]
fn every_domain_string_is_distinct_prefix_free_and_matches_the_code() {
    // (domain, status) for every listed domain: R2's fold domains and R11.
    let mut listed: Vec<(String, String)> = table("layer")
        .into_iter()
        .filter(|row| row[3] != "—")
        .map(|row| (row[3].clone(), row[STATUS].clone()))
        .collect();
    listed.extend(
        table("domain")
            .into_iter()
            .map(|row| (row[0].clone(), row[STATUS].clone())),
    );

    let mut seen = BTreeSet::new();
    for (domain, _) in &listed {
        assert!(!domain.is_empty());
        assert!(
            seen.insert(domain.as_str()),
            "domain {domain:?} appears twice"
        );
    }
    // A domain that is a byte prefix of another can sign or hash bytes that
    // read as the longer one's input (REG-3); none may be.
    for (a, _) in &listed {
        for (b, _) in &listed {
            assert!(
                a == b || !b.as_bytes().starts_with(a.as_bytes()),
                "domain {a:?} is a byte prefix of {b:?}"
            );
        }
    }
    // A reserved layer domain must differ from every compiled one too.
    for layer in LAYER_ORDER {
        assert!(seen.contains(layer.domain()), "{layer:?} domain not listed");
    }

    let code = domains_in_code();
    let unlisted: Vec<String> = code
        .iter()
        .filter(|(d, _)| !seen.contains(d.as_str()))
        .map(|(d, f)| format!("{d:?} ({})", f.display()))
        .collect();
    assert!(
        unlisted.is_empty(),
        "domains in the code with no row in spec/11 R2 or R11: {unlisted:#?}"
    );
    for (domain, status) in &listed {
        let in_code = code.contains_key(domain);
        if status == "live" {
            assert!(in_code, "{domain:?} is live but no longer in the code");
        } else {
            assert!(!in_code, "{domain:?} is `{status}` but the code uses it");
        }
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

#[test]
fn hash_ids_decode_exactly_when_live() {
    for (id, status, _) in statuses("hashid", 15) {
        let byte = u8::try_from(id).unwrap();
        let decoded = HashId::from_byte(byte);
        assert_eq!(
            decoded.is_ok(),
            status == "live",
            "hash id {id} is `{status}` but from_byte gave {decoded:?}"
        );
        if let Ok(hash) = decoded {
            assert_eq!(hash.to_byte(), byte, "hash id {id} round trip");
        }
    }
}

#[test]
fn transaction_flag_bits_are_accepted_exactly_when_live() {
    for (bit, status, _) in statuses("txflag", 7) {
        let mut tx = Transaction::new(Vec::new(), Vec::new(), 0);
        tx.flags = 1 << bit;
        // Height 1 with no expiry: only the flag can refuse it (TX-7).
        let message = match tx.check_signed_terms(1) {
            Ok(()) => String::new(),
            Err(e) => format!("{e}"),
        };
        assert_eq!(
            message.is_empty(),
            status == "live",
            "flag bit {bit} is `{status}`; check_signed_terms said {message:?}"
        );
    }
}
