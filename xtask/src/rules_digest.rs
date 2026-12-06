//! `cargo xtask spec-digest` and `cargo xtask rules-digest` (hooks X7 and
//! X12, spec/12 RID-1 to RID-3, ADR-174).
//!
//! A checkpoint names the rules it was made under by a 32-byte digest
//! (CON-23), and an upgrade entry names the rules it runs (CON-14). This is
//! where that digest comes from:
//!
//! ```text
//! rules_digest = BLAKE3("maya2c rules digest v1" ‖ constants_digest ‖ spec_bundle_digest)
//! ```
//!
//! - `spec_bundle_digest` covers every file under `spec/`, read from the
//!   **git tree of a commit**, never the working tree, so a Windows checkout
//!   that rewrote line endings, or an uncommitted edit, cannot change it.
//! - `constants_digest` covers `spec/constants.toml`, the table of consensus
//!   constants that `crates/node/tests/constants_table_tests.rs` holds equal
//!   to the values the node compiles.
//!
//! Both are source-level values, never a hash of a binary: two honest builds
//! on two hosts must sign the same bytes, or finality stalls. Nothing here
//! links the node; an independent client author recomputes all three from
//! the published spec with BLAKE3 and nothing else
//! (`spec/verifier-ts/rules_identity.ts` does, in a second language).

use serde::Deserialize;
use std::path::Path;
use std::process::Command;

/// The directory the spec bundle covers.
pub const SPEC_DIR: &str = "spec";
/// The constants table, inside the bundle.
pub const CONSTANTS_PATH: &str = "spec/constants.toml";
/// The node source that pins the genesis digest (hook X12, ADR-160).
pub const RULES_SOURCE: &str = "crates/node/src/consensus/rules.rs";
/// The pinned declaration, kept on one line so it can be read from source.
pub const RULES_DECL: &str = "pub const RULES_DIGEST_GENESIS: [u8; 32] =";

const BUNDLE_DOMAIN: &[u8] = b"maya2c spec bundle v1";
const CONSTANTS_DOMAIN: &[u8] = b"maya2c constants digest v1";
/// Fixed by CON-14: 22 ASCII bytes, then the two digests, plain BLAKE3.
const RULES_DOMAIN: &[u8] = b"maya2c rules digest v1";

/// A 32-byte BLAKE3 digest.
pub type Digest = [u8; 32];

/// One file of a committed tree: its repository path and its bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Blob {
    pub path: String,
    pub bytes: Vec<u8>,
}

/// Every blob under `dir` in the tree of `rev`, sorted by the bytes of the
/// path. A submodule or any other non-blob entry is refused: its content is
/// not in this repository, so the digest could not cover it.
pub fn tree_blobs(root: &Path, rev: &str, dir: &str) -> Result<Vec<Blob>, String> {
    let listing = git(
        root,
        &["ls-tree", "-r", "-z", "--full-tree", rev, "--", dir],
    )?;
    let mut blobs = Vec::new();
    for entry in listing.split(|&b| b == 0).filter(|e| !e.is_empty()) {
        let text =
            std::str::from_utf8(entry).map_err(|_| "a spec path is not UTF-8".to_string())?;
        let (meta, path) = text
            .split_once('\t')
            .ok_or_else(|| format!("unexpected ls-tree entry {text:?}"))?;
        let mut fields = meta.split(' ');
        let (_mode, kind, oid) = (fields.next(), fields.next(), fields.next());
        if kind != Some("blob") {
            return Err(format!("{path} is a {kind:?} entry, not a file"));
        }
        let oid = oid.ok_or_else(|| format!("no object id for {path}"))?;
        blobs.push(Blob {
            path: path.to_string(),
            bytes: git(root, &["cat-file", "blob", oid])?,
        });
    }
    blobs.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    Ok(blobs)
}

/// RID-1: `BLAKE3("maya2c spec bundle v1" ‖ n ‖ for each file in path
/// order: len(path) ‖ path ‖ len(bytes) ‖ bytes)`, every length and `n` a
/// u64 little-endian. The lengths make the encoding injective: no two
/// different bundles share a preimage.
pub fn spec_bundle_digest(blobs: &[Blob]) -> Digest {
    let mut h = blake3::Hasher::new();
    h.update(BUNDLE_DOMAIN);
    h.update(&len64(blobs.len()));
    for blob in blobs {
        put(&mut h, blob.path.as_bytes());
        put(&mut h, &blob.bytes);
    }
    *h.finalize().as_bytes()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Table {
    format: u32,
    #[serde(default)]
    constant: Vec<Constant>,
}

/// One row of `spec/constants.toml`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Constant {
    /// The Rust path the node's crate graph reaches it by.
    pub path: String,
    /// The declared Rust type.
    #[serde(rename = "type")]
    pub ty: String,
    /// Canonical decimal: no sign for unsigned types, no leading zero, no `_`.
    pub value: String,
}

/// Unsigned types and their maximum; `usize` is the 64-bit width every
/// supported host has.
const UNSIGNED: [(&str, u128); 6] = [
    ("u8", u8::MAX as u128),
    ("u16", u16::MAX as u128),
    ("u32", u32::MAX as u128),
    ("u64", u64::MAX as u128),
    ("usize", u64::MAX as u128),
    ("u128", u128::MAX),
];

/// Parses and validates the table: format 1, unique well-formed paths, a
/// known type, and a canonical value inside that type's range. Returned in
/// path order, the order the digest folds them.
pub fn parse_constants(text: &str) -> Result<Vec<Constant>, String> {
    check_subset(text)?;
    let table: Table = toml::from_str(text).map_err(|e| format!("{CONSTANTS_PATH}: {e}"))?;
    if table.format != 1 {
        return Err(format!(
            "{CONSTANTS_PATH}: format {} is not 1",
            table.format
        ));
    }
    let mut rows = table.constant;
    rows.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    for pair in rows.windows(2) {
        if pair[0].path == pair[1].path {
            return Err(format!("{CONSTANTS_PATH}: {} appears twice", pair[0].path));
        }
    }
    for row in &rows {
        check_path(&row.path)?;
        check_value(row)?;
    }
    Ok(rows)
}

/// RID-2's line grammar, which is a subset of TOML: no byte-order mark;
/// lines split on LF with spaces, tabs and CR trimmed at both ends; each
/// line empty, a `#` comment, `[[constant]]`, `format = <digits>` before the
/// first row, or `key = "<no quote, no backslash>"` inside one. TOML allows
/// more (escapes, literal strings, inline comments, `0x1`, other spacing);
/// the TypeScript reader does not, so neither does this one, and a table
/// both accept is read the same way by both.
fn check_subset(text: &str) -> Result<(), String> {
    if text.starts_with('\u{feff}') {
        return Err(format!("{CONSTANTS_PATH}: starts with a byte-order mark"));
    }
    let mut in_row = false;
    for raw in text.split('\n') {
        let line = raw.trim_matches([' ', '\t', '\r']);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[[constant]]" {
            in_row = true;
            continue;
        }
        let bad = || format!("{CONSTANTS_PATH}: cannot read {line:?}");
        let (key, rhs) = line.split_once(" = ").ok_or_else(bad)?;
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_lowercase()) {
            return Err(bad());
        }
        let string = rhs
            .strip_prefix('"')
            .and_then(|r| r.strip_suffix('"'))
            .filter(|s| !s.contains(['"', '\\']));
        let digits = !rhs.is_empty() && rhs.bytes().all(|b| b.is_ascii_digit());
        match (in_row, string, digits) {
            (false, None, true) if key == "format" => {}
            (true, Some(_), _) => {}
            _ => return Err(bad()),
        }
    }
    Ok(())
}

fn check_path(path: &str) -> Result<(), String> {
    let segments: Vec<&str> = path.split("::").collect();
    let ident = |s: &str| {
        let mut chars = s.chars();
        chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    if segments.len() < 2 || !segments.iter().all(|s| ident(s)) {
        return Err(format!("{CONSTANTS_PATH}: {path:?} is not a Rust path"));
    }
    Ok(())
}

fn check_value(row: &Constant) -> Result<(), String> {
    let bad = || {
        format!(
            "{CONSTANTS_PATH}: {} = {:?} is not a canonical {}",
            row.path, row.value, row.ty
        )
    };
    let Some(&(_, max)) = UNSIGNED.iter().find(|(t, _)| *t == row.ty) else {
        return Err(format!(
            "{CONSTANTS_PATH}: {} has type {:?}; the table holds unsigned integers",
            row.path, row.ty
        ));
    };
    let parsed: u128 = row.value.parse().map_err(|_| bad())?;
    if parsed > max || parsed.to_string() != row.value {
        return Err(bad());
    }
    Ok(())
}

/// RID-2: `BLAKE3("maya2c constants digest v1" ‖ n ‖ for each row in path
/// order: len(path) ‖ path ‖ len(type) ‖ type ‖ len(value) ‖ value)`, every
/// length and `n` a u64 little-endian. `rows` must come from
/// [`parse_constants`], which sorts and validates them.
pub fn constants_digest(rows: &[Constant]) -> Digest {
    let mut h = blake3::Hasher::new();
    h.update(CONSTANTS_DOMAIN);
    h.update(&len64(rows.len()));
    for row in rows {
        put(&mut h, row.path.as_bytes());
        put(&mut h, row.ty.as_bytes());
        put(&mut h, row.value.as_bytes());
    }
    *h.finalize().as_bytes()
}

/// RID-3, the CON-14 form.
pub fn rules_digest(constants: &Digest, bundle: &Digest) -> Digest {
    let mut h = blake3::Hasher::new();
    h.update(RULES_DOMAIN);
    h.update(constants);
    h.update(bundle);
    *h.finalize().as_bytes()
}

/// Everything the rules identity of one commit consists of.
pub struct Identity {
    pub commit: String,
    pub spec_files: usize,
    pub spec_bundle: Digest,
    pub constants: usize,
    pub constants_digest: Digest,
    pub rules: Digest,
    pub vectors: crate::vectors_root::VectorLog,
}

/// The rules identity of `rev`, read entirely from its git tree.
pub fn identity(root: &Path, rev: &str) -> Result<Identity, String> {
    let commit = String::from_utf8_lossy(&git(
        root,
        &["rev-parse", "--verify", &format!("{rev}^{{commit}}")],
    )?)
    .trim()
    .to_string();
    let blobs = tree_blobs(root, &commit, SPEC_DIR)?;
    let table = blobs
        .iter()
        .find(|b| b.path == CONSTANTS_PATH)
        .ok_or_else(|| format!("{CONSTANTS_PATH} is not in {commit}"))?;
    let text =
        std::str::from_utf8(&table.bytes).map_err(|_| format!("{CONSTANTS_PATH} is not UTF-8"))?;
    let rows = parse_constants(text)?;
    let spec_bundle = spec_bundle_digest(&blobs);
    let constants_digest = constants_digest(&rows);
    Ok(Identity {
        rules: rules_digest(&constants_digest, &spec_bundle),
        vectors: crate::vectors_root::vector_log(&blobs)?,
        commit,
        spec_files: blobs.len(),
        spec_bundle,
        constants: rows.len(),
        constants_digest,
    })
}

impl Identity {
    pub fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "commit": self.commit,
            "spec_files": self.spec_files,
            "spec_bundle_digest": hex::encode(self.spec_bundle),
            "constants": self.constants,
            "constants_digest": hex::encode(self.constants_digest),
            "rules_digest": hex::encode(self.rules),
            "vectors_len": self.vectors.len,
            "vectors_root": hex::encode(self.vectors.root),
        })
    }
}

/// The one-line declaration that pins `digest` in [`RULES_SOURCE`].
pub fn pin_line(digest: &Digest) -> String {
    let bytes: Vec<String> = digest.iter().map(|b| format!("0x{b:02x}")).collect();
    format!("{RULES_DECL} [{}];", bytes.join(", "))
}

/// The digest [`RULES_DECL`] pins in `source`. A missing declaration is an
/// error: a check that cannot find what it checks has checked nothing.
pub fn pinned_digest(source: &str) -> Result<Digest, String> {
    let rest = source
        .lines()
        .find_map(|l| l.trim().strip_prefix(RULES_DECL))
        .ok_or_else(|| format!("no `{RULES_DECL}` line in {RULES_SOURCE}"))?;
    let body: String = rest.chars().filter(|c| !c.is_whitespace()).collect();
    let inner = body
        .strip_suffix(';')
        .and_then(|b| b.strip_prefix('['))
        .and_then(|b| b.strip_suffix(']'))
        .ok_or_else(|| format!("cannot read the array in {RULES_SOURCE}: {rest}"))?;
    let byte = |s: &str| {
        let s = s.trim_end_matches("u8");
        match s.strip_prefix("0x") {
            Some(h) => u8::from_str_radix(h, 16).ok(),
            None => s.parse().ok(),
        }
    };
    if let Some((value, count)) = inner.split_once(';') {
        return match (byte(value), count) {
            (Some(v), "32") => Ok([v; 32]),
            _ => Err(format!("cannot read the array in {RULES_SOURCE}: {rest}")),
        };
    }
    let values: Option<Vec<u8>> = inner
        .split(',')
        .filter(|s| !s.is_empty())
        .map(byte)
        .collect();
    values
        .and_then(|v| <Digest>::try_from(v).ok())
        .ok_or_else(|| format!("{RULES_SOURCE} does not pin 32 bytes: {rest}"))
}

/// The record of the genesis commit (spec/12 RID-3), outside `spec/` so that
/// writing it changes no bundle.
pub const GENESIS_RECORD: &str = "chain/rules-genesis.toml";

/// `chain/rules-genesis.toml`: the commit the genesis release was cut from
/// and the rules digest it gives. Both empty until that release is tagged.
#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GenesisRecord {
    format: u32,
    /// The full 40-hex commit id, or empty before genesis.
    pub commit: String,
    /// `rules_digest` of that commit as 64 lowercase hex digits, or empty.
    pub rules_digest: String,
}

/// The genesis commit and digest `text` records, or `None` before genesis.
/// Half a record, a short or uppercase id, or a digest that is not 32 bytes
/// is refused: the record is read by people as well as by this check.
pub fn parse_genesis_record(text: &str) -> Result<Option<(String, Digest)>, String> {
    let rec: GenesisRecord = toml::from_str(text).map_err(|e| format!("{GENESIS_RECORD}: {e}"))?;
    if rec.format != 1 {
        return Err(format!("{GENESIS_RECORD}: format {} is not 1", rec.format));
    }
    let lower_hex = |s: &str, n: usize| {
        s.len() == n
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    match (rec.commit.as_str(), rec.rules_digest.as_str()) {
        ("", "") => Ok(None),
        (c, d) if lower_hex(c, 40) && lower_hex(d, 64) => {
            let mut digest = [0u8; 32];
            hex::decode_to_slice(d, &mut digest).map_err(|e| format!("{GENESIS_RECORD}: {e}"))?;
            Ok(Some((c.to_string(), digest)))
        }
        _ => Err(format!(
            "{GENESIS_RECORD}: `commit` must be a full 40-hex commit id and `rules_digest` \
             64 lowercase hex digits, or both empty before genesis"
        )),
    }
}

/// Why the release step refused.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Waiting on work that is not merged yet (the node's pin, hook X12):
    /// still a refusal, printed as pending so the rest of a report reads.
    Pending(String),
    /// The pin, the record or the tree is wrong.
    Failed(String),
}

/// The `release-check` step (build map L1.8(f), spec/12 RID-3).
///
/// `RULES_DIGEST_GENESIS` names the rules of the **genesis commit**, for
/// ever: every binary signs it for every height before the first upgrade
/// that names another digest, so v1.0.0 and v1.0.1 sign the same bytes for
/// the same height. The step therefore compares the pin with:
///
/// - after genesis (`chain/rules-genesis.toml` names a commit): the rules
///   digest of that commit, which must also be the digest the record states
///   and an ancestor of HEAD. HEAD's own digest is reported, never compared:
///   a `spec/` edit after genesis is allowed, and its rules come into force
///   only through an upgrade entry that names their digest (CON-14);
/// - before genesis (the record is empty): HEAD's digest, since the release
///   being checked is the genesis candidate. `spec/` must then be clean.
///
/// It refuses while the node declares no digest or declares all zeros.
pub fn release_step(root: &Path) -> Result<String, Refusal> {
    let source = std::fs::read_to_string(root.join(RULES_SOURCE)).map_err(|e| {
        Refusal::Pending(format!(
            "the node declares no rules digest yet ({RULES_SOURCE}: {e}; hook X12)"
        ))
    })?;
    let pinned = pinned_digest(&source).map_err(Refusal::Failed)?;
    if pinned == [0; 32] {
        return Err(Refusal::Pending(
            "RULES_DIGEST_GENESIS is unset (all zero); pin it at the format freeze \
             with `cargo xtask rules-digest --pin-line`"
                .to_string(),
        ));
    }
    let record = std::fs::read_to_string(root.join(GENESIS_RECORD))
        .map_err(|e| Refusal::Failed(format!("{GENESIS_RECORD}: {e}")))?;
    let fail = Refusal::Failed;
    match parse_genesis_record(&record).map_err(fail)? {
        None => {
            let dirty = git(root, &["status", "--porcelain", "--", SPEC_DIR]).map_err(fail)?;
            if !dirty.is_empty() {
                return Err(fail(format!(
                    "{SPEC_DIR}/ has uncommitted changes; before genesis the pin is HEAD's digest"
                )));
            }
            let head = identity(root, "HEAD").map_err(fail)?;
            if pinned != head.rules {
                return Err(fail(format!(
                    "RULES_DIGEST_GENESIS is {} but HEAD's spec and constants give {} \
                     (before genesis: {GENESIS_RECORD} is empty, so HEAD is the genesis \
                     candidate); pin it with `cargo xtask rules-digest --pin-line`",
                    hex::encode(pinned),
                    hex::encode(head.rules)
                )));
            }
            Ok(format!(
                "{} matches HEAD (before genesis: HEAD is the genesis candidate)",
                hex::encode(pinned)
            ))
        }
        Some((commit, recorded)) => {
            let genesis = identity(root, &commit).map_err(fail)?;
            if genesis.rules != recorded {
                return Err(fail(format!(
                    "{GENESIS_RECORD} says {commit} gives {} but it gives {}",
                    hex::encode(recorded),
                    hex::encode(genesis.rules)
                )));
            }
            if pinned != genesis.rules {
                return Err(fail(format!(
                    "RULES_DIGEST_GENESIS is {} but the genesis commit {commit} gives {}; \
                     the genesis pin is never edited after genesis (a later digest enters \
                     through an upgrade entry, CON-14)",
                    hex::encode(pinned),
                    hex::encode(genesis.rules)
                )));
            }
            let ancestor = Command::new("git")
                .arg("-C")
                .arg(root)
                .args(["merge-base", "--is-ancestor", &commit, "HEAD"])
                .status()
                .map_err(|e| fail(format!("cannot run git: {e}")))?;
            if !ancestor.success() {
                return Err(fail(format!(
                    "the genesis commit {commit} is not an ancestor of HEAD"
                )));
            }
            let head = identity(root, "HEAD").map_err(fail)?;
            let note = if head.rules == genesis.rules {
                "HEAD's rules are the genesis rules".to_string()
            } else {
                format!(
                    "HEAD's spec gives {}, in force only from an upgrade entry that names it",
                    hex::encode(head.rules)
                )
            };
            Ok(format!(
                "{} matches the genesis commit {commit}; {note}",
                hex::encode(pinned)
            ))
        }
    }
}

/// `cargo xtask spec-digest [--rev REV]`.
pub fn run_spec_digest(args: &[String]) -> Result<(), String> {
    let root = crate::workspace_root();
    let rev = rev_arg(args)?;
    warn_if_dirty(&root, &rev);
    let blobs = tree_blobs(&root, &rev, SPEC_DIR)?;
    println!(
        "{}  {} files under {SPEC_DIR}/ at {rev}",
        hex::encode(spec_bundle_digest(&blobs)),
        blobs.len()
    );
    Ok(())
}

/// `cargo xtask rules-digest [--rev REV] [--json | --pin-line]`.
pub fn run_rules_digest(args: &[String]) -> Result<(), String> {
    let root = crate::workspace_root();
    let rev = rev_arg(args)?;
    warn_if_dirty(&root, &rev);
    let id = identity(&root, &rev)?;
    if args.iter().any(|a| a == "--json") {
        println!("{}", id.json());
    } else if args.iter().any(|a| a == "--pin-line") {
        println!("{}", pin_line(&id.rules));
    } else {
        println!("commit             {}", id.commit);
        println!(
            "spec bundle        {}  ({} files)",
            hex::encode(id.spec_bundle),
            id.spec_files
        );
        println!(
            "constants          {}  ({} rows)",
            hex::encode(id.constants_digest),
            id.constants
        );
        println!("rules digest       {}", hex::encode(id.rules));
        println!(
            "vectors root       {}  ({} vectors)",
            hex::encode(id.vectors.root),
            id.vectors.len
        );
    }
    Ok(())
}

pub fn rev_arg(args: &[String]) -> Result<String, String> {
    match args.iter().position(|a| a == "--rev") {
        None => Ok("HEAD".to_string()),
        Some(i) => args
            .get(i + 1)
            .cloned()
            .ok_or_else(|| "--rev needs a revision".to_string()),
    }
}

fn warn_if_dirty(root: &Path, rev: &str) {
    if rev == "HEAD"
        && git(root, &["status", "--porcelain", "--", SPEC_DIR]).is_ok_and(|d| !d.is_empty())
    {
        eprintln!(
            "note: {SPEC_DIR}/ has uncommitted changes; they are not in this digest (it reads HEAD's tree)"
        );
    }
}

fn git(root: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .map_err(|e| format!("cannot run git: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(out.stdout)
}

fn len64(n: usize) -> [u8; 8] {
    (n as u64).to_le_bytes()
}

fn put(h: &mut blake3::Hasher, bytes: &[u8]) {
    h.update(&len64(bytes.len()));
    h.update(bytes);
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn blob(path: &str, bytes: &[u8]) -> Blob {
        Blob {
            path: path.into(),
            bytes: bytes.to_vec(),
        }
    }

    const TABLE: &str = "format = 1\n\n[[constant]]\npath = \"b::Y\"\ntype = \"u8\"\nvalue = \"255\"\n\n[[constant]]\npath = \"a::X\"\ntype = \"u64\"\nvalue = \"18446744073709551615\"\n";

    /// Golden values: a host that encodes a length or an order differently
    /// fails here, before any real digest is compared. The TypeScript
    /// recomputation (`spec/verifier-ts/rules_identity.ts --selftest`) pins
    /// the same three hex strings.
    #[test]
    fn the_three_digests_are_pinned_on_a_fixed_input() {
        let blobs = [blob("spec/a.md", b"x\n"), blob("spec/b/c.json", b"{}")];
        let bundle = spec_bundle_digest(&blobs);
        let rows = parse_constants(TABLE).unwrap();
        let constants = constants_digest(&rows);
        let rules = rules_digest(&constants, &bundle);
        assert_eq!(hex::encode(bundle), GOLDEN_BUNDLE);
        assert_eq!(hex::encode(constants), GOLDEN_CONSTANTS);
        assert_eq!(hex::encode(rules), GOLDEN_RULES);
    }

    const GOLDEN_BUNDLE: &str = "52070930a268bc169fa53a3f15ff1f5db9d441c1a5041019c6baa0c06324a1f3";
    const GOLDEN_CONSTANTS: &str =
        "8816418680bed3f5a2e04a3ecdb7c0d4fac1bfae7b2d40065e037fdd8c53bbb9";
    const GOLDEN_RULES: &str = "9dcca0332dffe40f2ba13e011179b93640566d0b7050234c2d657dbb47ed9bde";

    #[test]
    fn the_rules_digest_is_plain_blake3_over_the_con14_preimage() {
        let (c, b) = ([1u8; 32], [2u8; 32]);
        let mut pre = b"maya2c rules digest v1".to_vec();
        assert_eq!(pre.len(), 22);
        pre.extend_from_slice(&c);
        pre.extend_from_slice(&b);
        assert_eq!(rules_digest(&c, &b), *blake3::hash(&pre).as_bytes());
    }

    #[test]
    fn any_change_to_a_file_its_path_or_the_set_moves_the_bundle_digest() {
        let base = [blob("spec/a.md", b"rule\n")];
        let d = spec_bundle_digest(&base);
        assert_ne!(
            d,
            spec_bundle_digest(&[blob("spec/a.md", b"rule\r\n")]),
            "CRLF"
        );
        assert_ne!(
            d,
            spec_bundle_digest(&[blob("spec/b.md", b"rule\n")]),
            "path"
        );
        assert_ne!(
            d,
            spec_bundle_digest(&[blob("spec/a.md", b"rule\n"), blob("spec/b.md", b"")]),
            "added file"
        );
        // Length prefixes: moving a byte between path and content is a change.
        assert_ne!(
            spec_bundle_digest(&[blob("spec/ab", b"c")]),
            spec_bundle_digest(&[blob("spec/a", b"bc")])
        );
    }

    #[test]
    fn the_constants_digest_ignores_file_order_but_not_values_or_types() {
        let rows = parse_constants(TABLE).unwrap();
        assert_eq!(rows[0].path, "a::X", "sorted by path");
        let d = constants_digest(&rows);
        let changed = TABLE.replace("\"255\"", "\"254\"");
        assert_ne!(d, constants_digest(&parse_constants(&changed).unwrap()));
        let retyped = TABLE.replace("\"u8\"", "\"u16\"");
        assert_ne!(d, constants_digest(&parse_constants(&retyped).unwrap()));
    }

    #[test]
    fn a_malformed_table_is_refused_not_normalised() {
        let row = |ty: &str, value: &str| {
            format!(
                "format = 1\n[[constant]]\npath = \"a::X\"\ntype = \"{ty}\"\nvalue = \"{value}\"\n"
            )
        };
        for (ty, value) in [
            ("u8", "256"),
            ("u8", "007"),
            ("u64", "1_000"),
            ("u64", "-1"),
            ("u64", "+1"),
            ("u64", ""),
            ("f64", "1"),
            ("i64", "1"),
        ] {
            assert!(parse_constants(&row(ty, value)).is_err(), "{ty} {value:?}");
        }
        assert!(parse_constants("format = 2\n").is_err());
        let twice = format!(
            "{}{}",
            row("u8", "1"),
            row("u8", "1").replace("format = 1\n", "")
        );
        assert!(parse_constants(&twice).is_err(), "duplicate path");
        assert!(
            parse_constants(&row("u8", "1").replace("a::X", "X")).is_err(),
            "bare name"
        );
        assert!(
            parse_constants(&format!("{}extra = 1\n", row("u8", "1"))).is_err(),
            "unknown field"
        );
        // TOML the RID-2 subset (and the TypeScript reader) does not allow.
        let good = row("u8", "1");
        assert!(parse_constants(&good).is_ok());
        assert!(
            parse_constants(&good.replace('\n', "\r\n")).is_ok(),
            "CRLF is trimmed"
        );
        for (what, bad) in [
            ("BOM", format!("\u{feff}{good}")),
            ("inline comment", good.replace("\"1\"", "\"1\" # one")),
            ("escape", good.replace("\"1\"", "\"\\u0031\"")),
            ("literal string", good.replace("\"1\"", "'1'")),
            ("hex format", good.replace("format = 1", "format = 0x1")),
            ("spacing", good.replace("value = ", "value= ")),
            ("number value", good.replace("\"1\"", "1")),
        ] {
            assert!(parse_constants(&bad).is_err(), "{what}");
        }
    }

    #[test]
    fn the_genesis_record_is_empty_or_complete() {
        let rec =
            |c: &str, d: &str| format!("format = 1\ncommit = \"{c}\"\nrules_digest = \"{d}\"\n");
        let (c, d) = ("a".repeat(40), "b".repeat(64));
        let upper = c.to_uppercase();
        assert_eq!(parse_genesis_record(&rec("", "")), Ok(None));
        assert_eq!(
            parse_genesis_record(&rec(&c, &d)),
            Ok(Some((c.clone(), [0xbb; 32])))
        );
        for (c, d) in [
            (c.as_str(), ""),
            ("", d.as_str()),
            (&c[..7], d.as_str()),
            (upper.as_str(), d.as_str()),
            (c.as_str(), &d[..62]),
        ] {
            assert!(parse_genesis_record(&rec(c, d)).is_err(), "{c} {d}");
        }
        let text = std::fs::read_to_string(crate::workspace_root().join(GENESIS_RECORD)).unwrap();
        assert!(
            parse_genesis_record(&text).is_ok(),
            "the committed record parses"
        );
    }

    /// A scratch repository: `spec/` with a table, the node's pin and the
    /// genesis record, so the release step runs on real git trees.
    struct Repo(std::path::PathBuf);

    impl Repo {
        fn new(name: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("xtask-rules-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let repo = Repo(dir);
            repo.git(&["init", "-q"]);
            repo.write(CONSTANTS_PATH, TABLE);
            repo.write("spec/a.md", "rule v1\n");
            repo.write(
                GENESIS_RECORD,
                "format = 1\ncommit = \"\"\nrules_digest = \"\"\n",
            );
            repo
        }
        fn write(&self, rel: &str, text: &str) {
            let path = self.0.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        fn git(&self, args: &[&str]) -> String {
            let mut all = vec![
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.autocrlf=false",
            ];
            all.extend_from_slice(args);
            String::from_utf8(git(&self.0, &all).unwrap())
                .unwrap()
                .trim()
                .to_string()
        }
        fn commit(&self, msg: &str) -> String {
            self.git(&["add", "-A"]);
            self.git(&["commit", "-q", "-m", msg]);
            self.git(&["rev-parse", "HEAD"])
        }
        fn pin(&self, digest: &Digest) {
            self.write(RULES_SOURCE, &format!("{}\n", pin_line(digest)));
        }
        fn record(&self, commit: &str, digest: &Digest) {
            self.write(
                GENESIS_RECORD,
                &format!(
                    "format = 1\ncommit = \"{commit}\"\nrules_digest = \"{}\"\n",
                    hex::encode(digest)
                ),
            );
        }
    }

    impl Drop for Repo {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn failed(r: Result<String, Refusal>) -> String {
        match r {
            Err(Refusal::Failed(why)) => why,
            other => panic!("expected a failure, got {other:?}"),
        }
    }

    /// The finding this guards against: the pin names the genesis commit's
    /// rules, so a `spec/` edit after genesis (a typo fix, a new vector) must
    /// pass release-check with the pin unchanged. Comparing with HEAD would
    /// force a new pin, and two releases would sign different digests for
    /// the same genesis-rules heights.
    #[test]
    fn after_genesis_the_pin_is_checked_against_the_genesis_commit_not_head() {
        let repo = Repo::new("genesis");
        // Hook X12 not merged, then merged with the all-zero placeholder.
        assert!(matches!(release_step(&repo.0), Err(Refusal::Pending(_))));
        repo.pin(&[0; 32]);
        assert!(matches!(release_step(&repo.0), Err(Refusal::Pending(_))));

        // The format freeze: pin the digest of the candidate commit.
        let candidate = repo.commit("candidate");
        let genesis_digest = identity(&repo.0, &candidate).unwrap().rules;
        repo.pin(&genesis_digest);
        let genesis = repo.commit("pin the genesis rules");
        assert_eq!(identity(&repo.0, &genesis).unwrap().rules, genesis_digest);
        assert!(release_step(&repo.0).unwrap().contains("before genesis"));

        // After genesis: record it, then edit the spec.
        repo.record(&genesis, &genesis_digest);
        repo.commit("record the genesis commit");
        repo.write("spec/a.md", "rule v1, typo fixed\n");
        repo.commit("spec typo");
        let head = identity(&repo.0, "HEAD").unwrap().rules;
        assert_ne!(head, genesis_digest);
        let ok = release_step(&repo.0).unwrap();
        assert!(
            ok.contains(&genesis) && ok.contains(&hex::encode(head)),
            "{ok}"
        );

        // Re-pinning to HEAD is the mistake the record exists to refuse.
        repo.pin(&head);
        assert!(failed(release_step(&repo.0)).contains("never edited after genesis"));
        repo.pin(&genesis_digest);

        // A record whose digest is not the commit's own is refused.
        repo.record(&genesis, &head);
        assert!(failed(release_step(&repo.0)).contains("says"));

        // So is a genesis commit HEAD does not descend from: same tree, no parent.
        let tree = repo.git(&["rev-parse", &format!("{genesis}^{{tree}}")]);
        let orphan = repo.git(&["commit-tree", &tree, "-m", "orphan"]);
        repo.record(&orphan, &genesis_digest);
        assert!(failed(release_step(&repo.0)).contains("not an ancestor"));

        // Without a record, the same edited HEAD fails: before genesis the
        // pin must be HEAD's digest.
        repo.write(
            GENESIS_RECORD,
            "format = 1\ncommit = \"\"\nrules_digest = \"\"\n",
        );
        assert!(failed(release_step(&repo.0)).contains("genesis candidate"));
    }

    #[test]
    fn the_pinned_declaration_reads_in_every_form_the_node_may_write() {
        let d: Digest = core::array::from_fn(|i| u8::try_from(i).unwrap());
        assert_eq!(pinned_digest(&pin_line(&d)).unwrap(), d);
        assert_eq!(
            pinned_digest(&format!("x\n    {RULES_DECL} [0; 32];\n")).unwrap(),
            [0; 32]
        );
        assert_eq!(
            pinned_digest(&format!("{RULES_DECL} [7u8; 32];")).unwrap(),
            [7; 32]
        );
        assert!(
            pinned_digest(&format!("{RULES_DECL} [1, 2, 3];")).is_err(),
            "short"
        );
        assert!(pinned_digest("pub const OTHER: u8 = 0;").is_err(), "absent");
    }

    #[test]
    fn this_commit_has_a_rules_identity() {
        let root = crate::workspace_root();
        let id = identity(&root, "HEAD").unwrap();
        assert!(id.spec_files > 0 && id.constants > 0 && id.vectors.len > 0);
        assert_eq!(
            id.rules,
            rules_digest(&id.constants_digest, &id.spec_bundle)
        );
    }
}
