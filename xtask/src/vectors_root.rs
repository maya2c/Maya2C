//! `cargo xtask vectors-root` (hook X13, spec/12 RID-4, ADR-174).
//!
//! The official conformance vectors as one committed log: a mountain range
//! (`crates/history-compactor`) over one leaf per vector, and the count. An
//! upgrade entry carries the pair (`vectors_root`, `vectors_len`, CON-14),
//! and the genesis document will (build map L8.4), so the yardstick the
//! rules were tested against is fixed alongside the rules.
//!
//! **What a vector is.** Every `*.json` file under `spec/tests/`, in path
//! order. If the file's root object has members whose values are arrays,
//! each element of each such array is one vector (members in key order,
//! elements in array order); otherwise the whole root is one vector.
//!
//! **Leaf.** `BLAKE3("maya2c conformance vector v1" ‖ len(path) ‖ path ‖
//! len(json) ‖ json)`, lengths u64 little-endian, `json` the vector in the
//! canonical form below. A vector's bytes on disk (indentation, key order)
//! do not matter; its content and its file do.
//!
//! **Canonical JSON.** No whitespace; object keys sorted by their UTF-8
//! bytes; strings escaped exactly as ECMAScript `JSON.stringify` does
//! (`\"`, `\\`, `\b`, `\f`, `\n`, `\r`, `\t`, other controls as lowercase
//! `\u00xx`, everything else literal); numbers must be integers written
//! without fraction or exponent and within ±(2^53 − 1), the range two
//! languages read the same way. A larger number belongs in a string, as the
//! vectors already write u64 and 256-bit values. Anything else is refused.
//!
//! **Order.** The genesis log is the vectors in the order above. The rule
//! that a later log must extend the previous one (feature bit 53,
//! `ERRATA_ADMISSION`) is not judged here; when it is built, leaves added
//! after genesis append to this order, they do not re-sort it.

use crate::rules_digest::Blob;
use maya_history_compactor::Compactor;
use serde_json::Value;

/// The directory whose JSON files are the vectors.
pub const VECTORS_DIR: &str = "spec/tests/";
const LEAF_DOMAIN: &[u8] = b"maya2c conformance vector v1";
/// 2^53 − 1: the largest integer both an IEEE double and an i64 hold exactly.
const MAX_SAFE: i64 = (1 << 53) - 1;
/// RID-4's nesting bound: arrays and objects, the root object being level 1.
/// Below `serde_json`'s own recursion limit (127), so both readers refuse the
/// same files for the same reason.
pub const MAX_DEPTH: usize = 64;

/// Levels of arrays and objects in `v`; a scalar is 0.
fn depth(v: &Value) -> usize {
    match v {
        Value::Array(items) => 1 + items.iter().map(depth).max().unwrap_or(0),
        Value::Object(map) => 1 + map.values().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

/// The committed log: leaf count and root. Zero vectors give a zero root,
/// the "no log" value CON-14 accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VectorLog {
    pub len: u64,
    pub root: [u8; 32],
}

/// One vector: its file, its index in that file, and its leaf hash.
pub struct Leaf {
    pub path: String,
    pub index: usize,
    pub hash: [u8; 32],
}

/// Every vector leaf in `blobs` (a tree listing from
/// [`crate::rules_digest::tree_blobs`]), in log order.
// RID-4 says "ends `.json`", byte for byte, as the TypeScript side reads it.
#[allow(clippy::case_sensitive_file_extension_comparisons)]
pub fn leaves(blobs: &[Blob]) -> Result<Vec<Leaf>, String> {
    let mut out = Vec::new();
    for blob in blobs
        .iter()
        .filter(|b| b.path.starts_with(VECTORS_DIR) && b.path.ends_with(".json"))
    {
        // serde_json refuses a byte-order mark, a lone surrogate escape and
        // nesting past its own limit; RID-4 makes all three undefined, and the
        // depth bound below sits under that limit so it is the one that binds.
        let root: Value =
            serde_json::from_slice(&blob.bytes).map_err(|e| format!("{}: {e}", blob.path))?;
        if depth(&root) > MAX_DEPTH {
            return Err(format!(
                "{}: nested deeper than {MAX_DEPTH} levels",
                blob.path
            ));
        }
        let Value::Object(map) = &root else {
            return Err(format!("{}: the root is not an object", blob.path));
        };
        let mut arrays: Vec<(&String, &Vec<Value>)> = map
            .iter()
            .filter_map(|(k, v)| v.as_array().map(|a| (k, a)))
            .collect();
        arrays.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        let vectors: Vec<&Value> = if arrays.is_empty() {
            vec![&root]
        } else {
            arrays.iter().flat_map(|(_, a)| a.iter()).collect()
        };
        for (index, vector) in vectors.into_iter().enumerate() {
            let mut json = Vec::new();
            canonical(vector, &mut json)
                .map_err(|e| format!("{} vector {index}: {e}", blob.path))?;
            out.push(Leaf {
                path: blob.path.clone(),
                index,
                hash: leaf_hash(&blob.path, &json),
            });
        }
    }
    Ok(out)
}

/// The log of the vectors in `blobs`.
pub fn vector_log(blobs: &[Blob]) -> Result<VectorLog, String> {
    Ok(log_of(&leaves(blobs)?))
}

fn log_of(leaves: &[Leaf]) -> VectorLog {
    if leaves.is_empty() {
        return VectorLog {
            len: 0,
            root: [0; 32],
        };
    }
    let mut range = Compactor::new();
    for leaf in leaves {
        range.append_hash(leaf.hash);
    }
    let c = range.commitment();
    VectorLog {
        len: c.leaves,
        root: c.root,
    }
}

pub fn leaf_hash(path: &str, json: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(LEAF_DOMAIN);
    h.update(&(path.len() as u64).to_le_bytes());
    h.update(path.as_bytes());
    h.update(&(json.len() as u64).to_le_bytes());
    h.update(json);
    *h.finalize().as_bytes()
}

/// Writes `value` in canonical form (module docs), or says why it has none.
pub fn canonical(value: &Value, out: &mut Vec<u8>) -> Result<(), String> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Value::Number(n) => {
            let i = n
                .as_i64()
                // `-0` is refused too: a double keeps its sign and an integer does not.
                .filter(|i| {
                    (-MAX_SAFE..=MAX_SAFE).contains(i)
                        && !n.is_f64()
                        && !n.to_string().starts_with("-0")
                })
                .ok_or_else(|| format!("number {n} is not an integer within ±(2^53 - 1)"))?;
            out.extend_from_slice(i.to_string().as_bytes());
        }
        Value::String(s) => string(s, out),
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                canonical(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            out.push(b'{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                string(key, out);
                out.push(b':');
                canonical(&map[key], out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn string(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for c in s.chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{08}' => out.extend_from_slice(b"\\b"),
            '\u{0c}' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if (c as u32) < 0x20 => {
                out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes());
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

/// `cargo xtask vectors-root [--rev REV] [--json] [--list]`.
pub fn run(args: &[String]) -> Result<(), String> {
    let root = crate::workspace_root();
    let rev = crate::rules_digest::rev_arg(args)?;
    let blobs = crate::rules_digest::tree_blobs(&root, &rev, crate::rules_digest::SPEC_DIR)?;
    let leaves = leaves(&blobs)?;
    let log = log_of(&leaves);
    if args.iter().any(|a| a == "--list") {
        for leaf in &leaves {
            println!("{}  {} #{}", hex::encode(leaf.hash), leaf.path, leaf.index);
        }
    }
    if args.iter().any(|a| a == "--json") {
        println!(
            "{}",
            serde_json::json!({ "vectors_len": log.len, "vectors_root": hex::encode(log.root) })
        );
    } else {
        println!(
            "{}  {} vectors under {VECTORS_DIR} at {rev}",
            hex::encode(log.root),
            log.len
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn canon(text: &str) -> Result<String, String> {
        let v: Value = serde_json::from_str(text).unwrap();
        let mut out = Vec::new();
        canonical(&v, &mut out)?;
        Ok(String::from_utf8(out).unwrap())
    }

    fn blob(path: &str, text: &str) -> Blob {
        Blob {
            path: path.into(),
            bytes: text.as_bytes().to_vec(),
        }
    }

    #[test]
    fn canonical_json_sorts_keys_drops_whitespace_and_escapes_like_json_stringify() {
        assert_eq!(
            canon(r#"{ "b": 1, "a": [true, null, "x"] }"#).unwrap(),
            r#"{"a":[true,null,"x"],"b":1}"#
        );
        assert_eq!(
            canon(r#""q\"\\\b\f\n\r\t\u0001\u001f\u007f\u00e9\u2028""#).unwrap(),
            "\"q\\\"\\\\\\b\\f\\n\\r\\t\\u0001\\u001f\u{7f}\u{e9}\u{2028}\""
        );
        assert_eq!(canon("-9007199254740991").unwrap(), "-9007199254740991");
    }

    #[test]
    fn a_number_two_languages_could_read_differently_is_refused() {
        for bad in [
            "9007199254740992",
            "1.0",
            "1e3",
            "-0",
            "18446744073709551615",
            "0.5",
        ] {
            assert!(canon(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn vectors_are_array_elements_or_the_whole_file() {
        let blobs = [
            blob(
                "spec/tests/a.json",
                r#"{"format":1,"cases":[{"x":1},{"x":2}],"more":[3]}"#,
            ),
            blob("spec/tests/b.json", r#"{"decimals":24}"#),
            blob("spec/README.md", "not a vector"),
            blob("spec/address-vectors.json", r#"{"valid":[1]}"#),
        ];
        let got: Vec<(String, usize)> = leaves(&blobs)
            .unwrap()
            .into_iter()
            .map(|l| (l.path, l.index))
            .collect();
        let a = "spec/tests/a.json".to_string();
        assert_eq!(
            got,
            vec![
                (a.clone(), 0),
                (a.clone(), 1),
                (a, 2),
                ("spec/tests/b.json".into(), 0)
            ]
        );
    }

    #[test]
    fn the_root_moves_with_content_and_place_but_not_with_formatting() {
        let one = |t: &str| vector_log(&[blob("spec/tests/a.json", t)]).unwrap();
        let base = one(r#"{"cases":[{"a":1,"b":2}]}"#);
        assert_eq!(base.len, 1);
        assert_eq!(
            base,
            one("{\n  \"cases\": [ { \"b\": 2, \"a\": 1 } ]\n}\n"),
            "formatting"
        );
        assert_ne!(base, one(r#"{"cases":[{"a":1,"b":3}]}"#), "content");
        let moved =
            vector_log(&[blob("spec/tests/z.json", r#"{"cases":[{"a":1,"b":2}]}"#)]).unwrap();
        assert_ne!(base, moved, "file");
        assert_eq!(
            vector_log(&[]).unwrap(),
            VectorLog {
                len: 0,
                root: [0; 32]
            }
        );
    }

    /// Golden root over a fixed set, pinned in the TypeScript recomputation
    /// too (`spec/verifier-ts/rules_identity.ts --selftest`).
    #[test]
    fn the_log_is_pinned_on_a_fixed_input() {
        let blobs = [
            blob(
                "spec/tests/a.json",
                r#"{"cases":[{"n":1},{"n":2},{"n":3}]}"#,
            ),
            blob("spec/tests/b.json", r#"{"s":"é\n"}"#),
        ];
        let log = vector_log(&blobs).unwrap();
        assert_eq!(log.len, 4);
        assert_eq!(hex::encode(log.root), GOLDEN_ROOT);
    }

    const GOLDEN_ROOT: &str = "f40a719eda4b1144d1b3ede9f5a665b0a314eb132596a643045328c348b90533";

    #[test]
    fn a_file_that_is_not_a_json_object_is_refused() {
        assert!(vector_log(&[blob("spec/tests/a.json", "[1,2]")]).is_err());
        assert!(vector_log(&[blob("spec/tests/a.json", "{")]).is_err());
        assert!(vector_log(&[blob("spec/tests/a.json", r#"{"cases":[1.5]}"#)]).is_err());
    }

    /// RID-4's undefined inputs, which a `TextDecoder` and `JSON.parse` would
    /// otherwise accept: both readers refuse each one.
    #[test]
    fn a_bom_a_lone_surrogate_and_deep_nesting_are_refused() {
        let one = |t: &str| vector_log(&[blob("spec/tests/a.json", t)]);
        assert!(one("\u{feff}{\"a\":1}").is_err(), "byte-order mark");
        assert!(one(r#"{"a":"\ud800"}"#).is_err(), "lone surrogate");
        assert!(
            one(r#"{"a":"\udc00x"}"#).is_err(),
            "lone trailing surrogate"
        );
        let nest = |n: usize| format!("{{\"a\":{}1{}}}", "[".repeat(n), "]".repeat(n));
        assert!(one(&nest(MAX_DEPTH - 1)).is_ok(), "at the bound");
        assert!(one(&nest(MAX_DEPTH)).is_err(), "one past the bound");
    }
}
