//! `cargo xtask height-literal-lint` (hook X13, spec/12 RID-5, ADR-174).
//!
//! A rule that changes at a height belongs in the upgrade schedule or in a
//! named constant the constants table pins, never in a bare number inside an
//! `if`: a branch like `if height >= 1_234_567` is a rule change no record
//! names, no vector pins and no reader of the spec can find. X13 asks genesis
//! to start with none.
//!
//! The lint reads the consensus source trees below with a small lexer
//! (comments, strings and `#[cfg(test)]` items skipped) and reports:
//!
//! - **compare**: an identifier containing `height` (not an all-caps
//!   constant), or such a method call, compared with `==`, `!=`, `<`, `<=`,
//!   `>`, `>=` against an integer literal other than 0 and 1;
//! - **periodic**: such an identifier taken `%` an integer literal (a branch
//!   every N heights).
//!
//! 0 and 1 are left out: `height == 0` is the genesis block and `height - 1`
//! style edges are structure, not schedule. A named constant on either side
//! is not reported; whether the constant itself is honest is the constants
//! table's business.
//!
//! **Report-only by default.** It exits 0 and prints the count, because the
//! count on the current tree was not known when this was written (build map
//! L1.8 warning). `--check` fails on any finding; `--max N` fails above N,
//! a ratchet for when the count is known.

use std::path::{Path, PathBuf};

/// Consensus source trees, relative to the workspace root. A path that does
/// not exist is an error, so a rename cannot make the lint scan nothing.
pub const CONSENSUS_PATHS: [&str; 13] = [
    "crates/node/src/state",
    "crates/node/src/core",
    "crates/node/src/consensus",
    "crates/node/src/governance",
    "crates/node/src/crypto",
    "crates/node/src/genesis.rs",
    "crates/node/src/upgrade.rs",
    "crates/governance/src",
    "crates/fee-market/src",
    "crates/staking/src",
    "crates/dex/src",
    "crates/ledger-math/src",
    "crates/vm/src",
];

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    Ident(String),
    Int(String),
    Punct(&'static str),
    Other,
}

/// One finding: where, which kind, and the source line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub file: String,
    pub line: usize,
    pub kind: &'static str,
    pub text: String,
}

const PUNCTS: [&str; 25] = [
    "<<=", ">>=", "..=", "==", "!=", "<=", ">=", "=>", "->", "<<", ">>", "::", "..", "%", "<", ">",
    "(", ")", "{", "}", "[", "]", ";", "#", ".",
];
const COMPARE: [&str; 6] = ["==", "!=", "<", "<=", ">", ">="];

/// Tokens of `src` with their 1-based line, comments and literals other than
/// integers dropped.
fn lex(src: &str) -> Vec<(Tok, usize)> {
    let b = src.as_bytes();
    let (mut i, mut line, mut out) = (0usize, 1usize, Vec::new());
    let skip_to = |i: usize, end: &[u8], line: &mut usize| -> usize {
        let mut j = i;
        while j < b.len() && !b[j..].starts_with(end) {
            if b[j] == b'\n' {
                *line += 1;
            }
            j += 1;
        }
        (j + end.len()).min(b.len())
    };
    while i < b.len() {
        let c = b[i];
        if c == b'\n' {
            line += 1;
            i += 1;
        } else if c.is_ascii_whitespace() {
            i += 1;
        } else if b[i..].starts_with(b"//") {
            i = skip_to(i, &b"\n"[..], &mut line);
            line += 1;
        } else if b[i..].starts_with(b"/*") {
            i = skip_to(i + 2, &b"*/"[..], &mut line);
        } else if c == b'"' || (c == b'b' && b.get(i + 1) == Some(&b'"')) {
            let mut j = i + if c == b'b' { 2 } else { 1 };
            while j < b.len() && b[j] != b'"' {
                if b[j] == b'\\' {
                    j += 1;
                }
                if b.get(j) == Some(&b'\n') {
                    line += 1;
                }
                j += 1;
            }
            i = j + 1;
            out.push((Tok::Other, line));
        } else if (c == b'r' || (c == b'b' && b.get(i + 1) == Some(&b'r')))
            && raw_start(&b[i..]).is_some()
        {
            let (hashes, open) = raw_start(&b[i..]).unwrap_or((0, 0));
            let mut end = vec![b'"'];
            end.extend(std::iter::repeat_n(b'#', hashes));
            i = skip_to(i + open, &end[..], &mut line);
            out.push((Tok::Other, line));
        } else if c == b'\'' {
            // A char literal closes within a few bytes; a lifetime does not.
            let close = if b.get(i + 1) == Some(&b'\\') {
                // Search past the escaped character, which may itself be `'`.
                b.get(i + 3..)
                    .and_then(|rest| rest.iter().take(10).position(|&x| x == b'\''))
                    .map(|p| i + 3 + p)
            } else {
                let width = src[i + 1..].chars().next().map_or(1, char::len_utf8);
                (b.get(i + 1 + width) == Some(&b'\'')).then_some(i + 1 + width)
            };
            i = close.map_or(i + 1, |p| p + 1);
            out.push((Tok::Other, line));
        } else if c.is_ascii_digit() {
            let mut j = i;
            while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                j += 1;
            }
            let is_float = b.get(j) == Some(&b'.') && b.get(j + 1).is_some_and(u8::is_ascii_digit);
            let start = i;
            if is_float {
                j += 1;
                while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                    j += 1;
                }
            }
            out.push((
                if is_float {
                    Tok::Other
                } else {
                    Tok::Int(src[start..j].to_string())
                },
                line,
            ));
            i = j;
        } else if c.is_ascii_alphabetic() || c == b'_' {
            let mut j = i;
            while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                j += 1;
            }
            out.push((Tok::Ident(src[i..j].to_string()), line));
            i = j;
        } else if let Some(p) = PUNCTS.iter().find(|p| b[i..].starts_with(p.as_bytes())) {
            out.push((Tok::Punct(*p), line));
            i += p.len();
        } else {
            out.push((Tok::Other, line));
            i += src[i..].chars().next().map_or(1, char::len_utf8);
        }
    }
    out
}

/// `(hashes, bytes up to and including the opening quote)` of a raw string.
fn raw_start(b: &[u8]) -> Option<(usize, usize)> {
    let mut j = if b.first() == Some(&b'b') { 2 } else { 1 };
    let start = j;
    while b.get(j) == Some(&b'#') {
        j += 1;
    }
    (b.get(j) == Some(&b'"')).then_some((j - start, j + 1))
}

/// Drops every item under `#[cfg(test)]`: its tokens up to the end of the
/// item (the matching `}` of its first `{`, or the first `;`).
fn without_tests(toks: Vec<(Tok, usize)>) -> Vec<(Tok, usize)> {
    let attr = [
        Tok::Punct("#"),
        Tok::Punct("["),
        Tok::Ident("cfg".into()),
        Tok::Punct("("),
        Tok::Ident("test".into()),
        Tok::Punct(")"),
        Tok::Punct("]"),
    ];
    let mut out = Vec::with_capacity(toks.len());
    let mut i = 0;
    while i < toks.len() {
        let matches = toks.len() - i >= attr.len()
            && toks[i..i + attr.len()].iter().map(|t| &t.0).eq(attr.iter());
        if !matches {
            out.push(toks[i].clone());
            i += 1;
            continue;
        }
        i += attr.len();
        let mut depth = 0usize;
        while i < toks.len() {
            match toks[i].0 {
                Tok::Punct("{") => depth += 1,
                Tok::Punct("}") => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        i += 1;
                        break;
                    }
                }
                Tok::Punct(";") if depth == 0 => {
                    i += 1;
                    break;
                }
                _ => {}
            }
            i += 1;
        }
    }
    out
}

fn is_height(t: &Tok) -> bool {
    matches!(t, Tok::Ident(s) if s.to_ascii_lowercase().contains("height") && s.chars().any(|c| c.is_ascii_lowercase()))
}

/// An integer literal other than 0 and 1.
fn is_bare(t: &Tok) -> bool {
    let Tok::Int(s) = t else { return false };
    let digits: String = s
        .chars()
        .take_while(|c| c.is_ascii_hexdigit() || *c == '_' || *c == 'x')
        .filter(|c| *c != '_')
        .collect();
    let value = match digits.strip_prefix("0x") {
        Some(h) => u128::from_str_radix(h, 16).ok(),
        None => digits
            .trim_end_matches(|c: char| !c.is_ascii_digit())
            .parse()
            .ok(),
    };
    !matches!(value, Some(0 | 1))
}

/// Whether the operand ending just before `i` is a height (`height`,
/// `self.height`, `block.height()`).
fn height_before(toks: &[(Tok, usize)], i: usize) -> bool {
    match i.checked_sub(1).map(|k| &toks[k].0) {
        Some(Tok::Punct(")")) => {
            i >= 3 && toks[i - 2].0 == Tok::Punct("(") && is_height(&toks[i - 3].0)
        }
        Some(t) => is_height(t),
        None => false,
    }
}

/// Whether the operand starting just after `i` is a height (`height`,
/// `b.height`, `self.tip.height()`).
fn height_after(toks: &[(Tok, usize)], i: usize) -> bool {
    let mut j = i + 1;
    while matches!(toks.get(j), Some((Tok::Ident(_), _)))
        && toks.get(j + 1).map(|t| &t.0) == Some(&Tok::Punct("."))
    {
        j += 2;
    }
    toks.get(j).is_some_and(|t| is_height(&t.0))
}

/// Findings in one file's source.
pub fn scan(file: &str, src: &str) -> Vec<Finding> {
    let toks = without_tests(lex(src));
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Vec::new();
    for (i, (tok, line)) in toks.iter().enumerate() {
        let Tok::Punct(op) = *tok else { continue };
        let next = toks.get(i + 1).map(|t| &t.0);
        let prev = i.checked_sub(1).map(|k| &toks[k].0);
        let kind = if COMPARE.contains(&op) {
            let forward = height_before(&toks, i) && next.is_some_and(is_bare);
            let backward = prev.is_some_and(is_bare) && height_after(&toks, i);
            (forward || backward).then_some("compare")
        } else if op == "%" {
            (height_before(&toks, i) && next.is_some_and(is_bare)).then_some("periodic")
        } else {
            None
        };
        if let Some(kind) = kind {
            let line = *line;
            out.push(Finding {
                file: file.to_string(),
                line,
                kind,
                text: lines.get(line - 1).map_or("", |l| l.trim()).to_string(),
            });
        }
    }
    out
}

fn rust_files(path: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    if path.is_file() {
        out.push(path.to_path_buf());
        return Ok(());
    }
    let mut entries: Vec<PathBuf> = std::fs::read_dir(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            rust_files(&p, out)?;
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
    Ok(())
}

/// Every finding in [`CONSENSUS_PATHS`] under `root`.
pub fn lint(root: &Path) -> Result<Vec<Finding>, String> {
    let mut files = Vec::new();
    for rel in CONSENSUS_PATHS {
        let path = root.join(rel);
        if !path.exists() {
            return Err(format!(
                "consensus path {rel} does not exist; update CONSENSUS_PATHS"
            ));
        }
        rust_files(&path, &mut files)?;
    }
    let mut out = Vec::new();
    for file in files {
        let src = std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        let rel = file
            .strip_prefix(root)
            .unwrap_or(&file)
            .to_string_lossy()
            .replace('\\', "/");
        out.extend(scan(&rel, &src));
    }
    Ok(out)
}

/// `cargo xtask height-literal-lint [--check | --max N]`.
pub fn run(args: &[String]) -> Result<(), String> {
    let findings = lint(&crate::workspace_root())?;
    for f in &findings {
        println!("{}:{}: {}: {}", f.file, f.line, f.kind, f.text);
    }
    let n = findings.len();
    println!("height-literal-lint: {n} bare height literal(s) in consensus paths");
    let max = match args.iter().position(|a| a == "--max") {
        Some(i) => Some(
            args.get(i + 1)
                .and_then(|v| v.parse::<usize>().ok())
                .ok_or("--max needs a number")?,
        ),
        None if args.iter().any(|a| a == "--check") => Some(0),
        None => None,
    };
    match max {
        Some(max) if n > max => Err(format!(
            "{n} bare height literal(s), more than the {max} allowed"
        )),
        Some(_) => Ok(()),
        None => {
            println!("(report only: pass --check or --max N to fail on findings)");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(src: &str) -> Vec<(usize, &'static str)> {
        scan("x.rs", src)
            .into_iter()
            .map(|f| (f.line, f.kind))
            .collect()
    }

    #[test]
    fn a_bare_height_branch_is_reported_in_every_spelling() {
        let src = "fn f(height: u64, b: &Block) {\n\
            if height >= 1_234_567 { }\n\
            if 500u64 < b.height { }\n\
            if self.height() == 0x10 { }\n\
            if block_height % 256 == 0 { }\n\
            }\n";
        assert_eq!(
            kinds(src),
            vec![
                (2, "compare"),
                (3, "compare"),
                (4, "compare"),
                (5, "periodic")
            ]
        );
    }

    #[test]
    fn named_constants_genesis_edges_comments_strings_and_tests_are_not() {
        let src = "fn f(height: u64) {\n\
            if height >= DVP_ACTIVATION_HEIGHT { }\n\
            if height == 0 || height > 1 { }\n\
            if ACTIVATION_HEIGHT > 5 { }\n\
            // if height >= 99 { }\n\
            let s = \"height >= 99\";\n\
            let r = r#\"height >= 99\"#;\n\
            let c = 'h';\n\
            if weight > 99 { }\n\
            }\n\
            #[cfg(test)]\n\
            mod tests { fn g(height: u64) { assert!(height > 99); } }\n\
            fn after(height: u64) -> bool { height > 77 }\n";
        assert_eq!(kinds(src), vec![(13, "compare")]);
    }

    #[test]
    fn shifts_arrows_and_generics_are_not_comparisons() {
        let src = "fn f(height: u64) -> Vec<u64> { let x = height << 3; let y = height >> 2; match height { 5 => {}, _ => {} } vec![] }\n";
        assert!(kinds(src).is_empty());
    }

    #[test]
    fn every_consensus_path_exists_and_the_tree_scans() {
        let root = crate::workspace_root();
        let findings = lint(&root).expect("every path exists");
        // The count is reported, not judged (report-only until it is known).
        println!("{} findings on this tree", findings.len());
    }
}
