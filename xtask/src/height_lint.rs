//! `cargo xtask height-literal-lint` (hook X13, spec/12 RID-5, ADR-174).
//!
//! A rule that changes at a height belongs in the upgrade schedule or in a
//! named constant the constants table pins, never in a bare number inside an
//! `if`: a branch like `if height >= 1_234_567` is a rule change no record
//! names, no vector pins and no reader of the spec can find. X13 asks genesis
//! to start with none.
//!
//! The lint reads the consensus source trees below with a small lexer
//! (comments, strings and `#[cfg(test)]` items skipped). A **height operand**
//! is an identifier containing `height` (not an all-caps constant), one of
//! the names heights go by here (`h`, `tip`, `number`, `block_number`,
//! `tip_number`), a `let` binding whose whole right-hand side is a height
//! operand, a call of a function so named, any of these cast with
//! `as <integer type>`, and parentheses with one at their top level. It
//! reports these syntactic forms, with an integer literal other than 0 and 1:
//!
//! - **compare**: a height operand compared with `==`, `!=`, `<`, `<=`, `>`,
//!   `>=` against the literal, on either side;
//! - **periodic**: a height operand taken `%` the literal (a branch every N
//!   heights);
//! - **match**: an arm of `match <height operand> { … }`, or the pattern of
//!   `matches!(<height operand>, …)`, whose pattern holds the literal
//!   (`450_000.. =>`, `5 | 6 =>`, `1..=99 =>`).
//!
//! It is a lexer, not a type checker: a height under another name, or
//! compared after arithmetic it does not follow (`epoch_of(height) > 5`), is
//! not seen. Review still reads for those; the lint holds the common forms
//! at zero.
//!
//! 0 and 1 are left out: `height == 0` is the genesis block and `height - 1`
//! style edges are structure, not schedule. A named constant on either side
//! is not reported; whether the constant itself is honest is the constants
//! table's business.
//!
//! **Report-only by default**; `--check` fails on any finding and `--max N`
//! above N. Its runs over the tree (2026-12-06, and again with the match,
//! cast and name forms) found none, so CI (`rules-digest.yml`) runs it with
//! `--check`.

use std::path::{Path, PathBuf};

/// Consensus source trees, relative to the workspace root. A path that does
/// not exist is an error, so a rename cannot make the lint scan nothing.
pub const CONSENSUS_PATHS: [&str; 17] = [
    "crates/node/src/state",
    "crates/node/src/core",
    "crates/node/src/consensus",
    "crates/node/src/governance",
    "crates/node/src/crypto",
    "crates/node/src/oracle",
    "crates/node/src/sealed",
    "crates/node/src/genesis.rs",
    "crates/node/src/upgrade.rs",
    "bins/maya2c-node/src/bft.rs",
    "crates/light-client/src",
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

/// Longest first: the lexer takes the first that matches.
const PUNCTS: [&str; 28] = [
    "<<=", ">>=", "..=", "==", "!=", "<=", ">=", "=>", "->", "<<", ">>", "::", "..", "%", "<", ">",
    "(", ")", "{", "}", "[", "]", ";", "#", ".", ",", "=", ":",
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
            out.push((Tok::Punct(p), line));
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
fn without_tests(toks: &[(Tok, usize)]) -> Vec<(Tok, usize)> {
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

/// Names a height goes by in these trees without the word: a block number,
/// the chain tip, the usual one-letter binding.
const HEIGHT_NAMES: [&str; 5] = ["h", "tip", "number", "block_number", "tip_number"];
/// Integer types a height is cast to before a comparison.
const INT_TYPES: [&str; 12] = [
    "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize",
];
/// Keywords that can stand before a parenthesised operand; a `(` after any
/// other identifier is a call.
const KEYWORDS: [&str; 9] = [
    "if", "while", "match", "return", "in", "else", "let", "break", "mut",
];

/// The identifiers that name a height in one file: anything containing
/// `height` (not an all-caps constant), [`HEIGHT_NAMES`], and every `let`
/// binding whose whole right-hand side is a height (`let at = b.height as
/// u64;`). Bindings are file-wide: a name that holds a height in one function
/// is read as one everywhere in the file, which can only add findings.
struct Heights(std::collections::BTreeSet<String>);

impl Heights {
    fn of(toks: &[(Tok, usize)]) -> Self {
        let mut hs = Heights(std::collections::BTreeSet::new());
        for i in 0..toks.len() {
            if !is_word(&toks[i].0, "let") {
                continue;
            }
            let mut n = i + 1;
            if toks.get(n).is_some_and(|t| is_word(&t.0, "mut")) {
                n += 1;
            }
            let Some((Tok::Ident(name), _)) = toks.get(n) else {
                continue;
            };
            // `let x: T = …;`; a `let x;` with no initialiser binds nothing.
            let Some(eq) = (n..toks.len())
                .find(|&k| matches!(toks[k].0, Tok::Punct("=" | ";")))
                .filter(|&k| toks[k].0 == Tok::Punct("="))
            else {
                continue;
            };
            let Some(semi) = end_of_statement(toks, eq) else {
                continue;
            };
            if height_after(toks, eq, &hs) && height_before(toks, semi, &hs) {
                hs.0.insert(name.clone());
            }
        }
        hs
    }

    fn is(&self, t: &Tok) -> bool {
        let Tok::Ident(s) = t else { return false };
        (s.to_ascii_lowercase().contains("height") && s.chars().any(|c| c.is_ascii_lowercase()))
            || HEIGHT_NAMES.contains(&s.as_str())
            || self.0.contains(s)
    }
}

fn is_word(t: &Tok, word: &str) -> bool {
    matches!(t, Tok::Ident(w) if w == word)
}

/// The `;` that ends the statement whose `=` is at `eq`, at bracket depth 0.
fn end_of_statement(toks: &[(Tok, usize)], eq: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (k, (t, _)) in toks.iter().enumerate().skip(eq + 1) {
        match t {
            Tok::Punct("(" | "[" | "{") => depth += 1,
            Tok::Punct(")" | "]" | "}") => depth = depth.checked_sub(1)?,
            Tok::Punct(";") if depth == 0 => return Some(k),
            _ => {}
        }
    }
    None
}

/// The `(` matching the `)` at `close`.
fn matching_open(toks: &[(Tok, usize)], close: usize) -> Option<usize> {
    let mut depth = 0usize;
    for k in (0..=close).rev() {
        match toks[k].0 {
            Tok::Punct(")") => depth += 1,
            Tok::Punct("(") => {
                depth -= 1;
                if depth == 0 {
                    return Some(k);
                }
            }
            _ => {}
        }
    }
    None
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

/// Whether the operand ending just before `i` is a height: `height`,
/// `self.height`, `block.height()`, `height as u64`, `(height)`,
/// `(height + 1)`.
fn height_before(toks: &[(Tok, usize)], i: usize, hs: &Heights) -> bool {
    let Some(k) = i.checked_sub(1) else {
        return false;
    };
    if k >= 2
        && is_word(&toks[k - 1].0, "as")
        && matches!(&toks[k].0, Tok::Ident(t) if INT_TYPES.contains(&t.as_str()))
    {
        return height_before(toks, k - 1, hs);
    }
    if toks[k].0 != Tok::Punct(")") {
        return hs.is(&toks[k].0);
    }
    let Some(open) = matching_open(toks, k) else {
        return false;
    };
    match open.checked_sub(1).map(|p| &toks[p].0) {
        // A call: `height()`, `block_height(x)`; `epoch_of(height)` is not.
        Some(t @ Tok::Ident(name)) if !KEYWORDS.contains(&name.as_str()) => hs.is(t),
        // Parentheses: a height anywhere at their top level.
        _ => {
            let mut depth = 0usize;
            (open + 1..k).any(|j| match toks[j].0 {
                Tok::Punct("(" | "[" | "{") => {
                    depth += 1;
                    false
                }
                Tok::Punct(")" | "]" | "}") => {
                    depth = depth.saturating_sub(1);
                    false
                }
                ref t => depth == 0 && hs.is(t),
            })
        }
    }
}

/// Whether the operand starting just after `i` is a height (`height`,
/// `b.height`, `self.tip.height()`, `(height as u64)`).
fn height_after(toks: &[(Tok, usize)], i: usize, hs: &Heights) -> bool {
    let mut j = i + 1;
    while toks.get(j).map(|t| &t.0) == Some(&Tok::Punct("(")) {
        j += 1;
    }
    while matches!(toks.get(j), Some((Tok::Ident(_), _)))
        && toks.get(j + 1).map(|t| &t.0) == Some(&Tok::Punct("."))
    {
        j += 2;
    }
    toks.get(j).is_some_and(|t| hs.is(&t.0))
}

/// Whether the token after `i`, past any `(`, is a bare literal.
fn bare_after(toks: &[(Tok, usize)], i: usize) -> bool {
    let mut j = i + 1;
    while toks.get(j).map(|t| &t.0) == Some(&Tok::Punct("(")) {
        j += 1;
    }
    toks.get(j).is_some_and(|t| is_bare(&t.0))
}

/// Lines of the arms of a `match` on a height whose pattern holds a bare
/// literal (`match height { 450_000.. => … }`), one per arm; `start` is the
/// `match` keyword. Guards are left to the comparison rule.
fn match_arms(toks: &[(Tok, usize)], start: usize, hs: &Heights) -> Vec<usize> {
    let mut depth = 0usize;
    let Some(brace) = (start + 1..toks.len()).find(|&k| match toks[k].0 {
        Tok::Punct("(" | "[") => {
            depth += 1;
            false
        }
        Tok::Punct(")" | "]") => {
            depth = depth.saturating_sub(1);
            false
        }
        Tok::Punct("{") => depth == 0,
        _ => false,
    }) else {
        return Vec::new();
    };
    if !height_before(toks, brace, hs) {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut k = brace + 1;
    'arms: loop {
        // The pattern, up to `=>`.
        let (mut depth, mut guard, mut hit) = (0usize, false, None);
        loop {
            let Some((t, line)) = toks.get(k) else {
                break 'arms;
            };
            match t {
                Tok::Punct("(" | "[" | "{") => depth += 1,
                Tok::Punct("}") if depth == 0 => break 'arms,
                Tok::Punct(")" | "]" | "}") => depth = depth.saturating_sub(1),
                Tok::Punct("=>") if depth == 0 => break,
                Tok::Ident(w) if depth == 0 && w == "if" => guard = true,
                t if !guard && hit.is_none() && is_bare(t) => hit = Some(*line),
                _ => {}
            }
            k += 1;
        }
        out.extend(hit);
        // The body: a block, or an expression up to `,` or the closing `}`.
        k += 1;
        let block = toks.get(k).map(|t| &t.0) == Some(&Tok::Punct("{"));
        let mut depth = 0usize;
        while let Some((t, _)) = toks.get(k) {
            match t {
                Tok::Punct("(" | "[" | "{") => depth += 1,
                Tok::Punct("}") if depth == 0 => break 'arms,
                Tok::Punct(")" | "]" | "}") => {
                    depth = depth.saturating_sub(1);
                    if block && depth == 0 {
                        k += 1;
                        if toks.get(k).map(|t| &t.0) == Some(&Tok::Punct(",")) {
                            k += 1;
                        }
                        continue 'arms;
                    }
                }
                Tok::Punct(",") if depth == 0 => {
                    k += 1;
                    continue 'arms;
                }
                _ => {}
            }
            k += 1;
        }
        break;
    }
    out
}

/// Lines of `matches!(<height>, <pattern with a bare literal>)`; `start` is
/// the `matches` identifier.
fn matches_macro(toks: &[(Tok, usize)], start: usize, hs: &Heights) -> Option<usize> {
    let open = start + 2;
    if toks.get(open).map(|t| &t.0) != Some(&Tok::Punct("(")) {
        return None;
    }
    let mut depth = 0usize;
    let mut comma = None;
    for k in open + 1..toks.len() {
        match &toks[k].0 {
            Tok::Punct("(" | "[" | "{") => depth += 1,
            Tok::Punct(")" | "]" | "}") if depth == 0 => {
                let comma = comma?;
                if !height_before(toks, comma, hs) {
                    return None;
                }
                return toks[comma + 1..k]
                    .iter()
                    .take_while(|(t, _)| !is_word(t, "if"))
                    .find(|(t, _)| is_bare(t))
                    .map(|(_, line)| *line);
            }
            Tok::Punct(")" | "]" | "}") => depth -= 1,
            Tok::Punct(",") if depth == 0 && comma.is_none() => comma = Some(k),
            _ => {}
        }
    }
    None
}

/// Findings in one file's source.
pub fn scan(file: &str, src: &str) -> Vec<Finding> {
    let toks = without_tests(&lex(src));
    let hs = Heights::of(&toks);
    let lines: Vec<&str> = src.lines().collect();
    let mut hits: Vec<(usize, &'static str)> = Vec::new();
    for (i, (tok, line)) in toks.iter().enumerate() {
        match tok {
            Tok::Ident(w) if w == "match" => {
                hits.extend(match_arms(&toks, i, &hs).into_iter().map(|l| (l, "match")));
            }
            Tok::Ident(w) if w == "matches" => {
                hits.extend(matches_macro(&toks, i, &hs).map(|l| (l, "match")));
            }
            Tok::Punct(op) if COMPARE.contains(op) => {
                let prev = i.checked_sub(1).map(|k| &toks[k].0);
                let forward = height_before(&toks, i, &hs) && bare_after(&toks, i);
                let backward = prev.is_some_and(is_bare) && height_after(&toks, i, &hs);
                if forward || backward {
                    hits.push((*line, "compare"));
                }
            }
            Tok::Punct("%") if height_before(&toks, i, &hs) && bare_after(&toks, i) => {
                hits.push((*line, "periodic"));
            }
            _ => {}
        }
    }
    hits.sort_by_key(|&(line, _)| line);
    hits.into_iter()
        .map(|(line, kind)| Finding {
            file: file.to_string(),
            line,
            kind,
            text: lines.get(line - 1).map_or("", |l| l.trim()).to_string(),
        })
        .collect()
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
        let src =
            "fn f(height: u64) -> Vec<u64> { let x = height << 3; let y = height >> 2; vec![] }\n";
        assert!(kinds(src).is_empty());
    }

    /// A `match` on a height is a branch on it: every arm whose pattern holds
    /// a literal other than 0 and 1 is one finding, wherever the arm sits.
    #[test]
    fn a_match_arm_on_a_height_is_a_branch() {
        let src = "fn f(height: u64, b: &Block, kind: u8) -> u8 {\n\
            match height { 450_000.. => 2, 5 | 6 => 1, _ => 0 }\n\
            match b.height() {\n\
            0 => { 0 }\n\
            1..=99 => { 1 }\n\
            n if n > 3 => 3,\n\
            _ => 2,\n\
            }\n\
            if matches!(height as u64, 7..) { }\n\
            match kind { 5 => 1, _ => 0 }\n\
            match height.checked_sub(1) { Some(5) => 1, _ => 0 }\n\
            if matches!(kind, 9) { }\n\
            }\n";
        assert_eq!(
            kinds(src),
            vec![(2, "match"), (2, "match"), (5, "match"), (9, "match")]
        );
    }

    /// Casts, parentheses and the names heights go by here (`h`, `tip`,
    /// `number`, and a `let` that copies a height) are the same operand.
    #[test]
    fn casts_parentheses_and_other_height_names_are_the_same_operand() {
        let src = "fn f(height: u32, h: u64, tip: u64, number: u64, b: &Block) {\n\
            if height as u64 >= 500_000 { }\n\
            if (height) >= 500_000 { }\n\
            if (height + 1) > 500_000 { }\n\
            if 500_000 <= (height as u64) { }\n\
            if h > 450_000 { }\n\
            if tip >= 9 || number == 12 { }\n\
            let at = b.header.height as u64;\n\
            if at % 100 == 0 { }\n\
            let span = height - start;\n\
            if span > 100 || epoch_of(height) > 5 { }\n\
            }\n";
        assert_eq!(
            kinds(src),
            vec![
                (2, "compare"),
                (3, "compare"),
                (4, "compare"),
                (5, "compare"),
                (6, "compare"),
                (7, "compare"),
                (7, "compare"),
                (9, "periodic"),
            ]
        );
    }

    #[test]
    fn every_consensus_path_exists_and_the_tree_scans() {
        let root = crate::workspace_root();
        let findings = lint(&root).expect("every path exists");
        // CI's `--check` step judges the count; this only proves the scan runs.
        println!("{} findings on this tree", findings.len());
    }
}
