//! A file as the commands its parser sees: continuation lines joined, workflow
//! and template expressions made single tokens, and the assignments a `$NAME`
//! is resolved against.
//!
//! Reading physical lines one at a time is how the first version of this check
//! missed `rustup default \` followed by `stable`, a folded YAML `cmd: >-`
//! whose `--default-toolchain none` sat on the next line, and
//! `${{ env.NAME }}`, whose spaces split it into three tokens.

use std::sync::LazyLock;

use regex::{Captures, Regex};

use super::re;

/// One command or key, joined from however many physical lines it was written on.
pub(super) struct Logical {
    /// The 1-based physical line it starts on.
    pub(super) line: usize,
    pub(super) text: String,
}

/// A YAML key whose value starts on the next line: a block scalar (`key: >`,
/// `key: |-`), or nothing (a nested mapping, or a plain scalar written below).
static BLOCK_HEADER: LazyLock<Regex> =
    LazyLock::new(|| re(r"^(\s*(?:-\s+)?([A-Za-z0-9_.-]+)\s*:)\s*([|>][0-9+-]*)?\s*(?:#.*)?$"));
/// Keys whose value is a toolchain, so whatever is written below them is theirs.
static TOOLCHAIN_KEY: LazyLock<Regex> =
    LazyLock::new(|| re(r"^(?:(?i:(?:rust-)?toolchain)|[A-Z0-9_]*TOOLCHAIN[A-Z0-9_]*)$"));
static GH_ENV: LazyLock<Regex> =
    LazyLock::new(|| re(r"\$\{\{\s*env\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}"));
static GH_EXPR: LazyLock<Regex> = LazyLock::new(|| re(r"\$\{\{(.*?)\}\}"));
static JINJA: LazyLock<Regex> = LazyLock::new(|| re(r"\{\{(.*?)\}\}"));

pub(super) fn is_comment(line: &str) -> bool {
    let t = line.trim_start();
    (t.starts_with('#') && !t.starts_with("#!")) || t.starts_with("//")
}

pub(super) fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// A shell `\` or PowerShell backtick at the end of the line.
fn continues(line: &str) -> bool {
    let t = line.trim_end();
    (t.ends_with('\\') && !t.ends_with("\\\\")) || t.ends_with(" `")
}

fn without_continuation(line: &str) -> &str {
    let t = line.trim_end();
    if !continues(line) {
        return t;
    }
    t.strip_suffix('\\')
        .or_else(|| t.strip_suffix('`'))
        .unwrap_or(t)
        .trim_end()
}

/// `text` as logical lines. `yaml` turns on block-scalar joining: a folded
/// (`>`) value is one command, and so is a toolchain key's value written below
/// the key.
pub(super) fn lines(text: &str, yaml: bool) -> Vec<Logical> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let start = i;
        let first = lines[i];
        i += 1;
        let mut joined = String::new();
        let header = if yaml && !is_comment(first) {
            BLOCK_HEADER.captures(first).filter(|h| {
                h.get(3).is_some_and(|m| m.as_str().starts_with('>'))
                    || TOOLCHAIN_KEY.is_match(&h[2])
            })
        } else {
            None
        };
        if is_comment(first) {
            joined.push_str(first);
        } else if let Some(header) = header {
            joined.push_str(&header[1]);
            let floor = indent(first);
            while i < lines.len() && (lines[i].trim().is_empty() || indent(lines[i]) > floor) {
                let body = lines[i].trim();
                if !body.is_empty() {
                    joined.push(' ');
                    joined.push_str(body);
                }
                i += 1;
            }
        } else {
            joined.push_str(without_continuation(first));
            let mut more = continues(first);
            while more && i < lines.len() {
                let next = lines[i];
                i += 1;
                // A Dockerfile drops comment lines inside an instruction.
                if is_comment(next) {
                    continue;
                }
                joined.push(' ');
                joined.push_str(without_continuation(next).trim_start());
                more = continues(next);
            }
        }
        out.push(Logical {
            line: start + 1,
            text: normalise(&joined),
        });
    }
    out
}

fn squash(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

/// `${{ env.NAME }}` becomes `${NAME}`, so it resolves like a shell variable;
/// every other `${{ ... }}` and `{{ ... }}` loses its spaces, so it is read as
/// one value (and refused) rather than as its first word.
fn normalise(text: &str) -> String {
    let text = GH_ENV.replace_all(text, |c: &Captures<'_>| format!("${{{}}}", &c[1]));
    let text = GH_EXPR.replace_all(&text, |c: &Captures<'_>| {
        format!("${{{{{}}}}}", squash(&c[1]))
    });
    JINJA
        .replace_all(&text, |c: &Captures<'_>| {
            format!("{{{{{}}}}}", squash(&c[1]))
        })
        .into_owned()
}

/// `$NAME`, `${NAME}`, `${NAME:-default}` (or `-`, `:=`, `=`) and `$env:NAME`:
/// the name, and the default if there is one, when `spec` is exactly one
/// variable.
pub(super) fn variable(spec: &str) -> Option<(String, Option<String>)> {
    let rest = spec.strip_prefix('$')?;
    let (body, braced) = match rest.strip_prefix('{') {
        Some(inner) => (inner.strip_suffix('}')?, true),
        None => (rest, false),
    };
    let body = match body.get(..4) {
        Some(prefix) if prefix.eq_ignore_ascii_case("env:") => &body[4..],
        _ => body,
    };
    let end = body
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(body.len());
    let (name, tail) = body.split_at(end);
    if name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    if tail.is_empty() {
        return Some((name.to_string(), None));
    }
    if !braced {
        return None;
    }
    [":-", ":=", "-", "="]
        .iter()
        .find_map(|op| tail.strip_prefix(*op))
        .map(|default| (name.to_string(), Some(default.to_string())))
}

/// Every value `name` is given in the file: a YAML key (`NAME: v`), or a
/// shell, PowerShell or Dockerfile `ARG`/`ENV` assignment (`NAME=v`,
/// `$env:NAME = v`). Empty values (an unset, or a key over a nested mapping)
/// are left out, and so is a comparison (`"$NAME" == v` has no value after
/// its first `=`).
pub(super) fn assignments(lines: &[Logical], name: &str) -> Vec<String> {
    let pattern = re(&format!(
        r#"(?:^|[^\w.])(?:\$env:|\$)?{}["']?\s*(?:=|:[ \t])\s*["']?([^\s"'#;=]*)"#,
        regex::escape(name)
    ));
    let mut values = Vec::new();
    for l in lines.iter().filter(|l| !is_comment(&l.text)) {
        for c in pattern.captures_iter(&l.text) {
            if !c[1].is_empty() {
                values.push(c[1].to_string());
            }
        }
    }
    values
}
