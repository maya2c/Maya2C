//! `cargo xtask toolchain-check`: nothing in the tree installs or selects a Rust
//! toolchain other than the dated nightly that `rust-toolchain.toml` pins.
//!
//! Owner directive, 2026-11-29: "we use only nightly of rust, don't ever
//! download rust stable" (DECISIONS.md). Before it, seven CI jobs, the wheel
//! build, the Ansible role and both production Dockerfiles each fetched a
//! stable toolchain that `rust-toolchain.toml` then overrode. The download
//! built nothing, and the pin was written down in places that could disagree.
//!
//! Read: every tracked shell, PowerShell and Python script, `build.rs`,
//! Makefile, justfile, `package.json` and `.cargo/config.toml` anywhere; every
//! Dockerfile, Containerfile, compose file, devcontainer file and toolchain
//! file anywhere (names compared without case, as the Windows and macOS file
//! systems rustup runs on compare them); config and source files under
//! `.github/`, `scripts/`, `infra/`, `.devcontainer/` and `xtask/src/`; and the
//! site's install steps in `docs/site/src/data/`. A command is read the way its
//! parser joins it: `\` and PowerShell backtick continuations, a folded (`>`)
//! YAML scalar, and a toolchain key whose value is written on the lines below.
//! Comment lines are skipped.
//!
//! A toolchain named in one of these forms must be the root pin or `none`
//! (rustup-init's "let the toolchain file decide"):
//!
//! - a `toolchain:` or `rust-toolchain:` key (action inputs), and any
//!   `*TOOLCHAIN*` assignment
//! - `--default-toolchain X`; `rustup toolchain install|add|update X`,
//!   `rustup install|update|default|run X`, `rustup override set|add X`
//! - `cargo +X` and `rustc +X` (quoted or not), a `"+X"` argument in Rust
//!   source, and a `rustup` argument list or `RUSTUP_TOOLCHAIN` environment
//!   entry in Rust or Python
//! - `channel = "X"` in a nested toolchain file, or written into one
//!
//! A `$NAME`, `${NAME}`, `$env:NAME` or `${{ env.NAME }}` is resolved against
//! every assignment of NAME in the same file, under any name, and fails when the
//! file assigns it nowhere. Any other `${{ }}` expression (a matrix value, an
//! input, a step output) fails outright: its value is not in the file.
//!
//! Refused outright: rustup-init run without `--default-toolchain` (piped from
//! `sh.rustup.rs`, run as `rustup-init -y`, or installed as winget's
//! `Rustlang.Rustup`), because its default is stable; a container image named
//! `rust` (`FROM`, `image:`, `container:`, `docker://`, `docker run|pull|create`),
//! the devcontainer Rust feature, and a distribution's `cargo`, `rustc` or
//! `rust` package, which all ship a stable compiler; `dtolnay/rust-toolchain`
//! pinned to a toolchain ref or used without a `toolchain:` input; and any
//! GitHub action not in `REVIEWED_ACTIONS`.
//!
//! Not read: prose. A fenced shell block in a Markdown guide is documentation,
//! not a command anything runs; the guides say `--default-toolchain none`.

use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::LazyLock;

use regex::Regex;

mod logical;
#[cfg(test)]
mod tests;

use logical::Logical;

/// This module names every refused form in its tests, so none of its files is
/// scanned (`toolchain_check.rs` and everything under `toolchain_check/`).
const SELF: &str = "xtask/src/toolchain_check";

/// Directories whose scripts and configuration can install a toolchain.
const DIRS: [&str; 5] = [
    ".github/",
    "scripts/",
    "infra/",
    ".devcontainer/",
    "xtask/src/",
];

/// Extensions read inside `DIRS`.
const EXTENSIONS: [&str; 13] = [
    "yml", "yaml", "sh", "bash", "ps1", "psm1", "py", "toml", "rs", "json", "j2", "tf", "cfg",
];

/// Script extensions read wherever the file is: any script can run rustup.
const SCRIPT_EXTENSIONS: [&str; 5] = ["sh", "bash", "ps1", "psm1", "py"];

/// File names (lower-cased) read wherever the file is.
const ANYWHERE_NAMES: [&str; 7] = [
    "build.rs",
    "makefile",
    "gnumakefile",
    "justfile",
    "package.json",
    "rust-toolchain",
    "rust-toolchain.toml",
];

/// The site's install guides are data, not prose: each step's `command` is
/// what a reader pastes into a terminal.
const SITE_DATA: &str = "docs/site/src/data/";

/// GitHub actions read for what they install. None brings a Rust toolchain of
/// its own: `dtolnay/rust-toolchain` installs what its `toolchain:` input
/// names, which is checked separately, and the rest install no compiler. An
/// entry ending in `/` admits every action under that prefix. Any other action
/// fails until someone reads what it installs and adds it here, because an
/// action can carry a compiler of its own: cargo-deny-action's image is
/// `FROM rust:1.85.0-alpine3.20`, and several Rust actions default to stable.
const REVIEWED_ACTIONS: [&str; 10] = [
    "actions/",
    "dtolnay/rust-toolchain",
    "swatinem/rust-cache",
    "taiki-e/install-action",
    "pypa/cibuildwheel",
    "pypa/gh-action-pypi-publish",
    "sigstore/cosign-installer",
    "ossf/scorecard-action",
    "lycheeverse/lychee-action",
    "github/codeql-action/",
];

/// A distribution's Rust packages. Each is a stable compiler, or depends on one.
const DISTRO_RUST: [&str; 4] = ["cargo", "rustc", "rust", "rust-all"];

/// rustup flags that take a value, so the value is not read as a toolchain.
const VALUED_FLAGS: [&str; 6] = ["--component", "-c", "--target", "-t", "--profile", "--path"];

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("static pattern compiles")
}

static KEY: LazyLock<Regex> =
    LazyLock::new(|| re(r#"(?i)^\s*(?:-\s+)?(?:rust-)?toolchain\s*:\s*["']?([^\s"'#]+)"#));
/// A toolchain key with no value: YAML null, so the action falls back to its default.
static EMPTY_KEY: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)^\s*(?:-\s+)?(?:rust-)?toolchain\s*:\s*(?:#.*)?$"));
static ASSIGN: LazyLock<Regex> =
    LazyLock::new(|| re(r#"\b[A-Za-z_]*TOOLCHAIN[A-Za-z_]*["'\]]*\s*[:=]\s*["']?([^\s"'#;=]+)"#));
static DEFAULT: LazyLock<Regex> =
    LazyLock::new(|| re(r#"--default-toolchain[=\s]+["']?([^\s"';|&]+)"#));
static RUSTUP: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"\brustup(?:\.exe)?["']?\s+(?:toolchain\s+(?:install|add|update)|install|update|default|override\s+(?:set|add)|run)((?:[ \t]+[^\s;|&]+)*)"#,
    )
});
static PLUS: LazyLock<Regex> = LazyLock::new(|| {
    re(r#"\b(?:cargo|rustc|rustdoc|rustup)(?:\.exe)?["']?\s+["']?\+["']?([^\s"';|&)]+)"#)
});
static RUST_PLUS: LazyLock<Regex> =
    LazyLock::new(|| re(r#""\+(stable|beta|nightly[\w.-]*|\d+\.\d+(?:\.\d+)?)""#));
/// `channel = "X"` written by a command into a toolchain file, also straight
/// after a `\n` inside a `printf` or `echo -e` string.
static CHANNEL: LazyLock<Regex> =
    LazyLock::new(|| re(r#"(?:\\n|\b)channel\s*=\s*\\?["']?([^\s"'\\]+)"#));
static NAMES_TOOLCHAIN_FILE: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)rust-toolchain"));
/// `FROM` outside a Dockerfile (a heredoc writing one) is matched as written.
static FROM: LazyLock<Regex> = LazyLock::new(|| re(r#"^\s*FROM\s+(?:--\S+\s+)*["']?([^\s"',]+)"#));
/// Dockerfile instructions are case-insensitive.
static FROM_ANY_CASE: LazyLock<Regex> =
    LazyLock::new(|| re(r#"(?i)^\s*FROM\s+(?:--\S+\s+)*["']?([^\s"',]+)"#));
static IMAGE_KEY: LazyLock<Regex> =
    LazyLock::new(|| re(r#"\b(?:image|container)["']?\s*:\s*["']?([^\s"',]+)"#));
static DOCKER_URI: LazyLock<Regex> = LazyLock::new(|| re(r#"(?i)\bdocker://([^\s"',]+)"#));
static DOCKER_CLI: LazyLock<Regex> =
    LazyLock::new(|| re(r"\bdocker\s+(?:run|pull|create)\b([^;&|)]*)"));
static DEVCONTAINER_RUST: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)devcontainers/features/rust\b"));
static DISTRO: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)\b(?:apt-get|apt|apk|dnf|yum|zypper|pacman|brew|choco|scoop|winget|snap)\s+(?:install|add|in|-S[a-z]*)\b([^|]*)",
    )
});
/// One shell command of a logical line: `;`, `&&`, `||` and a literal `\n`
/// (a command list inside a string) separate commands; a pipe does not.
static SEGMENT: LazyLock<Regex> = LazyLock::new(|| re(r"&&|\|\||;|\\n"));
/// A YAML key or a Dockerfile `RUN` in front of a command.
static COMMAND_PREFIX: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)^\s*(?:-\s+)?(?:[a-z_][a-z0-9_.-]*:\s+|run\s+)?"));
/// rustup-init as the command being run, not as a file being downloaded or chmod-ed.
static RUSTUP_INIT_CMD: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"(?i)^\s*(?:sudo\s+)?(?:(?:sh|bash)\s+)?(?:&\s*)?["']?[^\s"']*rustup-init(?:\.exe|\.sh)?["']?(?:\s|$)"#,
    )
});
/// The rustup install script piped into a shell.
static RUSTUP_PIPE: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)\bsh\.rustup\.rs\b.*\||<\(.*\bsh\.rustup\.rs\b"));
static WINGET_RUSTUP: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)\bwinget\s+install\b.*\brustlang\.rustup\b"));
static USES: LazyLock<Regex> =
    LazyLock::new(|| re(r#"(?i)^\s*(?:-\s+)?uses\s*:\s*["']?([^\s"'#]+)"#));
/// GitHub resolves an action's owner and repository without regard to case.
static DTOLNAY: LazyLock<Regex> =
    LazyLock::new(|| re(r#"(?i)^(\s*)(-\s+)?uses:\s*["']?dtolnay/rust-toolchain@([^\s"'#]+)"#));
static ACTIONS_RS: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)\bactions-rs/toolchain\b"));
/// A Docker action whose image is built `FROM rust:<stable>`: using it
/// downloads stable however the job's own toolchain is pinned.
static DENY_ACTION: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)\buses:\s*['\x22]?EmbarkStudios/cargo-deny-action\b"));
static TOOLCHAIN_REF: LazyLock<Regex> =
    LazyLock::new(|| re(r"^(?:stable|beta|nightly|\d+\.\d+(?:\.\d+)?)$"));
/// A line of Rust or Python that names the `rustup` program as a string.
static RUSTUP_LITERAL: LazyLock<Regex> = LazyLock::new(|| re(r#"["']rustup(?:\.exe)?["']"#));
static RS_LITERAL: LazyLock<Regex> = LazyLock::new(|| re(r#""((?:[^"\\]|\\.)*)""#));
static PY_LITERAL: LazyLock<Regex> =
    LazyLock::new(|| re(r#""((?:[^"\\]|\\.)*)"|'((?:[^'\\]|\\.)*)'"#));
/// `.env("RUSTUP_TOOLCHAIN", "X")` and Python's `("RUSTUP_TOOLCHAIN", "X")`.
static ENV_CALL: LazyLock<Regex> =
    LazyLock::new(|| re(r#"["']RUSTUP_TOOLCHAIN["']\s*,\s*["']([^"']+)["']"#));

/// One place that installs or selects a toolchain other than the pin.
#[derive(Debug, PartialEq, Eq)]
pub struct Finding {
    pub file: String,
    pub line: usize,
    pub problem: String,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}: {}", self.file, self.line, self.problem)
    }
}

/// Source languages whose string literals are read as program arguments.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    Rust,
    Python,
    Other,
}

/// What a path is, as far as the rules care.
#[derive(Clone, Copy)]
struct Kind {
    yaml: bool,
    docker: bool,
    /// Under `.github/`, where `uses:` names an action.
    workflow: bool,
    source: Source,
}

impl Kind {
    fn of(rel: &str) -> Self {
        let name = file_name(rel).to_ascii_lowercase();
        let ext = extension(&name);
        Kind {
            yaml: matches!(ext, "yml" | "yaml"),
            docker: name.starts_with("dockerfile")
                || name.starts_with("containerfile")
                || ext == "dockerfile",
            workflow: rel.starts_with(".github/"),
            source: match ext {
                "rs" => Source::Rust,
                "py" => Source::Python,
                _ => Source::Other,
            },
        }
    }
}

/// The file a value is resolved in: its pin and its logical lines.
struct Ctx<'a> {
    pin: &'a str,
    lines: &'a [Logical],
}

fn file_name(rel: &str) -> &str {
    rel.rsplit('/').next().unwrap_or(rel)
}

fn extension(name: &str) -> &str {
    Path::new(name)
        .extension()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or("")
}

fn is_toolchain_file(name: &str) -> bool {
    name.eq_ignore_ascii_case("rust-toolchain.toml") || name.eq_ignore_ascii_case("rust-toolchain")
}

/// The `channel` of a `rust-toolchain.toml` (or the bare legacy `rust-toolchain`).
pub fn channel(text: &str) -> Option<String> {
    if let Ok(table) = text.parse::<toml::Table>() {
        return table
            .get("toolchain")?
            .get("channel")?
            .as_str()
            .map(str::to_string);
    }
    let bare = text.trim();
    (!bare.is_empty() && !bare.contains(char::is_whitespace)).then(|| bare.to_string())
}

/// Whether `rel` (a repository path with `/` separators) is a file this check reads.
pub fn scanned(rel: &str) -> bool {
    if rel.starts_with(SELF) {
        return false;
    }
    let lower = rel.to_ascii_lowercase();
    let name = file_name(&lower);
    let ext = extension(name);
    let yaml = matches!(ext, "yml" | "yaml");
    let anywhere = name.starts_with("dockerfile")
        || name.starts_with("containerfile")
        || ext == "dockerfile"
        || (yaml && name.contains("compose"))
        || name.contains("devcontainer")
        || ANYWHERE_NAMES.contains(&name)
        || SCRIPT_EXTENSIONS.contains(&ext)
        || lower.ends_with(".cargo/config.toml")
        || lower.ends_with(".cargo/config");
    let site_data = lower.starts_with(SITE_DATA) && ext == "ts";
    anywhere || site_data || (DIRS.iter().any(|d| rel.starts_with(d)) && EXTENSIONS.contains(&ext))
}

/// Why the toolchain `spec` is not acceptable, or `None` when it is.
fn toolchain(ctx: &Ctx<'_>, spec: &str) -> Option<String> {
    verdict(ctx, spec, &mut Vec::new())
}

/// `seen` holds the variables already being resolved, so `X=${X:-pin}` ends.
fn verdict(ctx: &Ctx<'_>, spec: &str, seen: &mut Vec<String>) -> Option<String> {
    let spec = spec.trim_matches(|c: char| matches!(c, '"' | '\'' | ')' | ','));
    let pin = ctx.pin;
    if spec == pin || spec == "none" {
        return None;
    }
    if spec.starts_with("${{") {
        return Some(format!(
            "selects `{spec}`, a workflow expression whose value is not in this file; \
             write `{pin}`, or `${{{{ env.NAME }}}}` with NAME assigned in this file"
        ));
    }
    if let Some((name, default)) = logical::variable(spec) {
        if seen.contains(&name) {
            return None;
        }
        seen.push(name.clone());
        let values = logical::assignments(ctx.lines, &name);
        if values.is_empty() && default.is_none() {
            return Some(format!(
                "selects `{spec}`, but this file never assigns `{name}`, so its value \
                 cannot be checked; assign `{pin}` to it in this file"
            ));
        }
        return values
            .iter()
            .map(String::as_str)
            .chain(default.as_deref())
            .find_map(|value| verdict(ctx, value, seen));
    }
    let what = if spec.starts_with("{{") {
        "a template value this check cannot resolve".to_string()
    } else if spec.starts_with("nightly") {
        format!("`{spec}`, a nightly other than the pin")
    } else {
        format!("`{spec}`, not the pinned nightly")
    };
    Some(format!("selects {what}; use `{pin}` (rust-toolchain.toml)"))
}

/// Why the container image `reference` is not acceptable, or `None` when it is.
fn image_problem(ctx: &Ctx<'_>, reference: &str, seen: &mut Vec<String>) -> Option<String> {
    let reference = reference.trim_matches(|c: char| matches!(c, '"' | '\''));
    if reference.starts_with("${{") {
        return Some(format!(
            "uses the image `{reference}`, a workflow expression whose value is not in \
             this file; name the image"
        ));
    }
    if let Some((name, default)) = logical::variable(reference) {
        if seen.contains(&name) {
            return None;
        }
        seen.push(name.clone());
        let values = logical::assignments(ctx.lines, &name);
        if values.is_empty() && default.is_none() {
            return Some(format!(
                "uses the image `{reference}`, but this file never assigns `{name}`, so \
                 the image cannot be checked"
            ));
        }
        return values
            .iter()
            .map(String::as_str)
            .chain(default.as_deref())
            .find_map(|value| image_problem(ctx, value, seen));
    }
    is_rust_image(reference).then(|| {
        format!(
            "uses the `{reference}` image, which ships its own (stable) toolchain; start \
             from a pinned OS image and run rustup-init --default-toolchain none"
        )
    })
}

/// The toolchain a `rustup <subcommand>` argument tail names, if any: the first
/// argument that is neither a flag nor a flag's value.
fn rustup_toolchain(tail: &str) -> Option<&str> {
    let mut words = tail.split_whitespace();
    while let Some(word) = words.next() {
        if word == "\\" {
            break;
        }
        if VALUED_FLAGS.contains(&word) {
            words.next();
        } else if !word.starts_with('-') {
            return Some(word);
        }
    }
    None
}

fn is_rust_image(reference: &str) -> bool {
    let name = reference.split('@').next().unwrap_or(reference);
    let last = name.rsplit('/').next().unwrap_or(name);
    last.split(':').next() == Some("rust")
}

fn line_problems(ctx: &Ctx<'_>, kind: Kind, line: &str) -> Vec<String> {
    let mut out = Vec::new();
    for pattern in [&*KEY, &*ASSIGN, &*DEFAULT, &*PLUS] {
        for c in pattern.captures_iter(line) {
            out.extend(toolchain(ctx, &c[1]));
        }
    }
    if kind.yaml && EMPTY_KEY.is_match(line) {
        out.push(format!(
            "an empty toolchain value is YAML null, so the action installs its own \
             default; write `{}`",
            ctx.pin
        ));
    }
    for c in RUSTUP.captures_iter(line) {
        out.extend(rustup_toolchain(&c[1]).and_then(|t| toolchain(ctx, t)));
    }
    if kind.source == Source::Rust {
        for c in RUST_PLUS.captures_iter(line) {
            out.extend(toolchain(ctx, &c[1]));
        }
    }
    if kind.source != Source::Other {
        out.extend(source_problems(ctx, kind.source, line));
    }
    if NAMES_TOOLCHAIN_FILE.is_match(line) {
        for c in CHANNEL.captures_iter(line) {
            out.extend(toolchain(ctx, &c[1]));
        }
    }
    let from = if kind.docker { &*FROM_ANY_CASE } else { &*FROM };
    for pattern in [from, &*IMAGE_KEY, &*DOCKER_URI] {
        for c in pattern.captures_iter(line) {
            out.extend(image_problem(ctx, &c[1], &mut Vec::new()));
        }
    }
    for c in DOCKER_CLI.captures_iter(line) {
        for word in c[1].split_whitespace().filter(|w| !w.starts_with('-')) {
            let word = word.trim_matches(|ch: char| matches!(ch, '"' | '\''));
            if is_rust_image(word) {
                out.push(format!(
                    "runs the `{word}` image, which ships its own (stable) toolchain"
                ));
            }
        }
    }
    if DEVCONTAINER_RUST.is_match(line) {
        out.push(
            "uses the devcontainer Rust feature, which installs stable by default; \
             install rustup with --default-toolchain none in a post-create command"
                .to_string(),
        );
    }
    for segment in SEGMENT.split(line) {
        installer_problems(segment, &mut out);
    }
    if ACTIONS_RS.is_match(line) {
        out.push(
            "uses actions-rs/toolchain (unmaintained, defaults to stable); use \
             dtolnay/rust-toolchain with the pin"
                .to_string(),
        );
    } else if DENY_ACTION.is_match(line) {
        out.push(
            "uses EmbarkStudios/cargo-deny-action, whose image is FROM a stable Rust; \
             run scripts/install_cargo_deny.sh on the pinned nightly instead"
                .to_string(),
        );
    } else if kind.workflow && kind.yaml {
        out.extend(unreviewed_action(line));
    }
    out
}

/// rustup-init without a default toolchain, and distribution Rust packages, in
/// one shell command.
fn installer_problems(segment: &str, out: &mut Vec<String>) {
    let command = COMMAND_PREFIX.replace(segment, "");
    let runs_rustup_init = RUSTUP_INIT_CMD.is_match(&command)
        || RUSTUP_PIPE.is_match(segment)
        || WINGET_RUSTUP.is_match(segment);
    if runs_rustup_init && !segment.contains("--default-toolchain") {
        out.push(
            "runs rustup-init without `--default-toolchain`, so it installs stable; pass \
             `--default-toolchain none` and let rust-toolchain.toml choose"
                .to_string(),
        );
    }
    for c in DISTRO.captures_iter(segment) {
        for word in c[1].split_whitespace() {
            let word = word
                .trim_matches(|ch: char| matches!(ch, '"' | '\'' | ','))
                .to_ascii_lowercase();
            let package = word.split(['=', '@']).next().unwrap_or(word.as_str());
            if DISTRO_RUST.contains(&package) || package.starts_with("rustlang.rust.") {
                out.push(format!(
                    "installs the package `{package}`, a stable Rust compiler; install \
                     rustup with `--default-toolchain none` instead"
                ));
            }
        }
    }
}

/// A `uses:` that names an action nobody has read for the Rust it installs.
fn unreviewed_action(line: &str) -> Option<String> {
    let used = USES.captures(line)?.get(1)?.as_str().to_ascii_lowercase();
    if used.starts_with("./") {
        return None;
    }
    let name = used.split('@').next().unwrap_or(used.as_str());
    let reviewed = REVIEWED_ACTIONS.iter().any(|r| {
        if r.ends_with('/') {
            name.starts_with(r)
        } else {
            name == *r || name.starts_with(&format!("{r}/"))
        }
    });
    (!reviewed).then(|| {
        format!(
            "uses `{name}`, an action not yet read for the Rust toolchain it installs; \
             read it, then add it to REVIEWED_ACTIONS in xtask/src/toolchain_check.rs"
        )
    })
}

/// In Rust and Python: a `rustup` argument list given as string literals, and a
/// `RUSTUP_TOOLCHAIN` environment entry.
fn source_problems(ctx: &Ctx<'_>, source: Source, line: &str) -> Vec<String> {
    let mut out = Vec::new();
    if RUSTUP_LITERAL.is_match(line) {
        let literal = if source == Source::Python {
            &*PY_LITERAL
        } else {
            &*RS_LITERAL
        };
        let words: Vec<&str> = literal
            .captures_iter(line)
            .filter_map(|c| c.get(1).or_else(|| c.get(2)))
            .map(|m| m.as_str())
            .collect();
        let command = words.join(" ");
        for c in RUSTUP.captures_iter(&command) {
            out.extend(rustup_toolchain(&c[1]).and_then(|t| toolchain(ctx, t)));
        }
    }
    for c in ENV_CALL.captures_iter(line) {
        out.extend(toolchain(ctx, &c[1]));
    }
    out
}

/// Whether the `dtolnay/rust-toolchain` step starting at `lines[at]` has a
/// `toolchain:` input. A step's keys sit deeper than its `-`, or level with a
/// `uses:` that is not the step's first key.
fn has_toolchain_input(lines: &[&str], at: usize, dashed: bool) -> bool {
    let start = logical::indent(lines[at]);
    let floor = if dashed { start + 1 } else { start };
    lines[at + 1..]
        .iter()
        .filter(|l| !l.trim().is_empty())
        .take_while(|l| {
            logical::indent(l) >= floor && !(dashed && l.trim_start().starts_with("- "))
        })
        .any(|l| {
            l.trim_start()
                .to_ascii_lowercase()
                .starts_with("toolchain:")
        })
}

/// Every finding in one file. `rel` decides the file kind; `pin` is the root channel.
pub fn scan(rel: &str, text: &str, pin: &str) -> Vec<Finding> {
    let mut found = Vec::new();
    let finding = |line: usize, problem: String| Finding {
        file: rel.to_string(),
        line,
        problem,
    };
    if is_toolchain_file(file_name(rel)) {
        match channel(text) {
            Some(c) if c == pin => {}
            Some(c) => found.push(finding(
                1,
                format!("pins `{c}`; every toolchain file pins `{pin}`"),
            )),
            None => found.push(finding(1, "names no channel".to_string())),
        }
        return found;
    }
    let kind = Kind::of(rel);
    let commands = logical::lines(text, kind.yaml);
    let ctx = Ctx {
        pin,
        lines: &commands,
    };
    for l in &commands {
        if logical::is_comment(&l.text) {
            continue;
        }
        for problem in line_problems(&ctx, kind, &l.text) {
            found.push(finding(l.line, problem));
        }
    }
    let lines: Vec<&str> = text.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        if logical::is_comment(line) {
            continue;
        }
        let Some(c) = DTOLNAY.captures(line) else {
            continue;
        };
        let git_ref = &c[3];
        if TOOLCHAIN_REF.is_match(git_ref) {
            found.push(finding(
                i + 1,
                format!(
                    "dtolnay/rust-toolchain@{git_ref} names a toolchain in its ref; pin a commit and pass `toolchain: {pin}`"
                ),
            ));
        } else if !has_toolchain_input(&lines, i, c.get(2).is_some()) {
            found.push(finding(
                i + 1,
                format!(
                    "dtolnay/rust-toolchain without a `toolchain:` input installs its branch default; pass `toolchain: {pin}`"
                ),
            ));
        }
    }
    found.sort_by_key(|f| f.line);
    found
}

fn tracked(root: &Path) -> Result<Vec<String>, String> {
    let out = Command::new("git")
        .args(["ls-files", "-z"])
        .current_dir(root)
        .output()
        .map_err(|e| format!("git ls-files: {e}"))?;
    if !out.status.success() {
        return Err("git ls-files failed".into());
    }
    Ok(out
        .stdout
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect())
}

/// The pin, the number of files read, and every finding across the tracked
/// tree under `root`.
pub fn check(root: &Path) -> Result<(String, usize, Vec<Finding>), String> {
    let pin_file: PathBuf = root.join("rust-toolchain.toml");
    let pin_text = std::fs::read_to_string(&pin_file)
        .map_err(|e| format!("read {}: {e}", pin_file.display()))?;
    let pin = channel(&pin_text).ok_or("rust-toolchain.toml names no channel")?;
    if !pin.starts_with("nightly-") {
        return Err(format!(
            "rust-toolchain.toml pins `{pin}`; the owner directive of 2026-11-29 \
             is a dated nightly only (DECISIONS.md)"
        ));
    }
    let mut read = 0;
    let mut findings = Vec::new();
    for rel in tracked(root)?.into_iter().filter(|f| scanned(f)) {
        // Bytes, not UTF-8: one stray byte must not drop a script from the scan.
        let bytes = match std::fs::read(root.join(&rel)) {
            Ok(bytes) => bytes,
            // A tracked file deleted in the working tree is not this check's concern.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("read {rel}: {e}")),
        };
        read += 1;
        findings.extend(scan(&rel, &String::from_utf8_lossy(&bytes), &pin));
    }
    Ok((pin, read, findings))
}

/// Fails listing every place that installs or selects a toolchain other than the pin.
pub fn run(_args: &[String]) -> Result<(), String> {
    let (pin, files, findings) = check(&crate::workspace_root())?;
    if findings.is_empty() {
        println!("toolchain-check: {files} files read, every Rust toolchain is the pin `{pin}`");
        return Ok(());
    }
    for f in &findings {
        println!("toolchain-check: {f}");
    }
    Err(format!(
        "toolchain-check: {} place(s) install or select a Rust toolchain other than \
         `{pin}`. Owner directive 2026-11-29 (DECISIONS.md): nightly only, never \
         download stable. Pin the job to rust-toolchain.toml's channel, or let the \
         file choose (`rustup-init --default-toolchain none`, then \
         `rustup toolchain install` with no argument).",
        findings.len()
    ))
}
