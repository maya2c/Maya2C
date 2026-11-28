//! `cargo xtask toolchain-check`: nothing in the tree installs or selects a Rust
//! toolchain other than the dated nightly that `rust-toolchain.toml` pins.
//!
//! Owner directive, 2026-11-29: "we use only nightly of rust, don't ever
//! download rust stable" (DECISIONS.md). Before it, seven CI jobs, the wheel
//! build, the Ansible role and both production Dockerfiles each fetched a
//! stable toolchain that `rust-toolchain.toml` then overrode. The download
//! built nothing, and the pin was written down in places that could disagree.
//!
//! Scanned: every tracked file under `.github/`, `scripts/`, `infra/`,
//! `.devcontainer/` and `xtask/src/` with a config or script extension, and
//! every Dockerfile, Containerfile, compose file, devcontainer file and nested
//! toolchain file anywhere. Comment lines are skipped. A toolchain named in
//! one of these forms must be the root pin, `none` (rustup-init's "let the
//! toolchain file decide"), or a `$variable` whose own assignment is read too:
//!
//! - a `toolchain:` key (an action input) and any `*TOOLCHAIN*` assignment
//! - `--default-toolchain X`, `rustup toolchain install|install|default|run X`
//! - `cargo +X`, `rustc +X`, and a `"+X"` toolchain argument in Rust source
//! - `channel = "X"` in a nested `rust-toolchain.toml`
//!
//! Refused outright: a container image named `rust` (every official Rust
//! image ships a toolchain of its own), `actions-rs/toolchain`,
//! `EmbarkStudios/cargo-deny-action` (its image is built from a stable one), and
//! `dtolnay/rust-toolchain` pinned to a toolchain ref or used without a
//! `toolchain:` input, where the branch default (stable, on `@stable`) applies.

use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::LazyLock;

use regex::Regex;

/// This file names every refused form in its tests, so it is not scanned.
const SELF: &str = "xtask/src/toolchain_check.rs";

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

/// rustup flags that take a value, so the value is not read as a toolchain.
const VALUED_FLAGS: [&str; 6] = ["--component", "-c", "--target", "-t", "--profile", "--path"];

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("static pattern compiles")
}

static KEY: LazyLock<Regex> =
    LazyLock::new(|| re(r#"^\s*(?:-\s+)?toolchain\s*:\s*["']?([^\s"'#]+)"#));
static ASSIGN: LazyLock<Regex> =
    LazyLock::new(|| re(r#"\b[A-Za-z_]*TOOLCHAIN[A-Za-z_]*\s*[:=]\s*["']?([^\s"'#;]+)"#));
static DEFAULT: LazyLock<Regex> =
    LazyLock::new(|| re(r#"--default-toolchain[=\s]+["']?([^\s"';|&]+)"#));
static RUSTUP: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"\brustup\s+(?:toolchain\s+(?:install|add)|install|default|override\s+set|run)((?:[ \t]+[^\s;|&]+)*)",
    )
});
static PLUS: LazyLock<Regex> =
    LazyLock::new(|| re(r#"\b(?:cargo|rustc|rustdoc|rustup)\s+\+([^\s"';|&]+)"#));
static RUST_PLUS: LazyLock<Regex> =
    LazyLock::new(|| re(r#""\+(stable|beta|nightly[\w.-]*|\d+\.\d+(?:\.\d+)?)""#));
static IMAGE: LazyLock<Regex> = LazyLock::new(|| {
    re(r#"(?:^\s*FROM\s+(?:--\S+\s+)*|\b(?:image|container)["']?\s*:\s*)["']?([^\s"',]+)"#)
});
static DTOLNAY: LazyLock<Regex> =
    LazyLock::new(|| re(r#"^(\s*)(-\s+)?uses:\s*["']?dtolnay/rust-toolchain@([^\s"'#]+)"#));
static ACTIONS_RS: LazyLock<Regex> = LazyLock::new(|| re(r"\bactions-rs/toolchain\b"));
/// A Docker action whose image is built `FROM rust:<stable>`: using it
/// downloads stable however the job's own toolchain is pinned.
static DENY_ACTION: LazyLock<Regex> =
    LazyLock::new(|| re(r"\buses:\s*['\x22]?EmbarkStudios/cargo-deny-action\b"));
static TOOLCHAIN_REF: LazyLock<Regex> =
    LazyLock::new(|| re(r"^(?:stable|beta|nightly|\d+\.\d+(?:\.\d+)?)$"));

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
    if rel == SELF {
        return false;
    }
    let name = rel.rsplit('/').next().unwrap_or(rel).to_ascii_lowercase();
    let ext = Path::new(&name)
        .extension()
        .and_then(std::ffi::OsStr::to_str)
        .unwrap_or("");
    let yaml = matches!(ext, "yml" | "yaml");
    let anywhere = name.starts_with("dockerfile")
        || name.starts_with("containerfile")
        || ext == "dockerfile"
        || (yaml && name.contains("compose"))
        || name.contains("devcontainer")
        || name == "rust-toolchain"
        || name == "rust-toolchain.toml";
    anywhere || (DIRS.iter().any(|d| rel.starts_with(d)) && EXTENSIONS.contains(&ext))
}

/// Why `spec` is not an acceptable toolchain, or `None` when it is.
fn verdict(spec: &str, pin: &str) -> Option<String> {
    let spec = spec.trim_matches(|c: char| c == '"' || c == '\'' || c == ')');
    if spec == pin || spec == "none" {
        return None;
    }
    if let Some(var) = spec.strip_prefix('$') {
        // `${NAME:-default}` selects its default when NAME is unset.
        return var
            .split_once(":-")
            .and_then(|(_, default)| verdict(default.trim_end_matches('}'), pin));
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

fn is_comment(line: &str) -> bool {
    let t = line.trim_start();
    (t.starts_with('#') && !t.starts_with("#!")) || t.starts_with("//")
}

fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

/// Whether the `dtolnay/rust-toolchain` step starting at `lines[at]` has a
/// `toolchain:` input. A step's keys sit deeper than its `-`, or level with a
/// `uses:` that is not the step's first key.
fn has_toolchain_input(lines: &[&str], at: usize, dashed: bool) -> bool {
    let start = indent(lines[at]);
    let floor = if dashed { start + 1 } else { start };
    lines[at + 1..]
        .iter()
        .filter(|l| !l.trim().is_empty())
        .take_while(|l| indent(l) >= floor && !(dashed && l.trim_start().starts_with("- ")))
        .any(|l| l.trim_start().starts_with("toolchain:"))
}

fn line_problems(line: &str, pin: &str, rust_source: bool) -> Vec<String> {
    let mut out = Vec::new();
    for pattern in [&*KEY, &*ASSIGN, &*DEFAULT, &*PLUS] {
        for c in pattern.captures_iter(line) {
            out.extend(verdict(&c[1], pin));
        }
    }
    for c in RUSTUP.captures_iter(line) {
        out.extend(rustup_toolchain(&c[1]).and_then(|t| verdict(t, pin)));
    }
    if rust_source {
        for c in RUST_PLUS.captures_iter(line) {
            out.extend(verdict(&c[1], pin));
        }
    }
    for c in IMAGE.captures_iter(line) {
        if is_rust_image(&c[1]) {
            out.push(format!(
                "uses the `{}` image, which ships its own (stable) toolchain; start from a \
                 pinned OS image and run rustup-init --default-toolchain none",
                &c[1]
            ));
        }
    }
    if ACTIONS_RS.is_match(line) {
        out.push(
            "uses actions-rs/toolchain (unmaintained, defaults to stable); use \
             dtolnay/rust-toolchain with the pin"
                .to_string(),
        );
    }
    if DENY_ACTION.is_match(line) {
        out.push(
            "uses EmbarkStudios/cargo-deny-action, whose image is FROM a stable Rust; \
             run scripts/install_cargo_deny.sh on the pinned nightly instead"
                .to_string(),
        );
    }
    out
}

/// Every finding in one file. `rel` decides the file kind; `pin` is the root channel.
pub fn scan(rel: &str, text: &str, pin: &str) -> Vec<Finding> {
    let mut found = Vec::new();
    let mut push = |line: usize, problem: String| {
        found.push(Finding {
            file: rel.to_string(),
            line,
            problem,
        });
    };
    let name = rel.rsplit('/').next().unwrap_or(rel);
    if name == "rust-toolchain.toml" || name == "rust-toolchain" {
        match channel(text) {
            Some(c) if c == pin => {}
            Some(c) => push(1, format!("pins `{c}`; every toolchain file pins `{pin}`")),
            None => push(1, "names no channel".to_string()),
        }
        return found;
    }
    let rust_source = Path::new(name).extension().is_some_and(|e| e == "rs");
    let lines: Vec<&str> = text.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        if is_comment(line) {
            continue;
        }
        for problem in line_problems(line, pin, rust_source) {
            push(i + 1, problem);
        }
        if let Some(c) = DTOLNAY.captures(line) {
            let git_ref = &c[3];
            if TOOLCHAIN_REF.is_match(git_ref) {
                push(
                    i + 1,
                    format!(
                        "dtolnay/rust-toolchain@{git_ref} names a toolchain in its ref; pin a commit and pass `toolchain: {pin}`"
                    ),
                );
            } else if !has_toolchain_input(&lines, i, c.get(2).is_some()) {
                push(
                    i + 1,
                    format!(
                        "dtolnay/rust-toolchain without a `toolchain:` input installs its branch default; pass `toolchain: {pin}`"
                    ),
                );
            }
        }
    }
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

/// The pin, and every finding across the tracked tree under `root`.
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
    let files: Vec<String> = tracked(root)?.into_iter().filter(|f| scanned(f)).collect();
    let mut findings = Vec::new();
    for rel in &files {
        // A tracked file deleted in the working tree is not this check's concern.
        let Ok(text) = std::fs::read_to_string(root.join(rel)) else {
            continue;
        };
        findings.extend(scan(rel, &text, &pin));
    }
    Ok((pin, files.len(), findings))
}

/// Fails listing every place that installs or selects a toolchain other than the pin.
pub fn run(_args: &[String]) -> Result<(), String> {
    let (pin, files, findings) = check(&crate::workspace_root())?;
    if findings.is_empty() {
        println!("toolchain-check: {files} files, every Rust toolchain is the pin `{pin}`");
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    const PIN: &str = "nightly-2026-07-15";

    fn problems(rel: &str, text: &str) -> Vec<String> {
        scan(rel, text, PIN)
            .into_iter()
            .map(|f| f.problem)
            .collect()
    }

    fn clean(rel: &str, text: &str) -> bool {
        scan(rel, text, PIN).is_empty()
    }

    #[test]
    fn reads_the_channel_from_both_file_forms() {
        let toml = "[toolchain]\nchannel = \"nightly-2026-07-15\"\ncomponents = [\"rustfmt\"]\n";
        assert_eq!(channel(toml).as_deref(), Some(PIN));
        assert_eq!(channel("nightly-2026-07-15\n").as_deref(), Some(PIN));
        assert_eq!(channel("[toolchain]\n"), None);
    }

    #[test]
    fn an_action_input_must_be_the_pin() {
        let step = "      - uses: dtolnay/rust-toolchain@683b588c487a69d01f6c6ddf40f036ff682cc2c8 # master\n        with:\n          toolchain: X\n";
        assert!(clean("a.yml", &step.replace('X', PIN)));
        for bad in [
            "stable",
            "\"1.88\"",
            "beta",
            "nightly",
            "nightly-2025-01-01",
        ] {
            assert_eq!(problems("a.yml", &step.replace('X', bad)).len(), 1, "{bad}");
        }
        assert!(
            problems("a.yml", &step.replace('X', "nightly-2025-01-01"))[0]
                .contains("a nightly other than the pin")
        );
    }

    #[test]
    fn a_dtolnay_step_needs_a_toolchain_input_and_a_commit_ref() {
        let bare = "      - uses: dtolnay/rust-toolchain@683b588c487a69d01f6c6ddf40f036ff682cc2c8\n        with:\n          components: clippy\n      - uses: Swatinem/rust-cache@v2\n        with:\n          toolchain: x\n";
        let found = problems("a.yml", bare);
        assert!(
            found
                .iter()
                .any(|p| p.contains("without a `toolchain:` input")),
            "{found:?}"
        );
        // The next step's `toolchain:` key is its own finding, not this step's input.
        assert!(found.iter().any(|p| p.contains("`x`")), "{found:?}");
        let undashed = "      - name: rust\n        uses: dtolnay/rust-toolchain@abc\n        with:\n          toolchain: nightly-2026-07-15\n";
        assert!(clean("a.yml", undashed));
        assert_eq!(
            problems("a.yml", "      - uses: dtolnay/rust-toolchain@stable\n").len(),
            1
        );
        assert_eq!(
            problems("a.yml", "      - uses: dtolnay/rust-toolchain@1.88\n").len(),
            1
        );
    }

    #[test]
    fn assignments_and_rustup_commands_are_read() {
        assert!(clean("s.sh", "export RUSTUP_TOOLCHAIN=nightly-2026-07-15"));
        assert!(clean("s.sh", "TOOLCHAIN=${TOOLCHAIN:-nightly-2026-07-15}"));
        assert!(clean("s.sh", "export RUSTUP_TOOLCHAIN=\"$TOOLCHAIN\""));
        assert!(clean("a.yml", "  PROGRAM_TOOLCHAIN: nightly-2026-07-15"));
        assert!(clean(
            "a.yml",
            "          toolchain: ${{ env.SANDBOX_TOOLCHAIN }}"
        ));
        assert_eq!(problems("s.sh", "TOOLCHAIN=${TOOLCHAIN:-stable}").len(), 1);
        assert_eq!(problems("a.yml", "      RUSTUP_TOOLCHAIN: 1.85.0").len(), 1);
        assert_eq!(
            problems("s.ps1", "$env:RUSTUP_TOOLCHAIN = \"stable\"").len(),
            1
        );

        assert!(clean(
            "s.sh",
            "curl https://sh.rustup.rs | sh -s -- -y --default-toolchain none"
        ));
        assert_eq!(
            problems(
                "s.sh",
                "sh -s -- -y --default-toolchain 1.88 --profile minimal"
            )
            .len(),
            1
        );
        assert_eq!(problems("s.sh", "rustup default stable").len(), 1);
        assert_eq!(
            problems("s.sh", "rustup toolchain install stable --profile minimal").len(),
            1
        );
        assert_eq!(
            problems("s.sh", "rustup install --profile minimal beta").len(),
            1
        );
        assert!(clean(
            "s.sh",
            "rustup toolchain install \"$PROGRAM_TOOLCHAIN\" --component rust-src"
        ));
        assert!(clean("s.sh", "cd /project && rustup toolchain install"));
        assert!(clean(
            "s.sh",
            "rustup toolchain install --component rust-src -t wasm32-unknown-unknown"
        ));
        assert_eq!(
            problems("s.sh", "cargo +stable build && rustc +1.88 -V").len(),
            2
        );
        assert!(clean("s.sh", "cargo +nightly-2026-07-15 fmt"));
    }

    #[test]
    fn rust_source_toolchain_arguments_are_read() {
        assert_eq!(
            problems("xtask/src/x.rs", r#"Command::new("cargo").arg("+stable")"#).len(),
            1
        );
        assert!(clean(
            "xtask/src/x.rs",
            r#"Command::new("cargo").arg("+nightly-2026-07-15")"#
        ));
        // Outside Rust source a quoted "+1.5" is not a toolchain argument.
        assert!(clean("s.py", r#"print("+1.5")"#));
    }

    #[test]
    fn rust_images_and_actions_rs_are_refused() {
        for image in [
            "FROM rust:1-alpine AS builder",
            "FROM --platform=$BUILDPLATFORM rust:1.88-slim",
            "FROM docker.io/library/rust@sha256:abc",
            "FROM rustlang/rust:nightly",
            "    image: rust:latest",
            "    container: rust:1",
            "  \"image\": \"mcr.microsoft.com/devcontainers/rust:1\",",
        ] {
            assert_eq!(problems("Dockerfile", image).len(), 1, "{image}");
        }
        for fine in [
            "FROM alpine:3.24.4@sha256:f59abe AS toolchain",
            "FROM toolchain AS builder",
            "FROM gcr.io/oss-fuzz-base/base-builder-rust",
            "    container: mcr.microsoft.com/playwright:v1.56.1-noble",
        ] {
            assert!(clean("Dockerfile", fine), "{fine}");
        }
        assert_eq!(
            problems("a.yml", "      - uses: actions-rs/toolchain@v1").len(),
            1
        );
        let deny = "      - uses: EmbarkStudios/cargo-deny-action@17aeb3c839e42274e2b8adf721c8c65edfdc74dd # v2";
        assert_eq!(problems("a.yml", deny).len(), 1);
    }

    #[test]
    fn comments_are_not_selections() {
        assert!(clean(
            "a.yml",
            "      # was toolchain: stable, see DECISIONS.md"
        ));
        assert!(clean(
            "Dockerfile",
            "# Not `FROM rust:1-alpine`: it ships stable"
        ));
        assert!(clean("x.rs", "// cargo +stable would download stable"));
    }

    #[test]
    fn nested_toolchain_files_must_agree_with_the_root() {
        let nested = "[toolchain]\nchannel = \"nightly-2026-07-15\"\n";
        assert!(clean("hal/ebpf-net/programs/rust-toolchain.toml", nested));
        let stable = "[toolchain]\nchannel = \"stable\"\n";
        assert_eq!(problems("fuzz/rust-toolchain.toml", stable).len(), 1);
        assert_eq!(problems("fuzz/rust-toolchain", "1.88\n").len(), 1);
    }

    #[test]
    fn scans_ci_infra_and_container_files_only() {
        for yes in [
            ".github/workflows/ci.yml",
            "scripts/doc_coverage.sh",
            "scripts/attacknet-lab.ps1",
            "infra/ansible/roles/maya_node/tasks/main.yml",
            "infra/docker/Dockerfile.pool",
            "infra/docker/docker-compose.yml",
            "apps/x/Dockerfile",
            ".devcontainer/devcontainer.json",
            "hal/ebpf-net/programs/rust-toolchain.toml",
            "xtask/src/release_check.rs",
        ] {
            assert!(scanned(yes), "{yes}");
        }
        for no in [
            "docs/build.md",
            "apps/wallet-gui/core/src/compose.rs",
            "crates/node/src/chain.rs",
            SELF,
        ] {
            assert!(!scanned(no), "{no}");
        }
    }

    /// The gate itself, over the real tree: fails here as well as in CI.
    #[test]
    fn the_tree_selects_only_the_pinned_nightly() {
        let (pin, files, findings) = check(&crate::workspace_root()).expect("check runs");
        assert!(pin.starts_with("nightly-"));
        assert!(files > 50, "only {files} files scanned");
        let listed: Vec<String> = findings.iter().map(ToString::to_string).collect();
        assert!(listed.is_empty(), "{}", listed.join("\n"));
    }
}
