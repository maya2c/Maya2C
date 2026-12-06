//! `cargo xtask agent-pins`: every package an agent or tool config fetches and
//! runs is pinned to an exact version.
//!
//! Why: an MCP server or hook started as `npx -y pkg` or `uvx pkg` downloads
//! whatever the registry serves at that moment and runs it with the developer's
//! full rights: the repository, the `gh` token, and anything else the account
//! can read. One hijacked maintainer account is then code execution on every
//! machine that opens the project (nx "s1ngularity", 2025-08-26, harvested
//! tokens through exactly this path). `Cargo.lock` and `cargo deny` cover the
//! Rust graph; nothing covered the agent tooling until this check. An exact pin
//! turns "whatever is newest" into "the release that was reviewed", and a
//! version bump becomes a diff someone reads.
//!
//! Read: every tracked `.mcp.json` / `mcp.json`; config and script files under
//! the agent-config directories (`.claude/`, `.cursor/`, `.vscode/`, `.codex/`,
//! `.gemini/`, `.continue/`); and scripts and workflows under `scripts/`,
//! `.github/`, `infra/` and `deploy/`. Comment lines are skipped. Markdown is
//! read only where it is a prompt an agent carries out: slash commands, agent
//! definitions and skills (`.claude/commands/`, `.claude/agents/`,
//! `.claude/skills/`). There every line is read, prose and inline code
//! included, not only fenced blocks: the agent runs a command it is told to run
//! wherever the prompt says it, and a fence reader is fooled by a nested
//! example (`e2e.md` wraps fenced blocks in an outer fence, which inverted an
//! earlier parity-based reader and hid two of its launchers). Other Markdown is
//! not read: a guide a person reads is not a command anything runs.
//!
//! Refused:
//! - `@latest` anywhere in a read line.
//! - A package launcher (`npx`, `bunx`, `pnpx`, `npm exec`, `npm x`,
//!   `pnpm dlx`, `yarn dlx`, `bun x`) whose package is not `name@X.Y.Z`,
//!   unless it is told not to install (`--no` / `--no-install` as the last of
//!   those and `--yes`: a project-local binary from a lockfile, or nothing).
//! - A Python launcher (`uvx`, `uv tool run`, `pipx run`) whose package
//!   (`--from` / `--spec`, otherwise the command) or any `--with` is not
//!   `name==X` or `name@X`; for `uv run`, any `--with`.
//!
//! Not covered, stated so nobody assumes it: an exact top-level pin does not pin
//! that package's own dependencies. The Python servers also carry
//! `--exclude-newer`, which caps every resolved dependency at a date; npm has
//! no lock for an `npx` run, so the npm servers set `NPM_CONFIG_BEFORE`.

use std::fmt;
use std::path::Path;
use std::process::Command;
use std::sync::LazyLock;

use regex::Regex;

/// Directories whose files configure an agent or editor host.
const AGENT_DIRS: &[&str] = &[
    ".claude/",
    ".cursor/",
    ".vscode/",
    ".codex/",
    ".gemini/",
    ".continue/",
];
/// Directories holding scripts and workflows that a machine runs.
const SCRIPT_DIRS: &[&str] = &["scripts/", ".github/", "infra/", "deploy/"];
/// Extensions read in those directories: config and script formats, not prose.
const READ_EXTENSIONS: &[&str] = &[
    "json", "jsonc", "toml", "yml", "yaml", "sh", "bash", "ps1", "psm1", "py", "js", "mjs", "cjs",
    "cmd", "bat",
];
/// Directories whose Markdown is an agent prompt, not prose: an agent executes
/// the commands in it with the developer's rights, as it would a hook.
const PROMPT_DIRS: &[&str] = &[".claude/commands/", ".claude/agents/", ".claude/skills/"];

/// `X.Y.Z` with an optional pre-release and build tag: one release, not a range.
static NPM_EXACT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$").expect("static regex")
});
/// A PEP 440 release: starts with a digit, no wildcard or range operator.
static PY_EXACT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\d[0-9A-Za-z.!+-]*$").expect("static regex"));

/// One unpinned fetch: where, and what is wrong with it.
#[derive(Debug, Clone, PartialEq, Eq)]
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

/// Whether `rel` (a `git ls-files` path, `/`-separated) is a file this check reads.
pub fn scanned(rel: &str) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel).to_ascii_lowercase();
    if name == ".mcp.json" || name == "mcp.json" {
        return true;
    }
    let ext = name.rsplit_once('.').map_or("", |(_, e)| e);
    let in_dir = |dirs: &[&str]| {
        dirs.iter()
            .any(|d| rel.starts_with(d) || rel.contains(&format!("/{d}")))
    };
    if is_markdown(rel) {
        return in_dir(PROMPT_DIRS);
    }
    READ_EXTENSIONS.contains(&ext) && (in_dir(AGENT_DIRS) || in_dir(SCRIPT_DIRS))
}

fn is_markdown(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    lower.ends_with(".md") || lower.ends_with(".markdown")
}

fn is_comment(line: &str) -> bool {
    let t = line.trim_start();
    t.starts_with('#')
        || t.starts_with("//")
        || t.starts_with("::")
        || t.to_ascii_lowercase().starts_with("rem ")
}

/// Words of the file with their line numbers. Quotes, brackets and separators
/// split words, so a JSON `args` array spread over several lines reads as the
/// same command as the shell line it stands for.
fn tokens(text: &str) -> Vec<(usize, String)> {
    let split = |c: char| c.is_whitespace() || "\"'`,[](){};\\|&".contains(c);
    text.lines()
        .enumerate()
        .filter(|(_, l)| !is_comment(l))
        .flat_map(|(i, l)| {
            l.split(split)
                .filter(|w| !w.is_empty())
                .map(move |w| (i + 1, w.to_string()))
        })
        .collect()
}

/// A launcher name without the Windows shim suffix, lowercased.
fn launcher(word: &str) -> String {
    let w = word
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(word)
        .to_ascii_lowercase();
    for suffix in [".cmd", ".exe", ".ps1"] {
        if let Some(stem) = w.strip_suffix(suffix) {
            return stem.to_string();
        }
    }
    w
}

fn npm_pinned(spec: &str) -> bool {
    // A scoped name starts with `@`; the version separator is the last `@` after it.
    match spec.rfind('@') {
        Some(at) if at > 0 => NPM_EXACT.is_match(&spec[at + 1..]),
        _ => false,
    }
}

fn py_pinned(spec: &str) -> bool {
    let version = spec
        .split_once("==")
        .or_else(|| spec.split_once('@'))
        .map(|(_, v)| v);
    version.is_some_and(|v| !v.starts_with('=') && PY_EXACT.is_match(v))
}

/// Flag value: `--flag=value` inline, otherwise the next word.
fn flag_value(word: &str, rest: &[(usize, String)], i: &mut usize) -> Option<String> {
    if let Some((_, v)) = word.split_once('=') {
        return Some(v.to_string());
    }
    *i += 1;
    rest.get(*i).map(|(_, w)| w.clone())
}

/// `npx`-like launchers: the package is `-p`/`--package`, otherwise the command.
fn npm_problem(rest: &[(usize, String)]) -> Option<String> {
    let mut packages = Vec::new();
    // npm reads `--no` and `--yes` as one setting and the later flag wins, so
    // `npx --no --yes pkg` installs: only the last of them decides.
    let mut local = false;
    let mut i = 0;
    while let Some((_, word)) = rest.get(i) {
        let flag = word.split('=').next().unwrap_or(word);
        match flag {
            "--no" | "--no-install" | "--no-yes" => local = true,
            "-y" | "--yes" => local = false,
            "-p" | "--package" => packages.extend(flag_value(word, rest, &mut i)),
            "-c" | "--call" => {
                return Some("runs an inline `--call` command; name a pinned package".into());
            }
            "--" => {}
            f if f.starts_with('-') => {}
            _ => {
                if packages.is_empty() {
                    packages.push(word.clone());
                }
                break;
            }
        }
        i += 1;
    }
    if local {
        return None;
    }
    if packages.is_empty() {
        return Some("package launcher with no package".into());
    }
    packages
        .iter()
        .find(|p| !npm_pinned(p))
        .map(|p| format!("`{p}` is not pinned to an exact version (`name@X.Y.Z`), or pass `--no` for a local binary"))
}

/// `uvx`-like launchers: `--from`/`--spec` names the package, else the command.
/// `with_only` is `uv run`, whose command is a local program, not a package:
/// only what it fetches with `--with` must be pinned.
fn py_problem(rest: &[(usize, String)], with_only: bool) -> Option<String> {
    const VALUE_FLAGS: &[&str] = &[
        "--python",
        "-p",
        "--index",
        "--index-url",
        "--extra-index-url",
        "--cache-dir",
        "--directory",
        "--project",
        "--config-file",
        "--exclude-newer",
        "--python-preference",
        "--pip-args",
        "--with-requirements",
        "--with-editable",
    ];
    let mut from = None;
    let mut with = Vec::new();
    let mut command = None;
    let mut i = 0;
    while let Some((_, word)) = rest.get(i) {
        let flag = word.split('=').next().unwrap_or(word);
        match flag {
            "--from" | "--spec" => from = flag_value(word, rest, &mut i),
            "--with" | "-w" => with.extend(flag_value(word, rest, &mut i)),
            f if VALUE_FLAGS.contains(&f) => {
                let _ = flag_value(word, rest, &mut i);
            }
            "--" => {}
            f if f.starts_with('-') => {}
            _ => {
                command = Some(word.clone());
                break;
            }
        }
        i += 1;
    }
    let package = if with_only { None } else { from.or(command) };
    if package.is_none() && !with_only {
        return Some("package launcher with no package".into());
    }
    package
        .iter()
        .chain(&with)
        .find(|p| !py_pinned(p))
        .map(|p| format!("`{p}` is not pinned to an exact version (`name==X` or `name@X`)"))
}

/// Every unpinned fetch in one file's text.
pub fn scan(rel: &str, text: &str) -> Vec<Finding> {
    let mut found = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if !is_comment(line) && line.contains("@latest") {
            found.push(Finding {
                file: rel.into(),
                line: i + 1,
                problem: "`@latest` runs whatever the registry serves today; pin an exact version"
                    .into(),
            });
        }
    }
    let words = tokens(text);
    for (at, (line, word)) in words.iter().enumerate() {
        let next = words.get(at + 1).map(|(_, w)| w.as_str());
        let tail = |skip: usize| words.get(at + 1 + skip..).unwrap_or_default();
        let problem = match (launcher(word).as_str(), next) {
            ("npx" | "bunx" | "pnpx", _) => npm_problem(tail(0)),
            ("npm", Some("exec" | "x")) | ("pnpm" | "yarn", Some("dlx")) | ("bun", Some("x")) => {
                npm_problem(tail(1))
            }
            ("uvx", _) => py_problem(tail(0), false),
            ("pipx", Some("run")) => py_problem(tail(1), false),
            ("uv", Some("tool")) if words.get(at + 2).is_some_and(|(_, w)| w == "run") => {
                py_problem(tail(2), false)
            }
            ("uv", Some("run")) => py_problem(tail(1), true),
            _ => None,
        };
        if let Some(problem) = problem {
            found.push(Finding {
                file: rel.into(),
                line: *line,
                problem: format!("`{word}`: {problem}"),
            });
        }
    }
    found.sort_by_key(|f| f.line);
    found.dedup();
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

/// The number of files read and every finding across the tracked tree.
pub fn check(root: &Path) -> Result<(usize, Vec<Finding>), String> {
    let mut read = 0;
    let mut findings = Vec::new();
    for rel in tracked(root)?.into_iter().filter(|f| scanned(f)) {
        let bytes = match std::fs::read(root.join(&rel)) {
            Ok(bytes) => bytes,
            // A tracked file deleted in the working tree is not this check's concern.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("read {rel}: {e}")),
        };
        read += 1;
        findings.extend(scan(&rel, &String::from_utf8_lossy(&bytes)));
    }
    Ok((read, findings))
}

/// Fails listing every agent or tool config that fetches an unpinned package.
pub fn run(_args: &[String]) -> Result<(), String> {
    let (files, findings) = check(&crate::workspace_root())?;
    if findings.is_empty() {
        println!("agent-pins: {files} files read, every fetched agent/tool package is pinned");
        return Ok(());
    }
    for f in &findings {
        println!("agent-pins: {f}");
    }
    Err(format!(
        "agent-pins: {} unpinned fetch(es). Pin each to the exact version in use \
         (`npm view <pkg> version`, PyPI) and say why in docs/environment.md.",
        findings.len()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn problems(rel: &str, text: &str) -> usize {
        scan(rel, text).len()
    }

    /// Register id `agent-host-tooling-compromise`: the committed tree has no
    /// floating agent tooling. Fails on a tree whose `.mcp.json` starts
    /// `uvx mcp-server-fetch` or `npx -y @upstash/context7-mcp` unversioned.
    #[test]
    fn agent_host_tooling_compromise_tracked_configs_are_pinned() {
        let (files, findings) = check(&crate::workspace_root()).expect("git ls-files");
        assert!(files > 0, "no agent or tool config was read");
        let list: Vec<String> = findings.iter().map(ToString::to_string).collect();
        assert!(
            list.is_empty(),
            "unpinned agent tooling:\n{}",
            list.join("\n")
        );
    }

    #[test]
    fn the_configs_that_launch_agents_are_in_scope() {
        for rel in [
            ".mcp.json",
            ".claude/settings.json",
            ".claude/hooks/hooks.json",
            ".claude/hooks/memory-persistence/session-start.sh",
            ".vscode/mcp.json",
            "apps/x/.mcp.json",
            "scripts/setup.ps1",
            ".github/workflows/ci.yml",
            // Prompts an agent carries out: their commands run like a hook's.
            ".claude/commands/x.md",
            ".claude/agents/e2e-runner.md",
            ".claude/skills/verify/SKILL.md",
        ] {
            assert!(scanned(rel), "{rel} must be read");
        }
        for rel in [
            "docs/environment.md",
            "README.md",
            ".claude/plans/roadmap.md",
            "scripts/README.md",
            "xtask/src/sdk_e2e.rs",
            "crates/node/src/lib.rs",
        ] {
            assert!(!scanned(rel), "{rel} is not agent config");
        }
    }

    #[test]
    fn latest_tag_is_refused() {
        assert_eq!(
            problems(
                ".mcp.json",
                r#""args": ["/c", "npx", "-y", "@playwright/mcp@latest"]"#
            ),
            2
        );
        assert_eq!(
            problems("scripts/a.sh", "go install example.com/tool@latest"),
            1
        );
        assert_eq!(
            problems("scripts/a.sh", "# npx -y foo@latest is how not to do it"),
            0
        );
    }

    #[test]
    fn npm_launchers_need_an_exact_version() {
        assert_eq!(problems("scripts/a.sh", "npx -y @upstash/context7-mcp"), 1);
        assert_eq!(
            problems("scripts/a.sh", "npx -y @upstash/context7-mcp@^4.9.2"),
            1
        );
        assert_eq!(
            problems("scripts/a.sh", "npx -y @upstash/context7-mcp@4"),
            1
        );
        assert_eq!(
            problems("scripts/a.sh", "npx -y @upstash/context7-mcp@4.9.2"),
            0
        );
        assert_eq!(
            problems("scripts/a.sh", "bunx prettier@3.10.2 --write x"),
            0
        );
        assert_eq!(
            problems("scripts/a.sh", "npx.cmd -p typescript@7.0.2 tsc"),
            0
        );
        assert_eq!(problems("scripts/a.sh", "npx --package=typescript tsc"), 1);
        assert_eq!(problems("scripts/a.sh", "pnpm dlx create-thing"), 1);
        assert_eq!(problems("scripts/a.sh", "npm exec -- cowsay@1.6.0 hi"), 0);
        assert_eq!(problems("scripts/a.sh", "npx"), 1);
    }

    #[test]
    fn local_only_npx_is_allowed() {
        // `--no` never installs: it runs the lockfile's binary or fails.
        assert_eq!(
            problems(
                ".claude/hooks/hooks.json",
                r"execSync('npx --no prettier --write x')"
            ),
            0
        );
        assert_eq!(
            problems(
                ".claude/hooks/hooks.json",
                r"execSync('npx prettier --write x')"
            ),
            1
        );
        // The later of `--no` / `--yes` wins in npm, so this one installs.
        assert_eq!(problems("scripts/a.sh", "npx --no --yes prettier"), 1);
        assert_eq!(problems("scripts/a.sh", "npx -y --no prettier"), 0);
    }

    #[test]
    fn launcher_aliases_are_read() {
        assert_eq!(problems("scripts/a.sh", "pnpx create-thing"), 1);
        assert_eq!(problems("scripts/a.sh", "npm x cowsay"), 1);
        assert_eq!(problems("scripts/a.sh", "bun x cowsay"), 1);
        assert_eq!(problems("scripts/a.sh", "bun x cowsay@1.6.0"), 0);
        // `uv run` runs a local program; only what `--with` fetches is a package.
        assert_eq!(problems("scripts/a.sh", "uv run python x.py"), 0);
        assert_eq!(
            problems("scripts/a.sh", "uv run --with rich python x.py"),
            1
        );
        assert_eq!(
            problems("scripts/a.sh", "uv run --with rich==13.9.4 python x.py"),
            0
        );
    }

    #[test]
    fn python_launchers_need_an_exact_version() {
        let mcp =
            r#""args": ["/c", "uvx", "--from", "serena-agent", "serena", "start-mcp-server"]"#;
        assert_eq!(problems(".mcp.json", mcp), 1);
        assert_eq!(
            problems(
                ".mcp.json",
                &mcp.replace("serena-agent\"", "serena-agent==1.7.0\"")
            ),
            0
        );
        assert_eq!(problems("scripts/a.sh", "uvx mcp-server-fetch"), 1);
        assert_eq!(problems("scripts/a.sh", "uvx mcp-server-fetch>=2026.1"), 1);
        assert_eq!(
            problems("scripts/a.sh", "uvx mcp-server-fetch@2026.11.27"),
            0
        );
        assert_eq!(
            problems(
                "scripts/a.sh",
                "uvx --exclude-newer 2026-12-06 --from x==1.0 x"
            ),
            0
        );
        assert_eq!(problems("scripts/a.sh", "uvx --from x==1.0 --with y x"), 1);
        assert_eq!(
            problems("scripts/a.sh", "pipx run --spec black==24.1.0 black"),
            0
        );
        assert_eq!(problems("scripts/a.sh", "pipx run black"), 1);
        assert_eq!(problems("scripts/a.sh", "uv tool run ruff"), 1);
        assert_eq!(problems("scripts/a.sh", "uv tool install ruff"), 0);
    }

    /// An agent slash command that tells the agent to run `npx playwright test`
    /// fetches and runs whatever the registry serves, exactly like a hook would,
    /// whether the prompt says so in a fence, in prose or in inline code.
    #[test]
    fn agent_prompt_markdown_is_read_on_every_line() {
        let prompt = "# E2E\n\nRun npx playwright test in prose.\n\n```bash\n# a comment\nnpx playwright test\nnpx --no playwright show-report\n```\n\n~~~\nuvx ruff\n~~~\n\nThen `npx foo` and `npx --no bar`.\n";
        let found = scan(".claude/commands/x.md", prompt);
        let lines: Vec<usize> = found.iter().map(|f| f.line).collect();
        assert_eq!(
            lines,
            [3, 7, 12, 15],
            "prose, fenced and inline launchers, at their own lines; `--no` and comments pass"
        );
    }

    /// The shape of `.claude/commands/e2e.md`: an outer fence wrapping inner
    /// fenced blocks. A reader that toggles on every fence line inverts inside
    /// it and misses the launchers in the second and fourth inner blocks; this
    /// is the case that hid `e2e.md:163` and `:199`.
    #[test]
    fn nested_fences_do_not_hide_a_launcher() {
        let prompt = "```\nAgent:\n```typescript\nconst a = 1\n```\n\n```bash\nnpx playwright test\n```\n\n```\nView report: npx playwright show-report\n```\n```\n";
        let found = scan(".claude/commands/e2e.md", prompt);
        let lines: Vec<usize> = found.iter().map(|f| f.line).collect();
        assert_eq!(lines, [8, 12], "both launchers inside the outer fence");
        let fixed = prompt.replace("npx playwright", "npx --no playwright");
        assert_eq!(problems(".claude/commands/e2e.md", &fixed), 0);
    }

    #[test]
    fn a_json_args_array_reads_as_one_command() {
        let mcp = "{\n  \"command\": \"cmd.exe\",\n  \"args\": [\n    \"/c\",\n    \"uvx\",\n    \"mcp-server-fetch\"\n  ]\n}";
        let found = scan(".mcp.json", mcp);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].line, 5, "reported at the launcher's line");
    }
}
