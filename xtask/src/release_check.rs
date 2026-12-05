//! `cargo xtask release-check` (Master Prompt 11 §3, ADR-016).
//!
//! Proves the mainnet binary is built from mainnet code only:
//!
//! 1. `maya2c-node` builds with `--no-default-features --features production`. The build guard
//!    (`crates/build-guard`) makes this step fail if any SIM, RESEARCH,
//!    frontier, test-util or insecure feature is anywhere in the graph.
//! 2. `cargo tree -e features` for that build names no forbidden feature and
//!    no crate `features.toml` classes as **SIM**.
//! 3. The binary's symbol table contains no symbol from those crates.
//! 4. The node's genesis rules digest is set, not all zero (ADR-160): a
//!    zero signed at genesis would be permanent. Until `xtask rules-digest`
//!    exists this is a source read; that tool turns it into a comparison.
//!
//! `--force-sim` runs the negative case instead: the same production build
//! with `maya-entropy/sim-sources` forced into the graph, which must fail at
//! the guard. The command exits non-zero in that mode *when the guard fires*,
//! because a failed build is the expected outcome and CI must not read it as
//! green — the output says which it was.
//!
//! What this does **not** forbid: RESEARCH crates the node links for
//! consensus with an activation height of `u64::MAX` (ADR-002 — gating them
//! by cargo feature would make two honest nodes compute different state
//! roots). They are listed, so the linkage is visible, not hidden.

use serde::Deserialize;
use std::path::Path;
use std::process::Command;

const PROFILE: &str = "ci";
const FORBIDDEN_FEATURES: [&str; 8] = [
    "\"sim-sources\"",
    "\"hqc\"",
    "\"threshold-lattice\"",
    "\"frontier\"",
    "maya-build-guard feature \"sim\"",
    "maya-build-guard feature \"research\"",
    "maya-build-guard feature \"test-util\"",
    "maya-build-guard feature \"insecure\"",
];

#[derive(Deserialize)]
struct Ledger {
    #[serde(default)]
    subsystem: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    class: String,
    #[serde(default)]
    paths: String,
}

pub fn run(args: &[String]) -> Result<(), String> {
    let root = crate::workspace_root();
    if args.iter().any(|a| a == "--force-sim") {
        return force_sim(&root);
    }
    let (sim, research) = classified_packages(&root)?;
    println!("release-check: build maya2c-node --features production (profile {PROFILE})");
    let status = Command::new("cargo")
        .current_dir(&root)
        .args([
            "build",
            "--profile",
            PROFILE,
            "-p",
            "maya2c-node",
            "--no-default-features",
            "--features",
            "maya2c-node/production",
        ])
        .status()
        .map_err(|e| format!("cannot run cargo: {e}"))?;
    if !status.success() {
        return Err(
            "the production build failed (the build guard or a compile error; see above)".into(),
        );
    }
    println!("  [ok]   production build compiled");

    let tree = output(
        &root,
        &[
            "tree",
            "-p",
            "maya2c-node",
            "--no-default-features",
            "--features",
            "maya2c-node/production",
            "-e",
            "features",
            "--prefix",
            "none",
        ],
    )?;
    let mut failures = Vec::new();
    for f in FORBIDDEN_FEATURES {
        if tree.lines().any(|l| l.contains(f)) {
            failures.push(format!("forbidden feature in graph: {f}"));
        }
    }
    let linked = |pkg: &str| tree.lines().any(|l| l.starts_with(&format!("{pkg} v")));
    for pkg in &sim {
        if linked(pkg) {
            failures.push(format!("SIM crate linked: {pkg}"));
        }
    }
    println!(
        "  [{}] cargo tree: {} forbidden features checked, {} SIM crates checked",
        if failures.is_empty() { "ok" } else { "FAIL" },
        FORBIDDEN_FEATURES.len(),
        sim.len()
    );

    match symbol_text(&root) {
        Ok((source, symbols)) => {
            let hits: Vec<&String> = sim
                .iter()
                .filter(|pkg| symbols.contains(&format!("{}::", pkg.replace('-', "_"))))
                .collect();
            if hits.is_empty() {
                println!("  [ok]   symbol table ({source}): no symbol from any SIM crate");
            } else {
                failures.push(format!("SIM symbols in binary: {hits:?}"));
            }
        }
        Err(why) => println!("  [skip] symbol table: {why}"),
    }

    match rules_digest_gate(&root) {
        Ok(()) => println!("  [ok]   RULES_DIGEST_GENESIS is set"),
        Err(why) => failures.push(why),
    }

    let dark: Vec<&String> = research.iter().filter(|p| linked(p)).collect();
    println!(
        "  [info] RESEARCH crates linked dark for consensus determinism (ADR-002): {}",
        if dark.is_empty() {
            "none".to_string()
        } else {
            dark.iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        }
    );

    if failures.is_empty() {
        println!("release-check: PASS");
        Ok(())
    } else {
        Err(format!("release-check: FAIL\n  {}", failures.join("\n  ")))
    }
}

/// The node source that declares the genesis rules digest (hook X12, ADR-160).
const RULES_SOURCE: &str = "crates/node/src/consensus/rules.rs";
const RULES_DECL: &str = "pub const RULES_DIGEST_GENESIS: [u8; 32] =";

/// Refuses a mainnet build whose genesis rules digest is unset. Every
/// attestation before the first upgrade that names another digest signs this
/// value, so a zero shipped at genesis is permanent. Until `xtask
/// rules-digest` (build map L1.8) computes it and this step compares the two,
/// a zero value is the one thing known to be wrong, so it fails closed.
fn rules_digest_gate(root: &Path) -> Result<(), String> {
    let source = std::fs::read_to_string(root.join(RULES_SOURCE))
        .map_err(|e| format!("cannot read {RULES_SOURCE}: {e}"))?;
    if genesis_digest_is_unset(&source)? {
        return Err(format!(
            "RULES_DIGEST_GENESIS in {RULES_SOURCE} is unset (all zero);              a mainnet build must name its rules (ADR-160)"
        ));
    }
    Ok(())
}

/// Whether the declaration in `source` is the all-zero digest. A missing
/// declaration is an error, not a pass: a check that cannot find what it
/// checks has checked nothing.
fn genesis_digest_is_unset(source: &str) -> Result<bool, String> {
    let value = source
        .lines()
        .find_map(|l| l.trim().strip_prefix(RULES_DECL))
        .ok_or_else(|| format!("no `{RULES_DECL}` line in {RULES_SOURCE}"))?;
    let value: String = value.chars().filter(|c| !c.is_whitespace()).collect();
    let zero = ["[0;32];", "[0u8;32];", "[0x00;32];", "[0x0;32];"];
    Ok(zero.contains(&value.as_str()))
}

fn force_sim(root: &Path) -> Result<(), String> {
    println!("release-check --force-sim: production build with maya-entropy/sim-sources forced in");
    let out = Command::new("cargo")
        .current_dir(root)
        .args([
            "check",
            "--profile",
            PROFILE,
            "-p",
            "maya2c-node",
            "-p",
            "maya-entropy",
            "--no-default-features",
            "--features",
            "maya2c-node/production,maya-entropy/sim-sources",
        ])
        .output()
        .map_err(|e| format!("cannot run cargo: {e}"))?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    let fired = stderr.contains("a `production` build has a SIM, RESEARCH");
    if let Some(line) = stderr
        .lines()
        .find(|l| l.contains("error: a `production` build"))
    {
        println!("  {line}");
    }
    if out.status.success() {
        println!(
            "release-check --force-sim: the build SUCCEEDED; the guard did not fire (this is a bug)"
        );
        return Err("guard did not fire".into());
    }
    if fired {
        println!("release-check --force-sim: FAIL, as expected: the build guard refused the build");
        Err("expected failure: production + sim-sources refused by the build guard".into())
    } else {
        Err(format!("the build failed for another reason:\n{stderr}"))
    }
}

fn output(root: &Path, args: &[&str]) -> Result<String, String> {
    let o = Command::new("cargo")
        .current_dir(root)
        .args(args)
        .output()
        .map_err(|e| format!("cannot run cargo: {e}"))?;
    if !o.status.success() {
        return Err(format!(
            "cargo {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&o.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&o.stdout).into_owned())
}

/// Package names of workspace members the ledger classes SIM and RESEARCH,
/// found by matching each entry's backticked paths to member directories.
fn classified_packages(root: &Path) -> Result<(Vec<String>, Vec<String>), String> {
    let text = std::fs::read_to_string(root.join("features.toml")).map_err(|e| e.to_string())?;
    let ledger: Ledger = toml::from_str(&text).map_err(|e| e.to_string())?;
    let members = crate::members(root)?;
    let mut sim = Vec::new();
    let mut research = Vec::new();
    for e in &ledger.subsystem {
        for path in e.paths.split('`').skip(1).step_by(2) {
            let path = path.trim_end_matches('/');
            if let Some((_, name)) = members.iter().find(|(dir, _)| dir == path) {
                let bucket = match e.class.as_str() {
                    "SIM" => &mut sim,
                    "RESEARCH" => &mut research,
                    _ => continue,
                };
                if !bucket.contains(name) {
                    bucket.push(name.clone());
                }
            }
        }
    }
    // The simulator harness itself is SIM by definition even without a row.
    if !sim.iter().any(|s| s == "maya-sim") {
        sim.push("maya-sim".to_string());
    }
    Ok((sim, research))
}

/// The binary's symbol names as text, and where they came from. On MSVC the
/// executable carries no symbol table — the names are in its PDB, read as
/// bytes; elsewhere `llvm-nm` from the toolchain, or `nm`. The node's own
/// crate must appear, so an unreadable source is a skip, never a silent pass.
fn symbol_text(root: &Path) -> Result<(String, String), String> {
    let dir = root.join("target").join(PROFILE);
    let pdb = dir.join("maya2c_node.pdb");
    let (source, text) = if pdb.exists() {
        let bytes = std::fs::read(&pdb).map_err(|e| format!("{}: {e}", pdb.display()))?;
        (
            pdb.display().to_string(),
            String::from_utf8_lossy(&bytes).into_owned(),
        )
    } else {
        let bin = dir.join(format!("maya2c-node{}", std::env::consts::EXE_SUFFIX));
        let nm = crate::pgo::llvm_tool("llvm-nm").unwrap_or_else(|_| "nm".into());
        let out = Command::new(&nm)
            .args(["-C", "--defined-only"])
            .arg(&bin)
            .output()
            .map_err(|e| format!("{}: {e}", nm.display()))?;
        if !out.status.success() {
            return Err(format!("{} failed on {}", nm.display(), bin.display()));
        }
        (
            nm.display().to_string(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    };
    if text.contains("custom_l1_node::") {
        Ok((source, text))
    } else {
        Err(format!(
            "{source} names no custom_l1_node symbol, so it cannot vouch for absence"
        ))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn a_zero_genesis_rules_digest_is_unset_and_a_named_one_is_not() {
        let zero = "x
pub const RULES_DIGEST_GENESIS: [u8; 32] = [0; 32];
";
        assert_eq!(genesis_digest_is_unset(zero), Ok(true));
        let spaced = "    pub const RULES_DIGEST_GENESIS: [u8; 32] = [ 0u8 ; 32 ];";
        assert_eq!(genesis_digest_is_unset(spaced), Ok(true));
        let set = "pub const RULES_DIGEST_GENESIS: [u8; 32] = [0x1f, 0x2e, 0x3d];";
        assert_eq!(genesis_digest_is_unset(set), Ok(false));
        assert!(genesis_digest_is_unset("pub const OTHER: u8 = 0;").is_err());
    }

    #[test]
    fn the_node_source_still_declares_the_digest_on_one_line() {
        let source = std::fs::read_to_string(crate::workspace_root().join(RULES_SOURCE)).unwrap();
        assert!(genesis_digest_is_unset(&source).is_ok());
    }
}
