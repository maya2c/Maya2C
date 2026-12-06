//! The whole contract compiler is pinned in `Cargo.lock`, not only wasmtime.
//!
//! `wasmtime = "=48.0.11"` pins wasmtime's own `wasmtime-*` and `pulley-*`
//! crates, but every edge into Cranelift is a caret requirement
//! (`cranelift-codegen = "0.135.11"` admits anything below 0.136), and so are
//! `regalloc2` and `wasmparser`. A `cargo update` or a Dependabot security
//! update can therefore move the code generator while wasmtime, the manifest
//! pin and `cargo --locked` all stay green. Frame layout, lowering and NaN
//! handling then change between two releases, and ADR-142 R-6 measured that a
//! few frames of stack-depth difference split state roots.
//!
//! So this file walks the lock and checks every package of the compiler: its
//! version, and that it still comes from crates.io (a `[patch.crates-io]` path
//! swap at the same version drops the `source` line, and cargo-deny's
//! `[sources]` check does not look at path dependencies).
//!
//! The lock is read at run time, not through `include_str!`, so editing it
//! does not rebuild this target, and the checker is a function over text so
//! the red cases below run against real mutations of the real lock.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use maya_vm::config::{
    CRANELIFT_VERSION, PINNED_COMPILER_PACKAGES, REGALLOC2_VERSION, WASMPARSER_VERSION,
    WASMTIME_VERSION,
};

const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

/// The fields of one `[[package]]` entry this check reads.
struct Locked<'a> {
    name: &'a str,
    version: &'a str,
    source: Option<&'a str>,
    dependencies: Vec<&'a str>,
}

fn quoted<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.strip_prefix(key)?
        .strip_prefix(" = \"")?
        .strip_suffix('"')
}

fn parse(lock: &str) -> Vec<Locked<'_>> {
    lock.split("[[package]]")
        .skip(1)
        .map(|block| {
            let mut pkg = Locked {
                name: "",
                version: "",
                source: None,
                dependencies: Vec::new(),
            };
            let mut in_deps = false;
            for line in block.lines().map(str::trim) {
                if in_deps {
                    if line == "]" {
                        in_deps = false;
                    } else if let Some(dep) =
                        line.strip_prefix('"').and_then(|l| l.strip_suffix("\","))
                    {
                        pkg.dependencies.push(dep);
                    }
                } else if line == "dependencies = [" {
                    in_deps = true;
                } else if let Some(v) = quoted(line, "name") {
                    pkg.name = v;
                } else if let Some(v) = quoted(line, "version") {
                    pkg.version = v;
                } else if let Some(v) = quoted(line, "source") {
                    pkg.source = Some(v);
                }
            }
            pkg
        })
        .collect()
}

/// wasmtime itself and the crates its `=` pin and Cranelift's caret edges
/// pull in, with the version each must resolve to.
fn expected_version(name: &str) -> Option<&'static str> {
    if name == "wasmtime" || name.starts_with("wasmtime-") || name.starts_with("pulley-") {
        Some(WASMTIME_VERSION)
    } else if name.starts_with("cranelift-") {
        Some(CRANELIFT_VERSION)
    } else {
        None
    }
}

fn check_source(pkg: &Locked<'_>, violations: &mut Vec<String>) {
    if pkg.source != Some(CRATES_IO) {
        violations.push(format!(
            "{} {} comes from {:?}, not crates.io",
            pkg.name, pkg.version, pkg.source
        ));
    }
}

/// Every way `lock` departs from the pinned compiler; empty when it agrees.
fn compiler_pin_violations(lock: &str) -> Vec<String> {
    let lock = lock.replace("\r\n", "\n");
    let packages = parse(&lock);
    let mut violations = Vec::new();

    let family: Vec<&Locked<'_>> = packages
        .iter()
        .filter(|p| expected_version(p.name).is_some())
        .collect();
    for pkg in &family {
        let want = expected_version(pkg.name).expect("filtered above");
        if pkg.version != want {
            violations.push(format!(
                "{} resolves to {}, pinned {want}",
                pkg.name, pkg.version
            ));
        }
        check_source(pkg, &mut violations);
    }
    if family.len() != PINNED_COMPILER_PACKAGES {
        violations.push(format!(
            "{} wasmtime, cranelift and pulley packages in the lock, pinned {PINNED_COMPILER_PACKAGES}",
            family.len()
        ));
    }

    // regalloc2 and wasmparser sit outside the name families and may appear
    // at other versions for other dependents (wasmparser does), so follow the
    // compiler's own edges to the package each one resolves to.
    for (crate_name, want) in [
        ("regalloc2", REGALLOC2_VERSION),
        ("wasmparser", WASMPARSER_VERSION),
    ] {
        let mut seen = 0;
        for dep in family.iter().flat_map(|p| p.dependencies.iter()) {
            let mut words = dep.split(' ');
            if words.next() != Some(crate_name) {
                continue;
            }
            seen += 1;
            // Cargo writes a bare name when only one version is locked.
            let target = match words.next() {
                Some(version) => packages
                    .iter()
                    .find(|p| p.name == crate_name && p.version == version),
                None => packages.iter().find(|p| p.name == crate_name),
            };
            match target {
                Some(pkg) if pkg.version == want => check_source(pkg, &mut violations),
                Some(pkg) => violations.push(format!(
                    "the compiler uses {crate_name} {}, pinned {want}",
                    pkg.version
                )),
                None => violations.push(format!("{crate_name} edge {dep:?} resolves to nothing")),
            }
        }
        if seen == 0 {
            violations.push(format!("no compiler package depends on {crate_name}"));
        }
    }
    violations.sort();
    violations.dedup();
    violations
}

fn workspace_lock() -> String {
    std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock"))
        .expect("workspace Cargo.lock")
}

/// The lock with one package entry's `from` text replaced, for the red cases.
fn mutated(entry: &str, from: &str, to: &str) -> String {
    let lock = workspace_lock().replace("\r\n", "\n");
    let at = lock
        .find(entry)
        .unwrap_or_else(|| panic!("{entry:?} is in the lock"));
    let end = at + lock[at..].find("\n\n").unwrap_or(lock.len() - at);
    let block = lock[at..end].replacen(from, to, 1);
    assert_ne!(block, lock[at..end], "the mutation changed the entry");
    format!("{}{block}{}", &lock[..at], &lock[end..])
}

#[test]
fn the_lock_resolves_the_whole_pinned_compiler() {
    // If this fails, the code generator moved: that is a hard fork, not an
    // update. Re-run tests/gas_golden_tests.rs and the tier differential, diff
    // the compiler sources as crates/vm/Cargo.toml records for the last bump,
    // and only then move the constants in src/config.rs.
    let violations = compiler_pin_violations(&workspace_lock());
    assert!(
        violations.is_empty(),
        "Cargo.lock departs from the pinned compiler: {violations:#?}"
    );
}

#[test]
fn a_cranelift_crate_moved_alone_is_refused() {
    // What a `cargo update` inside the caret range does: wasmtime stays at
    // its `=` pin while the code generator moves under it.
    let entry = "name = \"cranelift-codegen\"\nversion = ";
    let lock = mutated(entry, CRANELIFT_VERSION, "0.135.99");
    let violations = compiler_pin_violations(&lock);
    assert!(
        violations
            .iter()
            .any(|v| v.starts_with("cranelift-codegen resolves to 0.135.99")),
        "{violations:#?}"
    );
}

#[test]
fn a_path_patch_at_the_same_version_is_refused() {
    // `[patch.crates-io]` with a local checkout keeps name and version and
    // drops the source line; cargo-deny's source check does not see it.
    let entry = "name = \"cranelift-frontend\"\nversion = ";
    let source = format!("source = \"{CRATES_IO}\"\n");
    let lock = mutated(entry, &source, "");
    let violations = compiler_pin_violations(&lock);
    assert!(
        violations
            .iter()
            .any(|v| v.starts_with("cranelift-frontend") && v.ends_with("not crates.io")),
        "{violations:#?}"
    );
}

#[test]
fn a_moved_register_allocator_is_refused() {
    let entry = "name = \"regalloc2\"\nversion = ";
    let lock = mutated(entry, REGALLOC2_VERSION, "0.15.3");
    let violations = compiler_pin_violations(&lock);
    assert!(
        violations.iter().any(|v| v.contains("regalloc2")),
        "{violations:#?}"
    );
}

#[test]
fn an_extra_package_in_the_family_is_refused() {
    // A second wasmtime crate entering the graph changes the count even when
    // every version matches.
    let lock = format!(
        "{}\n[[package]]\nname = \"pulley-extra\"\nversion = \"{WASMTIME_VERSION}\"\nsource = \"{CRATES_IO}\"\n",
        workspace_lock().replace("\r\n", "\n")
    );
    let violations = compiler_pin_violations(&lock);
    assert!(
        violations
            .iter()
            .any(|v| v.contains("packages in the lock")),
        "{violations:#?}"
    );
}
