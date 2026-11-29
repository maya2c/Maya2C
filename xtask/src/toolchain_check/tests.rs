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

/// Exactly one finding, and it mentions `needle`.
fn one(rel: &str, text: &str, needle: &str) {
    let found = problems(rel, text);
    assert_eq!(found.len(), 1, "{text:?}: {found:?}");
    assert!(found[0].contains(needle), "{text:?}: {found:?}");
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
    one(
        "a.yml",
        "      - uses: dtolnay/rust-toolchain@stable\n",
        "@stable",
    );
    one(
        "a.yml",
        "      - uses: dtolnay/rust-toolchain@1.88\n",
        "@1.88",
    );
}

#[test]
fn assignments_and_rustup_commands_are_read() {
    assert!(clean("s.sh", "export RUSTUP_TOOLCHAIN=nightly-2026-07-15"));
    assert!(clean("s.sh", "TOOLCHAIN=${TOOLCHAIN:-nightly-2026-07-15}"));
    assert!(clean(
        "s.sh",
        "TOOLCHAIN=\"nightly-2026-07-15\"\nexport RUSTUP_TOOLCHAIN=\"$TOOLCHAIN\""
    ));
    assert!(clean("a.yml", "  PROGRAM_TOOLCHAIN: nightly-2026-07-15"));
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
        "a.yml",
        "env:\n  PROGRAM_TOOLCHAIN: nightly-2026-07-15\nsteps:\n  - run: rustup toolchain install \"$PROGRAM_TOOLCHAIN\" --component rust-src\n"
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

/// rustup-init's own default is stable, so running it without
/// `--default-toolchain` downloads stable whatever else the job pins.
#[test]
fn rustup_init_needs_a_default_toolchain() {
    for bad in [
        "curl https://sh.rustup.rs | sh -s -- -y",
        "curl --proto '=https' -sSf https://sh.rustup.rs | sh",
        "bash <(curl -sSf https://sh.rustup.rs) -y",
        "rustup-init.exe -y",
        "/tmp/rustup-init -y --profile minimal",
        "winget install --id Rustlang.Rustup -e",
    ] {
        one("s.sh", bad, "without `--default-toolchain`");
    }
    for fine in [
        "chmod +x /tmp/rustup-init",
        "curl -sSfL -o /tmp/rustup-init https://static.rust-lang.org/rustup/rustup-init",
        "rustup-init -y --default-toolchain none",
        "winget install --id Rustlang.Rustup -e --override \"-y --default-toolchain none\"",
    ] {
        assert!(clean("s.sh", fine), "{fine}");
    }

    // The three call sites this check guards, each with `--default-toolchain
    // none` deleted: a Dockerfile RUN joined by `\`, a folded Ansible `cmd: >-`
    // and a folded cibuildwheel variable.
    let docker = "RUN set -eux; \\\n    chmod +x /tmp/rustup-init; \\\n    /tmp/rustup-init -y --no-modify-path --profile minimal \\\n        DEFAULT --default-host \"$host\"; \\\n    rm /tmp/rustup-init\n";
    assert!(clean(
        "Dockerfile",
        &docker.replace("DEFAULT", "--default-toolchain none")
    ));
    one("Dockerfile", &docker.replace("DEFAULT", ""), "rustup-init");
    let ansible = "      ansible.builtin.shell:\n        cmd: >-\n          curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs\n          | sh -s -- -y DEFAULT --profile minimal\n        creates: /root/.cargo/bin/rustup\n";
    assert!(clean(
        "main.yml",
        &ansible.replace("DEFAULT", "--default-toolchain none")
    ));
    one("main.yml", &ansible.replace("DEFAULT", ""), "rustup-init");
    let wheel = "          CIBW_BEFORE_ALL_LINUX: >-\n            curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs\n            | sh -s -- -y DEFAULT --profile minimal\n            && cd {project} && \"$HOME/.cargo/bin/rustup\" toolchain install\n";
    assert!(clean(
        "a.yml",
        &wheel.replace("DEFAULT", "--default-toolchain none")
    ));
    one("a.yml", &wheel.replace("DEFAULT", ""), "rustup-init");

    // The site's Windows step is a command list inside one string.
    let site = r#"      command: "winget install --id Git.Git -e\nwinget install --id Rustlang.Rustup -e\nwinget install --id LLVM.LLVM -e","#;
    one("docs/site/src/data/build-matrix.ts", site, "rustup-init");
}

#[test]
fn every_rustup_alias_that_installs_is_read() {
    for bad in [
        "rustup update stable",
        "rustup toolchain update stable",
        "rustup override add stable",
        "rustup override set 1.88",
        "rustup run stable cargo build",
        "\"$HOME/.cargo/bin/rustup\" default stable",
        "rustup.exe toolchain add beta",
    ] {
        assert_eq!(problems("s.sh", bad).len(), 1, "{bad}");
    }
    assert!(clean("s.sh", "rustup update"));
    assert!(clean("s.sh", "rustup update --no-self-update"));
    assert!(clean("s.sh", "rustup run nightly-2026-07-15 cargo build"));
}

/// A value is checked where it is set, not taken on trust where it is used.
#[test]
fn variables_are_resolved_and_expressions_refused() {
    let env_step = "env:\n  RUST: VALUE\njobs:\n  a:\n    steps:\n      - uses: dtolnay/rust-toolchain@abc\n        with:\n          toolchain: ${{ env.RUST }}\n";
    one("a.yml", &env_step.replace("VALUE", "stable"), "`stable`");
    assert!(clean("a.yml", &env_step.replace("VALUE", PIN)));
    one(
        "a.yml",
        "          toolchain: ${{ env.SANDBOX_TOOLCHAIN }}",
        "never assigns `SANDBOX_TOOLCHAIN`",
    );
    assert!(clean(
        "a.yml",
        "env:\n  SANDBOX_TOOLCHAIN: nightly-2026-07-15\n          toolchain: ${{ env.SANDBOX_TOOLCHAIN }}"
    ));

    let matrix = "    strategy:\n      matrix:\n        rust: [stable]\n    steps:\n      - uses: dtolnay/rust-toolchain@abc\n        with:\n          toolchain: ${{ matrix.rust }}\n";
    one("a.yml", matrix, "workflow expression");
    one(
        "a.yml",
        "          toolchain: ${{ inputs.toolchain }}",
        "workflow expression",
    );
    one(
        "a.yml",
        "      RUSTUP_TOOLCHAIN: ${{ matrix.rust }}",
        "workflow expression",
    );
    one(
        "a.yml",
        "          toolchain: ${{ steps.pick.outputs.rust }}",
        "workflow expression",
    );

    one("s.sh", "RUST=stable; rustup default \"$RUST\"", "`stable`");
    assert!(clean(
        "s.sh",
        "RUST=nightly-2026-07-15; rustup default \"$RUST\""
    ));
    one("s.sh", "rustup default \"$RUST\"", "never assigns `RUST`");
    one("s.sh", "cargo +\"$TOOLCHAIN\" build", "never assigns");
    assert!(clean(
        "s.sh",
        "TOOLCHAIN=${TOOLCHAIN:-nightly-2026-07-15}\ncargo +\"$TOOLCHAIN\" build"
    ));
    // A comparison is not an assignment.
    one(
        "s.sh",
        "if [ \"$T\" == \"x\" ]; then :; fi\nrustup default \"$T\"",
        "never assigns `T`",
    );
}

/// GitHub action names, Dockerfile instructions and toolchain file names are
/// all read without regard to case, because their consumers read them so.
#[test]
fn case_quoting_and_layout_do_not_hide_a_toolchain() {
    one(
        "a.yml",
        "      - uses: Dtolnay/rust-toolchain@stable",
        "@stable",
    );
    one(
        "a.yml",
        "      - uses: embarkstudios/cargo-deny-action@v2",
        "cargo-deny-action",
    );
    one(
        "a.yml",
        "      - uses: Actions-RS/toolchain@v1",
        "actions-rs",
    );
    one("Dockerfile", "from rust:1.85", "`rust:1.85`");
    one(
        "Dockerfile",
        "ARG BASE=rust:1.85\nFROM ${BASE}",
        "`rust:1.85`",
    );
    one("Dockerfile", "FROM $BASE AS build", "never assigns `BASE`");
    assert!(clean(
        "Dockerfile",
        "ARG BASE=alpine:3.24.4\nFROM ${BASE} AS build"
    ));

    // A plain or block scalar continued on the next line.
    one(
        "a.yml",
        "        with:\n          toolchain:\n            stable\n",
        "`stable`",
    );
    one(
        "a.yml",
        "        with:\n          toolchain: |\n            stable\n",
        "`stable`",
    );
    one(
        "a.yml",
        "    env:\n      RUSTUP_TOOLCHAIN:\n        stable\n",
        "`stable`",
    );
    one(
        "a.yml",
        "      - uses: dtolnay/rust-toolchain@abc\n        with:\n          toolchain:\n            beta\n",
        "`beta`",
    );
    // An empty value is YAML null: the action's own default.
    one(
        "a.yml",
        "        with:\n          toolchain:\n          components: clippy\n",
        "YAML null",
    );

    one("s.sh", "rustup default \\\n  stable\n", "`stable`");
    one("s.ps1", "rustup default `\n  stable\n", "`stable`");
    one("s.sh", "cargo \"+stable\" build", "`stable`");
    one("s.sh", "cargo '+1.88' build", "`1.88`");

    one(
        "fuzz/Rust-Toolchain.toml",
        "[toolchain]\nchannel = \"stable\"\n",
        "pins `stable`",
    );
    assert!(scanned("fuzz/Rust-Toolchain.toml"));
    one(
        "s.sh",
        "echo 'channel = \"stable\"' > rust-toolchain.toml",
        "`stable`",
    );
    one(
        "a.yml",
        "        run: printf '[toolchain]\\nchannel = \"beta\"\\n' > sub/rust-toolchain.toml",
        "`beta`",
    );
}

/// Sources of stable that are neither a toolchain key nor a rustup command.
#[test]
fn other_sources_of_stable_are_refused() {
    let workflow = ".github/workflows/a.yml";
    one(
        workflow,
        "      - uses: obi1kenobi/cargo-semver-checks-action@v2",
        "not yet read",
    );
    one(
        workflow,
        "      - uses: houseabsolute/actions-rust-cross@v1",
        "not yet read",
    );
    let maturin = problems(
        workflow,
        "      - uses: PyO3/maturin-action@v1\n        with:\n          rust-toolchain: stable\n",
    );
    assert_eq!(maturin.len(), 2, "{maturin:?}");
    for reviewed in [
        "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7",
        "      - uses: Swatinem/rust-cache@v2",
        "      - uses: github/codeql-action/upload-sarif@v3",
        "      - uses: ./.github/actions/setup",
    ] {
        assert!(clean(workflow, reviewed), "{reviewed}");
    }
    let docker_action = problems(workflow, "      - uses: docker://rust:1.85");
    assert!(
        docker_action
            .iter()
            .any(|p| p.contains("`rust:1.85` image")),
        "{docker_action:?}"
    );

    one(
        ".devcontainer/devcontainer.json",
        r#"  "features": { "ghcr.io/devcontainers/features/rust:1": {} },"#,
        "devcontainer Rust feature",
    );
    one(
        "s.sh",
        "docker run --rm -v \"$PWD\":/src rust:1.85 cargo build",
        "`rust:1.85`",
    );
    one("s.sh", "docker pull rust:latest", "`rust:latest`");
    assert!(clean(
        "s.sh",
        "docker run --rm maya-toolchain:ci rustc --version"
    ));

    assert_eq!(problems("s.sh", "apt-get install -y cargo rustc").len(), 2);
    one("Dockerfile", "RUN apk add --no-cache cargo", "`cargo`");
    one(
        "s.ps1",
        "winget install --id Rustlang.Rust.MSVC -e",
        "`rustlang.rust.msvc`",
    );
    assert!(clean(
        "Dockerfile",
        "RUN apk add --no-cache ca-certificates curl gcc musl-dev"
    ));
    assert!(clean(
        "s.sh",
        "sudo apt-get install -y clang mold && cargo build"
    ));

    one(
        "xtask/src/x.rs",
        r#"Command::new("rustup").args(["default", "stable"]).status()"#,
        "`stable`",
    );
    one(
        "xtask/src/x.rs",
        r#"Command::new("cargo").env("RUSTUP_TOOLCHAIN", "stable")"#,
        "`stable`",
    );
    assert!(clean(
        "xtask/src/x.rs",
        r#"Command::new("rustup").args(["toolchain", "install"])"#
    ));
    one(
        "scripts/x.py",
        r#"subprocess.run(["rustup", "default", "stable"], check=True)"#,
        "`stable`",
    );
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
    assert_eq!(problems("fuzz/RUST-TOOLCHAIN", "1.88\n").len(), 1);
}

#[test]
fn scans_scripts_anywhere_and_ci_infra_and_container_files() {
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
        "crates/node/build.rs",
        "apps/hub/scripts/bundle.sh",
        "benches/competitive/run.sh",
        "fuzz/tools/minimise.py",
        "Makefile",
        "justfile",
        "docs/site/package.json",
        ".cargo/config.toml",
        "apps/chat-gui/src-tauri/.cargo/config.toml",
        "docs/site/src/data/build-matrix.ts",
    ] {
        assert!(scanned(yes), "{yes}");
    }
    for no in [
        "docs/build.md",
        "docs/site/src/components/Picker.ts",
        "apps/wallet-gui/core/src/compose.rs",
        "crates/node/src/chain.rs",
        "xtask/src/toolchain_check.rs",
        "xtask/src/toolchain_check/tests.rs",
        "xtask/src/toolchain_check/logical.rs",
    ] {
        assert!(!scanned(no), "{no}");
    }
}

/// The gate itself, over the real tree: fails here as well as in CI.
#[test]
fn the_tree_selects_only_the_pinned_nightly() {
    let (pin, files, findings) = check(&crate::workspace_root()).expect("check runs");
    assert!(pin.starts_with("nightly-"));
    assert!(files > 50, "only {files} files read");
    let listed: Vec<String> = findings.iter().map(ToString::to_string).collect();
    assert!(listed.is_empty(), "{}", listed.join("\n"));
}
