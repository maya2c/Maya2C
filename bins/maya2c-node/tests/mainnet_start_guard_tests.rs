//! The ADR-181 start checks, driven through the `maya2c-node` binary.
//!
//! The guard functions have unit tests in `src/main.rs`; these pin the call
//! in `main` itself: a mainnet genesis with `--validator-key`, or with the
//! contract VM on, must stop the binary with the ADR-181 message before the
//! state directory is created. Deleting or moving the `check_chain_start`
//! call below `StateDB::open_tuned` fails them. Every key here is derived
//! from a fixed test seed; none is a real key.
//!
//! Named `vm_sandbox_escape_key_theft_*` so the CI step that runs the
//! production build's guard tests picks them up too. The genesis carries a
//! `bft` committee because a production build refuses a proof-of-work
//! genesis before it reaches these checks.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::process::{Command, Output};

use custom_l1_node::crypto::validator_keys;
use tempfile::TempDir;

/// The node's state directory under `--data-dir` (`STATE_DIR` in `main.rs`).
const STATE_DIR: &str = "state";

/// A genesis for `chain_id` with a one-validator DAG-BFT committee and the
/// given VM activation height.
fn write_genesis(dir: &Path, chain_id: &str, vm_activation_height: u64) -> std::path::PathBuf {
    let key = validator_keys::signing_key_from_seed(&[0x61; 32]).unwrap();
    let genesis = serde_json::json!({
        "chain_id": chain_id,
        "timestamp": 1_000_000,
        "difficulty_bits": 0,
        "pow_limit_bits": 0,
        "allocations": [],
        // Round timing at its defaults.
        "bft": { "validators": [hex::encode(key.verifying_key().to_bytes())] },
        "vm_activation_height": vm_activation_height
    });
    let path = dir.join("genesis.json");
    std::fs::write(&path, serde_json::to_string_pretty(&genesis).unwrap()).unwrap();
    path
}

/// Runs the node against `genesis` with an empty config file (so no host
/// `/etc/maya2c/config.toml` leaks in) and the extra flags given.
fn run_node(dir: &Path, genesis: &Path, extra: &[&str]) -> Output {
    let config = dir.join("config.toml");
    std::fs::write(&config, "").unwrap();
    Command::new(env!("CARGO_BIN_EXE_maya2c-node"))
        .arg("--genesis")
        .arg(genesis)
        .arg("--data-dir")
        .arg(dir.join("data"))
        .arg("--config")
        .arg(&config)
        // A validator start on Windows otherwise checks the power plan first.
        .arg("--allow-sleep")
        .arg("--rpc-addr")
        .arg("127.0.0.1:0")
        .args(extra)
        .output()
        .unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn vm_sandbox_escape_key_theft_binary_refuses_a_key_file_on_mainnet_before_the_state_opens() {
    let dir = TempDir::new().unwrap();
    let genesis = write_genesis(dir.path(), "maya-mainnet", u64::MAX);
    // Not a key: if the guard were skipped, the node would fail later on this
    // file with another message, and only after opening the state.
    let key_file = dir.path().join("validator.key");
    std::fs::write(&key_file, "not a key").unwrap();

    let out = run_node(
        dir.path(),
        &genesis,
        &["--validator-key", key_file.to_str().unwrap()],
    );

    assert!(
        !out.status.success(),
        "a mainnet node started with a key file"
    );
    let err = stderr(&out);
    assert!(
        err.contains("--validator-key would load the validator key") && err.contains("ADR-181"),
        "not the ADR-181 key-file refusal: {err}"
    );
    assert!(
        !dir.path().join("data").join(STATE_DIR).exists(),
        "the state directory was created before the refusal"
    );
}

#[test]
fn vm_sandbox_escape_key_theft_binary_refuses_a_mainnet_genesis_with_the_vm_on() {
    let dir = TempDir::new().unwrap();
    let genesis = write_genesis(dir.path(), "maya-mainnet", 0);

    // An observer: no key at all. The VM half refuses on its own.
    let out = run_node(dir.path(), &genesis, &[]);

    assert!(
        !out.status.success(),
        "a mainnet node served a genesis with the VM on"
    );
    let err = stderr(&out);
    assert!(
        err.contains("lets contracts run from height 0") && err.contains("ADR-181"),
        "not the ADR-181 VM refusal: {err}"
    );
    assert!(
        !dir.path().join("data").join(STATE_DIR).exists(),
        "the state directory was created before the refusal"
    );
}
