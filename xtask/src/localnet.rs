//! `cargo xtask localnet` — the deployment rehearsed on one machine: four
//! `maya2c-node` validators as separate processes, a genesis naming all four
//! as the DAG-BFT committee, real libp2p over TCP on 127.0.0.1.
//!
//! What it checks, in order, and exits non-zero on the first failure:
//!
//! 1. every node reaches the same block id at the same height — one chain,
//!    not four;
//! 2. a transfer sent to one node executes on all four;
//! 3. with one validator killed (f = 1 of n = 4), the other three keep
//!    committing blocks;
//! 4. restarted from its data directory, that validator catches up to the
//!    same block id as the rest.
//!
//! With `--remote-signer`, the last validator's key is created inside a
//! `maya2c-signer` process and never exists anywhere else (ADR-033): the same
//! four checks then prove a remote-signer validator takes part in consensus,
//! stops cleanly when killed and rejoins.
//!
//! It proves the binaries, the genesis format and the p2p wiring work
//! together as a deployment would use them. It does not prove anything about
//! a network spread over real latency, hostile peers or other operators.

use std::path::Path;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::devnet::{self, Procs, Result};
use crate::netfault;

pub(crate) const VALIDATORS: u16 = 4;
const RPC_BASE: u16 = devnet::RPC_PORT;
const P2P_BASE: u16 = 31_100;
const GENESIS_BALANCE: u64 = 10_000_000;
const BOND: u64 = 100_000;
const WAIT: Duration = Duration::from_secs(120);
const POLL: Duration = Duration::from_millis(500);
const PAYMENT: u64 = 12_345;

/// Added to both port bases. The live testnet seed on the owner's PC holds
/// p2p 31100, so a rehearsal there must move (`mining-localnet` uses 2000).
static PORT_OFFSET: AtomicU16 = AtomicU16::new(0);

pub(crate) fn use_port_offset(offset: u16) {
    PORT_OFFSET.store(offset, Ordering::Relaxed);
}

pub(crate) fn p2p_port(i: u16) -> u16 {
    P2P_BASE + PORT_OFFSET.load(Ordering::Relaxed) + i
}

pub(crate) fn rpc_addr(i: u16) -> String {
    format!(
        "127.0.0.1:{}",
        RPC_BASE + PORT_OFFSET.load(Ordering::Relaxed) + i
    )
}

/// Refuses to start on ports something already holds. Found 2026-10-12: on
/// the PC that runs the live testnet, node 0 would have taken the seed's p2p
/// port and the others dialled the live seed with a foreign genesis.
pub(crate) fn ports_free() -> Result<()> {
    for i in 0..VALIDATORS {
        let rpc_port = RPC_BASE + PORT_OFFSET.load(Ordering::Relaxed) + i;
        for port in [rpc_port, p2p_port(i)] {
            std::net::TcpListener::bind(("127.0.0.1", port)).map_err(|e| {
                format!("port {port} is in use ({e}); is a live node running on this machine?")
            })?;
        }
    }
    Ok(())
}

pub(crate) fn rpc(i: u16, method: &str, params: &Value) -> Result<Value> {
    let request = json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params });
    let (_, reply) = devnet::post(&rpc_addr(i), "/", &request)?;
    match reply.get("error") {
        Some(error) => Err(format!("node {i} {method}: {error}")),
        None => Ok(reply.get("result").cloned().unwrap_or(Value::Null)),
    }
}

/// The last validator's key lives in this signer (`--remote-signer`).
pub(crate) struct Remote {
    /// The validator public key the signer holds.
    pub validator_pubkey: String,
    /// The signer's channel public key, which the node pins.
    pub pin: String,
    /// Where it listens.
    pub addr: String,
}

const SIGNER_ADDR: &str = "127.0.0.1:31190";
/// Local rehearsal only: the passphrase protects throwaway keys in target/.
const SIGNER_PASSPHRASE: &str = "localnet-only-passphrase";

/// Creates the signer's validator key and channel identity, and the node's
/// channel identity, then starts `maya2c-signer serve`.
fn start_signer(work: &Path, procs: &mut Procs) -> Result<Remote> {
    let dir = work.join("signer");
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let pass = dir.join("passphrase");
    std::fs::write(&pass, SIGNER_PASSPHRASE).map_err(|e| format!("passphrase: {e}"))?;
    let init = |name: &str| {
        devnet::output(
            Command::new(devnet::bin("maya2c-signer"))
                .args(["init", "--keystore"])
                .arg(dir.join(name))
                .arg("--passphrase-file")
                .arg(&pass),
        )
        .map(|pk| pk.trim().to_owned())
    };
    let validator_pubkey = init("validator.json")?;
    // `init` prints the identity keystore's ML-DSA-87 validator-type key; the
    // channel presents its ML-DSA-65 key, which only `identity` prints.
    init("identity.json")?;
    let pin = devnet::output(
        Command::new(devnet::bin("maya2c-signer"))
            .args(["identity", "--identity-keystore"])
            .arg(dir.join("identity.json"))
            .arg("--passphrase-file")
            .arg(&pass),
    )?
    .trim()
    .to_owned();
    let last = work.join(format!("v{}", VALIDATORS - 1));
    let node_pk = devnet::output(
        Command::new(devnet::bin("maya2c-node"))
            .arg("--generate-signer-identity")
            .arg(last.join("signer-identity")),
    )?;
    let path = |p: std::path::PathBuf| p.to_string_lossy().into_owned();
    procs.push(devnet::start(
        work,
        "maya2c-signer",
        &[
            "serve",
            "--keystore",
            &path(dir.join("validator.json")),
            "--passphrase-file",
            &path(pass),
            "--protection",
            &path(dir.join("protection.jsonl")),
            "--identity-keystore",
            &path(dir.join("identity.json")),
            "--allow-node",
            node_pk.trim(),
            "--listen",
            SIGNER_ADDR,
        ],
    )?);
    devnet::wait_for_http(SIGNER_ADDR)?;
    Ok(Remote {
        validator_pubkey,
        pin,
        addr: SIGNER_ADDR.to_owned(),
    })
}

/// Keys, a funded wallet and a four-validator genesis. Returns the wallet
/// address.
pub(crate) fn setup(work: &Path) -> Result<String> {
    if work.exists() {
        std::fs::remove_dir_all(work).map_err(|e| format!("clearing {}: {e}", work.display()))?;
    }
    setup_with(work, None, &|_| {})
}

/// As [`setup`], letting `tweak` change the genesis before it is written
/// (`cargo xtask mining-localnet` adds fees and `bft.mining`).
pub(crate) fn setup_tweaked(work: &Path, tweak: &dyn Fn(&mut Value)) -> Result<String> {
    if work.exists() {
        std::fs::remove_dir_all(work).map_err(|e| format!("clearing {}: {e}", work.display()))?;
    }
    setup_with(work, None, tweak)
}

/// As [`setup`]; with `remote`, the last validator's key is the signer's.
pub(crate) fn setup_with(
    work: &Path,
    remote: Option<&Remote>,
    tweak: &dyn Fn(&mut Value),
) -> Result<String> {
    let mut validators = Vec::new();
    for i in 0..VALIDATORS {
        let dir = work.join(format!("v{i}"));
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        if let (Some(r), true) = (remote, i == VALIDATORS - 1) {
            validators.push(r.validator_pubkey.clone());
            continue;
        }
        let key = devnet::output(
            Command::new(devnet::bin("maya2c-node"))
                .arg("--generate-validator-key")
                .arg(dir.join("validator.key")),
        )?;
        validators.push(key.trim().to_owned());
    }
    let generated = devnet::output(devnet::wallet(work).arg("generate"))?;
    let address =
        devnet::field(&generated, "address").ok_or("l1-wallet generate printed no address")?;
    let bonds: Vec<Value> = validators
        .iter()
        .map(|_| json!({ "operator": address, "bond": BOND }))
        .collect();
    let mut genesis = json!({
        "chain_id": "maya2c-localnet",
        "timestamp": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()),
        "difficulty_bits": 0,
        "pow_limit_bits": 0,
        "allocations": [{ "address": address, "balance": GENESIS_BALANCE }],
        "bft": {
            "validators": validators, "anchor_timeout_ms": 1000, "batch_size": 500,
            "staking": { "epoch_blocks": 20, "bonds": bonds }
        }
    });
    tweak(&mut genesis);
    std::fs::write(work.join("genesis.json"), genesis.to_string())
        .map_err(|e| format!("writing genesis: {e}"))?;
    Ok(address)
}

pub(crate) fn start(work: &Path, i: u16) -> Result<Child> {
    start_with(work, i, None, None)
}

pub(crate) fn start_with(
    work: &Path,
    i: u16,
    remote: Option<&Remote>,
    route: Option<&netfault::Relay>,
) -> Result<Child> {
    let dir = work.join(format!("v{i}"));
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("node.log"))
        .map_err(|e| format!("node {i} log: {e}"))?;
    let mut cmd = Command::new(devnet::bin("maya2c-node"));
    cmd.arg("--genesis")
        .arg(work.join("genesis.json"))
        .arg("--data-dir")
        .arg(&dir)
        .args([
            "--rpc-addr",
            &rpc_addr(i),
            "--p2p-port",
            &p2p_port(i).to_string(),
        ]);
    // `cargo xtask bench-tps` writes one to lift the per-address RPC limit.
    let config = work.join("node.toml");
    if config.exists() {
        cmd.arg("--config").arg(&config);
    }
    match remote {
        Some(r) if i == VALIDATORS - 1 => {
            cmd.args(["--remote-signer", &r.addr, "--signer-pin", &r.pin])
                .args(["--validator-pubkey", &r.validator_pubkey])
                .arg("--signer-identity")
                .arg(dir.join("signer-identity"));
        }
        _ => {
            cmd.arg("--validator-key").arg(dir.join("validator.key"));
        }
    }
    // Every validator here is on 127.0.0.1; discovery needs its private addresses.
    // A relayed run leaves it off: the loopback addresses identify announces then
    // stay out of Kademlia, so every link goes through the relay (ADR-097).
    if route.is_none() {
        cmd.arg("--allow-private-peers");
    }
    for peer in (0..VALIDATORS).filter(|p| *p != i) {
        let bootnode = match route {
            Some(relay) => {
                let addr = relay
                    .listen(i, peer)
                    .ok_or_else(|| format!("no relay link from {i} to {peer}"))?;
                netfault::multiaddr(addr)
            }
            None => format!("/ip4/127.0.0.1/tcp/{}", p2p_port(peer)),
        };
        cmd.args(["--bootnode", &bootnode]);
    }
    cmd.stdout(log.try_clone().map_err(|e| e.to_string())?)
        .stderr(log)
        .spawn()
        .map_err(|e| format!("starting node {i}: {e}"))
}

/// `(height, block id)` of node `i`'s tip.
pub(crate) fn tip(i: u16, address: &str) -> Result<(u64, String)> {
    let v = rpc(i, "get_account_at_tip", &json!([address]))?;
    let height = v["height"].as_u64().ok_or("no height")?;
    let id = v["block_id"].as_str().ok_or("no block_id")?.to_owned();
    Ok((height, id))
}

fn block_id(i: u16, height: u64) -> Result<String> {
    let b = rpc(i, "get_block_by_height", &json!([height]))?;
    Ok(b["header"]["id"].as_str().ok_or("no header id")?.to_owned())
}

pub(crate) fn balance(i: u16, address: &str) -> Result<u64> {
    // A decimal string since amounts became 256-bit (ADR-046); reading it as
    // a JSON number made every transfer look missing (nightly, 2026-10-18).
    let v = rpc(i, "get_balance", &json!([address]))?;
    v["balance"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("node {i}: get_balance carries no balance"))
}

/// Waits until `check` holds, polling.
pub(crate) fn wait_until(what: &str, mut check: impl FnMut() -> bool) -> Result<Duration> {
    let started = Instant::now();
    while started.elapsed() < WAIT {
        if check() {
            return Ok(started.elapsed());
        }
        std::thread::sleep(POLL);
    }
    Err(format!("{what}: not within {WAIT:?}"))
}

/// The nodes in `nodes` agree on the block at the lowest tip among them, and
/// that tip is at least `min_height`.
pub(crate) fn agree(nodes: &[u16], address: &str, min_height: u64) -> bool {
    let tips: Vec<(u64, String)> = nodes.iter().filter_map(|i| tip(*i, address).ok()).collect();
    if tips.len() != nodes.len() {
        return false;
    }
    let low = tips.iter().map(|t| t.0).min().unwrap_or(0);
    if low < min_height {
        return false;
    }
    let ids: Vec<String> = nodes
        .iter()
        .filter_map(|i| block_id(*i, low).ok())
        .collect();
    ids.len() == nodes.len() && ids.iter().all(|id| *id == ids[0])
}

fn run(work: &Path, with_signer: bool) -> Result<()> {
    devnet::build(&["maya2c-node", "l1-wallet", "maya2c-signer"])?;
    if work.exists() {
        std::fs::remove_dir_all(work).map_err(|e| format!("clearing {}: {e}", work.display()))?;
    }
    std::fs::create_dir_all(work.join(format!("v{}", VALIDATORS - 1)))
        .map_err(|e| format!("{}: {e}", work.display()))?;
    // The signer is started first and kept apart from the validators, so
    // killing a validator below never touches it.
    let mut signer_proc = Procs::default();
    let remote = if with_signer {
        let r = start_signer(work, &mut signer_proc)?;
        println!(
            "localnet: validator {} signs through maya2c-signer at {}",
            VALIDATORS - 1,
            r.addr
        );
        Some(r)
    } else {
        None
    };
    ports_free()?;
    let address = setup_with(work, remote.as_ref(), &|_| {})?;
    let mut procs = Procs::default();
    let started = Instant::now();
    for i in 0..VALIDATORS {
        procs.push(start_with(work, i, remote.as_ref(), None)?);
    }
    let all: Vec<u16> = (0..VALIDATORS).collect();
    let t = wait_until("four nodes on one chain", || agree(&all, &address, 3))?;
    println!("localnet: {VALIDATORS} validators agree on one chain {t:?} after start");

    let recipient = "5a".repeat(32);
    if !devnet::send(work, &recipient, PAYMENT) {
        return Err("the transfer was refused".into());
    }
    let t = wait_until("the transfer on every node", || {
        all.iter()
            .all(|i| balance(*i, &recipient).ok() == Some(PAYMENT))
    })?;
    println!("localnet: a transfer sent to node 0 executed on all {VALIDATORS} in {t:?}");

    procs.kill(usize::from(VALIDATORS - 1));
    let survivors: Vec<u16> = (0..VALIDATORS - 1).collect();
    let before = tip(0, &address)?.0;
    let t = wait_until("three validators without the fourth", || {
        agree(&survivors, &address, before + 5)
    })?;
    println!(
        "localnet: node {} killed; the other three committed 5 more blocks in {t:?}",
        VALIDATORS - 1
    );

    procs.replace(
        usize::from(VALIDATORS - 1),
        start_with(work, VALIDATORS - 1, remote.as_ref(), None)?,
    );
    let target = tip(0, &address)?.0;
    let t = wait_until("the restarted validator catching up", || {
        agree(&all, &address, target)
    })?;
    println!(
        "localnet: node {} restarted and caught up to height {target} in {t:?}",
        VALIDATORS - 1
    );
    println!("localnet: PASS in {:?}", started.elapsed());
    Ok(())
}

/// Runs the rehearsal in `target/localnet`.
///
/// # Errors
///
/// The first check that fails, with the node logs left in place.
pub fn localnet(args: &[String]) -> Result<()> {
    let with_signer = args.iter().any(|a| a == "--remote-signer");
    let work = devnet::root().join("target").join("localnet");
    run(&work, with_signer).map_err(|e| format!("{e} (logs: {})", work.display()))
}
