//! L1 node daemon.
//!
//! Loads a genesis file, opens persistent state, joins the P2P mesh, serves
//! JSON-RPC, and either runs DAG-BFT (a genesis with a `bft` committee) or
//! follows and optionally mines proof of work (a genesis without one).
//!
//! ```text
//! node --genesis /config/genesis.json \
//!      --data-dir /data \
//!      --rpc-addr 0.0.0.0:8545 \
//!      --p2p-port 30333 \
//!      --bootnode /dns4/seed-node/tcp/30333/p2p/12D3KooWJqH5AUQ1zPkMke18rcc8VHN2TWQ5XudGX3tP8zPLuyjB \
//!      --mine --threads 2
//! ```
//!
//! A public or DNS `--bootnode` must name its `/p2p/<peer id>`, or the node
//! refuses to start unless `--allow-unpinned-bootnodes` is passed (ADR-151).
//!
//! ## Node identity
//!
//! The libp2p keypair is persisted at `<data-dir>/node_key`. A seed node that
//! regenerated its identity on restart would change its `PeerId` and invalidate
//! every bootnode address pointing at it, so the key is written once and reused.

use std::error::Error;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use custom_l1_node::config::NodeConfig;
use custom_l1_node::consensus::{
    Chain, InsertOutcome, PowMode, mine_header_with, suggested_threads,
};
use custom_l1_node::core::Block;
use custom_l1_node::genesis::GenesisConfig;
use custom_l1_node::metrics::{Metrics, server as metrics_server};
use custom_l1_node::network::EpochClock;
use custom_l1_node::network::pq::dual::DualKemPolicy;
use custom_l1_node::network::pq::{MlKem1024Policy, PqUpgrade};
use custom_l1_node::network::{Mempool, Node, NodeHandle, load_or_create_identity};
use custom_l1_node::rpc::{
    MarketFeed, MarketQuote, MarketState, RpcContext, serve_market, serve_metered,
};
use custom_l1_node::state::StateDB;
use custom_l1_node::state_pruner::PRUNE_DEPTH;

use libp2p::Multiaddr;

// Ordinary sibling modules. They needed `#[path]` while this was
// `crates/node/src/bin/node.rs`, because a `.rs` directly in `src/bin/` is
// built as a binary of its own; in a package of its own that constraint is
// gone.
mod bft;
mod bootnode_fallback;
mod bootnode_policy;
mod import;
mod power_guard;
mod pruning;
mod rejoin;
mod safety_guard;
mod update_notice;
mod validator_key;
use custom_l1_node::consensus::bft::catchup::Anchor;
use custom_l1_node::consensus::bft::doppelganger::{InstanceLock, Listen};
use import::{backfill_loop, block_import_loop};
use pruning::{open_or_bootstrap, pruning_loop, pruning_services};

/// Subdirectory holding the RocksDB state.
const STATE_DIR: &str = "state";

/// Pause between mining rounds, so a node that keeps losing races does not spin.
const MINE_BACKOFF: Duration = Duration::from_millis(250);

/// How often gauges are resampled.
///
/// Well under a typical 15-second Prometheus scrape, so a scrape never reads a
/// sample it has already seen.
const METRICS_SAMPLE_INTERVAL: Duration = Duration::from_secs(5);

/// How often the transport's rotation clock is told the local chain height.
///
/// Coarse on purpose. The rotation period is a thousand blocks — over four
/// hours — so sampling every fifteen seconds bounds the error at one block.
const ROTATION_HEIGHT_SAMPLE_INTERVAL: Duration = Duration::from_secs(15);

/// How far ahead of the tip the next epoch's cache is generated.
///
/// A hundred blocks is about a hundred seconds at one block a second
/// (docs/block-time.md), against a generation that takes about a second. Deliberately far more headroom than
/// the job needs: the cost of being early is one extra 64 MiB allocation that
/// was going to be made anyway, and the cost of being late is every node on the
/// network stalling on the same block.
const DAG_PREPARE_LOOKAHEAD: u64 = 100;

/// Chain ids treated as carrying real value, beyond any id containing
/// "mainnet" (which [`is_value_bearing`] matches on its own).
///
/// A node serving one of these refuses to start while the shielded pool's
/// circuit is unaudited, because a missing constraint lets anyone mint hidden
/// coins that no supply audit would reveal.
const VALUE_BEARING_CHAINS: &[&str] = &["maya-mainnet", "mainnet"];

/// Whether `chain_id` names a value-bearing network. Case and surrounding
/// space are ignored: `Maya-Mainnet` is not a way around the guard. Any id
/// containing "mainnet" counts, the rule `genesis-ceremony` applies, so
/// `maya2c-mainnet` cannot pass the node's guards while the ceremony treats
/// it as mainnet (ADR-181).
fn is_value_bearing(chain_id: &str) -> bool {
    let id = chain_id.trim();
    id.to_ascii_lowercase().contains("mainnet")
        || VALUE_BEARING_CHAINS
            .iter()
            .any(|v| v.eq_ignore_ascii_case(id))
}

/// Refuses to serve a value-bearing chain whose shielded pool can run on an
/// unaudited circuit.
///
/// Failing at startup is the point: the alternative is a live mainnet whose
/// supply cannot be audited, and an inflation bug there leaves no trace to
/// notice later. A genesis that keeps the pool off for good
/// (`shielded_activation_height` = `u64::MAX`, ADR-037) cannot mint through
/// it, so that one configuration is allowed; turning the pool on later is a
/// scheduled upgrade, after an audit.
fn check_shielded_guard(
    chain_id: &str,
    shielded_activation: u64,
    circuit_audited: bool,
) -> Result<(), custom_l1_node::NodeError> {
    let pool_can_run = shielded_activation != custom_l1_node::state::context::SHIELDED_NEVER;
    if is_value_bearing(chain_id) && pool_can_run && !circuit_audited {
        return Err(custom_l1_node::NodeError::UnauditedShieldedCircuit {
            network: chain_id.to_owned(),
        });
    }
    Ok(())
}

/// Refuses to serve a value-bearing chain whose contracts can run (ADR-181).
///
/// Contract code executes inside this process. Until a reviewed activation
/// height is written down, a sandbox escape is assumed possible, and on a
/// chain that holds value it would reach everything the process holds. A
/// genesis that keeps the VM off for good (`vm_activation_height` =
/// `u64::MAX`) is the one configuration allowed; a later written height is a
/// deliberate change here, as the shielded guard's audit flag is.
fn check_vm_guard(chain_id: &str, vm_activation: u64) -> Result<(), String> {
    if is_value_bearing(chain_id) && vm_activation != custom_l1_node::state::context::VM_NEVER {
        return Err(format!(
            "{chain_id} is a value-bearing network and its genesis lets contracts run from \
             height {vm_activation}; mainnet launches with the VM off \
             (vm_activation_height = 18446744073709551615, ADR-181)"
        ));
    }
    Ok(())
}

/// Refuses a validator key file on a value-bearing chain (ADR-181): a mainnet
/// validator signs through `maya2c-signer` (`--remote-signer`, ADR-033), so the
/// key never shares a process with the network stack, the RPC server or
/// contract execution. A key loaded here would be one memory-disclosure or
/// sandbox-escape bug away from theft, and a stolen validator key signs
/// equivocations that slash its bond. Without either flag the node observes,
/// which holds no key and is allowed.
///
/// Keyed to the chain id, not the build: the published release binaries are
/// production builds, and testnet validators start them with
/// `--validator-key` (`scripts/join-testnet.sh`). A testnet holds no value,
/// so its key-file path stays; every build refuses it on mainnet.
fn check_signer_source(chain_id: &str, key_file: bool) -> Result<(), String> {
    if key_file && is_value_bearing(chain_id) {
        return Err(format!(
            "{chain_id} is a value-bearing network: --validator-key would load the validator \
             key into this process; a mainnet validator signs through maya2c-signer with \
             --remote-signer (ADR-033, ADR-181)"
        ));
    }
    Ok(())
}

/// The ADR-181 start checks for the chain this node serves, run once the
/// genesis is read and before the state opens or any key file is read. One
/// function so the call in `main` is a single line; the unit tests below cover
/// this function, and `tests/mainnet_start_guard_tests.rs` drives the binary
/// to pin where `main` calls it.
fn check_chain_start(chain_id: &str, vm_activation: u64, key_file: bool) -> Result<(), String> {
    check_vm_guard(chain_id, vm_activation)?;
    check_signer_source(chain_id, key_file)
}

/// `HEIGHT:HEX` (64 hex characters) for `--trusted-block`.
fn parse_trusted_block(
    text: &str,
) -> Result<custom_l1_node::state_pruner::snapshot::TrustedBlock, Box<dyn Error>> {
    let (height, id) = text
        .split_once(':')
        .ok_or("--trusted-block takes HEIGHT:HEX, e.g. 234463:ab12...")?;
    let id: [u8; 32] = hex::decode(id.trim_start_matches("0x"))?
        .try_into()
        .map_err(|_| "--trusted-block: the block id is 32 bytes (64 hex characters)")?;
    Ok(custom_l1_node::state_pruner::snapshot::TrustedBlock {
        height: height.parse()?,
        id,
    })
}

/// The consensus mode a genesis file selects (ADR-015 §5: the mode is a
/// genesis parameter, never a per-host setting). A `bft` committee means
/// `dag-bft`; its absence means the proof-of-work devnet mode.
fn consensus_mode(config: &GenesisConfig) -> &'static str {
    if config.bft.is_some() {
        "dag-bft"
    } else {
        "argonblake-pow"
    }
}

/// Refuses a devnet-only consensus mode in a production build (Master Prompt
/// 11 §3, ADR-016): a mainnet binary must never run a devnet mode on a network
/// that expects mainnet rules.
fn check_consensus_mode(mode: &str) -> Result<(), String> {
    if cfg!(feature = "production") && mode != "dag-bft" {
        return Err(format!(
            "production build: consensus mode `{mode}` is devnet-only; mainnet runs dag-bft, \
             selected by a `bft` committee in genesis (ADR-015, ADR-027)"
        ));
    }
    Ok(())
}

struct Args {
    genesis: PathBuf,
    data_dir: PathBuf,
    rpc_addr: SocketAddr,
    metrics_addr: Option<SocketAddr>,
    market_addr: Option<SocketAddr>,
    market_feed: Option<PathBuf>,
    p2p_port: u16,
    /// Extra WebSocket listen addresses (`/ip4/127.0.0.1/tcp/31101/ws`), for
    /// a seed published through an HTTP tunnel that carries WebSockets only.
    ws_listen: Vec<Multiaddr>,
    bootnodes: Vec<Multiaddr>,
    sync_from: Option<String>,
    mine: bool,
    threads: usize,
    dual_kem: DualKemPolicy,
    /// ML-KEM-1024 offer; see `--mlkem1024`.
    mlkem1024: MlKem1024Policy,
    config: Option<PathBuf>,
    /// Pruning depth; `None` is an archive node, which prunes nothing.
    prune_depth: Option<u64>,
    /// Serve snapshots once this many blocks deep, without pruning.
    snapshot_depth: Option<u64>,
    /// Prune without keeping any archive, like a Bitcoin pruned node.
    prune_without_archive: bool,
    /// Local archive directory; defaults to `<data-dir>/archive`.
    archive_dir: Option<PathBuf>,
    /// kubo RPC API to archive to and fetch from, e.g. http://127.0.0.1:5001.
    ipfs_api: Option<String>,
    /// Arweave gateway to fetch archived batches from. Read-only.
    arweave_gateway: Option<String>,
    /// Take a state snapshot every this many blocks, to serve to pruned nodes.
    snapshot_interval: Option<u64>,
    /// Bootstrap a pruned node from this peer's JSON-RPC endpoint.
    bootstrap_from: Option<String>,
    /// With `--bootstrap-from`: a block the operator trusts, `HEIGHT:HEX`,
    /// learned from somewhere other than the bootstrap peer. Refuses a peer
    /// whose chain does not contain it.
    trusted_block: Option<custom_l1_node::state_pruner::snapshot::TrustedBlock>,
    /// Start a stale-looking node with no confirming head (B49). The operator's
    /// statement that the network halted or the genesis is old, not an eclipse.
    allow_unconfirmed_start: bool,
    /// Start a validator with no BFT safety log on a recent chain (audit L-2).
    /// The operator's statement that this key never signed in this epoch.
    never_signed: bool,
    /// How long a validator listens for another instance of its key before
    /// it signs (ADR-182).
    doppelganger: Listen,
    /// DAG-BFT: catch up through this peer's attested checkpoint and follow
    /// attested blocks (ADR-038), for a node that was down too long to rejoin.
    catch_up_from: Vec<String>,
    /// Keep private and loopback peer addresses (a local devnet only).
    allow_private_peers: bool,
    /// Accept bootnodes that pin no peer id at public or DNS addresses
    /// (`bootnode_policy`). Devnets only.
    allow_unpinned_bootnodes: bool,
    /// Start a validator on a power plan that may sleep the PC (Windows).
    allow_sleep: bool,
    /// DAG-BFT: never propose a validator registration bonding less than
    /// this (ADR-039 option 3). Node policy, not consensus; 0 is off.
    min_register_bond: u64,
    /// ML-DSA-87 validator key; absent means an observer on a DAG-BFT network.
    validator_key: Option<PathBuf>,
    /// File holding the passphrase of a sealed `validator_key`.
    validator_passphrase_file: Option<PathBuf>,
    /// `--generate-validator-key` / `--seal-validator-key`, run once every
    /// flag is parsed, so the passphrase flag may come before or after it.
    key_command: Option<validator_key::KeyCommand>,
    /// `--clear-halt`: remove `<data-dir>/bft/halt.json` and exit (ADR-184).
    /// Run after parsing, so `--data-dir` may come before or after it.
    clear_halt: bool,
    /// The validator key lives in `maya2c-signer` at this address instead
    /// (ADR-033). Needs `signer_pin`, `validator_pubkey` and `signer_identity`.
    remote_signer: Option<SocketAddr>,
    /// The signer's channel public key, hex: the only signer this node talks to.
    signer_pin: Option<String>,
    /// The validator public key the signer holds, hex.
    validator_pubkey: Option<String>,
    /// This node's channel identity, written by `--generate-signer-identity`.
    signer_identity: Option<PathBuf>,
}

impl Default for Args {
    fn default() -> Self {
        Self {
            genesis: PathBuf::from("genesis.json"),
            data_dir: PathBuf::from("./data"),
            rpc_addr: "127.0.0.1:8545".parse().expect("valid default address"),
            // Off unless asked for. When enabled the deployment binds it to the
            // pod network only — the exporter publishes peer topology and
            // mempool contents, which are not public data.
            metrics_addr: None,
            // Also off unless asked for, but for the opposite reason: what it
            // serves is public, and the supply scan behind it is the most
            // expensive read the node offers. Turn it on where it is wanted.
            market_addr: None,
            market_feed: None,
            p2p_port: 30333,
            ws_listen: Vec::new(),
            bootnodes: Vec::new(),
            sync_from: None,
            mine: false,
            threads: suggested_threads(),
            // Off. The dual-KEM transport pairs a released ML-KEM with a
            // release candidate tracking a draft standard, and the combiner
            // needs both halves to agree — so a bug in the newer one breaks
            // every connection that negotiated it. Opting in is a decision an
            // operator makes; see `docs/pq-transport.md`.
            dual_kem: DualKemPolicy::Disabled,
            // Level 5 is preferred on every build. It is not made `required`
            // by default: that would partition a network that has not all
            // upgraded. See ADR-051.
            mlkem1024: MlKem1024Policy::Preferred,
            // No path unless asked. An absent file means the compiled
            // defaults, which is what every existing deployment already runs.
            config: None,
            // Archive node unless asked. Pruning trades history for disk and
            // commits the node to refusing reorgs below its horizon, which is
            // an operator's decision.
            prune_depth: None,
            snapshot_depth: None,
            prune_without_archive: false,
            archive_dir: None,
            ipfs_api: None,
            arweave_gateway: None,
            snapshot_interval: None,
            bootstrap_from: None,
            trusted_block: None,
            allow_unconfirmed_start: false,
            never_signed: false,
            doppelganger: Listen::DEFAULT,
            catch_up_from: Vec::new(),
            allow_private_peers: false,
            allow_unpinned_bootnodes: false,
            allow_sleep: false,
            min_register_bond: 0,
            validator_key: None,
            validator_passphrase_file: None,
            key_command: None,
            clear_halt: false,
            remote_signer: None,
            signer_pin: None,
            validator_pubkey: None,
            signer_identity: None,
        }
    }
}

fn print_usage() {
    println!(
        "node — L1 node daemon\n\n\
         USAGE:\n  \
         node [OPTIONS]\n\n\
         OPTIONS:\n  \
         --genesis <PATH>     genesis.json path (default genesis.json)\n  \
         --data-dir <PATH>    persistent data directory (default ./data)\n  \
         --rpc-addr <ADDR>    JSON-RPC listen address (default 127.0.0.1:8545; 0.0.0.0 exposes it)\n  \
  --metrics-addr <ADDR> Prometheus exporter address; off unless set\n  \
  --market-addr <ADDR>  aggregator supply/ticker HTTP address; off unless set\n  \
  --market-feed <PATH>  JSON array of exchange quotes for the ticker endpoints\n  \
         --p2p-port <PORT>    libp2p TCP port (default 30333)\n  \
         --ws-listen <ADDR>   also listen for WebSocket peers, e.g.\n                           \
         /ip4/127.0.0.1/tcp/31101/ws behind a tunnel; repeatable\n  \
         --bootnode <ADDR>    peer multiaddr to dial (TCP, or\n                           \
         /dns4/<host>/tcp/443/wss/p2p/<id>); repeatable\n  \
         --allow-unpinned-bootnodes  accept --bootnode addresses with no\n                           \
         /p2p/<id> outside a local network (devnets)\n  \
         --sync-from <URL>    peer JSON-RPC endpoint to backfill history from\n  \
         --dual-kem <MODE>    HQC alongside ML-KEM: off (default), preferred,\n  \
         \x20                    or required. See docs/pq-transport.md\n  \
         --mlkem1024 <MODE>   ML-KEM-1024 (NIST level 5): preferred (default),\n  \
         \x20                    off (ML-KEM-768 only), or required (1024 only)\n  \
         --prune              prune bodies older than 30,000 blocks (about 8.3 h)\n  \
         --prune-depth <N>    prune bodies older than N blocks (implies --prune)\n  \
         --snapshot-depth <N> serve snapshots once N blocks deep, without pruning\n  \
         --prune-without-archive  prune without writing any archive first\n  \
         --archive-dir <PATH> local archive directory (default <data-dir>/archive)\n  \
         --ipfs-api <URL>     also archive to a kubo node, e.g. http://127.0.0.1:5001\n  \
         --arweave-gateway <URL>  also fetch archived batches from an Arweave gateway\n  \
         --snapshot-interval <N>  snapshot state every N blocks for pruned peers;\n                           \
         validators default to 3600 (ADR-043), 0 turns it off\n  \
         --bootstrap-from <URL>   bootstrap a pruned node from a peer's JSON-RPC\n  \
         --min-register-bond <N>  DAG-BFT: never propose a validator registration\n                           \
         bonding less than N (ADR-039); default 0, off\n  \
         --catch-up-from <URL>    DAG-BFT: rejoin after a long outage through a peer's\n                           \
         attested checkpoint, then follow attested blocks (ADR-038);\n                           \
         repeatable: the reachable peer with the highest tip is used (ADR-043)\n  \
         --trusted-block HEIGHT:HEX  a block above this node's tip that the chain must pass through.\n                           \
         REQUIRED for a node stale past the unbonding window (B49). Pick one at least one\n                           \
         epoch inside the window of the head, so the follower is not stale again mid-catch-up.\n                           \
         Also used when the tip is old and no source confirms a head: the hash-linked path.\n                           \
         Heads sources report are UNVERIFIED: the maximum decides whether the requirement\n                           \
         applies and how recent the block must be. Run with two or more https sources. A node\n                           \
         offline longer than about 13 days on 3,600-block epochs restores with --bootstrap-from (ADR-060)\n  \
         --allow-unconfirmed-start  start with an old tip and no source head beyond the window. Only for a\n                           \
         halted network (longer than the window) or a genesis signed long before launch. It is\n                           \
         refused otherwise, because an eclipsed node looks the same. Prefer --trusted-block.\n                           \
         Not in production builds (CON-08): a mainnet node always starts from --trusted-block\n  \
         --i-know-this-validator-never-signed  start a committee validator whose <data-dir>/bft is missing\n                           \
         on a recent chain. Only for a key that signed nothing this epoch: otherwise it can sign\n                           \
         a round twice, which is equivocation and is slashed\n  \
         --doppelganger-rounds <N>  a validator listens for N new certified rounds (default 8),\n                           \
         and at least 5 s plus up to 5 s at random, before it signs; it refuses to sign if it\n                           \
         sees its own key signing elsewhere, then or later (ADR-182). 0 turns the listen off\n  \
         --doppelganger-window-ms <MS>  longest that listen lasts before the random part (default\n                           \
         15000), for a committee that restarts all at once and has no rounds to show\n  \
         --allow-sleep        Windows: start a validator even if the AC power plan can sleep the PC\n  \
         --validator-key <PATH>  DAG-BFT validator key; without it the node observes.\n                           \
         Refused on a mainnet chain id (ADR-181): a mainnet validator uses --remote-signer\n  \
         --generate-validator-key <PATH>  write a new validator key, print its public key;\n                           \
         sealed when a passphrase file is set (ADR-049)\n  \
         --validator-passphrase-file <PATH>  passphrase of a sealed validator key,\n                           \
         or MAYA2C_VALIDATOR_PASSPHRASE_FILE; never the passphrase itself\n  \
         --seal-validator-key <IN> <OUT>  encrypt a plaintext validator key into OUT\n  \
         --remote-signer <ADDR>  sign through maya2c-signer, not a key file (ADR-033)\n  \
         --signer-pin <HEX>   the signer's channel public key\n  \
         --validator-pubkey <HEX>  the validator public key the signer holds\n  \
         --signer-identity <PATH>  this node's channel identity\n  \
         --generate-signer-identity <PATH>  write one, print the public key to pin\n  \
         --clear-halt         remove this node's halt flag (<data-dir>/bft/halt.json) and exit. Only after\n                           \
         reviewing the evidence beside it: the node halted because it saw two quorums sign\n                           \
         conflicting history (ADR-184). Evidence files are kept\n  \
         --mine               mine blocks on this node (proof-of-work devnets only)\n  \
         --threads <N>        mining threads (default: available parallelism, max 8)\n  \
         -h, --help           show this message"
    );
}

/// The operator's half of the halt flag (ADR-184): nothing in the node clears
/// it, and nothing a peer sends can. Says what it cleared, so the decision is
/// on the record in the operator's terminal and logs.
fn clear_halt(data_dir: &Path) -> Result<(), Box<dyn Error>> {
    let dir = data_dir.join(bft::BFT_DIR);
    match custom_l1_node::consensus::halt::clear(&dir)? {
        Some(record) => println!(
            "halt cleared in {}: was {} ({}); evidence kept: {}",
            dir.display(),
            record.reason,
            record.detail,
            record.evidence.as_deref().unwrap_or("none")
        ),
        None => println!("no halt flag in {}; nothing to clear", dir.display()),
    }
    Ok(())
}

fn parse_args() -> Result<Args, Box<dyn Error>> {
    parse_args_from(std::env::args().skip(1))
}

/// The startup line that states what this node offers on the wire.
///
/// Built from the policies rather than a fixed string, so it cannot claim ML-KEM-768
/// is accepted when `--mlkem1024 required` or `--dual-kem required` has refused it.
fn pq_offer_line(mlkem1024: MlKem1024Policy, dual_kem: DualKemPolicy) -> String {
    let level3 = if mlkem1024.offers_768() && !dual_kem.requires() {
        "ML-KEM-768 accepted"
    } else {
        "ML-KEM-768 refused"
    };
    format!("post-quantum transport: ML-KEM-1024 {mlkem1024}, {level3}, dual-KEM {dual_kem}")
}

/// Parses the node's flags from `arguments`, which excludes the program name.
///
/// Split from [`parse_args`] so a test can feed it a flag list directly.
fn parse_args_from(arguments: impl Iterator<Item = String>) -> Result<Args, Box<dyn Error>> {
    let mut args = Args::default();
    let mut argv = arguments;

    while let Some(flag) = argv.next() {
        let mut value = || {
            argv.next()
                .ok_or_else(|| format!("{flag} requires a value"))
        };
        match flag.as_str() {
            "--genesis" => args.genesis = PathBuf::from(value()?),
            "--data-dir" => args.data_dir = PathBuf::from(value()?),
            "--rpc-addr" => args.rpc_addr = value()?.parse()?,
            "--metrics-addr" => args.metrics_addr = Some(value()?.parse()?),
            "--market-addr" => args.market_addr = Some(value()?.parse()?),
            "--market-feed" => args.market_feed = Some(PathBuf::from(value()?)),
            "--p2p-port" => args.p2p_port = value()?.parse()?,
            "--ws-listen" => args.ws_listen.push(value()?.parse()?),
            "--bootnode" => args.bootnodes.push(value()?.parse()?),
            "--sync-from" => args.sync_from = Some(value()?),
            "--config" => args.config = Some(PathBuf::from(value()?)),
            // Emitted from `NodeConfig::default()` rather than a string
            // constant, so a changed default cannot leave a stale template on
            // disk claiming otherwise. `deploy_bootstrap.sh` calls this.
            "--print-config-template" => {
                print!("{}", NodeConfig::template());
                std::process::exit(0);
            }
            "--dual-kem" => args.dual_kem = value()?.parse()?,
            "--mlkem1024" => args.mlkem1024 = value()?.parse()?,
            // Embedded mining is a proof-of-work devnet tool; a production
            // build does not accept the flag at all (ADR-016).
            "--mine" if cfg!(feature = "production") => {
                return Err(
                    "--mine is a devnet flag and is not available in a production build".into(),
                );
            }
            "--mine" => args.mine = true,
            "--prune" => args.prune_depth = args.prune_depth.or(Some(PRUNE_DEPTH)),
            "--prune-depth" => args.prune_depth = Some(value()?.parse()?),
            "--snapshot-depth" => args.snapshot_depth = Some(value()?.parse()?),
            "--prune-without-archive" => args.prune_without_archive = true,
            "--archive-dir" => args.archive_dir = Some(PathBuf::from(value()?)),
            "--ipfs-api" => args.ipfs_api = Some(value()?),
            "--arweave-gateway" => args.arweave_gateway = Some(value()?),
            "--snapshot-interval" => args.snapshot_interval = Some(value()?.parse()?),
            "--bootstrap-from" => args.bootstrap_from = Some(value()?),
            "--trusted-block" => args.trusted_block = Some(parse_trusted_block(&value()?)?),
            "--allow-unconfirmed-start" => {
                rejoin::unconfirmed_start_permitted(cfg!(feature = "production"))?;
                args.allow_unconfirmed_start = true;
            }
            "--i-know-this-validator-never-signed" => args.never_signed = true,
            "--doppelganger-rounds" => args.doppelganger.rounds = value()?.parse()?,
            "--doppelganger-window-ms" => args.doppelganger.window_ms = value()?.parse()?,
            "--catch-up-from" => args.catch_up_from.push(value()?),
            "--allow-private-peers" => args.allow_private_peers = true,
            "--allow-unpinned-bootnodes" => args.allow_unpinned_bootnodes = true,
            "--allow-sleep" => args.allow_sleep = true,
            "--min-register-bond" => args.min_register_bond = value()?.parse()?,
            "--validator-key" => args.validator_key = Some(PathBuf::from(value()?)),
            "--remote-signer" => args.remote_signer = Some(value()?.parse()?),
            "--signer-pin" => args.signer_pin = Some(value()?),
            "--validator-pubkey" => args.validator_pubkey = Some(value()?),
            "--signer-identity" => args.signer_identity = Some(PathBuf::from(value()?)),
            "--generate-signer-identity" => {
                bft::generate_signer_identity(Path::new(&value()?))?;
                std::process::exit(0);
            }
            "--validator-passphrase-file" => {
                args.validator_passphrase_file = Some(PathBuf::from(value()?));
            }
            "--generate-validator-key" => {
                let path = PathBuf::from(value()?);
                args.key_command = Some(validator_key::KeyCommand::Generate(path));
            }
            "--seal-validator-key" => {
                let (input, output) = (PathBuf::from(value()?), PathBuf::from(value()?));
                args.key_command = Some(validator_key::KeyCommand::Seal(input, output));
            }
            "--threads" => args.threads = value()?.parse()?,
            "--clear-halt" => args.clear_halt = true,
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}").into()),
        }
    }

    if let Some(command) = args.key_command.take() {
        command.run(args.validator_passphrase_file.as_deref())?;
        std::process::exit(0);
    }
    if args.clear_halt {
        clear_halt(&args.data_dir)?;
        std::process::exit(0);
    }
    // An anchor nothing uses is worse than none: the operator believes the
    // bootstrap is checked when it is not (ADR-060 review). A catch-up checks
    // it too (B49): a stale node needs it, and a fresh one checks what it is given.
    if args.trusted_block.is_some()
        && args.bootstrap_from.is_none()
        && args.catch_up_from.is_empty()
    {
        return Err(
            "--trusted-block only means something with --bootstrap-from or --catch-up-from".into(),
        );
    }
    Ok(args)
}

/// Loads exchange quotes from a JSON file, if one was named.
///
/// No path means no feed, which is the honest state for an asset that does not
/// trade yet. A path that was given but cannot be read or parsed is fatal:
/// falling back to an empty feed would leave the ticker endpoints answering
/// `503` while the operator believes they configured them, and the only symptom
/// would be an aggregator quietly not listing the asset.
fn load_market_feed(path: Option<&Path>) -> Result<MarketFeed, Box<dyn Error>> {
    let Some(path) = path else {
        return Ok(MarketFeed::empty());
    };

    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let quotes: Vec<MarketQuote> =
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;

    Ok(MarketFeed::with_quotes(quotes))
}

/// Takes the chain lock. A poisoned lock exits the process.
///
/// A holder that panicked may have left the in-memory chain (tip, index,
/// caches) half-updated, and carrying on would serve and build on it
/// (pre-audit S-022). The disk is safe, since `RocksDB` writes atomic batches,
/// so a restart, which the service manager does, rebuilds memory from it.
fn lock_chain(chain: &Mutex<Chain>) -> std::sync::MutexGuard<'_, Chain> {
    chain.lock().unwrap_or_else(|_| {
        eprintln!(
            "fatal: a task panicked holding the chain lock; exiting so the node restarts from disk"
        );
        std::process::exit(1)
    })
}

/// Seconds since the Unix epoch.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

/// Refreshes the gauges that describe current state.
///
/// Polled rather than pushed: peer count and mempool depth live behind locks
/// owned by other tasks, and sampling them on a timer keeps the metrics code
/// out of the hot paths that actually move blocks.
async fn metrics_sample_loop(
    chain: Arc<Mutex<Chain>>,
    network: NodeHandle,
    metrics: Arc<Metrics>,
    pq: custom_l1_node::network::SessionStats,
    epoch: EpochClock,
) {
    let mut ticker = tokio::time::interval(METRICS_SAMPLE_INTERVAL);

    loop {
        ticker.tick().await;

        if let Ok(peers) = network.connected_peers().await {
            metrics.set_peers(peers.len());
        }
        metrics.set_mempool_depth(network.mempool().len());
        metrics.set_pq_sessions(pq.established(), pq.rotated(), epoch.current());
        for protocol in custom_l1_node::network::pq::PqProtocol::ALL {
            metrics.set_pq_protocol_sessions(protocol.label(), pq.negotiated(protocol));
        }

        let (height, tip, state) = {
            let chain = lock_chain(&chain);
            (chain.height(), chain.tip(), Arc::clone(chain.state()))
        };
        metrics.set_height(height);

        // The target the *next* block must meet is the difficulty operators
        // care about, not the one the tip already satisfied.
        if let Ok(target) = lock_chain(&chain).next_target(&tip) {
            metrics.set_difficulty(&target);
        }

        if let Ok(pool) = state.stored_pool() {
            metrics.set_shielded(pool.note_count(), pool.balance());
        }

        // DAG-BFT with staking: slots each committee member led this epoch
        // whose anchor never committed (SLO validator-downtime).
        if let Ok(Some(record)) = state.committed_staking() {
            let missed: Vec<([u8; 32], u64)> = record
                .expected
                .iter()
                .map(|(id, e)| {
                    (
                        *id,
                        e.saturating_sub(record.authored.get(id).copied().unwrap_or(0)),
                    )
                })
                .collect();
            metrics.set_missed_rounds(&missed);
        }
    }
}

/// Feeds local chain height to the transport''s rotation clock.
///
/// Its own task, and always spawned, because rotation must not depend on
/// optional machinery. Putting this in `metrics_sample_loop` would have been
/// less code and would have meant that a node started without `--metrics-addr`
/// silently fell back to wall-clock rotation — the schedule would still work,
/// but it would no longer be the schedule the operator was told about.
///
/// Sampling rather than hooking import or mining: height advances by both
/// paths, and a sampler cannot miss one of them.
async fn rotation_height_loop(chain: Arc<Mutex<Chain>>, epoch: EpochClock) {
    let mut ticker = tokio::time::interval(ROTATION_HEIGHT_SAMPLE_INTERVAL);

    loop {
        ticker.tick().await;
        epoch.set_height(lock_chain(&chain).height());
    }
}

/// Refuses the peers every active on-chain threat indicator names, at the tip.
///
/// Sampled beside the rotation clock and for the same reason: height advances
/// through import and mining, and a sampler cannot miss either. The node
/// replaces its whole convicted set on each push, so only a changed set is
/// pushed, and a failed push is simply retried on the next tick. While threat
/// intel is dark no indicator exists and this pushes nothing.
async fn threat_enforcement_loop(chain: Arc<Mutex<Chain>>, network: NodeHandle) {
    let mut ticker = tokio::time::interval(ROTATION_HEIGHT_SAMPLE_INTERVAL);
    let mut enforced: Vec<[u8; 32]> = Vec::new();

    loop {
        ticker.tick().await;
        let (height, state) = {
            let chain = lock_chain(&chain);
            (chain.height(), Arc::clone(chain.state()))
        };
        let mitigations = match state.active_mitigations(height) {
            Ok(mitigations) => mitigations,
            Err(error) => {
                eprintln!("could not read threat indicators: {error}");
                continue;
            }
        };
        // Author order is the store's key order, so equal sets compare equal.
        let authors: Vec<[u8; 32]> = mitigations.iter().map(|m| m.author).collect();
        if authors == enforced {
            continue;
        }
        match network.enforce_mitigations(&mitigations).await {
            Ok(()) => enforced = authors,
            Err(error) => eprintln!("could not enforce threat mitigations: {error}"),
        }
    }
}

/// Generates the next epoch's verification cache before the chain needs it.
///
/// Without this, the first block of a new epoch pays a ~0.9 s cache generation
/// *inside* `insert_block`, under the chain lock, while the node is also trying
/// to relay. That is a stall every 5.21 days on every node at once, at the
/// moment the network is least able to absorb one.
///
/// Sampling on the same interval as the rotation clock and for the same reason:
/// height advances through both import and mining, and a sampler cannot miss
/// one of them. Generation runs on the blocking pool because it is a second of
/// CPU, and it is idempotent — the registry hands back an already-held cache
/// without rebuilding, so an early or repeated call costs nothing.
async fn dag_prepare_loop(chain: Arc<Mutex<Chain>>) {
    let mut ticker = tokio::time::interval(ROTATION_HEIGHT_SAMPLE_INTERVAL);

    loop {
        ticker.tick().await;

        let (dag, height) = {
            let chain = lock_chain(&chain);
            (Arc::clone(chain.dag()), chain.height())
        };

        // The epoch of a block far enough ahead that generation finishes first.
        let horizon = height.saturating_add(DAG_PREPARE_LOOKAHEAD);
        if !dag.is_active(horizon) {
            continue;
        }

        let epoch = dag.config().epoch_of(horizon);
        if dag.held_epochs().contains(&epoch) {
            continue;
        }

        let result = tokio::task::spawn_blocking(move || dag.prepare(epoch)).await;
        match result {
            Ok(Ok(())) => println!("generated the proof-of-work cache for epoch {epoch}"),
            Ok(Err(error)) => eprintln!("could not prepare epoch {epoch}: {error}"),
            Err(error) => eprintln!("cache preparation task failed: {error}"),
        }
    }
}

/// Mines continuously, submitting each solution to the shared chain.
async fn mining_loop(chain: Arc<Mutex<Chain>>, network: NodeHandle, threads: usize) {
    // Shared so each round's blocking task gets its own handle; a bare
    // AtomicBool would be moved into the first closure and gone by round two.
    let cancel = Arc::new(AtomicBool::new(false));

    loop {
        // Build a candidate against the current tip, releasing the lock before
        // the expensive search so RPC and block import are not blocked for the
        // duration of a mining round.
        //
        // The guard must not survive into the error path either: a std
        // MutexGuard is not Send, so holding one across an await would make
        // this whole future unspawnable. Everything the lock protects is
        // resolved into a plain value first.
        let prepared = {
            let chain = lock_chain(&chain);
            let timestamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let height = chain.height() + 1;
            chain
                .candidate_header(timestamp)
                .map(|header| (header, height))
        };

        let (candidate, target_height) = match prepared {
            Ok(value) => value,
            Err(error) => {
                eprintln!("miner: cannot build a candidate: {error}");
                tokio::time::sleep(MINE_BACKOFF).await;
                continue;
            }
        };

        // Hashing is CPU-bound under either rule; keep it off the async runtime
        // entirely. Cache generation at an epoch boundary is CPU-bound too, and
        // is deliberately inside this closure for the same reason.
        let round_cancel = Arc::clone(&cancel);
        let dag = Arc::clone(lock_chain(&chain).dag());
        let search = tokio::task::spawn_blocking(move || {
            let cache = if dag.is_active(target_height) {
                Some(dag.cache_for_height(target_height)?)
            } else {
                None
            };
            let mode = cache.as_deref().map_or(PowMode::Argon, PowMode::DagLight);
            mine_header_with(&candidate, threads, &round_cancel, None, &mode)
        })
        .await;

        let solved = match search {
            Ok(Ok(Some(result))) => result,
            Ok(Ok(None)) => continue,
            Ok(Err(error)) => {
                eprintln!("miner: hashing failed: {error}");
                tokio::time::sleep(MINE_BACKOFF).await;
                continue;
            }
            Err(error) => {
                eprintln!("miner: task failed: {error}");
                tokio::time::sleep(MINE_BACKOFF).await;
                continue;
            }
        };

        // A real miner would drain the mempool here. Block assembly from pooled
        // transactions is not wired up yet, so blocks are empty.
        let block = Block::new(solved.header, Vec::new());

        let outcome = {
            let mut chain = lock_chain(&chain);
            chain.insert_block(block.clone())
        };

        match outcome {
            Ok(InsertOutcome::Extended { tip }) => {
                println!(
                    "mined height {target_height} nonce {} tip {}",
                    block.header.nonce,
                    hex::encode(&tip[..8])
                );
                if let Err(error) = network.publish_block(&block).await {
                    // A seed node that starts first has no peers subscribed to
                    // the block topic yet. That is the expected steady state
                    // until someone dials in, so it is not worth a warning on
                    // every block — it would drown the log a real fault needs.
                    let message = error.to_string();
                    if !message.contains("NoPeersSubscribedToTopic") {
                        eprintln!("miner: could not broadcast block: {error}");
                    }
                }
            }
            Ok(other) => {
                // Another node won this height while we were hashing.
                println!("mined a block that did not extend the tip: {other:?}");
            }
            Err(error) => eprintln!("miner: block rejected: {error}"),
        }

        tokio::time::sleep(MINE_BACKOFF).await;
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    // Operators ask a deployed binary what it is before anything else.
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!("{} {}", env!("CARGO_BIN_NAME"), env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let mut args = parse_args()?;

    // The file first, then the flags over it. A flag beats the file so an
    // operator can override one setting for one run without editing state that
    // outlives the run.
    //
    // An absent file is the defaults; a file that exists and is wrong is a
    // startup failure, because the operator meant something by it.
    // Named `node_config` rather than `config`: `config` already means the
    // genesis configuration further down, and the two must never be confused —
    // one is operational and local, the other is consensus and shared.
    let node_config = match &args.config {
        Some(path) => NodeConfig::from_path(path)?,
        None => NodeConfig::load_or_default(&custom_l1_node::config::default_path())?,
    };
    // No ports here: --p2p-port and --rpc-addr override the file, and the
    // ports actually bound are printed once listening ("p2p port:", "rpc:").
    // Printing the file's defaults sent operators to the wrong port.
    println!(
        "config: rate {}/s burst {}, block cache {} MiB",
        node_config.rpc.rate_limit_per_second,
        node_config.rpc.rate_limit_burst,
        node_config.storage.block_cache_mib,
    );

    // The file's bootnodes were parsed by nothing before this, so a node
    // configured by file alone dialed no one. Flags come first, as elsewhere.
    for entry in &node_config.network.bootnodes {
        args.bootnodes.push(entry.parse()?);
    }
    for bootnode in &args.bootnodes {
        bootnode_policy::check_pinned(bootnode, args.allow_unpinned_bootnodes)?;
    }
    // A validator on a plan that sleeps the PC refuses to start (Windows).
    power_guard::guard(
        args.validator_key.is_some() || args.remote_signer.is_some(),
        args.allow_sleep,
    )?;

    std::fs::create_dir_all(&args.data_dir)?;

    let genesis_json = std::fs::read_to_string(&args.genesis)
        .map_err(|e| format!("reading genesis file {}: {e}", args.genesis.display()))?;
    let config = GenesisConfig::from_json(&genesis_json)?;
    let mode = consensus_mode(&config);
    check_consensus_mode(mode)?;
    if mode == "dag-bft" && args.mine {
        return Err("--mine is a proof-of-work flag; this genesis runs dag-bft".into());
    }
    // Before anything opens `bft/` or the state: a second process on this data
    // directory stops here, not after both have signed (ADR-182). Held until
    // `main` returns; the OS releases it however the process ends.
    let _instance_lock = match &config.bft {
        Some(_) => {
            let lock = InstanceLock::acquire(&args.data_dir.join(bft::BFT_DIR))?;
            println!("instance:    locked {}", lock.path().display());
            Some(lock)
        }
        None => None,
    };

    check_shielded_guard(
        &config.chain_id,
        config.shielded_activation(),
        maya_zk_stark::pool::circuit_is_audited(),
    )?;
    // Before the state opens and before the key file is read (further down).
    check_chain_start(
        &config.chain_id,
        config.vm_activation(),
        args.validator_key.is_some(),
    )?;

    // Tuned from the configuration rather than `Options::default()`, whose
    // 8 MiB block cache makes almost every account read reach the disk.
    let state = Arc::new(StateDB::open_tuned(
        args.data_dir.join(STATE_DIR),
        &node_config.storage,
    )?);

    let genesis_block = config.genesis_block()?;
    // DAG-BFT verifies no work: a block is derived from certificates by this
    // node, and nothing else may insert one (no gossip import, no
    // `submit_block`, below). Proof of work verifies against the genesis floor.
    // `mode` is derived from the same `bft` field `chain_config` reads.
    let chain_config = config.chain_config()?;
    let metrics = Arc::new(Metrics::new());
    let opened = std::time::Instant::now();
    let chain = Arc::new(Mutex::new(
        open_or_bootstrap(&args, &config, &state, genesis_block.clone(), chain_config).await?,
    ));
    metrics.set_sync_duration(opened.elapsed());

    // Checked once the chain is open, so the schedule read is the seeded one
    // (ADR-082). The zkML refusal uses the height the committed schedule gives
    // it, so scheduling zkML on chain cannot bypass the public-seed check.
    {
        let chain = lock_chain(&chain);
        let schedule = chain.state().effective_schedule()?;
        custom_l1_node::state::zkml::check_setup(&config.chain_id, schedule.features().zkml)?;
        // A tip already at or past an unsupported upgrade: say so at start-up
        // rather than on the first block that arrives.
        schedule.check_halt(chain.height() + 1)?;
    }

    println!("chain id:    {}", config.chain_id);
    println!("consensus:   {mode}");
    println!("genesis id:  {}", hex::encode(genesis_block.header.id()));
    println!("difficulty:  {} leading zero bits", config.difficulty_bits);
    {
        let chain = lock_chain(&chain);
        println!(
            "tip:         height {} {}",
            chain.height(),
            hex::encode(chain.tip())
        );
        println!("state root:  {}", hex::encode(state.state_root()?));
        match chain.prune_horizon() {
            0 => println!("history:     complete"),
            horizon => println!("history:     pruned below height {horizon}"),
        }
    }

    let rpc_pool = Mempool::new(Arc::clone(&state));
    let rpc_context =
        RpcContext::new(Arc::clone(&chain), rpc_pool.clone()).with_network(config.chain_id.clone());
    let checkpoint_slot = Arc::new(Mutex::new(Default::default()));
    let status_slot = Arc::new(Mutex::new(custom_l1_node::rpc::types::BftStatus::default()));
    let rpc_context = if mode == "dag-bft" {
        rpc_context
            .refusing_blocks()
            .with_checkpoints(Arc::clone(&checkpoint_slot))
            .with_bft_status(Arc::clone(&status_slot))
            .with_bft_dir(args.data_dir.join(bft::BFT_DIR))
    } else {
        rpc_context
    };
    let (rpc_context, pruning) = pruning_services(&args, &config.chain_id, rpc_context)?;

    // --- P2P ---
    let identity = load_or_create_identity(&args.data_dir)?;
    let pq = PqUpgrade::with_policy(args.dual_kem).with_mlkem1024(args.mlkem1024);
    let mut p2p = Node::new_tcp_with_identity_and_pq(Arc::clone(&state), identity, pq)?;
    if args.allow_private_peers {
        p2p.allow_private_peer_addresses();
    }
    // DAG-BFT imports no gossiped block (`block_import_loop` runs only under
    // proof of work), so relaying them was free amplification for any peer.
    if config.bft.is_some() {
        p2p.ignore_block_gossip();
    }
    // Pinned bootnodes are exempt from the per-source caps: a flood from
    // their address must not refuse the links this node was told to keep.
    // They still hold at most two connections, like any peer.
    for peer in args
        .bootnodes
        .iter()
        .filter_map(bootnode_policy::pinned_peer)
    {
        p2p.reserve_peer(peer);
    }
    // Logged unconditionally, including the default. An operator debugging a
    // connection failure between two nodes needs to know which side offered
    // what, and "the line is absent" is a worse answer than "off".
    println!("{}", pq_offer_line(args.mlkem1024, args.dual_kem));
    let listen: Multiaddr = format!("/ip4/0.0.0.0/tcp/{}", args.p2p_port).parse()?;
    p2p.listen_on(listen)?;
    for ws in &args.ws_listen {
        p2p.listen_on(ws.clone())?;
        println!("p2p ws:      {ws}");
    }
    if let Some(warning) =
        bootnode_policy::tunnel_warning(&args.ws_listen, args.allow_private_peers)
    {
        eprintln!("{warning}");
    }
    // Taken before `spawn` consumes the node. The epoch clock is also how the
    // block import loop tells the transport how far the chain has come, which
    // is what drives session rotation off chain height rather than the clock.
    let pq_stats = p2p.session_stats();
    let pq_epoch = p2p.epoch_clock();
    let network = p2p.spawn();
    // Both pools feed consensus, so each counts the other's nonces as pooled:
    // a wallet's nonce n through gossip and n + 1 over RPC is no gap.
    if !rpc_pool.link_sibling(network.mempool()) {
        eprintln!("mempool: the RPC and gossip pools were already linked elsewhere");
    }
    // Consensus tasks, watched below: one ending stops the node (S-022).
    let mut critical = tokio::task::JoinSet::new();
    tokio::spawn(rotation_height_loop(Arc::clone(&chain), pq_epoch.clone()));
    tokio::spawn(threat_enforcement_loop(Arc::clone(&chain), network.clone()));
    tokio::spawn(dag_prepare_loop(Arc::clone(&chain)));

    println!("peer id:     {}", network.peer_id());
    println!("p2p port:    {}", args.p2p_port);

    for bootnode in &args.bootnodes {
        match network.dial(bootnode.clone()).await {
            Ok(()) => println!("dialed bootnode {bootnode}"),
            // A bootnode that is not up yet is not fatal; the mesh converges as
            // peers appear.
            Err(error) => eprintln!("could not dial {bootnode}: {error}"),
        }
    }
    let fallback = bootnode_fallback::fallback_addrs()?;
    tokio::spawn(redial_bootnodes(
        network.clone(),
        args.bootnodes.clone(),
        fallback,
    ));

    // --- RPC ---
    let limiter = Arc::new(custom_l1_node::rpc::limit::RateLimiter::new(
        node_config.rpc.rate_limit_per_second,
        node_config.rpc.rate_limit_burst,
    ));
    // `get_peers`: who this node is connected to, with no addresses, so it is
    // safe on every node (`rpc::peers`).
    let rpc_context = rpc_context.with_network_view(network.clone());
    let rpc = serve_metered(
        args.rpc_addr,
        rpc_context,
        Arc::clone(&metrics),
        limiter,
        node_config.rpc.trusted_proxies.clone(),
    )
    .await?;
    println!("rpc:         http://{}", rpc.address);

    // --- Metrics ---
    match args.metrics_addr {
        Some(address) => {
            let exporter = metrics_server::serve(address, Arc::clone(&metrics)).await?;
            println!("metrics:     http://{}/metrics", exporter.address);
            tokio::spawn(metrics_sample_loop(
                Arc::clone(&chain),
                network.clone(),
                Arc::clone(&metrics),
                pq_stats.clone(),
                pq_epoch.clone(),
            ));
        }
        None => println!("metrics:     disabled"),
    }

    // --- Market data ---
    match args.market_addr {
        Some(address) => {
            let feed = load_market_feed(args.market_feed.as_deref())?;
            if feed.is_configured() {
                println!("market feed: {} quote(s)", feed.quotes().len());
            } else {
                // Said out loud because the ticker endpoints answer 503 in this
                // state, and an operator chasing that should not have to read
                // the source to find out why.
                println!("market feed: none; ticker endpoints will answer 503");
            }

            let market = serve_market(
                address,
                Arc::new(MarketState::new(Arc::clone(&chain), feed)),
            )
            .await?;
            println!("market:      http://{}/api/v1/supply", market.address);
        }
        None => println!("market:      disabled"),
    }

    if let Some(committee) = &config.bft {
        let signer = match (&args.validator_key, args.remote_signer) {
            (Some(_), Some(_)) => {
                return Err(
                    "--validator-key and --remote-signer are exclusive: one key, one place".into(),
                );
            }
            (Some(path), None) => {
                Some(validator_key::load(path, args.validator_passphrase_file.as_deref())?.into())
            }
            (None, Some(addr)) => Some(bft::remote_signer(
                addr,
                args.signer_identity
                    .as_deref()
                    .ok_or("--remote-signer needs --signer-identity")?,
                args.signer_pin
                    .as_deref()
                    .ok_or("--remote-signer needs --signer-pin")?,
                args.validator_pubkey
                    .as_deref()
                    .ok_or("--remote-signer needs --validator-pubkey")?,
            )?),
            (None, None) => None,
        };
        let setup = bft::setup(committee, signer)?;
        // Before certificate sync or the engine creates a fresh, empty `bft/`.
        safety_guard::check(&setup, &args.data_dir, &chain, args.never_signed)?;
        // A snapshot lands outside the engine's window, so without catch-up
        // the node sits at the snapshot height and says nothing (found in the
        // 2026-10-19 recovery drill).
        if args.bootstrap_from.is_some() && args.catch_up_from.is_empty() {
            eprintln!(
                "warning: --bootstrap-from without --catch-up-from: this DAG-BFT node \
                 will stay at the snapshot height; add --catch-up-from <the same URL>"
            );
        }
        // The trust a catch-up may use (B49). A stale node is refused without a
        // trusted block, so the decision comes before any source is trusted.
        let anchor = rejoin::anchor(
            &args.catch_up_from,
            &chain,
            args.trusted_block,
            args.allow_unconfirmed_start,
        )
        .await?;
        // ADR-182: a validator starts as an observer and takes its key back only
        // after a listen that saw no other instance of that key signing.
        let listen_key = setup.signer.clone().filter(|_| args.doppelganger.enabled());
        let start_setup = match listen_key {
            Some(_) => custom_l1_node::consensus::bft::BftSetup {
                signer: None,
                ..setup.clone()
            },
            None => setup.clone(),
        };
        // Certificate replay (ADR-052) verifies against the committee alone and
        // would ignore the trusted block, so a node held to one skips it.
        // Otherwise a node that comes back from a replay is a full engine, so it
        // takes no follower path below.
        let replayed = if args.catch_up_from.is_empty() || anchor != Anchor::Unanchored {
            None
        } else {
            match bft::sync_certificates(&args.catch_up_from, &chain, &start_setup, &args.data_dir)
                .await
            {
                Ok((url, driver, opening)) => {
                    println!(
                        "catch-up:    replayed certificates from {url}; inside the engine's window"
                    );
                    Some((url, driver, opening))
                }
                Err(e) => {
                    eprintln!(
                        "catch-up:    certificate replay failed: {e}; falling back to checkpoints"
                    );
                    None
                }
            }
        };
        let synced = replayed.as_ref().map(|(url, _, _)| url.clone());
        let (mut driver, opening) = match replayed {
            Some((_, driver, opening)) => (driver, opening),
            None => bft::open(&start_setup, &args.data_dir, &chain)?,
        };
        // Before the follow loop starts: a node that boots halted (ADR-184)
        // must not import a block before the engine's first step reports it.
        *status_slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = driver.status();
        let mut rescue_requests = None;
        if let Some(first) = args.catch_up_from.first() {
            let url = match synced {
                Some(url) => url,
                None => bft::catch_up_from_any(&args.catch_up_from, &chain, &mut driver, anchor)
                    .await?
                    .unwrap_or_else(|| {
                        println!(
                            "catch-up:    no source reachable; starting as an ordinary restart"
                        );
                        first.clone()
                    }),
            };
            // Always, including after a replay: a replayed node can still be
            // overtaken (its peer moved on, or its engine stalls), and the
            // checkpoint import this loop does is what rescues it (driver
            // `overtaken`, ADR-038).
            let (tx, rx) = tokio::sync::mpsc::channel(1);
            rescue_requests = Some(rx);
            // The whole list, not just the source that answered: a follower that
            // stalls on one source rotates to the others (ADR-043 amendment).
            let sources = bft::SourceRotation::new(args.catch_up_from.clone(), &url);
            critical.spawn(bft::follow_loop(
                sources,
                Arc::clone(&chain),
                Arc::clone(&setup.committee),
                Arc::clone(&status_slot),
                tx,
                args.trusted_block,
            ));
        }
        // A stale node must reach its trusted block in this start-up: with no
        // reachable source, or none serving the chain through it, nothing was
        // caught up, and the node does not start (B49).
        rejoin::require_reached(&lock_chain(&chain), anchor)?;
        // After catch-up, so the listen starts from the tip this node will
        // sign above, and its window is spent on the live network.
        match listen_key {
            Some(key) => {
                driver.begin_listen(key, args.doppelganger, &lock_chain(&chain), bft::now_ms())?;
                println!(
                    "doppelganger: listening for {} rounds or {} ms before signing (ADR-182)",
                    args.doppelganger.rounds, args.doppelganger.window_ms
                );
            }
            None if setup.signer.is_some() => eprintln!(
                "warning: doppelganger listen off: this validator signs at once, and a second \
                 instance of its key on another host would not be noticed (ADR-182)"
            ),
            None => {}
        }
        let size = setup.committee.len();
        match driver.validator_id() {
            Some(id) => println!("dag-bft:     validator {id} of {size}"),
            None if driver.is_listening() => {
                println!("dag-bft:     validator of {size}, observing until the listen ends");
            }
            None => println!("dag-bft:     observer of {size} validators"),
        }
        critical.spawn(bft::bft_loop(
            Arc::clone(&chain),
            network.clone(),
            rpc_pool,
            driver,
            opening,
            bft::Feed::new(size, args.min_register_bond),
            bft::Reporting {
                metrics: Arc::clone(&metrics),
                checkpoint: checkpoint_slot,
                status: status_slot,
                evidence_dir: args.data_dir.join("evidence"),
            },
            bft::Rescue {
                requests: rescue_requests,
                setup: setup.clone(),
                data_dir: args.data_dir.clone(),
            },
        ));
    } else {
        // Apply blocks arriving over gossip. Without this task the node decodes
        // every gossiped block and then drops it on the floor. Proof of work
        // only: on DAG-BFT a gossiped block is a claim nobody derived.
        critical.spawn(block_import_loop(
            Arc::clone(&chain),
            network.clone(),
            Arc::clone(&metrics),
        ));

        // Gossip only carries blocks minted after this node joined, so a peer
        // starting from genesis needs an explicit pull to cover the gap.
        if let Some(url) = args.sync_from.clone() {
            tokio::spawn(backfill_loop(Arc::clone(&chain), url, Arc::clone(&metrics)));
        }
    }

    if let Some(pruning) = pruning {
        critical.spawn(pruning_loop(Arc::clone(&chain), pruning));
    }

    if args.mine {
        println!("mining:      enabled ({} threads)", args.threads);
        tokio::spawn(mining_loop(
            Arc::clone(&chain),
            network.clone(),
            args.threads,
        ));
    } else {
        println!("mining:      disabled");
    }

    println!("node ready");

    // Run until interrupted (Ctrl-C is the container stop signal), or until a
    // consensus task ends. None returns on its own, so one ending has
    // panicked or lost its channel. Exiting lets the service manager restart
    // the node; staying up would keep RPC answering for a node whose
    // consensus is dead (pre-audit S-022).
    tokio::select! {
        signal = tokio::signal::ctrl_c() => {
            signal?;
            println!("shutting down");
            Ok(())
        }
        () = terminated() => {
            println!("shutting down (SIGTERM)");
            Ok(())
        }
        Some(ended) = critical.join_next() => {
            let why = match ended {
                Err(e) if e.is_panic() => "panicked",
                Err(_) => "was cancelled",
                Ok(()) => "stopped",
            };
            Err(format!("a consensus task {why}; exiting so the node is restarted").into())
        }
    }
}

/// Resolves on SIGTERM, which systemd and container runtimes send to stop a
/// service; never resolves where there is no such signal (pre-audit S-031).
async fn terminated() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            term.recv().await;
            return;
        }
    }
    std::future::pending::<()>().await;
}

/// How often a node short of peers dials its bootnodes again.
const REDIAL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(10);

/// Dials the configured bootnodes again while any of them is missing
/// (`bootnode_policy::bootnodes_satisfied`). A dial made before the other
/// node was listening fails once and is never retried by libp2p; discovery only reaches peers through
/// peers already connected. The attacknet found seven validators started
/// together left in fragments, no quorum anywhere, for good. A bootnode
/// whose address names its peer id is skipped once connected. With no peer
/// at all for a while, the built-in fallback list is dialed too
/// (`bootnode_fallback`).
async fn redial_bootnodes(
    network: custom_l1_node::network::NodeHandle,
    bootnodes: Vec<Multiaddr>,
    fallback: Vec<Multiaddr>,
) {
    use libp2p::multiaddr::Protocol;
    if bootnodes.is_empty() && fallback.is_empty() {
        return;
    }
    let mut ticker = tokio::time::interval(REDIAL_INTERVAL);
    ticker.tick().await; // the first tick is immediate; startup just dialed
    let mut empty_rounds: u32 = 0;
    let mut fallback_active = false;
    loop {
        ticker.tick().await;
        let Ok(connected) = network.connected_peers().await else {
            return; // the network task is gone: nothing to dial with
        };
        empty_rounds = if connected.is_empty() {
            empty_rounds.saturating_add(1)
        } else {
            0
        };
        let use_fallback =
            !fallback.is_empty() && bootnode_fallback::fallback_due(connected.len(), empty_rounds);
        if use_fallback && !fallback_active {
            println!("bootnodes:   none reachable; dialing the built-in fallback list");
        }
        fallback_active = use_fallback;
        if !use_fallback && bootnode_policy::bootnodes_satisfied(&bootnodes, &connected) {
            continue;
        }
        let extra: &[Multiaddr] = if use_fallback { &fallback } else { &[] };
        for bootnode in bootnodes.iter().chain(extra) {
            let known = bootnode
                .iter()
                .any(|p| matches!(p, Protocol::P2p(id) if connected.contains(&id)));
            if !known {
                // Failure is the normal case while that node is down.
                let _ = network.dial(bootnode.clone()).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::{
        check_chain_start, check_shielded_guard, check_signer_source, check_vm_guard,
        parse_trusted_block,
    };
    use custom_l1_node::state::context::{SHIELDED_ACTIVATION_HEIGHT, SHIELDED_NEVER};

    #[test]
    fn a_trusted_block_without_a_bootstrap_is_refused_not_ignored() {
        let id = "ab".repeat(32);
        let args = |extra: &[&str]| {
            let mut v: Vec<String> = ["--genesis", "g.json", "--trusted-block"]
                .iter()
                .map(ToString::to_string)
                .collect();
            v.push(format!("7:{id}"));
            v.extend(extra.iter().map(ToString::to_string));
            super::parse_args_from(v.into_iter())
        };
        assert!(args(&[]).is_err());
        assert!(args(&["--bootstrap-from", "http://127.0.0.1:1"]).is_ok());
        // B49: a catch-up checks the anchor too, so it is no longer dead there.
        assert!(args(&["--catch-up-from", "http://127.0.0.1:1"]).is_ok());
    }

    #[test]
    fn a_trusted_block_is_height_colon_a_32_byte_id() {
        let id = "ab".repeat(32);
        let parsed = parse_trusted_block(&format!("234463:{id}")).unwrap();
        assert_eq!(parsed.height, 234_463);
        assert_eq!(parsed.id, [0xAB; 32]);
        assert!(parse_trusted_block(&format!("7:0x{id}")).is_ok());
        for bad in ["", "7", "7:", "x:00", &format!("7:{}", "ab".repeat(31))] {
            assert!(parse_trusted_block(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn mainnet_with_the_pool_off_starts_on_an_unaudited_circuit() {
        assert!(check_shielded_guard("maya-mainnet", SHIELDED_NEVER, false).is_ok());
    }

    #[test]
    fn mainnet_with_the_pool_able_to_run_is_refused_until_the_audit() {
        for activation in [SHIELDED_ACTIVATION_HEIGHT, 1, 1_000_000, SHIELDED_NEVER - 1] {
            assert!(
                check_shielded_guard("maya-mainnet", activation, false).is_err(),
                "activation {activation}"
            );
            assert!(check_shielded_guard("mainnet", activation, false).is_err());
        }
        assert!(check_shielded_guard("maya-mainnet", SHIELDED_ACTIVATION_HEIGHT, true).is_ok());
    }

    #[test]
    fn the_guard_is_not_fooled_by_case_or_spaces() {
        for name in ["Maya-Mainnet", "MAINNET", " maya-mainnet ", "Mainnet"] {
            assert!(check_shielded_guard(name, 0, false).is_err(), "{name:?}");
            assert!(check_shielded_guard(name, SHIELDED_NEVER, false).is_ok());
        }
    }

    /// Mainnet spellings the ceremony treats as value-bearing; the node must
    /// agree on every one, or a renamed mainnet skips the start guards.
    const MAINNET_SPELLINGS: [&str; 6] = [
        "maya-mainnet",
        "MAINNET",
        " maya-mainnet ",
        "maya2c-mainnet",
        "maya-mainnet-1",
        "Maya-MainNet-Beta",
    ];

    /// Finding `vm-sandbox-escape-key-theft`, node half: a mainnet node never
    /// loads a validator key file into its own process, in any build.
    #[test]
    fn vm_sandbox_escape_key_theft_mainnet_refuses_a_key_file() {
        for name in MAINNET_SPELLINGS {
            assert!(check_signer_source(name, true).is_err(), "{name:?}");
            // An observer holds no key; a remote signer holds it elsewhere.
            assert!(check_signer_source(name, false).is_ok(), "{name:?}");
        }
    }

    /// The release binaries are production builds and testnet validators
    /// start them with `--validator-key` (`scripts/join-testnet.sh`): a
    /// testnet keeps the key-file path, whatever the build.
    #[test]
    fn vm_sandbox_escape_key_theft_a_testnet_keeps_the_key_file() {
        for name in [
            "maya-testnet-1",
            "maya-testnet-2",
            "maya-proving-1",
            "devnet",
        ] {
            assert!(check_signer_source(name, true).is_ok(), "{name:?}");
            assert!(check_signer_source(name, false).is_ok(), "{name:?}");
        }
    }

    /// Finding `vm-sandbox-escape-key-theft`, genesis half: a value-bearing
    /// chain whose VM can run is refused at start; one that keeps it off for
    /// good starts.
    #[test]
    fn vm_sandbox_escape_key_theft_mainnet_refuses_a_running_vm() {
        use custom_l1_node::state::context::{VM_ACTIVATION_HEIGHT, VM_NEVER};
        for name in MAINNET_SPELLINGS {
            for activation in [VM_ACTIVATION_HEIGHT, 1, 1_000_000, VM_NEVER - 1] {
                assert!(
                    check_vm_guard(name, activation).is_err(),
                    "{name:?} at {activation}"
                );
            }
            assert!(check_vm_guard(name, VM_NEVER).is_ok(), "{name:?}");
        }
        assert!(check_vm_guard("maya-testnet-1", VM_ACTIVATION_HEIGHT).is_ok());
    }

    /// The one call `main` makes: both halves, in order, on the chain id the
    /// genesis names.
    #[test]
    fn vm_sandbox_escape_key_theft_the_start_check_applies_both_halves() {
        use custom_l1_node::state::context::{VM_ACTIVATION_HEIGHT, VM_NEVER};
        // Mainnet as it launches: VM off, key in the signer.
        assert!(check_chain_start("maya-mainnet", VM_NEVER, false).is_ok());
        // Either half alone stops it.
        assert!(check_chain_start("maya-mainnet", VM_NEVER, true).is_err());
        assert!(check_chain_start("maya-mainnet", VM_ACTIVATION_HEIGHT, false).is_err());
        assert!(check_chain_start("maya-mainnet", VM_ACTIVATION_HEIGHT, true).is_err());
        // The testnet as it runs today: VM on from block zero, key file.
        assert!(check_chain_start("maya-testnet-1", VM_ACTIVATION_HEIGHT, true).is_ok());
    }

    /// Aligning the node with the ceremony made the shielded guard stricter
    /// too: a renamed mainnet cannot run the unaudited pool either.
    #[test]
    fn a_mainnet_spelling_outside_the_list_is_refused_the_unaudited_pool() {
        for name in MAINNET_SPELLINGS {
            assert!(check_shielded_guard(name, 0, false).is_err(), "{name:?}");
        }
        assert!(check_shielded_guard("maya-testnet-1", 0, false).is_ok());
    }

    #[test]
    fn a_testnet_runs_the_pool_without_an_audit() {
        assert!(check_shielded_guard("maya-testnet-1", SHIELDED_ACTIVATION_HEIGHT, false).is_ok());
    }

    /// The offer list a set of flags produces, as the wire sees it.
    fn offers_for(flags: &[&str]) -> Vec<String> {
        use custom_l1_node::network::pq::PqUpgrade;
        use libp2p::core::UpgradeInfo as _;

        let args =
            super::parse_args_from(flags.iter().map(|flag| flag.to_string())).expect("flags parse");
        PqUpgrade::with_policy(args.dual_kem)
            .with_mlkem1024(args.mlkem1024)
            .protocol_info()
            .map(|protocol| protocol.as_ref().to_string())
            .collect()
    }

    #[test]
    fn the_mlkem1024_flag_reaches_the_offer_list() {
        use custom_l1_node::network::pq::{PROTOCOL, PROTOCOL_1024};

        assert_eq!(
            offers_for(&[]),
            vec![PROTOCOL_1024.to_string(), PROTOCOL.to_string()],
            "the default must prefer level 5 and keep the fallback"
        );
        assert_eq!(
            offers_for(&["--mlkem1024", "off"]),
            vec![PROTOCOL.to_string()]
        );
        assert_eq!(
            offers_for(&["--mlkem1024", "required"]),
            vec![PROTOCOL_1024.to_string()]
        );
    }

    #[test]
    fn the_startup_line_states_the_real_offer() {
        use super::pq_offer_line;
        use custom_l1_node::network::pq::MlKem1024Policy::{Off, Preferred, Required};
        use custom_l1_node::network::pq::dual::DualKemPolicy;

        assert_eq!(
            pq_offer_line(Preferred, DualKemPolicy::Disabled),
            "post-quantum transport: ML-KEM-1024 preferred, ML-KEM-768 accepted, dual-KEM off"
        );
        assert_eq!(
            pq_offer_line(Off, DualKemPolicy::Disabled),
            "post-quantum transport: ML-KEM-1024 off, ML-KEM-768 accepted, dual-KEM off"
        );
        assert_eq!(
            pq_offer_line(Required, DualKemPolicy::Disabled),
            "post-quantum transport: ML-KEM-1024 required, ML-KEM-768 refused, dual-KEM off"
        );
        // Dual-KEM Required suppresses both ML-KEM names, so the line must say
        // 768 is refused even though the 1024 policy alone would accept it.
        assert!(pq_offer_line(Preferred, DualKemPolicy::Required).contains("ML-KEM-768 refused"));
    }

    #[test]
    fn an_unknown_mlkem1024_mode_is_refused_at_startup() {
        let refused =
            super::parse_args_from(["--mlkem1024", "strict"].into_iter().map(String::from));
        assert!(refused.is_err());
    }
}
