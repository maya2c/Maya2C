//! `pool` — the Maya2C mining pool daemon.
//!
//! ```text
//! pool --node-rpc http://127.0.0.1:8545 \
//!      --treasury treasury.key \
//!      --reward-per-block 1000000000 \
//!      --fee-address <ADDR>
//! ```
//!
//! ## Three listeners, three audiences
//!
//! The Stratum port is for miners and speaks the post-quantum transport. The
//! dashboard is for miners and operators and speaks HTTP. The exporter is for
//! Prometheus and is off unless asked for, because what it serves is
//! operational data that belongs inside the pod network — the same reasoning
//! `bins/maya2c-node/src/main.rs` applies to the node's own exporter.
//!
//! ## The password is not a flag
//!
//! `MAYA_POOL_TREASURY_PASSWORD`, matching the wallet. A password on a command
//! line lands in shell history and is visible in the process list; an
//! environment variable is neither by default. See [`treasury::PASSWORD_ENV`].
//!
//! ## It refuses to start rather than pay wrongly
//!
//! `--reward-per-block` has no default. This chain mints no block reward
//! (`docs/stratum-v2.md` §5), so what a found block distributes is operator
//! policy funded from a treasury account, and a plausible-looking default would
//! be a policy invented by the binary rather than chosen by the operator.

use std::error::Error;
use std::path::PathBuf;
use std::sync::Arc;

use custom_l1_node::crypto::dag::registry::{CacheRegistry, DagConfig};
use custom_l1_node::metrics::server as metrics_server;
use custom_l1_node::state::Address;
use maya_address::Network;
use maya_pool_service::api;
use maya_pool_service::config::PoolConfig;
use maya_pool_service::daemon;
use maya_pool_service::ledger::rocks::RocksLedger;
use maya_pool_service::metrics::PoolMetrics;
use maya_pool_service::node::NodeClient;
use maya_pool_service::payout::PayoutEngine;
use maya_pool_service::state::PoolState;
use maya_pool_service::treasury::{self, Treasury};
use maya_pool_service::validator::{DEFAULT_WORKERS, Validator};
use maya_pool_service::{server, validator};
use tokio::sync::{broadcast, mpsc};

/// Subdirectory holding the share ledger.
const LEDGER_DIR: &str = "ledger";

/// Solved blocks buffered between the validator and the submitter.
///
/// Small on purpose. If this ever fills, blocks are being found faster than the
/// node can accept them, and that is a condition to see rather than to buffer.
const BLOCK_QUEUE: usize = 16;

/// Job pushes buffered per connection before it is considered lagged.
const JOB_BUFFER: usize = 16;

/// Parsed command line.
struct Args {
    /// Pool policy and addresses.
    config: PoolConfig,
    /// Concurrent share verifications.
    validators: usize,
}

impl Default for Args {
    fn default() -> Self {
        Self {
            config: PoolConfig::default(),
            // One verification per core. Above the DAG fork a share is CPU-bound
            // over a shared cache: on a 24-core machine eight workers verified
            // 1,727 shares/s and 24 verified 4,273 (reports/evidence/2026-11-01-pool-scale.md).
            validators: std::thread::available_parallelism().map_or(DEFAULT_WORKERS, usize::from),
        }
    }
}

fn print_usage() {
    println!(
        "pool — Maya2C mining pool daemon\n\n\
         USAGE:\n  \
         pool [OPTIONS]\n\n\
         REQUIRED:\n  \
         --reward-per-block <N>  value a found block distributes, in base units.\n  \
         \x20                       This chain mints no block reward, so this is\n  \
         \x20                       operator policy paid from the treasury.\n\n\
         OPTIONS:\n  \
         --stratum-addr <ADDR>   mining listen address (default 0.0.0.0:3333)\n  \
         --api-addr <ADDR>       dashboard and JSON API address (default 0.0.0.0:8080)\n  \
         --metrics-addr <ADDR>   Prometheus exporter address; off unless set\n  \
         --node-rpc <URL>        node JSON-RPC endpoint (default http://127.0.0.1:8545)\n  \
         --data-dir <PATH>       share ledger directory (default ./pool-data)\n  \
         --treasury <PATH>       encrypted treasury keystore (default treasury.key)\n  \
         --fee-rate <F>          operator fee, 0..1 (default 0.01)\n  \
         --fee-address <ADDR>    operator fee destination (hex or text)\n  \
         --network <NET>         mainnet, testnet or devnet (default testnet)\n  \
         --pplns-factor <F>      window as a multiple of difficulty (default 2.0)\n  \
         --confirmations <N>     depth before credits are payable (default 60)\n  \
         --min-payout <N>        smallest payout, in base units (default 1000)\n  \
         --max-batch-value <N>   ceiling on one payout batch\n  \
         --validators <N>        concurrent share verifications (default 8)\n  \
         --max-connections-per-ip <N>  connections one address may hold (default 64)\n  \
         -h, --help              show this message\n\n\
         ENVIRONMENT:\n  \
         {} unlocks the treasury keystore. There is deliberately\n  \
         \x20                       no password flag.",
        treasury::PASSWORD_ENV
    );
}

/// Parses a fee address: 32 bytes of hex, or the Bech32m text form (ADR-081).
fn parse_address(value: &str, network: Network) -> Result<Address, Box<dyn Error>> {
    Ok(api::parse_address(value, network)?)
}

/// Parses `--network`: mainnet, testnet or devnet.
fn parse_network(value: &str) -> Result<Network, Box<dyn Error>> {
    match value {
        "mainnet" => Ok(Network::Mainnet),
        "testnet" => Ok(Network::Testnet),
        "devnet" => Ok(Network::Devnet),
        other => Err(format!("unknown network '{other}': use mainnet, testnet or devnet").into()),
    }
}

/// A base-unit amount in decimal. `U256::from_str` would read hex, so a
/// `--min-payout 1000` would silently mean 4,096.
fn parse_amount(value: &str) -> Result<primitive_types::U256, Box<dyn Error>> {
    custom_l1_node::state::amount_serde::parse_decimal(value)
        .ok_or_else(|| format!("{value:?} is not a base-10 amount in base units").into())
}

fn parse_args() -> Result<Args, Box<dyn Error>> {
    let mut args = Args::default();
    let mut argv = std::env::args().skip(1);
    // Resolved after the loop: the text form needs `--network`, which may come later.
    let mut fee_address: Option<String> = None;

    while let Some(flag) = argv.next() {
        let mut value = || {
            argv.next()
                .ok_or_else(|| format!("{flag} requires a value"))
        };
        match flag.as_str() {
            "--stratum-addr" => args.config.stratum_addr = value()?.parse()?,
            "--api-addr" => args.config.api_addr = value()?.parse()?,
            "--metrics-addr" => args.config.metrics_addr = Some(value()?.parse()?),
            "--node-rpc" => args.config.node_rpc = value()?,
            "--data-dir" => args.config.data_dir = PathBuf::from(value()?),
            "--treasury" => args.config.treasury_keystore = PathBuf::from(value()?),
            "--reward-per-block" => args.config.reward_per_block = parse_amount(&value()?)?,
            "--fee-rate" => args.config.fee_rate = value()?.parse()?,
            "--fee-address" => fee_address = Some(value()?),
            "--network" => args.config.network = parse_network(&value()?)?,
            "--pplns-factor" => args.config.pplns_factor = value()?.parse()?,
            "--confirmations" => args.config.confirmations = value()?.parse()?,
            "--min-payout" => args.config.min_payout = parse_amount(&value()?)?,
            "--max-batch-value" => args.config.max_batch_value = parse_amount(&value()?)?,
            "--max-connections-per-ip" => {
                args.config.max_connections_per_ip = value()?.parse()?;
            }
            "--validators" => args.validators = value()?.parse()?,
            "--help" | "-h" => {
                print_usage();
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}").into()),
        }
    }

    if let Some(text) = fee_address {
        args.config.fee_address = parse_address(&text, args.config.network)?;
    }

    if args.validators == 0 {
        return Err("--validators must be at least 1".into());
    }

    // Before anything binds, and before the keystore is even opened: a pool
    // that starts with an incoherent payout policy pays wrong amounts, and a
    // pool that refuses to start pays none.
    args.config.validate()?;
    Ok(args)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args = parse_args()?;
    let config = args.config.clone();

    println!(
        "pool: stratum {} | dashboard {} | node {}",
        config.stratum_addr, config.api_addr, config.node_rpc
    );

    let ledger = Arc::new(RocksLedger::open(config.data_dir.join(LEDGER_DIR))?);
    let metrics = Arc::new(PoolMetrics::new());
    // Not configurable, and it must not become so. `ChainConfig` fixes the
    // node's DAG parameters at `DagConfig::MAINNET` and exposes no flag to
    // change them (`src/consensus/chain.rs:62`), so any other value here would
    // make the pool verify shares under a rule the chain does not use: it would
    // credit work the network rejects, and every block it submitted would be
    // refused — after the shares behind them had been paid for.
    //
    // `DagConfig::TESTING` exists for tests, which build a `PoolState` directly
    // and control both halves.
    let dag = Arc::new(CacheRegistry::new(DagConfig::MAINNET));

    let treasury = Treasury::unlock(&config.treasury_keystore)?;
    let treasury_address = treasury.address();
    println!(
        "pool: treasury {}",
        maya_address::encode(config.network, &treasury_address)
    );

    let node = Arc::new(NodeClient::connect(&config.node_rpc)?);
    let state = Arc::new(PoolState::new(
        config.clone(),
        ledger.clone(),
        Arc::clone(&metrics),
        dag,
    ));

    let engine = Arc::new(PayoutEngine::new(
        ledger,
        Arc::clone(&node) as Arc<dyn maya_pool_service::payout::ChainView>,
        treasury,
        config.clone(),
    ));

    let (blocks, found) = mpsc::channel(BLOCK_QUEUE);
    let (jobs, _) = broadcast::channel(JOB_BUFFER);

    let validator = Validator::spawn(Arc::clone(&state), args.validators, blocks);
    println!(
        "pool: {} concurrent verifications, queue depth {}",
        args.validators,
        validator::QUEUE_CAPACITY
    );

    // Work first. Channels cannot open before there is a template to hand out,
    // so a pool that started its listener first would refuse every connection
    // for the first half-second and look broken.
    tokio::spawn(daemon::job_loop(
        Arc::clone(&state),
        Arc::clone(&node),
        jobs.clone(),
    ));
    tokio::spawn(daemon::block_loop(
        Arc::clone(&state),
        Arc::clone(&node),
        Arc::clone(&engine),
        found,
    ));
    tokio::spawn(daemon::settle_loop(Arc::clone(&state), engine));
    tokio::spawn(daemon::maintenance_loop(
        Arc::clone(&state),
        Arc::clone(&node),
        treasury_address,
    ));

    let stratum =
        daemon::serve_stratum(config.stratum_addr, Arc::clone(&state), validator, jobs).await?;
    println!("pool: stratum listening on {}", stratum.address);

    let dashboard = server::serve(config.api_addr, Arc::clone(&state)).await?;
    println!("pool: dashboard listening on {}", dashboard.address);

    if let Some(address) = config.metrics_addr {
        let exporter = metrics_server::serve(address, metrics).await?;
        println!("pool: metrics listening on {}", exporter.address);
    }

    // Run until interrupted. Ctrl-C is the container stop signal.
    tokio::signal::ctrl_c().await?;
    println!("pool: shutting down");
    Ok(())
}
