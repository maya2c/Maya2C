//! Genesis ceremony: root keys, treasury allocation, and a locked state root.
//!
//! Where [`genesis`](../genesis/index.html) turns a set of allocations into a
//! `genesis.json`, this drives the whole launch step: it generates the root
//! signing keys, funds the DAO treasury, writes the genesis file, and prints a
//! commitment sheet that every operator can diff.
//!
//! ```text
//! genesis-ceremony --chain-id maya-genesis-rc1 \
//!                  --timestamp 1767225600 \
//!                  --difficulty-bits 22 \
//!                  --roots 3 \
//!                  --treasury-share-bps 2000 \
//!                  --supply 21000000000 \
//!                  --out-dir ./ceremony
//! ```
//!
//! That is the 2026 rc1 test-chain run, kept as an example of the flags; its
//! genesis allocation is superseded. A value-bearing chain is refused any `--supply` but 0
//! (ADR-044), refused any council flag (ADR-050 amendment 2026-12-06), and
//! needs `--validators`, `--mining`, `--mining-reserve` and the bond floors;
//! the mainnet command is in
//! `deploy/genesis/mainnet/README.md`.
//!
//! # A mainnet genesis has the shielded pool off
//!
//! `docs/mainnet-readiness.md §1`: the shielded pool's circuit has had no
//! independent audit. One missing constraint in the joinsplit AIR lets anyone
//! mint shielded value that no supply audit would reveal.
//!
//! Until ADR-037 this binary refused value-bearing chain ids outright. Now it
//! mints them with `shielded_activation_height = u64::MAX`: the pool never
//! runs, so it cannot mint, and the setting is hashed into the genesis id, so
//! no operator can quietly differ. The node's startup guard accepts exactly
//! that configuration and still refuses any other on an unaudited circuit.
//! Turning the pool on is a scheduled protocol upgrade, after an audit. A
//! genesis file is the one artefact that cannot be revised after the fact,
//! so this binary chooses the setting itself rather than taking a flag.
//!
//! # Secret material never reaches stdout
//!
//! Root secret keys are written to files, one per root, and the terminal sees
//! only their public halves and a commitment digest. A key echoed to a
//! terminal is a key in a scrollback buffer, a terminal multiplexer's capture
//! file, and whatever CI collected the job log — and a root key that leaked at
//! generation time cannot be rotated, because it is the thing the chain's
//! identity is built on.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use custom_l1_node::core::codec::ByteReader;
use custom_l1_node::crypto::hybrid;
use custom_l1_node::genesis::{
    Allocation, BPS_DENOMINATOR, GenesisConfig, MAX_TREASURY_SHARE_BPS, TreasuryGenesis,
    launch_phase,
};
use custom_l1_node::state::mining::{DagProfile, MINING_RESERVE, MiningGenesis};

mod committee;
mod council;
mod entropy;

/// Default number of root keys.
///
/// Three, not one. A single root key is a single machine, a single operator,
/// and a single compromise; three is the smallest number where losing one is
/// survivable and the ceremony has witnesses.
const DEFAULT_ROOTS: usize = 3;

/// Largest number of root keys the ceremony will generate.
///
/// Each root is a signing key somebody has to physically protect, and a
/// ceremony that produces more custody obligations than it has custodians has
/// produced liabilities rather than security.
const MAX_ROOTS: usize = 16;

/// Which of the three ceremony modes is being run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// Everything on one host. Fine for a testnet, not for a launch.
    SingleParty,
    /// One participant generating their own root key.
    Contribute,
    /// The coordinator, over collected public halves only.
    Assemble,
}

struct Args {
    mode: Mode,
    label: String,
    contributions: PathBuf,
    treasury_public: Option<PathBuf>,
    chain_id: String,
    timestamp: Option<u64>,
    difficulty_bits: u32,
    pow_limit_bits: Option<u32>,
    roots: usize,
    supply: primitive_types::U256,
    treasury_share_bps: u16,
    out_dir: PathBuf,
    force: bool,
    /// `--shielded-never`: keep the pool off on any chain id, so a rehearsal
    /// genesis matches mainnet's shape (ADR-037).
    shielded_never: bool,
    /// The DAG-BFT committee file; absent, a proof-of-work genesis.
    validators: Option<PathBuf>,
    epoch_blocks: u64,
    /// Mining rewards (ADR-044): the `bft.mining` parameters and the units
    /// the keyless reserve starts with. Both or neither.
    mining: Option<(MiningGenesis, primitive_types::U256)>,
    mining_file: Option<PathBuf>,
    mining_reserve: Option<primitive_types::U256>,
    /// ADR-050: the council's public halves, threshold and longest pause.
    council_dir: Option<PathBuf>,
    council_threshold: Option<u8>,
    council_max_pause_blocks: Option<u64>,
    /// Staking floors in base units: least self bond to register a validator,
    /// least amount one delegation adds. Absent: the devnet defaults, which a
    /// value-bearing chain refuses (they are dust at 24 decimals).
    min_self_bond: Option<primitive_types::U256>,
    min_delegation: Option<primitive_types::U256>,
    /// `--format-freeze-height`: where the launch phase ends (CON-22). Zero,
    /// no launch phase; a value-bearing chain must name one.
    format_freeze_height: u64,
    /// `--single-operator`: the one operator that bonds every seat, named in
    /// the genesis so the file discloses it (STK-25). Only before the freeze.
    single_operator: Option<String>,
    /// `--staking-opening-time`: certified time registration opens (ADR-185).
    /// Absent on a value-bearing chain: 72 hours after the genesis timestamp.
    staking_opening_time: Option<u64>,
    /// `--dice-entropy` and `--i-am-offline-confirmed` (ADR-183).
    keygen: entropy::KeyGenOptions,
}

impl Default for Args {
    fn default() -> Self {
        Self {
            mode: Mode::SingleParty,
            label: String::new(),
            contributions: PathBuf::from("./contributions"),
            treasury_public: None,
            chain_id: String::new(),
            timestamp: None,
            difficulty_bits: 22,
            pow_limit_bits: None,
            roots: DEFAULT_ROOTS,
            supply: primitive_types::U256::zero(),
            treasury_share_bps: 0,
            out_dir: PathBuf::from("./ceremony"),
            force: false,
            shielded_never: false,
            validators: None,
            epoch_blocks: committee::DEFAULT_EPOCH_BLOCKS,
            mining: None,
            mining_file: None,
            mining_reserve: None,
            council_dir: None,
            council_threshold: None,
            council_max_pause_blocks: None,
            min_self_bond: None,
            min_delegation: None,
            format_freeze_height: 0,
            single_operator: None,
            staking_opening_time: None,
            keygen: entropy::KeyGenOptions::default(),
        }
    }
}

fn print_usage() {
    println!(
        "genesis-ceremony — mint a launch genesis\n\n\
         USAGE:\n  \
         genesis-ceremony contribute --label <NAME> [--out-dir <PATH>]\n  \
         genesis-ceremony assemble --chain-id <ID> --supply <UNITS> \
--contributions <DIR> [OPTIONS]\n  \
         genesis-ceremony --chain-id <ID> --supply <UNITS> [OPTIONS]   (single-party)\n  \
         genesis-ceremony council key|approve|combine ...   (security council, ADR-050)\n\n\
         MODES:\n  \
         contribute   one participant, on their own machine: generates a root key,\n               \
         keeps the secret locally, emits only the public half\n  \
         assemble     the coordinator, over collected public halves. Handles no\n               \
         secret key at any point\n  \
         (neither)    everything on one host. Fine for a testnet; for a launch the\n               \
         two-step form distributes custody instead of concentrating it\n\n\
         OPTIONS:\n  \
         --label <NAME>               contribute: participant label, [A-Za-z0-9_-]\n  \
         --contributions <DIR>        assemble: directory of collected *.public files\n  \
         --treasury-public <PATH>     assemble: contributed public key for the treasury,\n                               \
         required when --treasury-share-bps is non-zero\n
         OPTIONS:\n  \
         --chain-id <ID>              network identifier; a value-bearing id keeps the\n                               \
         shielded pool off (ADR-037) and needs 7+ validators\n  \
         --validators <FILE>          DAG-BFT committee, `label key [operator bond]` per\n                               \
         line; keys from `maya2c-node --generate-validator-key`\n  \
         --epoch-blocks <N>           staking epoch when bonds are given (default 3600)\n  \
         --mining <FILE>              bft.mining parameters as JSON (ADR-044); needs\n                               \
         bonds (staking) and --mining-reserve\n  \
         --mining-reserve <UNITS>     units the keyless mining reserve starts with;\n                               \
         paid out as block rewards, never minted\n  \
         --council <DIR>              security council (ADR-050): the *.council.public\n                               \
         files from `council key`; test chains only, refused\n                               \
         on a value-bearing chain (no council at mainnet)\n  \
         --council-threshold <N>      approvals a pause needs, a strict majority\n  \
         --council-max-pause-blocks <N>  longest single pause, in blocks\n  \
         --min-self-bond <UNITS>      least self bond to register a validator;\n                               \
         required on a value-bearing chain\n  \
         --min-delegation <UNITS>     least one delegation adds; required on a\n                               \
         value-bearing chain\n  \
         --format-freeze-height <H>   height the launch phase ends (CON-22); required\n                               \
         on a value-bearing chain\n  \
         --single-operator <ADDR>     the one operator bonding every seat, named in\n                               \
         the genesis; allowed only before the freeze (STK-25)\n  \
         --staking-opening-time <UNIX>  when registration opens (ADR-185); default on\n                               \
         a value-bearing chain: 72 hours after the timestamp\n  \
         --supply <UNITS>             total genesis supply, treasury included\n  \
         --timestamp <UNIX>           genesis timestamp; pin it for a real launch\n  \
         --difficulty-bits <N>        starting difficulty (default 22)\n  \
         --pow-limit-bits <N>         difficulty floor (default: same as starting)\n  \
         --roots <N>                  root keys to generate (default 3, max 16)\n  \
         --treasury-share-bps <BPS>   DAO treasury share, max {MAX_TREASURY_SHARE_BPS}\n  \
         --out-dir <PATH>             output directory (default ./ceremony)\n  \
         --force                      overwrite an existing output directory\n  \
         --dice-entropy <FILE|->      mix 100+ dice rolls (digits 1-6) into the OS\n                               \
         randomness of every key made; `-` reads them typed.\n                               \
         Only a hash of the rolls is recorded (ADR-183)\n  \
         --i-am-offline-confirmed     generate keys although the network check cannot\n                               \
         pass (non-Linux, or an interface up); keys are made\n                               \
         on an offline machine\n  \
         -h, --help                   show this message"
    );
}

fn parse_args() -> Result<Args, Box<dyn Error>> {
    let mut args = Args::default();
    let mut argv = std::env::args().skip(1).peekable();

    // A leading bare word selects the mode. Checked before the flag loop so
    // that `contribute` is a subcommand rather than a flag value.
    match argv.peek().map(String::as_str) {
        Some("contribute") => {
            args.mode = Mode::Contribute;
            argv.next();
        }
        Some("assemble") => {
            args.mode = Mode::Assemble;
            argv.next();
        }
        _ => {}
    }

    while let Some(flag) = argv.next() {
        let mut value = || -> Result<String, Box<dyn Error>> {
            argv.next()
                .ok_or_else(|| format!("{flag} requires a value").into())
        };
        match flag.as_str() {
            "--label" => args.label = value()?,
            "--contributions" => args.contributions = PathBuf::from(value()?),
            "--treasury-public" => args.treasury_public = Some(PathBuf::from(value()?)),
            "--chain-id" => args.chain_id = value()?,
            "--supply" => args.supply = units(&value()?, "--supply")?,
            "--timestamp" => args.timestamp = Some(value()?.parse()?),
            "--difficulty-bits" => args.difficulty_bits = value()?.parse()?,
            "--pow-limit-bits" => args.pow_limit_bits = Some(value()?.parse()?),
            "--roots" => args.roots = value()?.parse()?,
            "--treasury-share-bps" => args.treasury_share_bps = value()?.parse()?,
            "--out-dir" => args.out_dir = PathBuf::from(value()?),
            "--force" => args.force = true,
            "--dice-entropy" => args.keygen.dice = Some(value()?),
            "--i-am-offline-confirmed" => args.keygen.offline_confirmed = true,
            "--shielded-never" => args.shielded_never = true,
            "--validators" => args.validators = Some(PathBuf::from(value()?)),
            "--epoch-blocks" => args.epoch_blocks = value()?.parse()?,
            "--mining" => args.mining_file = Some(PathBuf::from(value()?)),
            "--mining-reserve" => args.mining_reserve = Some(units(&value()?, "--mining-reserve")?),
            "--council" => args.council_dir = Some(PathBuf::from(value()?)),
            "--council-threshold" => args.council_threshold = Some(value()?.parse()?),
            "--min-self-bond" => args.min_self_bond = Some(units(&value()?, "--min-self-bond")?),
            "--min-delegation" => {
                args.min_delegation = Some(units(&value()?, "--min-delegation")?);
            }
            "--format-freeze-height" => args.format_freeze_height = value()?.parse()?,
            "--single-operator" => args.single_operator = Some(value()?),
            "--staking-opening-time" => args.staking_opening_time = Some(value()?.parse()?),
            "--council-max-pause-blocks" => {
                args.council_max_pause_blocks = Some(value()?.parse()?);
            }
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            other => return Err(format!("unknown flag {other}").into()),
        }
    }

    args.mining = load_mining(&args)?;

    // `contribute` mints nothing, so it has neither a chain to name nor a
    // supply to divide. A root key is chain-agnostic until an assemble step
    // allocates to it — which is what lets a participant contribute before the
    // launch parameters are settled.
    if args.mode == Mode::Contribute {
        if args.label.is_empty() {
            return Err("--label is required for contribute".into());
        }
        return Ok(args);
    }

    if args.chain_id.is_empty() {
        return Err("--chain-id is required".into());
    }
    check_launch_args(&args)?;
    Ok(args)
}

/// The launch policy a genesis run's flags must meet, checked at parse time
/// so a refused run writes no directory and no key.
fn check_launch_args(args: &Args) -> Result<(), Box<dyn Error>> {
    check_supply_policy(&args.chain_id, args.supply)?;
    check_council_policy(
        &args.chain_id,
        args.council_dir.is_some()
            || args.council_threshold.is_some()
            || args.council_max_pause_blocks.is_some(),
    )?;
    if !is_value_bearing(&args.chain_id) {
        return Ok(());
    }
    // Without a committee the seven-validator floor is never checked and
    // the genesis is proof of work (ADR-047 amendment 2026-11-16).
    if args.validators.is_none() {
        return Err("a value-bearing chain needs --validators <FILE> (ADR-047)".into());
    }
    // The devnet floors are 10^-21 and 10^-23 of a coin: a validator seat or a
    // delegation for dust. A value-bearing chain states its own.
    if args.min_self_bond.is_none() || args.min_delegation.is_none() {
        return Err("a value-bearing chain needs --min-self-bond and --min-delegation".into());
    }
    // CON-22: the genesis says where its launch phase ends, within the
    // schedule horizon. The node refuses a value-bearing genesis outside the
    // same rule (one function, so the two cannot drift); this says so before
    // a ceremony.
    launch_phase::check_format_freeze_height(args.format_freeze_height)
        .map_err(|e| format!("--format-freeze-height: {e}"))?;
    Ok(())
}

/// No genesis allocation (ADR-044, 2026-11-07): a value-bearing chain mints no root
/// or treasury allocation, so its money is the mining reserve and the bonds.
/// Any other chain may still be given a supply for its own tests.
fn check_supply_policy(chain_id: &str, supply: primitive_types::U256) -> Result<(), String> {
    if is_value_bearing(chain_id) && !supply.is_zero() {
        return Err(format!(
            "{chain_id} launches with --supply 0: a genesis allocation to root keys or a treasury is refused (ADR-044)"
        ));
    }
    Ok(())
}

/// No council at mainnet (ADR-050 amendment 2026-12-06): a value-bearing chain
/// launches with no `security_council`, so no key held by a person can pause a
/// module or stage a suite sunset. The automatic circuit breakers stay. Any
/// council flag on such a chain is refused rather than ignored, so a command
/// line copied from an older runbook fails loudly. Other chains may still
/// carry a council for testing.
fn check_council_policy(chain_id: &str, council_given: bool) -> Result<(), String> {
    if is_value_bearing(chain_id) && council_given {
        return Err(format!(
            "{chain_id} launches with no security council: drop --council, --council-threshold and --council-max-pause-blocks (ADR-050 amendment 2026-12-06)"
        ));
    }
    Ok(())
}

/// A value-bearing chain mines under the 4 GiB DAG profile. The 4 MiB testing
/// dataset is for devnets and tests, and would make share hashing cheap.
fn check_mining_profile(chain_id: &str, mining: &MiningGenesis) -> Result<(), String> {
    if is_value_bearing(chain_id) && mining.dag != DagProfile::Mainnet {
        return Err(format!(
            "{chain_id} mines under the 4 GiB profile; testing is for devnets (ADR-044)"
        ));
    }
    Ok(())
}

/// The `shielded_activation_height` a genesis for `chain_id` gets (ADR-037).
///
/// A value-bearing chain on an unaudited circuit gets "never"; every other
/// genesis names `0`, the pool from block zero. Always named: a genesis that
/// names none keeps the pool off (P4), so a testnet that wants it says so.
fn shielded_activation_for(chain_id: &str, circuit_audited: bool) -> u64 {
    if is_value_bearing(chain_id) && !circuit_audited {
        u64::MAX
    } else {
        0
    }
}

/// Whether `chain_id` names a value-bearing network (case and spaces ignored).
///
/// Any name containing "mainnet" counts, so `maya2c-mainnet` or `maya-mainnet-1`
/// cannot skip the genesis-allocation, council and shielded guards by spelling. The node's
/// startup guard still matches only the exact names it lists (not changed here).
fn is_value_bearing(chain_id: &str) -> bool {
    chain_id.trim().to_ascii_lowercase().contains("mainnet")
}

/// The committee named by `--validators`, checked for a launch's size.
fn read_committee(args: &Args) -> Result<Option<Vec<committee::Member>>, Box<dyn Error>> {
    let Some(path) = &args.validators else {
        // check_launch_args has already refused this on a value-bearing chain.
        return Ok(None);
    };
    let members = committee::read(path)?;
    committee::check_launch_size(is_value_bearing(&args.chain_id), &members)?;
    if is_value_bearing(&args.chain_id) {
        // parse_args has already required --min-self-bond on this chain.
        let floor = args.min_self_bond.ok_or("--min-self-bond is required")?;
        committee::check_tiny_bonds(&members, floor)?;
    }
    Ok(Some(members))
}

/// The genesis security council (ADR-050), from `--council` and its two
/// parameters; both are required with it, and neither has a default because
/// they are Eric's to set.
fn read_council(args: &Args) -> Result<Option<council::Council>, Box<dyn Error>> {
    let Some(dir) = &args.council_dir else {
        return Ok(None);
    };
    let threshold = args
        .council_threshold
        .ok_or("--council needs --council-threshold")?;
    let max_pause = args
        .council_max_pause_blocks
        .ok_or("--council needs --council-max-pause-blocks")?;
    Ok(Some(council::genesis(dir, threshold, max_pause)?))
}

/// A base-unit amount: plain decimal digits up to 2^256 - 1. At 24 decimals a
/// single 10-coin bond is above `u64::MAX`, so amounts are never parsed as u64.
pub(crate) fn units(text: &str, what: &str) -> Result<primitive_types::U256, String> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "{what} '{text}' is not a whole number of base units"
        ));
    }
    primitive_types::U256::from_dec_str(text)
        .map_err(|_| format!("{what} '{text}' is above 2^256 - 1"))
}

/// `--mining` and `--mining-reserve` together, read and checked; both
/// absent is a fees-only chain.
fn load_mining(
    args: &Args,
) -> Result<Option<(MiningGenesis, primitive_types::U256)>, Box<dyn Error>> {
    match (&args.mining_file, args.mining_reserve) {
        (None, None) => Ok(None),
        (Some(path), Some(reserve)) => {
            if args.validators.is_none() {
                return Err("--mining needs a DAG-BFT committee (--validators with bonds)".into());
            }
            let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
            let mining: MiningGenesis =
                serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
            check_mining_profile(&args.chain_id, &mining)?;
            Ok(Some((mining, reserve)))
        }
        _ => Err("--mining and --mining-reserve go together".into()),
    }
}

/// The genesis both ceremony paths mint. With a committee it is DAG-BFT,
/// which verifies no work, so difficulty is zero as on the testnet.
fn launch_config(
    args: &Args,
    mut allocations: Vec<Allocation>,
    treasury: Option<TreasuryGenesis>,
    committee: Option<&[committee::Member]>,
) -> GenesisConfig {
    let mut bft = committee.map(|members| committee::genesis(members, args.epoch_blocks));
    if let Some(staking) = bft.as_mut().and_then(|b| b.staking.as_mut()) {
        if let Some(floor) = args.min_self_bond {
            staking.min_self_bond = floor;
        }
        if let Some(floor) = args.min_delegation {
            staking.min_delegation = floor;
        }
    }
    // Rewards are transfers out of a keyless reserve, so the reserve is an
    // allocation like any other and the supply sums as before. `parse_args`
    // refuses `--mining` without `--validators`, so `bft` exists here.
    if let Some((mining, reserve)) = &args.mining
        && let Some(bft) = bft.as_mut()
    {
        bft.mining = Some(mining.clone());
        allocations.push(Allocation {
            address: hex::encode(MINING_RESERVE),
            balance: *reserve,
        });
    }
    // A value-bearing chain counts votes by stake (ADR-040 part 2): one seat
    // one vote would let a few cheap registrations halt it for good.
    if is_value_bearing(&args.chain_id)
        && let Some(staking) = bft.as_mut().and_then(|b| b.staking.as_mut())
    {
        staking.stake_weighted = true;
        // Every penalty written out and hashed into the id (Eric 2026-11-24);
        // the node refuses a value-bearing genesis without them.
        staking.rules = Some(committee::LAUNCH_STAKING_RULES);
    }
    // A one-operator launch names its operator (STK-25); the node checks the
    // name against the bonds and the freeze height.
    let timestamp = args.timestamp.unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock is before 1970")
            .as_secs()
    });
    if let Some(staking) = bft.as_mut().and_then(|b| b.staking.as_mut()) {
        staking.single_operator.clone_from(&args.single_operator);
        // ADR-185: a value-bearing chain opens registration no sooner than
        // 72 hours after genesis; the earliest the node accepts is the
        // default, and the commitment sheet states it.
        staking.opening_time = args.staking_opening_time.or_else(|| {
            is_value_bearing(&args.chain_id)
                .then(|| timestamp.saturating_add(custom_l1_node::genesis::MIN_CONTROL_NOTICE_SECS))
        });
    }
    let difficulty_bits = if bft.is_some() {
        0
    } else {
        args.difficulty_bits
    };
    GenesisConfig {
        chain_id: args.chain_id.clone(),
        timestamp,
        difficulty_bits,
        pow_limit_bits: if bft.is_some() {
            0
        } else {
            args.pow_limit_bits.unwrap_or(args.difficulty_bits)
        },
        allocations,
        oracle: None,
        sealed: None,
        treasury,
        protocol_upgrades: Vec::new(),
        suite_deprecations: Vec::new(),
        security_council: None,
        shielded_activation_height: if args.shielded_never {
            Some(u64::MAX)
        } else {
            Some(shielded_activation_for(
                &args.chain_id,
                maya_zk_stark::pool::circuit_is_audited(),
            ))
        },
        format_freeze_height: args.format_freeze_height,
        bft,
    }
}

/// The commitment sheet's consensus section.
fn consensus_section(committee: Option<&[committee::Member]>) -> String {
    match committee {
        Some(members) => format!(
            "\nConsensus: DAG-BFT, {} validators (fee market on; ADR-027, ADR-029)\n{}\n",
            members.len(),
            committee::sheet_lines(members)
        ),
        None => "\nConsensus: proof of work\n".to_owned(),
    }
}

/// How the commitment sheet states the launch phase (CON-22, STK-25): where
/// it ends, for a one-operator launch who that operator is, and when
/// registration opens to anyone else (ADR-185).
fn launch_line(config: &GenesisConfig) -> String {
    let staking = config.bft.as_ref().and_then(|b| b.staking.as_ref());
    let opening = staking
        .and_then(|s| s.opening_time)
        .map_or_else(String::new, |t| {
            format!("; registration opens at certified time {t}")
        });
    if config.format_freeze_height == 0 {
        return format!("none: every rule binds from block zero{opening}");
    }
    let operator = staking.and_then(|s| s.single_operator.as_deref());
    let phase = match operator {
        Some(op) => format!(
            "ends at format-freeze height {}; until then one operator, {op}, runs every seat",
            config.format_freeze_height
        ),
        None => format!(
            "ends at format-freeze height {}",
            config.format_freeze_height
        ),
    };
    phase + &opening
}

/// How the commitment sheet states the pool's setting.
fn shielded_line(config: &GenesisConfig) -> &'static str {
    match config.shielded_activation_height {
        Some(u64::MAX) => "off (ADR-037: unaudited circuit; a later upgrade may turn it on)",
        Some(0) => "on from block zero",
        Some(_) => "on from a scheduled height",
        None => "off (no height named: the pool runs only where a genesis names one)",
    }
}

/// Splits `supply` into a treasury balance and the remainder.
///
/// # Errors
///
/// Returns a message if the split does not land exactly on `share_bps`.
/// Rejecting rather than rounding: a treasury off by a rounding step is a
/// treasury whose declared share is a lie, and the file is immutable.
fn split_supply(
    supply: primitive_types::U256,
    share_bps: u16,
) -> Result<(primitive_types::U256, primitive_types::U256), Box<dyn Error>> {
    use primitive_types::U256;
    // No genesis allocation: nothing to split. A treasury share against no supply would
    // divide by zero below, and would be a treasury with no money behind it.
    if supply.is_zero() {
        return if share_bps == 0 {
            Ok((U256::zero(), U256::zero()))
        } else {
            Err("a treasury needs a supply: --treasury-share-bps must be 0 with --supply 0".into())
        };
    }
    if share_bps > MAX_TREASURY_SHARE_BPS {
        return Err(format!(
            "treasury share of {share_bps} bps exceeds the {MAX_TREASURY_SHARE_BPS} bps ceiling"
        )
        .into());
    }

    // Checked: a supply near 2^256 times the bps would wrap, and a wrapped
    // treasury is a treasury whose declared share is a lie.
    let treasury = supply
        .checked_mul(U256::from(share_bps))
        .ok_or("treasury calculation overflows 256 bits")?
        / U256::from(BPS_DENOMINATOR);

    let implied = treasury
        .checked_mul(U256::from(BPS_DENOMINATOR))
        .ok_or("treasury calculation overflows 256 bits")?
        / supply;
    if implied != U256::from(share_bps) {
        return Err(format!(
            "a supply of {supply} cannot be split exactly at {share_bps} bps \
             (nearest is {implied} bps); choose a supply divisible by \
             {BPS_DENOMINATOR}"
        )
        .into());
    }

    let remainder = supply
        .checked_sub(treasury)
        .ok_or("treasury exceeds total supply")?;
    Ok((treasury, remainder))
}

/// Writes `bytes` to a new file at `path` with an owner-only mode where the
/// platform has one.
///
/// `create_new` makes the open fail on any existing path, a symlink included,
/// so a planted link is never followed and an existing secret is never
/// truncated. The mode is set at creation, so no path-based chmod is needed.
fn write_secret(path: &Path, bytes: &[u8]) -> Result<(), Box<dyn Error>> {
    use std::io::Write as _;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    // Owner-only from creation, not after: no window with the default mode.
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(bytes)?;
    // Windows inherits the directory ACL, which is why the ceremony directory
    // itself is created fresh rather than reused — an existing directory may
    // already be readable by someone.
    Ok(())
}

/// Stack for the worker thread `main` hands off to.
///
/// Windows gives the main thread 1 MiB. SLH-DSA-SHA2-128s key generation builds
/// a hypertree whose working set does not comfortably fit in that, and the
/// symptom is not an error — it is `thread 'main' has overflowed its stack`,
/// after which the process is gone and no genesis was written.
///
/// The single-party path happened to survive on 1 MiB and `contribute` did not,
/// which is the useful detail: the margin was already gone and nobody knew,
/// so the next edit to either path could have taken it. 16 MiB is far past
/// what either needs and costs nothing on a tool that runs once.
const CEREMONY_STACK_BYTES: usize = 16 * 1024 * 1024;

fn main() {
    // Operators ask a deployed binary what it is before anything else.
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!("{} {}", env!("CARGO_BIN_NAME"), env!("CARGO_PKG_VERSION"));
        return;
    }
    // Not `fn main() -> Result<..>`: that path Debug-prints the error, which
    // renders a multi-line refusal as a single line of escaped newlines. The
    // refusal here is something an operator has to actually read.
    let worker = std::thread::Builder::new()
        .name("ceremony".to_string())
        .stack_size(CEREMONY_STACK_BYTES)
        // Rendered to a String inside the thread: `Box<dyn Error>` is not
        // `Send`, and the message is the only part of it this binary ever
        // uses.
        .spawn(|| run().map_err(|error| error.to_string()))
        .expect("spawning the ceremony thread");

    match worker.join() {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            eprintln!("{error}");
            std::process::exit(1);
        }
        // The thread panicked. Its message has already gone to stderr; this
        // only makes the exit status say so, because a ceremony that failed
        // must not look like one that succeeded.
        Err(_) => std::process::exit(1),
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.first().map(String::as_str) == Some("council") {
        return council::run(&argv[1..]);
    }
    let args = parse_args()?;

    // `contribute` mints no genesis, so it has no chain id and needs none: a
    // root key is chain-agnostic until an assemble step allocates to it.
    if args.mode == Mode::Contribute {
        return contribute(&args.label, &args.out_dir, args.force, &args.keygen);
    }

    if args.mode == Mode::Assemble {
        // Assembly reads public halves only; dice given here would go nowhere.
        args.keygen.refuse_dice("assemble")?;
        return assemble(&args);
    }

    if args.roots == 0 || args.roots > MAX_ROOTS {
        return Err(format!("--roots must be between 1 and {MAX_ROOTS}").into());
    }

    if args.out_dir.exists() && !args.force {
        return Err(format!(
            "{} already exists; refusing to overwrite a ceremony directory without --force",
            args.out_dir.display()
        )
        .into());
    }
    // Read before anything is written, so a refused committee or council
    // leaves no partial ceremony directory.
    let committee = read_committee(&args)?;
    let council = read_council(&args)?;

    // No genesis allocation: with no supply there is nothing to allocate, so no
    // root key is minted either (the reserve and the bonds are the whole of
    // the money).
    let root_count = if args.supply.is_zero() { 0 } else { args.roots };

    // ADR-183: the offline check and the dice come before any directory or
    // key exists, and only when this run makes a key at all: a `--supply 0`
    // genesis assembles public material only and may run anywhere.
    let makes_keys = root_count > 0 || args.treasury_share_bps > 0;
    if !makes_keys && args.keygen.dice.is_some() {
        return Err("--dice-entropy: this run generates no key (no supply, no treasury)".into());
    }
    let source = makes_keys.then(|| args.keygen.prepare()).transpose()?;
    let key_source = || {
        source
            .as_ref()
            .ok_or("a key was requested without a key source")
    };

    fs::create_dir_all(&args.out_dir)?;

    let (treasury_balance, distributable) = split_supply(args.supply, args.treasury_share_bps)?;

    // --- root keys ---------------------------------------------------------
    //
    // Each root gets an equal share of what the treasury did not take. Equal,
    // not weighted: an unequal split at genesis is a governance decision, and
    // a ceremony binary is the wrong place to encode one silently.
    let roots = primitive_types::U256::from(root_count.max(1));
    let per_root = distributable / roots;
    let dust = distributable - per_root * roots;

    let mut allocations = Vec::with_capacity(root_count);
    let mut public_lines = Vec::with_capacity(root_count);

    for index in 0..root_count {
        let key = key_source()?.hybrid_key(&format!("root-{index}"))?;
        let address = hex::encode(key.address());

        // The secret half goes to a file and nowhere else.
        let secret_path = args.out_dir.join(format!("root-{index}.secret"));
        write_secret(&secret_path, key.to_bytes().as_slice())?;

        let mut public = Vec::new();
        key.public_key().encode_into(&mut public);
        fs::write(
            args.out_dir.join(format!("root-{index}.public")),
            hex::encode(&public),
        )?;

        // The first root absorbs the remainder, so the allocations sum to the
        // supply exactly. Handing dust to whichever root sorts first would
        // make the distribution depend on key generation.
        let balance = if index == 0 {
            per_root + dust
        } else {
            per_root
        };

        public_lines.push(format!("  root-{index}  {address}  {balance}"));
        allocations.push(Allocation {
            address: address.clone(),
            balance,
        });
    }

    // --- treasury ----------------------------------------------------------
    let treasury = if args.treasury_share_bps > 0 {
        let key = key_source()?.hybrid_key("treasury")?;
        let address = hex::encode(key.address());
        write_secret(
            &args.out_dir.join("treasury.secret"),
            key.to_bytes().as_slice(),
        )?;
        let mut public = Vec::new();
        key.public_key().encode_into(&mut public);
        fs::write(args.out_dir.join("treasury.public"), hex::encode(&public))?;

        Some(TreasuryGenesis {
            address,
            balance: treasury_balance,
            share_bps: args.treasury_share_bps,
        })
    } else {
        None
    };

    // --- genesis -----------------------------------------------------------
    let mut config = launch_config(&args, allocations, treasury, committee.as_deref());
    config.security_council = council.as_ref().map(|(c, _)| c.clone());

    config.validate()?;

    let state_root = config.state_root()?;
    let block = config.genesis_block()?;
    let total = config.total_supply()?;

    let genesis_path = args.out_dir.join("genesis.json");
    fs::write(&genesis_path, config.to_json()?)?;

    // --- commitment sheet --------------------------------------------------
    //
    // Everything an operator needs to confirm their copy matches, and nothing
    // that would compromise the chain if it were pasted into a ticket.
    let sheet = format!(
        "Maya2C genesis ceremony\n\
         =======================\n\
         \n\
         chain id       {}\n\
         timestamp      {}\n\
         difficulty     {} bits (floor {} bits)\n\
         roots          {}\n\
         total supply   {total}\n\
         treasury       {} units ({} bps)\n\
         shielded pool  {}\n\
         launch phase   {}\n\
         \n\
         state root     {}\n\
         genesis block  {}\n\
         \n\
         Root addresses and balances:\n{}\n\
         \n\
         Every operator must see identical values above. A differing state root\n\
         or genesis block id means the fleet is not on one network.\n\
         \n\
         Secret keys are in this directory as *.secret and were never printed.\n\
         Move them to their custodians and remove them from this host.\n",
        config.chain_id,
        config.timestamp,
        config.difficulty_bits,
        config.pow_limit_bits,
        root_count,
        treasury_balance,
        args.treasury_share_bps,
        shielded_line(&config),
        launch_line(&config),
        hex::encode(state_root),
        hex::encode(block.header.id()),
        public_lines.join("\n"),
    );

    let sheet = sheet
        + &source
            .as_ref()
            .map_or_else(String::new, entropy::KeySource::sheet_lines)
        + &consensus_section(committee.as_deref())
        + &council
            .as_ref()
            .map_or_else(String::new, |(c, m)| council::sheet_section(c, m));
    fs::write(args.out_dir.join("COMMITMENT.txt"), &sheet)?;
    print!("{sheet}");
    println!("Wrote {}", genesis_path.display());

    Ok(())
}

// ===========================================================================
// Multi-party ceremony
// ===========================================================================
//
// # What "multi-party" fixes
//
// The single-party path below calls `generate_signing_key()` in a loop on one
// host, so at one moment every root secret for the chain exists on one machine.
// That machine is then the whole of the chain's key custody, and whoever
// controls it controls every root. The ceremony has witnesses but no
// distribution of trust.
//
// The two subcommands here split it:
//
//   contribute  — run by each participant, on their own machine. Generates
//                 their key, keeps the secret locally, emits only the public
//                 half.
//   assemble    — run by the coordinator over the collected public halves.
//                 Never opens a secret, because it is never given one.
//
// The coordinator ends up holding no key material at all. That is the property
// worth having, and it is what makes the resulting genesis something a
// participant can verify rather than trust.

/// A participant's published contribution.
///
/// The file name carries the label so a coordinator collecting a directory of
/// them can tell whose is whose without opening any.
const PUBLIC_SUFFIX: &str = ".public";

/// Longest participant label.
///
/// It becomes a file name and a line on the commitment sheet everyone diffs.
const MAX_LABEL: usize = 32;

/// Generates one participant's key pair.
///
/// The secret is written to a file with an owner-only mode and is never
/// printed; the public half and the address go to stdout so the participant can
/// read them back to the coordinator over any channel, including a phone call.
fn contribute(
    label: &str,
    out_dir: &Path,
    force: bool,
    keygen: &entropy::KeyGenOptions,
) -> Result<(), Box<dyn Error>> {
    check_label(label)?;

    if out_dir.exists() && !force {
        return Err(format!(
            "{} already exists; refusing to overwrite a contribution without --force",
            out_dir.display()
        )
        .into());
    }
    // Checked before any key is generated. A root secret already at this label
    // is never replaced, --force or not: it may be the only copy of that key.
    let secret_path = out_dir.join(format!("{label}.secret"));
    if secret_path.symlink_metadata().is_ok() {
        return Err(format!(
            "{} already exists; a root secret is never replaced, even with --force",
            secret_path.display()
        )
        .into());
    }
    // ADR-183: offline check, then dice, before the directory exists.
    let source = keygen.prepare()?;
    fs::create_dir_all(out_dir)?;

    let key = source.hybrid_key(label)?;
    let address = hex::encode(key.address());

    write_secret(&secret_path, key.to_bytes().as_slice())?;

    let mut public = Vec::new();
    key.public_key().encode_into(&mut public);
    let public_hex = hex::encode(&public);
    let public_path = out_dir.join(format!("{label}{PUBLIC_SUFFIX}"));
    fs::write(&public_path, &public_hex)?;

    // A digest of the public key, not of the key itself: short enough to read
    // aloud, and it is what the coordinator's commitment sheet will repeat, so
    // a participant can confirm their contribution went in unaltered without
    // comparing 1,984 bytes of hex.
    let digest = blake3::hash(&public);

    println!(
        "Contribution written\n\
         ====================\n\
         \n\
         label          {label}\n\
         address        {address}\n\
         commitment     {}\n\
         {}\
         \n\
         Send ONLY {} to the coordinator.\n\
         \n\
         {} is your root secret key. It was not printed and must not be.\n\
         Nothing can reissue it: a root key is what the chain's identity is\n\
         built on, so a lost one cannot be rotated and a leaked one cannot be\n\
         revoked.\n",
        &digest.to_hex()[..32],
        source.sheet_lines(),
        public_path.display(),
        secret_path.display(),
    );

    Ok(())
}

/// One participant's contribution, as the coordinator sees it.
struct Contribution {
    label: String,
    address: String,
    /// First 32 hex characters of the BLAKE3 digest of the encoded public key.
    ///
    /// Repeated on the commitment sheet so each participant can confirm the
    /// value they were shown by their own `contribute` run.
    commitment: String,
}

/// Reads every `*.public` in `dir`, rejecting anything that is not one.
///
/// # Why it refuses a directory containing secrets
///
/// A coordinator who has been sent a `.secret` file has a problem that is not
/// solved by ignoring the file: the key is already somewhere it should not be,
/// and continuing would produce a genesis whose custody story is quietly
/// false. Better to stop and make somebody rotate that root before launch,
/// while rotating is still free.
fn collect_contributions(dir: &Path) -> Result<Vec<Contribution>, Box<dyn Error>> {
    let mut found = Vec::new();

    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };

        // Case-insensitive: `Alice.SECRET` must not pass the guard.
        if name.to_ascii_lowercase().ends_with(".secret") {
            return Err(format!(
                "{} contains {name}.\n\
                 \n\
                 A coordinator must never hold a participant's secret key, and a\n\
                 secret that reached this directory has already left the machine\n\
                 that generated it. Rotate that root -- run `contribute` again on\n\
                 the participant's own host -- and assemble from public halves\n\
                 only.",
                dir.display()
            )
            .into());
        }

        // A near miss such as `Alice.PUBLIC` is refused, not skipped: a skipped
        // contribution would vanish from the allocation without a message.
        if name.to_ascii_lowercase().ends_with(PUBLIC_SUFFIX) && !name.ends_with(PUBLIC_SUFFIX) {
            return Err(format!(
                "{}: a contribution is named <label>{PUBLIC_SUFFIX} in lower case",
                path.display()
            )
            .into());
        }
        let Some(label) = name.strip_suffix(PUBLIC_SUFFIX) else {
            continue;
        };
        check_label(label)?;

        let hex_text = fs::read_to_string(&path)?;
        let bytes = hex::decode(hex_text.trim())
            .map_err(|e| format!("{}: not hex: {e}", path.display()))?;

        // Decoded rather than trusted. A truncated or hand-edited public key
        // that still parsed as hex would otherwise become an address nobody
        // holds the key for, and an allocation to it is supply burned at
        // genesis with no way to tell.
        let mut reader = ByteReader::new(&bytes);
        let public = hybrid::HybridPublicKey::decode(&mut reader)
            .map_err(|e| format!("{}: not a hybrid public key: {e}", path.display()))?;

        found.push(Contribution {
            label: label.to_string(),
            address: hex::encode(public.address()),
            commitment: blake3::hash(&bytes).to_hex()[..32].to_string(),
        });
    }

    if found.is_empty() {
        return Err(format!(
            "no {PUBLIC_SUFFIX} files in {}; each participant runs `contribute` and sends theirs",
            dir.display()
        )
        .into());
    }

    // Sorted by label, so the allocation order — and therefore which root
    // absorbs the rounding dust — depends on the participants rather than on
    // the order the filesystem happened to return.
    found.sort_by(|a, b| a.label.cmp(&b.label));

    // Two participants who generated the same address is either a collision,
    // which does not happen, or the same contribution submitted twice, which
    // does. Silently merging them would halve one participant's allocation.
    // Keyed by address, not by neighbour in label order: the same key under
    // labels that sort apart is still the same contribution.
    let mut by_address = std::collections::BTreeMap::new();
    for contribution in &found {
        if let Some(first) =
            by_address.insert(contribution.address.clone(), contribution.label.clone())
        {
            return Err(format!(
                "{first} and {} are the same address; a contribution was submitted twice",
                contribution.label
            )
            .into());
        }
    }

    Ok(found)
}

fn check_label(label: &str) -> Result<(), Box<dyn Error>> {
    let ok = (1..=MAX_LABEL).contains(&label.len())
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(
            format!("label must be 1-{MAX_LABEL} characters of [A-Za-z0-9_-]; got {label:?}")
                .into(),
        )
    }
}

/// Builds the genesis from collected public halves.
///
/// # It handles no secret key
///
/// That is the whole point of the two-step form, and it is worth being able to
/// state plainly: nothing this function opens, reads, or writes is secret
/// material. The treasury is a contribution like any other rather than a key
/// minted here, because a coordinator who generates the treasury key is a
/// coordinator holding a key — which is the thing the split was for.
fn assemble(args: &Args) -> Result<(), Box<dyn Error>> {
    let contributions = collect_contributions(&args.contributions)?;

    if contributions.len() > MAX_ROOTS {
        return Err(format!(
            "{} contributions, more than the {MAX_ROOTS} this ceremony accepts. \
             Each root is a custody obligation somebody has to meet.",
            contributions.len()
        )
        .into());
    }

    if args.out_dir.exists() && !args.force {
        return Err(format!(
            "{} already exists; refusing to overwrite a ceremony directory without --force",
            args.out_dir.display()
        )
        .into());
    }
    // Read before anything is written, as in run().
    let committee = read_committee(args)?;
    let council = read_council(args)?;
    fs::create_dir_all(&args.out_dir)?;

    let (treasury_balance, distributable) = split_supply(args.supply, args.treasury_share_bps)?;

    // Equal shares, as in the single-party path: an unequal split is a
    // governance decision and a ceremony binary is the wrong place to encode
    // one silently.
    // No genesis allocation: with no supply no contributor is allocated to.
    let funded = if args.supply.is_zero() {
        0
    } else {
        contributions.len()
    };
    let count = primitive_types::U256::from(funded.max(1));
    let per_root = distributable / count;
    let dust = distributable - per_root * count;

    let mut allocations = Vec::with_capacity(funded);
    let mut public_lines = Vec::with_capacity(funded);

    for (index, contribution) in contributions.iter().take(funded).enumerate() {
        // The first by label absorbs the remainder. Sorted by label rather
        // than by address, so which participant it is was decided by their
        // name and not by the bits their key happened to hash to.
        let balance = if index == 0 {
            per_root + dust
        } else {
            per_root
        };

        public_lines.push(format!(
            "  {:<16} {}  {balance}\n    commitment     {}",
            contribution.label, contribution.address, contribution.commitment
        ));
        allocations.push(Allocation {
            address: contribution.address.clone(),
            balance,
        });
    }

    // --- treasury ----------------------------------------------------------
    let treasury = if args.treasury_share_bps > 0 {
        let path = args.treasury_public.as_ref().ok_or(
            "--treasury-share-bps is non-zero, so --treasury-public is required.\n\
             \n\
             The treasury key is a contribution like any other: somebody runs\n\
             `contribute` for it and sends the public half. Minting it here would\n\
             put a key on the coordinator's host, which is what assembling from\n\
             public halves exists to avoid.",
        )?;

        let bytes = hex::decode(fs::read_to_string(path)?.trim())
            .map_err(|e| format!("{}: not hex: {e}", path.display()))?;
        let mut reader = ByteReader::new(&bytes);
        let public = hybrid::HybridPublicKey::decode(&mut reader)
            .map_err(|e| format!("{}: not a hybrid public key: {e}", path.display()))?;
        let address = hex::encode(public.address());

        // A treasury sharing an address with a root would concentrate two
        // allocations on one key while the sheet showed them as separate
        // parties.
        if allocations.iter().any(|a| a.address == address) {
            return Err(
                "the treasury public key is also a root contribution; they must be \
                 different keys held by different people"
                    .into(),
            );
        }

        Some(TreasuryGenesis {
            address,
            balance: treasury_balance,
            share_bps: args.treasury_share_bps,
        })
    } else {
        None
    };

    let mut config = launch_config(args, allocations, treasury, committee.as_deref());
    config.security_council = council.as_ref().map(|(c, _)| c.clone());

    config.validate()?;

    let state_root = config.state_root()?;
    let block = config.genesis_block()?;
    let total = config.total_supply()?;

    let genesis_path = args.out_dir.join("genesis.json");
    fs::write(&genesis_path, config.to_json()?)?;

    let sheet = format!(
        "Maya2C genesis ceremony (multi-party)\n\
         =====================================\n\
         \n\
         chain id       {}\n\
         timestamp      {}\n\
         difficulty     {} bits (floor {} bits)\n\
         contributions  {}\n\
         total supply   {total}\n\
         treasury       {} units ({} bps)\n\
         shielded pool  {}\n\
         launch phase   {}\n\
         \n\
         state root     {}\n\
         genesis block  {}\n\
         \n\
         Contributions:\n{}\n\
         \n\
         Every operator must see identical values above. A differing state root\n\
         or genesis block id means the fleet is not on one network.\n\
         \n\
         Each participant should confirm the commitment beside their label\n\
         matches what their own `contribute` run printed. A mismatch means the\n\
         public half that reached the coordinator is not the one they sent.\n\
         \n\
         No secret key was read, written, or held by this step.\n",
        config.chain_id,
        config.timestamp,
        config.difficulty_bits,
        config.pow_limit_bits,
        funded,
        treasury_balance,
        args.treasury_share_bps,
        shielded_line(&config),
        launch_line(&config),
        hex::encode(state_root),
        hex::encode(block.header.id()),
        public_lines.join("\n"),
    );

    let sheet = sheet
        + &consensus_section(committee.as_deref())
        + &council
            .as_ref()
            .map_or_else(String::new, |(c, m)| council::sheet_section(c, m));
    fs::write(args.out_dir.join("COMMITMENT.txt"), &sheet)?;
    print!("{sheet}");
    println!("Wrote {}", genesis_path.display());

    Ok(())
}

#[cfg(test)]
mod shielded_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::shielded_activation_for;

    #[test]
    fn a_mainnet_genesis_keeps_the_pool_off_while_the_circuit_is_unaudited() {
        for chain in ["maya-mainnet", "mainnet"] {
            assert_eq!(shielded_activation_for(chain, false), u64::MAX);
            // After an audit the ceremony stops forcing it; turning the pool
            // on for a running mainnet is still a scheduled upgrade.
            assert_eq!(shielded_activation_for(chain, true), 0);
        }
    }

    #[test]
    fn only_a_value_bearing_chain_is_stake_weighted() {
        use super::{Args, committee, launch_config};
        let members: Vec<_> = (1..=4u8)
            .map(|i| committee::Member {
                label: format!("op{i}"),
                key: hex::encode([i; 32]),
                bond: Some((hex::encode([i; 32]), primitive_types::U256::from(1_000_000))),
            })
            .collect();
        for (chain, weighted) in [("maya-mainnet", true), ("maya-testnet-2", false)] {
            let args = Args {
                chain_id: chain.to_string(),
                epoch_blocks: 3_600,
                ..Args::default()
            };
            let config = launch_config(&args, Vec::new(), None, Some(&members));
            let staking = config.bft.and_then(|b| b.staking);
            assert_eq!(staking.map(|s| s.stake_weighted), Some(weighted), "{chain}");
        }
    }

    #[test]
    fn case_and_spaces_do_not_turn_mainnet_into_a_testnet() {
        for name in ["Maya-Mainnet", "MAINNET", " mainnet "] {
            assert_eq!(shielded_activation_for(name, false), u64::MAX, "{name:?}");
        }
    }

    #[test]
    fn any_other_genesis_names_the_pool_on_from_block_zero() {
        // Named, not left out: an unnamed pool is off (P4).
        assert_eq!(shielded_activation_for("maya-testnet-1", false), 0);
        assert_eq!(shielded_activation_for("maya-genesis-rc1", false), 0);
    }

    #[test]
    fn a_mainnet_spelling_outside_the_list_is_still_value_bearing() {
        use super::is_value_bearing;
        for chain in ["maya2c-mainnet", "maya-mainnet-1", "Maya-MainNet-Beta"] {
            assert!(is_value_bearing(chain), "{chain}");
            assert_eq!(shielded_activation_for(chain, false), u64::MAX, "{chain}");
        }
        assert!(!is_value_bearing("maya-testnet-2"));
    }
}

#[cfg(test)]
mod mining_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::{
        Args, check_launch_args, check_mining_profile, check_supply_policy, committee,
        launch_config, read_committee, split_supply,
    };
    use custom_l1_node::crypto::validator_keys as keys;
    use custom_l1_node::state::mining::{DagProfile, MINING_RESERVE, MiningGenesis};

    /// A mainnet launch: no genesis allocation, every bond the minimum self-bond.
    fn mainnet_args(supply: u64) -> Args {
        Args {
            chain_id: "maya-mainnet".into(),
            supply: primitive_types::U256::from(supply),
            epoch_blocks: 20,
            mining: Some((mining(), primitive_types::U256::from(5_000_000))),
            min_self_bond: Some(primitive_types::U256::from(1_000_000)),
            min_delegation: Some(primitive_types::U256::from(1_000)),
            format_freeze_height: FREEZE,
            ..Args::default()
        }
    }

    /// The fixtures' format-freeze height (CON-22): any non-zero height.
    const FREEZE: u64 = 1_000;

    /// Owner decision 2026-11-30 #3 (STK-25): seven seats run by one
    /// operator mint a mainnet genesis when the genesis names that operator,
    /// and are refused when it does not, or when it names no freeze height.
    #[test]
    fn a_one_operator_launch_names_its_operator_and_its_freeze_height() {
        let one: Vec<committee::Member> = members()
            .into_iter()
            .map(|mut m| {
                m.bond = m.bond.map(|(_, bond)| (hex::encode([1u8; 32]), bond));
                m
            })
            .collect();
        let mut args = mainnet_args(0);
        let undisclosed = launch_config(&args, Vec::new(), None, Some(&one));
        let err = undisclosed.validate().unwrap_err().to_string();
        assert!(err.contains("must name it"), "{err}");

        args.single_operator = Some(hex::encode([1u8; 32]));
        let disclosed = launch_config(&args, Vec::new(), None, Some(&one));
        disclosed
            .validate()
            .expect("one named operator before the freeze");
        assert_ne!(
            disclosed.chain_id_commitment(),
            undisclosed.chain_id_commitment(),
            "the disclosure is part of the genesis id"
        );
        let line = super::launch_line(&disclosed);
        assert!(line.contains(&hex::encode([1u8; 32])), "{line}");

        args.format_freeze_height = 0;
        let unfrozen = launch_config(&args, Vec::new(), None, Some(&one));
        let err = unfrozen.validate().unwrap_err().to_string();
        assert!(err.contains("format_freeze_height"), "{err}");

        // A launch phase that never ends would keep the one-operator
        // exception for ever; the ceiling refuses it.
        args.format_freeze_height = super::launch_phase::MAX_FORMAT_FREEZE_HEIGHT + 1;
        let endless = launch_config(&args, Vec::new(), None, Some(&one));
        let err = endless.validate().unwrap_err().to_string();
        assert!(err.contains("schedule horizon"), "{err}");
        assert!(super::launch_phase::check_format_freeze_height(u64::MAX).is_err());
    }

    #[test]
    fn zero_supply_mints_only_the_reserve_and_the_bonds() {
        // The genesis money must be exactly the reserve plus the seven bonds.
        let config = launch_config(&mainnet_args(0), Vec::new(), None, Some(&members()));
        let addresses: Vec<String> = config
            .allocations
            .iter()
            .map(|a| a.address.clone())
            .collect();
        assert_eq!(addresses, vec![hex::encode(MINING_RESERVE)]);
        let bonds = primitive_types::U256::from(7_000_000);
        assert_eq!(
            config.total_supply().unwrap(),
            primitive_types::U256::from(5_000_000) + bonds
        );
        config.validate().unwrap();
    }

    #[test]
    fn a_genesis_allocation_on_mainnet_is_refused_and_a_testnet_may_keep_one() {
        let zero = primitive_types::U256::zero();
        let some = primitive_types::U256::from(1_000);
        assert!(check_supply_policy("maya-mainnet", zero).is_ok());
        assert!(
            check_supply_policy("maya-mainnet", some)
                .unwrap_err()
                .contains("--supply 0")
        );
        assert!(check_supply_policy(" Mainnet ", some).is_err());
        assert!(check_supply_policy("maya-testnet-2", some).is_ok());
    }

    #[test]
    fn a_council_on_mainnet_is_refused_and_a_testnet_may_keep_one() {
        use super::check_council_policy;
        // Mainnet launches without one, and needs none to assemble.
        assert!(check_council_policy("maya-mainnet", false).is_ok());
        for chain in ["maya-mainnet", " Mainnet ", "maya2c-mainnet-1"] {
            let err = check_council_policy(chain, true).unwrap_err();
            assert!(err.contains("no security council"), "{chain}: {err}");
        }
        assert!(check_council_policy("maya-testnet-2", true).is_ok());
        assert!(check_council_policy("maya-testnet-2", false).is_ok());
    }

    #[test]
    fn a_mainnet_bond_must_be_exactly_the_minimum() {
        let floor = primitive_types::U256::from(1_000_000);
        assert!(committee::check_tiny_bonds(&members(), floor).is_ok());
        let mut over = members();
        over[0].bond = Some((
            hex::encode([9u8; 32]),
            primitive_types::U256::from(2_000_000),
        ));
        let err = committee::check_tiny_bonds(&over, floor)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("op1") && err.contains("exactly the minimum"),
            "{err}"
        );
        let mut unbonded = members();
        unbonded[1].bond = None;
        assert!(committee::check_tiny_bonds(&unbonded, floor).is_err());
    }

    #[test]
    fn a_mainnet_without_a_committee_is_refused_and_a_testnet_may_omit_one() {
        // Without --validators the seven-validator floor (ADR-047 amendment
        // 2026-11-16) would never be checked: a proof-of-work mainnet genesis.
        // Refused at parse time, before run() creates the out dir or a key.
        let mainnet = mainnet_args(0);
        let err = check_launch_args(&mainnet).unwrap_err().to_string();
        assert!(err.contains("--validators"), "{err}");
        let testnet = Args {
            chain_id: "maya-testnet-2".into(),
            ..Args::default()
        };
        assert!(check_launch_args(&testnet).is_ok());
        assert!(read_committee(&testnet).unwrap().is_none());
    }

    #[test]
    fn a_value_bearing_chain_mines_under_the_mainnet_profile_only() {
        let mainnet = MiningGenesis {
            dag: DagProfile::Mainnet,
            ..mining()
        };
        assert!(check_mining_profile("maya-mainnet", &mainnet).is_ok());
        assert!(check_mining_profile("maya2c-mainnet", &mining()).is_err());
        assert!(check_mining_profile("maya-testnet-2", &mining()).is_ok());
    }

    #[test]
    fn a_treasury_needs_a_supply() {
        let zero = primitive_types::U256::zero();
        let (treasury, remainder) = split_supply(zero, 0).unwrap();
        assert_eq!((treasury, remainder), (zero, zero));
        assert!(split_supply(zero, 1_000).is_err());
    }

    /// Seven seats: the node's floor for a value-bearing genesis (C5).
    fn members() -> Vec<committee::Member> {
        (1..=7u8)
            .map(|i| committee::Member {
                label: format!("op{i}"),
                // Real keys: the state root decodes every validator key.
                key: hex::encode(
                    keys::signing_key_from_seed(&[i; 32])
                        .unwrap()
                        .verifying_key()
                        .to_bytes(),
                ),
                bond: Some((hex::encode([i; 32]), primitive_types::U256::from(1_000_000))),
            })
            .collect()
    }

    fn mining() -> MiningGenesis {
        MiningGenesis {
            initial_epoch_reward: primitive_types::U256::from(1_000_000),
            halving_epochs: 100,
            tail_epoch_reward: primitive_types::U256::zero(),
            miner_share_bps: 7_000,
            target_shares: 10,
            max_shares_per_block: 2,
            initial_target: "0f".repeat(32),
            dag: DagProfile::Testing,
        }
    }

    #[test]
    fn mining_funds_the_keyless_reserve_and_turns_on_bft_mining() {
        let args = Args {
            chain_id: "maya-testnet-2".into(),
            epoch_blocks: 20,
            mining: Some((mining(), primitive_types::U256::from(5_000_000))),
            ..Args::default()
        };
        let config = launch_config(&args, Vec::new(), None, Some(&members()));
        let reserve = hex::encode(MINING_RESERVE);
        assert!(
            config.allocations.iter().any(
                |a| a.address == reserve && a.balance == primitive_types::U256::from(5_000_000)
            )
        );
        assert_eq!(
            config.bft.as_ref().and_then(|b| b.mining.clone()),
            Some(mining())
        );
        config.validate().unwrap();
        config.state_root().unwrap();
    }

    #[test]
    fn a_reserve_below_one_epochs_reward_is_refused() {
        let args = Args {
            chain_id: "maya-testnet-2".into(),
            epoch_blocks: 20,
            mining: Some((mining(), primitive_types::U256::from(999_999))),
            ..Args::default()
        };
        let config = launch_config(&args, Vec::new(), None, Some(&members()));
        let err = config
            .validate()
            .and_then(|()| config.state_root().map(|_| ()))
            .unwrap_err();
        assert!(err.to_string().contains("mining reserve"), "{err}");
    }
}

#[cfg(test)]
mod contribution_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::{collect_contributions, contribute, entropy, hybrid, write_secret};
    use std::fs;
    use std::path::PathBuf;

    /// A fresh, empty directory under the system temp dir, named for the test.
    fn scratch(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("genesis-ceremony-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    /// The hex of a fresh hybrid public key. Key generation needs the ceremony's
    /// stack, which the default test thread does not have.
    fn public_hex() -> String {
        let mut bytes = Vec::new();
        hybrid::generate_signing_key()
            .expect("key")
            .public_key()
            .encode_into(&mut bytes);
        hex::encode(bytes)
    }

    #[test]
    fn a_key_under_two_labels_is_refused_whatever_their_order() {
        let (first, second) = std::thread::Builder::new()
            .stack_size(super::CEREMONY_STACK_BYTES)
            .spawn(|| (public_hex(), public_hex()))
            .expect("thread")
            .join()
            .expect("keys");
        let dir = scratch("same-key");
        fs::write(dir.join("alice.public"), &first).unwrap();
        fs::write(dir.join("bob.public"), &second).unwrap();
        // alice and zed sort apart from each other, so they were never neighbours.
        fs::write(dir.join("zed.public"), &first).unwrap();
        let err = collect_contributions(&dir).err().expect("refused");
        assert!(err.to_string().contains("same address"), "{err}");
    }

    #[test]
    fn a_secret_or_a_misnamed_contribution_in_any_case_is_refused() {
        for name in ["alice.SECRET", "alice.PUBLIC"] {
            let dir = scratch(name);
            fs::write(dir.join(name), "00").unwrap();
            assert!(collect_contributions(&dir).is_err(), "{name}");
        }
    }

    #[test]
    fn contribute_never_replaces_an_existing_root_secret() {
        let dir = scratch("replace");
        fs::write(dir.join("alice.secret"), b"keep").unwrap();
        let err = contribute("alice", &dir, true, &entropy::KeyGenOptions::default()).unwrap_err();
        assert!(err.to_string().contains("never replaced"), "{err}");
        assert_eq!(fs::read(dir.join("alice.secret")).unwrap(), b"keep");
    }

    /// ADR-183: with an interface up (or on a platform that cannot be
    /// checked) `contribute` makes no key and not even its directory.
    #[test]
    fn genesis_ceremony_integrity_contribute_refuses_on_a_networked_machine() {
        let net = scratch("net-up");
        for (iface, flags) in [("lo", "0x9"), ("eth0", "0x1003")] {
            fs::create_dir_all(net.join(iface)).unwrap();
            fs::write(net.join(iface).join("flags"), flags).unwrap();
        }
        let out = scratch("online").join("alice");
        let keygen = entropy::KeyGenOptions {
            net_dir: net,
            ..entropy::KeyGenOptions::default()
        };
        let err = contribute("alice", &out, false, &keygen).unwrap_err();
        assert!(
            err.to_string().contains("--i-am-offline-confirmed"),
            "{err}"
        );
        assert!(!out.exists(), "no directory, no key");
    }

    /// ADR-183: `contribute` takes its key from the dice-mixed source. With
    /// the OS bytes pinned the key is reproducible, so a revert to plain
    /// OS-only key generation writes a different public key and fails here.
    #[test]
    fn weak_keygen_entropy_contribute_key_is_made_from_the_dice_mixed_seed() {
        let dir = scratch("contribute-dice");
        let dice = dir.join("dice.txt");
        let rolls: String = (0..120u8).map(|i| char::from(b'1' + i % 6)).collect();
        fs::write(&dice, rolls).unwrap();
        let keygen = entropy::KeyGenOptions {
            dice: Some(dice.display().to_string()),
            offline_confirmed: true,
            fixed_os: Some([0x44; 32]),
            ..entropy::KeyGenOptions::default()
        };
        let out = dir.join("alice");
        let (written, expected) = std::thread::Builder::new()
            .stack_size(super::CEREMONY_STACK_BYTES)
            .spawn(move || {
                contribute("alice", &out, false, &keygen).unwrap();
                let written = fs::read_to_string(out.join("alice.public")).unwrap();
                let mut expected = Vec::new();
                keygen
                    .prepare()
                    .unwrap()
                    .hybrid_key("alice")
                    .unwrap()
                    .public_key()
                    .encode_into(&mut expected);
                (written, hex::encode(expected))
            })
            .expect("thread")
            .join()
            .expect("keys");
        assert_eq!(written.trim(), expected);
    }

    #[cfg(unix)]
    #[test]
    fn a_planted_link_at_the_secret_path_is_not_followed() {
        let dir = scratch("link");
        let target = dir.join("outside.bin");
        fs::write(&target, b"keep").unwrap();
        let link = dir.join("alice.secret");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(write_secret(&link, b"root").is_err());
        assert_eq!(fs::read(&target).unwrap(), b"keep");
    }
}
