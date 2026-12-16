//! The DAG-BFT loop: gossip frames and a clock in, blocks out (ADR-027).
//!
//! Everything consensus-shaped lives in `custom_l1_node::consensus::bft`; this
//! file is the async shell around it — which frames to read, when to tick,
//! which pooled transactions to hand the engine, and what to publish.

use std::collections::BTreeMap;
use std::error::Error;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use custom_l1_node::consensus::Chain;
use custom_l1_node::consensus::bft::attest::CheckpointBook;
use custom_l1_node::consensus::bft::builder::DECODE_BUDGET;
use custom_l1_node::consensus::bft::catchup::{self, Anchor, Position};
use custom_l1_node::consensus::bft::certsync;
use custom_l1_node::consensus::bft::remote::{DEFAULT_DEADLINE, RemoteSigner, ValidatorKey};
use custom_l1_node::consensus::bft::{BftDriver, BftSetup, Step};
use custom_l1_node::core::block::decode_quantum;
use custom_l1_node::crypto::validator_keys::{self as keys, VerifyingKey};
use custom_l1_node::genesis::BftGenesis;
use custom_l1_node::metrics::Metrics;
use custom_l1_node::network::{FrameCheck, Mempool, NodeHandle};
use custom_l1_node::rpc::bootstrap::RpcBootstrapSource;
use maya_dag_bft::Params;
use tokio::sync::broadcast::error::RecvError;
use zeroize::Zeroizing;

use custom_l1_node::state_pruner::snapshot::TrustedBlock;

use super::lock_chain;
use super::rejoin;

/// Engine tick: re-broadcasts and anchor timeouts. Well under the anchor
/// timeout, so a timeout fires within a tenth of its length of being due.
const TICK_MS: u64 = 100;
const TICK: Duration = Duration::from_millis(TICK_MS);

/// How long a pooled transaction waits for the validator whose share it is
/// before any validator proposes it. See `feed_mempool`.
const SHARE_GRACE: Duration = Duration::from_secs(3);

/// Where the loop reports what it did: metrics, and the slots the RPC's
/// `get_checkpoint` and `get_bft_status` read.
pub(super) struct Reporting {
    pub(super) metrics: Arc<Metrics>,
    pub(super) checkpoint: Arc<Mutex<CheckpointBook>>,
    pub(super) status: Arc<Mutex<custom_l1_node::rpc::types::BftStatus>>,
    /// Where witnessed equivocation evidence is kept for an operator to file.
    pub(super) evidence_dir: PathBuf,
}

/// Puts the driver's checkpoints where `get_checkpoint` reads them: this
/// epoch's newest, and the just-ended epoch's final one, which late
/// attestations can still complete after the switch. `tip` is this node's
/// height, so only checkpoints it holds the block of are served (M-2).
fn publish_checkpoint(driver: &BftDriver, slot: &Mutex<CheckpointBook>, tip: u64) {
    let mut book = slot
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    book.set_tip(tip);
    for checkpoint in [driver.closing_checkpoint(), driver.checkpoint()]
        .into_iter()
        .flatten()
    {
        book.offer(checkpoint);
    }
}

/// How often an attested follower looks for newer checkpoints (ADR-038).
const FOLLOW_INTERVAL: Duration = Duration::from_secs(1);
/// A builder's follow loop looks once per this many intervals: 30 s.
const BUILDER_FOLLOW_EVERY: u32 = 30;
/// Least time between two reports of frames lost to a full event channel.
const DROP_REPORT_INTERVAL: Duration = Duration::from_secs(10);

/// Where the per-epoch safety logs live.
pub(super) const BFT_DIR: &str = "bft";

/// Rounds of the follow loop a follower may import nothing while its source
/// is ahead before it asks the BFT loop to replay certificates instead. Each
/// rescue that leaves it still following doubles the wait, up to
/// [`STUCK_ROUNDS_MAX`], so sparse checkpoints cannot turn into a replay every
/// ten seconds.
const STUCK_ROUNDS: u32 = 10;
const STUCK_ROUNDS_MAX: u32 = 320;

/// The follow loop's count towards a certificate-replay rescue. Neither count
/// resets when the source rotates (audit L-1): resetting `patience` held the
/// back-off near 40 rounds, so rescues hit sources twice a minute forever, and
/// resetting `stuck` alone would stop rescues outright once `patience` passed
/// [`FOLLOW_ROTATE_AFTER`]. Only progress resets them.
struct ReplayBackoff {
    stuck: u32,
    patience: u32,
}

impl ReplayBackoff {
    const fn new() -> Self {
        Self {
            stuck: 0,
            patience: STUCK_ROUNDS,
        }
    }

    /// One round still behind a source that is ahead. Returns the patience that
    /// ran out when a replay is due, and doubles it for the next one.
    fn behind(&mut self) -> Option<u32> {
        self.stuck += 1;
        if self.stuck < self.patience {
            return None;
        }
        self.stuck = 0;
        let spent = self.patience;
        self.patience = (self.patience * 2).min(STUCK_ROUNDS_MAX);
        Some(spent)
    }

    /// The source is not ahead: nothing to be stuck behind.
    fn level(&mut self) {
        self.stuck = 0;
    }

    /// A round imported blocks, or the node builds again.
    fn progress(&mut self) {
        *self = Self::new();
    }
}

/// How the follow loop rescues a follower that checkpoints cannot move
/// (attacknet 2026-10-30, attack 7). A follower imports only to a checkpoint,
/// and only builders attest. With more than f seats following, no checkpoint
/// of the epoch ever forms, so followers waited on signatures that only they
/// could have added, and the chain halted once one more member went down.
/// The epoch's certificates need no checkpoint: each carries a quorum of
/// signatures, and certsync accepts the head epoch without an attested end.
/// So the BFT loop replays them, swaps in the replayed engine, and that engine
/// builds and attests again.
///
/// This relies on a peer still holding the head epoch's certificate log.
/// `store::RETAINED_PAST_EPOCHS` keeps the current epoch plus one; lowering
/// it would not remove the head epoch, but do not make it drop the current one.
pub(super) struct Rescue {
    /// Source URLs from the follow loop, one per stuck spell.
    pub(super) requests: Option<tokio::sync::mpsc::Receiver<String>>,
    pub(super) setup: BftSetup,
    pub(super) data_dir: PathBuf,
}

/// Replays the head epoch's certificates from `url` into this node's own log
/// (ADR-052) and returns the replayed engine. The pages are fetched with the
/// chain unlocked; only the replay holds the lock, as at startup. Blocking RPC
/// and disk work, so off the async workers.
fn replay_certificates(
    url: &str,
    chain: &Arc<Mutex<Chain>>,
    setup: &BftSetup,
    data_dir: &Path,
) -> Result<(BftDriver, Step), Box<dyn Error>> {
    use custom_l1_node::consensus::bft::certsync::CertSource as _;
    let source = RpcBootstrapSource::new(url, tokio::runtime::Handle::current())?;
    let (epoch, (keys, weights), tag) = {
        let c = lock_chain(chain);
        let (epoch, keys) = certsync::head_epoch(&c, setup)?;
        (
            epoch,
            keys,
            custom_l1_node::core::ChainTag::from_genesis(c.genesis()),
        )
    };
    let dir = data_dir.join(BFT_DIR);
    tokio::task::block_in_place(|| -> Result<_, Box<dyn Error>> {
        // Only within the source's head epoch, which needs no checkpoint;
        // `head_replay` checks again under the lock.
        let head = source.current_epoch()?;
        if head != epoch {
            return Err(format!("the source is in epoch {head}, this node in {epoch}").into());
        }
        let fetched = certsync::fetch_epoch(
            &source,
            epoch,
            &keys,
            weights.as_deref(),
            &dir,
            certsync::PAGE,
            tag,
        )?;
        if fetched.skipped > 0 {
            println!(
                "catch-up:    skipped {} undecodable record(s)",
                fetched.skipped
            );
        }
        let mut guard = lock_chain(chain);
        Ok(certsync::head_replay(
            &mut guard,
            &source,
            setup,
            &dir,
            now_ms(),
            epoch,
        )?)
    })
}

/// The tip height `url` reports, or `None` when it does not answer in time.
async fn source_height(url: &str) -> Option<u64> {
    let source = RpcBootstrapSource::new(url, tokio::runtime::Handle::current()).ok()?;
    let probe = tokio::task::spawn_blocking(move || source.probe_tip_height().ok());
    tokio::time::timeout(PROBE_TIMEOUT, probe)
        .await
        .ok()
        .and_then(Result::ok)
        .flatten()
}

/// Replays a node may make before it gives up on reaching the engine's
/// window. Each replay takes the peer's head as of its start, so a peer that
/// moved on while the logs were fetched needs another round (ADR-052).
const SYNC_ROUNDS: u32 = 3;

/// Writes this node's channel identity for the remote signer (a 32-byte
/// seed, hex, owner-only from before its first byte, never overwritten:
/// Unix mode 0600, a Windows DACL for this account, audit NEW-01) and prints
/// the public key the signer must pin with `--allow-node`. This is a transport key, not the validator
/// key: the validator key stays in the signer (ADR-033).
pub(super) fn generate_signer_identity(path: &Path) -> Result<(), Box<dyn Error>> {
    let seed = maya_crypto_pq::suite::MasterSeed::generate()?;
    let identity = maya_signer::channel::Identity::from_seed(&seed);
    let secret = Zeroizing::new(hex::encode(seed.expose()));
    let mut file = maya_signer::owner_only::create_new(path).map_err(|e| {
        format!(
            "{}: {e} (refusing to overwrite an identity)",
            path.display()
        )
    })?;
    std::io::Write::write_all(&mut file, secret.as_bytes())?;
    file.sync_all()?;
    println!("{}", hex::encode(identity.public_key()));
    Ok(())
}

/// Connects to the remote signer: the node's identity from `identity_path`,
/// the signer pinned by `pin_hex`, holding the validator key `pubkey_hex`.
pub(super) fn remote_signer(
    addr: std::net::SocketAddr,
    identity_path: &Path,
    pin_hex: &str,
    pubkey_hex: &str,
) -> Result<ValidatorKey, Box<dyn Error>> {
    let text = Zeroizing::new(
        std::fs::read_to_string(identity_path)
            .map_err(|e| format!("{}: {e}", identity_path.display()))?,
    );
    let bytes = Zeroizing::new(hex::decode(text.trim())?);
    let seed: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| format!("{}: not a 32-byte identity seed", identity_path.display()))?;
    let identity = maya_signer::channel::Identity::from_seed(
        &maya_crypto_pq::suite::MasterSeed::from_bytes(seed),
    );
    let public: [u8; keys::PUBLIC_KEY_LEN] = hex::decode(pubkey_hex)?
        .try_into()
        .map_err(|_| "--validator-pubkey is not an ML-DSA-87 validator public key")?;
    let remote = RemoteSigner::connect(
        addr,
        identity,
        hex::decode(pin_hex)?,
        VerifyingKey::from_bytes(&public)?,
        DEFAULT_DEADLINE,
    )?;
    Ok(ValidatorKey::Remote(Arc::new(remote)))
}

/// Builds the engine setup from genesis and an optional validator key.
pub(super) fn setup(
    genesis: &BftGenesis,
    signer: Option<ValidatorKey>,
) -> Result<BftSetup, Box<dyn Error>> {
    let committee: Arc<[VerifyingKey]> = genesis.verifying_keys()?.into();
    // CON-13: a vertex carries at most one author's quantum, so a batch of
    // small payloads is always admitted by the decode walk. Payloads that do
    // not fit stay in the mempool for the next vertex. A payload the walk does
    // not admit is released by the driver (`Step::dropped`) and re-submitted,
    // so it is not lost. The quantum is fixed at the genesis committee size.
    let max_batch_bytes = usize::try_from(decode_quantum(DECODE_BUDGET, committee.len()))?;
    Ok(BftSetup {
        epoch: 0,
        committee,
        signer,
        params: Params {
            batch_size: genesis.batch_size,
            max_batch_bytes,
            anchor_timeout_ms: genesis.anchor_timeout_ms,
            min_round_interval_ms: genesis.round_interval_ms,
            // Local, not consensus: how often a lost proposal or certificate
            // is re-sent. Half the anchor timeout recovers a loss before the
            // round would time out anyway. Never under one tick, whatever a
            // genesis says: at 0 the re-fetch limit and the fetch-reply budget
            // are off (genesis `validate` refuses such a timeout as well).
            resend_interval_ms: (genesis.anchor_timeout_ms / 2).max(TICK_MS),
            ..Params::default()
        },
    })
}

/// Opens the driver on `data_dir/bft`, replaying its safety log.
pub(super) fn open(
    setup: &BftSetup,
    data_dir: &Path,
    chain: &Mutex<Chain>,
) -> Result<(BftDriver, Step), Box<dyn Error>> {
    let mut chain = lock_chain(chain);
    Ok(BftDriver::open(
        setup,
        &data_dir.join(BFT_DIR),
        &mut chain,
        now_ms(),
    )?)
}

/// Fetches from `url` up to its newest checkpoint, without holding the chain
/// lock while the peer answers, then imports under the lock (ADR-038).
async fn catch_up_once(
    url: &str,
    chain: &Arc<Mutex<Chain>>,
    fallback: (&Arc<[VerifyingKey]>, Option<&Arc<[u64]>>),
    anchor: Anchor,
) -> Result<catchup::Imported, Box<dyn Error>> {
    // Position and committee under one lock: read apart, a boundary block
    // imported between them pairs an epoch with the wrong committee, the
    // S-011 symptom for a tick (pre-audit S-024). `fallback` is for a chain
    // without staking.
    let (from, committee, weights) = {
        let c = lock_chain(chain);
        let (committee, weights) = BftDriver::staked_committee(&c)?
            .unwrap_or_else(|| (Arc::clone(fallback.0), fallback.1.cloned()));
        (Position::of(&c), committee, weights)
    };
    let source = RpcBootstrapSource::new(url, tokio::runtime::Handle::current())?;
    let blocks = tokio::task::spawn_blocking(move || {
        catchup::fetch_anchored(from, &source, &committee, weights.as_deref(), anchor)
    })
    .await??;
    if blocks.is_empty() {
        return Ok(catchup::Imported::default());
    }
    // A duplicate does not stop the batch: `import` carries on to the blocks
    // after it, and each of those is validated by `insert_block`.
    Ok(catchup::import(&mut lock_chain(chain), blocks)?)
}

/// Whether this node's own engine can derive every block between its tip
/// and the peer's, as on any ordinary restart: the same epoch, the peer's
/// tip anchor within half the engine's window of ours (so every certificate
/// in between can still be fetched), and our tip an ancestor of theirs.
///
/// Then the node resumes building. Otherwise it follows attested blocks,
/// which needs checkpoints that only builders can sign. Following when one
/// block behind is what stranded restarted validators: with more than f of
/// them following, the builders alone never reached a checkpoint quorum
/// (attacknet soak, 2026-10-05). `None` when the source cannot be reached
/// or its tip is below ours (it abstains: it cannot measure our window, and
/// a peer that is itself restarting must not send us to follow); any other
/// failure answers "no", the safe direction.
async fn within_engine_window(url: &str, height: u64, tip: [u8; 32], nonce: u64) -> Option<bool> {
    use custom_l1_node::consensus::bft::builder::unseal;
    use custom_l1_node::state_pruner::snapshot::BootstrapSource as _;
    let source = RpcBootstrapSource::new(url, tokio::runtime::Handle::current()).ok()?;
    tokio::task::spawn_blocking(move || {
        let theirs = source.tip_height().ok()?;
        if height == 0 {
            return Some(theirs == 0);
        }
        if theirs < height {
            return None;
        }
        let ancestor = source.block(height).is_ok_and(|b| b.header.id() == tip);
        let Ok(peer_tip) = source.block(theirs) else {
            return Some(false);
        };
        let (our_epoch, our_round) = unseal(nonce);
        let (their_epoch, their_round) = unseal(peer_tip.header.nonce);
        Some(
            ancestor
                && their_epoch == our_epoch
                && their_round.saturating_sub(our_round) < maya_dag_bft::GC_DEPTH / 2,
        )
    })
    .await
    .unwrap_or(Some(false))
}

/// [`within_engine_window`] asked of every `--catch-up-from` source at once.
/// The tip each source reports is its own unchecked claim, so the node
/// resumes building only when every source that answers agrees, and at
/// least one does: a source that lies can then only send the node to follow
/// attested blocks, the direction that is safe, never make it build while it
/// is far behind.
async fn within_engine_window_of_all(
    urls: &[String],
    height: u64,
    tip: [u8; 32],
    nonce: u64,
) -> bool {
    let mut probes = tokio::task::JoinSet::new();
    for url in urls {
        let url = url.clone();
        probes.spawn(async move {
            // Three requests per probe, each bounded like the tip probe.
            tokio::time::timeout(
                PROBE_TIMEOUT * 3,
                within_engine_window(&url, height, tip, nonce),
            )
            .await
            .ok()
            .flatten()
        });
    }
    all_answering_agree(probes.join_all().await)
}

/// True when no answer is "no" and at least one is "yes"; `None` abstains.
fn all_answering_agree(answers: impl IntoIterator<Item = Option<bool>>) -> bool {
    let mut any = false;
    for answer in answers.into_iter().flatten() {
        if !answer {
            return false;
        }
        any = true;
    }
    any
}

/// How long one source may take to answer the tip probe. A refused
/// connection answers at once; a blackholed one would otherwise hold the
/// probe for the HTTP client's whole request timeout.
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// The `--catch-up-from` sources that answered, highest reported tip first
/// (ADR-043). A single fixed source failed whenever it was the node that was
/// down. The tip is the peer's own claim and only orders the attempts: what
/// is imported is still checked against an attested checkpoint, and a source
/// that lies high and then fails is followed by the next one. Probed
/// concurrently; ties keep the order given.
pub(super) async fn rank_catch_up_sources(urls: &[String]) -> Vec<String> {
    let mut probes = tokio::task::JoinSet::new();
    for (order, url) in urls.iter().enumerate() {
        let Ok(source) = RpcBootstrapSource::new(url, tokio::runtime::Handle::current()) else {
            continue;
        };
        probes.spawn(async move {
            let probe = tokio::task::spawn_blocking(move || source.probe_tip_height().ok());
            let tip = tokio::time::timeout(PROBE_TIMEOUT, probe)
                .await
                .ok()
                .and_then(Result::ok)
                .flatten();
            tip.map(|tip| (tip, order))
        });
    }
    let mut answered: Vec<(u64, usize)> = probes.join_all().await.into_iter().flatten().collect();
    answered.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    answered
        .into_iter()
        .map(|(_, order)| urls[order].clone())
        .collect()
}

/// Rounds of probing before a node with no reachable source starts as an
/// ordinary restart, and the pause between them: a peer restarting at the
/// same moment gets a chance to answer.
const PROBE_ROUNDS: u32 = 3;
const PROBE_PAUSE: Duration = Duration::from_secs(5);

/// Catches up from the best source that works (ADR-043): sources are tried
/// in [`rank_catch_up_sources`] order, so one that lies about its tip and
/// then fails costs one attempt. `Ok(None)` when no source answered at all,
/// the cold-boot case; an error only when every answering source failed.
pub(super) async fn catch_up_from_any(
    urls: &[String],
    chain: &Arc<Mutex<Chain>>,
    driver: &mut BftDriver,
    anchor: Anchor,
) -> Result<Option<String>, Box<dyn Error>> {
    let mut ranked = Vec::new();
    for round in 1..=PROBE_ROUNDS {
        ranked = rank_catch_up_sources(urls).await;
        if !ranked.is_empty() || round == PROBE_ROUNDS {
            break;
        }
        tokio::time::sleep(PROBE_PAUSE).await;
    }
    let mut last_error = None;
    // A source that imports nothing may be behind this node, or lying about
    // its tip: try the rest before calling it caught up (pre-audit S-029).
    let mut first_answered = None;
    for url in ranked {
        match catch_up(&url, urls, chain, driver, anchor).await {
            Ok(imported) if imported > 0 => return Ok(Some(url)),
            Ok(_) => {
                first_answered.get_or_insert(url);
            }
            Err(error) => {
                eprintln!("catch-up:    {url} failed: {error}; trying the next source");
                last_error = Some(error);
            }
        }
    }
    if first_answered.is_some() {
        return Ok(first_answered);
    }
    match last_error {
        Some(error) => Err(error),
        None => Ok(None),
    }
}

/// Catches the node up by certificate replay (ADR-052) from the first source
/// that answers, and repeats while the node is still outside the engine's
/// window. Returns the source used and the replayed engine with the frames
/// its opening produced. The engine is a full validator from the start: no
/// checkpoint and no follower mode.
///
/// # Errors
///
/// When no source answers, or a source refuses evidence, or the node cannot
/// reach the window in [`SYNC_ROUNDS`] replays.
pub(super) async fn sync_certificates(
    urls: &[String],
    chain: &Arc<Mutex<Chain>>,
    setup: &BftSetup,
    data_dir: &Path,
) -> Result<(String, BftDriver, Step), Box<dyn Error>> {
    let dir = data_dir.join(BFT_DIR);
    let mut last_error = String::from("no source answered");
    for url in urls {
        let source = RpcBootstrapSource::new(url, tokio::runtime::Handle::current())?;
        for _ in 0..SYNC_ROUNDS {
            // Blocking RPC and disk work, off the async workers. `block_in_place`
            // needs the multi-thread runtime `main` runs on; on a current-thread
            // runtime it panics.
            let synced = tokio::task::block_in_place(|| {
                let mut guard = lock_chain(chain);
                certsync::sync(&mut guard, &source, setup, &dir, now_ms(), certsync::PAGE)
            });
            let synced = match synced {
                Ok(synced) => synced,
                Err(e) => {
                    // Logged per source: a refusal (S-009, a peer behind us) or a
                    // failure on one source is otherwise invisible once a later
                    // source succeeds.
                    eprintln!("catch-up:    certificate sync from {url} refused or failed: {e}");
                    last_error = format!("{url}: {e}");
                    break;
                }
            };
            if synced.skipped > 0 {
                println!(
                    "catch-up:    skipped {} undecodable record(s)",
                    synced.skipped
                );
            }
            let (height, tip, nonce) = {
                let c = lock_chain(chain);
                let nonce = c.get(&c.tip()).map_or(0, |b| b.header.nonce);
                (c.height(), c.tip(), nonce)
            };
            if within_engine_window_of_all(urls, height, tip, nonce).await {
                return Ok((url.clone(), synced.driver, synced.step));
            }
            last_error = format!("{url}: still outside the engine's window after a replay");
        }
    }
    Err(last_error.into())
}

/// Startup catch-up for a node that was down longer than the engine's
/// window (`--catch-up-from`): imports to the peer's checkpoint, then turns
/// the driver into an attested follower so it votes and proposes again.
/// `urls` are every `--catch-up-from` source, asked whether to resume building.
pub(super) async fn catch_up(
    url: &str,
    urls: &[String],
    chain: &Arc<Mutex<Chain>>,
    driver: &mut BftDriver,
    anchor: Anchor,
) -> Result<u64, Box<dyn Error>> {
    // A halted node takes no new finality from anyone (ADR-184).
    if driver.is_halted() {
        println!("catch-up:    this node is halted; importing nothing from {url}");
        return Ok(0);
    }
    // Where this node's own engine and DAG log stand, before any import:
    // what `within_engine_window` must measure the network against.
    let (height, tip, nonce) = {
        let c = lock_chain(chain);
        let nonce = c.get(&c.tip()).map_or(0, |b| b.header.nonce);
        (c.height(), c.tip(), nonce)
    };
    // One epoch per round: each import can carry the chain over a boundary,
    // after which the next committee is the one in state.
    let mut imported = 0;
    loop {
        let (committee, weights) = (driver.committee(), driver.weights());
        let round = catch_up_once(url, chain, (&committee, weights.as_ref()), anchor).await?;
        if round.applied == 0 && round.already_held > 0 {
            // Nothing new in this batch: the blocks are already held, so the
            // loop ends and the next poll will ask again.
            eprintln!(
                "catch-up: {} block(s) from {url} already held; not a fault",
                round.already_held
            );
        }
        imported += round.applied;
        if round.applied == 0 {
            break;
        }
    }
    // Follow attested blocks only when this node's engine cannot derive the
    // gap itself; see `within_engine_window`. Blocks just imported change
    // nothing here: the engine would have derived the same ones, and skips
    // anchors already built.
    if within_engine_window_of_all(urls, height, tip, nonce).await {
        println!(
            "catch-up:    imported {imported}; within the engine's window of {url}; resuming as a full validator"
        );
        return Ok(imported);
    }
    driver.follow_attested(&lock_chain(chain));
    println!(
        "catch-up:    imported {imported} blocks from {url}; following attested blocks (ADR-038)"
    );
    Ok(imported)
}

/// Following rounds that import nothing, or fail, on one source before the
/// follower moves to the next (ADR-043 amendment). Sixty rounds is a minute:
/// long enough that a source with sparse checkpoints is not churned, short
/// enough that a lying or dead source starves a node for a minute, not
/// indefinitely. Every move is logged.
const FOLLOW_ROTATE_AFTER: u32 = 60;

/// The `--catch-up-from` sources a follower reads from, round-robin. Moving
/// between them needs no trust: every block still goes through
/// `catch_up_once`, which checks it against the committee and attested
/// checkpoints, so a source can cost time but never the chain.
pub(super) struct SourceRotation {
    urls: Vec<String>,
    current: usize,
    stalled: u32,
    rotate_after: u32,
}

impl SourceRotation {
    /// Starts on `first`, which is added to the list if absent, so the list
    /// is never empty and [`Self::url`] always resolves.
    pub(super) fn new(mut urls: Vec<String>, first: &str) -> Self {
        let current = if let Some(index) = urls.iter().position(|u| u == first) {
            index
        } else {
            urls.insert(0, first.to_owned());
            0
        };
        Self {
            urls,
            current,
            stalled: 0,
            rotate_after: FOLLOW_ROTATE_AFTER,
        }
    }

    fn url(&self) -> &str {
        &self.urls[self.current]
    }

    /// Records one round. `stalled` is a round that imported nothing while
    /// following, or failed; any other round resets the count. Returns the next
    /// source once `rotate_after` stalled rounds have run in a row.
    fn record(&mut self, stalled: bool) -> Option<String> {
        if !stalled {
            self.stalled = 0;
            return None;
        }
        self.stalled += 1;
        if self.stalled < self.rotate_after {
            return None;
        }
        self.stalled = 0;
        if self.urls.len() < 2 {
            return None;
        }
        self.current = (self.current + 1) % self.urls.len();
        Some(self.url().to_owned())
    }
}

/// Keeps an attested follower at the network's tip: every second, imports
/// the blocks up to the newest checkpoint of the current source. A failed
/// round is reported and retried; the chain is never left half-extended,
/// because each block is inserted whole or not at all. A source that stays
/// stalled is rotated away from ([`SourceRotation`]).
pub(super) async fn follow_loop(
    mut sources: SourceRotation,
    chain: Arc<Mutex<Chain>>,
    genesis_committee: Arc<[VerifyingKey]>,
    status: Arc<Mutex<custom_l1_node::rpc::types::BftStatus>>,
    rescue: tokio::sync::mpsc::Sender<String>,
    trusted: Option<TrustedBlock>,
) {
    let mut url = sources.url().to_owned();
    let mut ticker = tokio::time::interval(FOLLOW_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Until the trusted block is held, certificate replay (which ignores it) is
    // not requested, and the round is anchored to it (B49).
    let mut reached = trusted.is_none();
    // The head a probe last reported, and the rounds until the next probe, so an
    // old tip costs one request per FOLLOW_PROBE_EVERY rounds, not one a second.
    let mut claimed: Option<rejoin::Claimed> = None;
    let mut probe_in: u32 = 0;
    let mut last_error: Option<String> = None;
    // The already-held count last reported, so a batch that keeps finding the
    // same held blocks is said once, not on every poll.
    let mut last_held: Option<u64> = None;
    let mut idle: u32 = 0;
    let mut backoff = ReplayBackoff::new();
    loop {
        ticker.tick().await;
        // Every second only while following. A builder derives its own
        // blocks, and polling a peer's RPC every second regardless made each
        // node a permanent load on its source (KNOWN_ISSUES 20); it still
        // looks now and then, so a builder that fell behind is overtaken and
        // rescued.
        let (following, halted) = {
            let s = status
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (s.follower, s.halted)
        };
        // A halted node imports no attested block (ADR-184); the engine has
        // already said why, once.
        if halted {
            continue;
        }
        if !following {
            idle += 1;
            if idle < BUILDER_FOLLOW_EVERY {
                continue;
            }
        }
        idle = 0;
        // The committee is re-read each round inside `catch_up_once`: the loop
        // outlives the epoch it started in, and a checkpoint is only valid
        // against its own epoch's committee.
        // Text, not the boxed error: the error is not `Send`, and the stuck
        // branch awaits a probe.
        // Staleness is re-checked every round (B49), and only a source's head
        // beyond the window confirms it. The probe runs while the tip is old, at
        // most every FOLLOW_PROBE_EVERY rounds: a halted network looks like this.
        // A halt with no newer head keeps following, with a loud line per probe.
        let old = {
            let c = lock_chain(&chain);
            match rejoin::local_state(&c) {
                Ok(local) => local.is_some_and(|l| rejoin::time_old(l, rejoin::clock_now())),
                Err(e) => {
                    eprintln!("rejoin: state read failed: {e}");
                    true
                }
            }
        };
        if old {
            if probe_in == 0 {
                claimed = rejoin::probe(&url).await;
                probe_in = rejoin::FOLLOW_PROBE_EVERY;
                eprintln!(
                    "rejoin: this follower's tip is older than the unbonding window; source head {claimed:?}. Still following unless a head beyond the window is confirmed"
                );
            }
            probe_in -= 1;
        } else {
            claimed = None;
            probe_in = 0;
        }
        // The guard is decided under the lock and converted to text before any
        // await: the boxed error is not `Send`. A stale follower with no trusted
        // block left to reach stops, and the node exits so it is restarted with one.
        let decided: Result<Anchor, String> = {
            let c = lock_chain(&chain);
            rejoin::track_trusted(&c, trusted, reached).and_then(|now_reached| {
                reached = now_reached;
                rejoin::round_anchor(&c, if reached { None } else { trusted }, claimed)
                    .map_err(|e| e.to_string())
            })
        };
        let anchor = match decided {
            Ok(anchor) => anchor,
            Err(e) => {
                eprintln!("rejoin: this follower stops: {e}");
                return;
            }
        };
        let round = catch_up_once(&url, &chain, (&genesis_committee, None), anchor)
            .await
            .map_err(|e| e.to_string());
        let stalled = match &round {
            Ok(report) => following && report.applied == 0,
            Err(_) => true,
        };
        match &round {
            Ok(report) if report.applied == 0 && report.already_held > 0 => {
                if last_held != Some(report.already_held) {
                    eprintln!(
                        "catch-up: {} block(s) from {url} already held; not a fault",
                        report.already_held
                    );
                    last_held = Some(report.already_held);
                }
            }
            _ => last_held = None,
        }
        match round {
            Ok(report) if following && report.applied == 0 => {
                last_error = None;
                let ours = lock_chain(&chain).height();
                match source_height(&url).await {
                    Some(theirs) if theirs > ours => {
                        let due = backoff.behind();
                        if backoff.stuck == 1 {
                            eprintln!(
                                "catch-up: no checkable checkpoint from {url}; {} behind",
                                theirs - ours
                            );
                        }
                        if let Some(patience) = due {
                            eprintln!(
                                "catch-up: still {} behind after {patience} rounds; replaying certificates from {url}",
                                theirs - ours
                            );
                            // Full means a replay is already queued.
                            // Not while the trusted block is still pending: a
                            // replay would verify against the committee alone.
                            if reached {
                                let _ = rescue.try_send(url.clone());
                            }
                        }
                    }
                    _ => backoff.level(),
                }
            }
            Ok(_) => {
                last_error = None;
                backoff.progress();
            }
            Err(e) => {
                let message = e;
                // Once per distinct failure, not once a second.
                if last_error.as_deref() != Some(message.as_str()) {
                    eprintln!("catch-up: {message}; retrying");
                    last_error = Some(message);
                }
            }
        }
        if let Some(next) = sources.record(stalled) {
            eprintln!(
                "catch-up:    no progress from {url} for {} rounds; rotating to {next}",
                sources.rotate_after
            );
            url = next;
            // The head was measured on the old source. The replay back-off
            // is not reset: it counts this node's stall, not the source's.
            claimed = None;
            probe_in = 0;
        }
    }
}

pub(super) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Transactions not yet handed to the engine, with when this node first saw
/// each, so a share nobody proposed is picked up after [`SHARE_GRACE`].
#[derive(Default)]
pub(super) struct Feed {
    /// Committee size, which decides each validator's share.
    committee: usize,
    /// Validator registrations bonding less than this are never proposed
    /// (`--min-register-bond`). Node policy, not consensus: ADR-039 option 3,
    /// a stopgap against cheap committee capture while one operator
    /// proposes every block. Zero proposes everything.
    min_register_bond: u64,
    /// When each pooled transaction was first seen, and its sender (hashing a
    /// public key per transaction per tick under the pool's read lock is not free).
    first_seen: BTreeMap<[u8; 32], (Instant, [u8; 32])>,
    /// RPC-submitted transactions already gossiped, so the validator whose
    /// share one is hears of it without waiting out the grace period.
    gossiped: std::collections::BTreeSet<[u8; 32]>,
}

impl Feed {
    pub(super) fn new(committee: usize, min_register_bond: u64) -> Self {
        Self {
            committee,
            min_register_bond,
            ..Self::default()
        }
    }

    /// A validator registration bonding less than the floor.
    fn below_floor(&self, tx: &custom_l1_node::core::Transaction) -> bool {
        use custom_l1_node::core::TxKind;
        use custom_l1_node::core::staking_payload::StakingAction;
        matches!(
            &tx.kind,
            TxKind::Staking(action)
                if matches!(**action, StakingAction::Register { bond, .. } if bond < primitive_types::U256::from(self.min_register_bond))
        )
    }

    /// Hands pooled transactions to the engine.
    ///
    /// Every validator receives every gossiped transaction, and if every one
    /// proposed all of them each would be ordered `n` times and deduplicated
    /// at build. So each validator proposes its *share* — the transactions
    /// whose *sender's* first address byte is its index modulo the committee
    /// size — straight away, and anything else only once it has waited
    /// [`SHARE_GRACE`] without appearing in a block: the owner may be down.
    /// Local policy, not consensus; any split gives the same blocks.
    fn feed(&mut self, driver: &mut BftDriver, pools: &[&Mempool]) {
        let Some(me) = driver.validator_id() else {
            return;
        };
        let now = Instant::now();
        for pool in pools {
            let mut refused = Vec::new();
            // Ids, senders and nonces only: cloning every pooled transaction
            // (~13 KB) and re-hashing it on every 100 ms tick made block time
            // grow with the pool (bench-tps, 2026-10-25). Sorted, so one
            // sender's transactions reach the engine in nonce order.
            let mut pending = pool.scan(|id, tx| {
                if driver.is_queued(id) {
                    return None;
                }
                if self.below_floor(tx) {
                    refused.push(*id);
                    return None;
                }
                let sender = self
                    .first_seen
                    .get(id)
                    .map_or_else(|| tx.sender(), |(_, cached)| *cached);
                Some((sender, tx.nonce, *id))
            });
            pending.sort_unstable();
            for (sender, _, id) in pending {
                let (seen, _) = *self.first_seen.entry(id).or_insert((now, sender));
                let mine = proposer_of(&sender, self.committee) == usize::from(me);
                if (mine || now.duration_since(seen) >= SHARE_GRACE)
                    && let Some(tx) = pool.get(&id)
                {
                    driver.submit(&tx);
                }
            }
            for id in &refused {
                eprintln!(
                    "bft: not proposing registration {}: bond below --min-register-bond {}",
                    hex::encode(&id[..8]),
                    self.min_register_bond
                );
            }
            // Removed once logged: left in the pool they would be logged again
            // on every tick (the removal was lost in the oversize change).
            pool.remove_all(&refused);
        }
    }

    fn forget(&mut self, included: &[[u8; 32]]) {
        for id in included {
            self.first_seen.remove(id);
            self.gossiped.remove(id);
        }
    }

    /// Transactions that reached this node over RPC and have not been
    /// gossiped yet. The RPC pool is local; without this only this validator
    /// would ever learn of them, and a transaction outside its share would
    /// wait out [`SHARE_GRACE`] (measured: 3.7 s against 0.75 s in-share).
    fn unannounced(&mut self, rpc_pool: &Mempool) -> Vec<custom_l1_node::core::Transaction> {
        let mut fresh = rpc_pool
            .scan(|id, tx| (!self.gossiped.contains(id)).then(|| (tx.sender(), tx.nonce, *id)));
        // Nonce order, so peers receive a sender's chain in the order it executes.
        fresh.sort_unstable();
        fresh
            .into_iter()
            .filter_map(|(_, _, id)| {
                self.gossiped.insert(id);
                rpc_pool.get(&id)
            })
            .collect()
    }
}

/// Which validator proposes `sender`'s transactions straight away. By sender, not
/// by transaction id: split by id, one account's consecutive nonces landed in
/// different validators' vertices and executed in whatever order the DAG gave
/// them, so about one per block succeeded (bench-tps, 2026-10-25). Kept together
/// and fed in nonce order they execute in the order they were signed. Node
/// policy, not consensus; any split gives valid blocks.
fn proposer_of(sender: &[u8; 32], committee: usize) -> usize {
    usize::from(sender[0]) % committee.max(1)
}

/// Publishes, prunes the pools, and reports what `step` did.
async fn act(
    step: Step,
    network: &NodeHandle,
    pools: &[&Mempool],
    feed: &mut Feed,
    evidence_dir: &Path,
) {
    for frame in step.frames {
        if let Err(error) = network.publish_bft(frame).await {
            // With no peer in the mesh yet every publish fails; a validator
            // alone re-broadcasts on its tick once peers arrive.
            let message = error.to_string();
            if !message.contains("NoPeersSubscribedToTopic")
                && !message.contains("InsufficientPeers")
            {
                eprintln!("bft: publish failed: {error}");
            }
        }
    }
    // Ordered but not executed: no longer queued. Those that can still
    // execute stay pooled, so the next feed proposes them again. Forgetting
    // when they were first seen restarts their share grace, which is what
    // spreads a nonce chain across rounds.
    let dropped = step
        .dropped
        .iter()
        .map(custom_l1_node::Transaction::txid)
        .collect::<Vec<_>>();
    feed.forget(&dropped);
    feed.forget(&step.included);
    // Included entries leave the pools, then a dropped entry that can never
    // execute (stale nonce, a run whose head is gone, a spent share) is
    // removed rather than proposed again, fee-free, next round (independent
    // audit CT-01). State reads only, no signature or proof of work, so it
    // stays cheap on this task (`Mempool::settle_round`). The two pools are
    // linked in `main`, so a run split across them is not taken for a gap.
    for pool in pools {
        pool.settle_round(&step.included, &dropped);
    }
    for id in &step.blocks {
        println!("bft: built block {}", hex::encode(&id[..8]));
    }
    for notice in &step.notices {
        eprintln!("bft: {notice}");
    }
    for evidence in &step.equivocations {
        // A validator process holds no account key, so it cannot file the
        // report itself; it keeps the pair for `l1-wallet report-equivocation`.
        let path = evidence_dir.join(custom_l1_node::consensus::bft::evidence::file_name(
            evidence,
        ));
        let saved = std::fs::create_dir_all(evidence_dir).and_then(|()| {
            std::fs::write(
                &path,
                custom_l1_node::consensus::bft::evidence::to_text(evidence),
            )
        });
        match saved {
            Ok(()) => eprintln!(
                "bft: validator {} equivocated in round {} — evidence saved to {}",
                evidence.first.author,
                evidence.first.round,
                path.display()
            ),
            Err(error) => eprintln!(
                "bft: validator {} equivocated in round {} — evidence NOT saved: {error}",
                evidence.first.author, evidence.first.round
            ),
        }
    }
}

/// Runs DAG-BFT until the process stops.
/// Consensus frames lost because this loop fell behind the network's event
/// channel. They used to vanish without a word; a validator losing votes is
/// one an operator needs to see, even though peers re-send what matters.
#[derive(Default)]
struct Dropped {
    since_report: u64,
    last_report: Option<std::time::Instant>,
}

impl Dropped {
    fn add(&mut self, lost: u64) {
        self.since_report = self.since_report.saturating_add(lost);
        let now = std::time::Instant::now();
        if self
            .last_report
            .is_none_or(|t| now.duration_since(t) >= DROP_REPORT_INTERVAL)
        {
            eprintln!(
                "bft: fell behind and lost {} consensus frame(s); peers re-send what is still needed",
                self.since_report
            );
            self.since_report = 0;
            self.last_report = Some(now);
        }
    }
}

#[allow(clippy::too_many_arguments)] // each is a separate owner: chain, network, pools, engine, rescue
pub(super) async fn bft_loop(
    chain: Arc<Mutex<Chain>>,
    network: NodeHandle,
    rpc_pool: Mempool,
    mut driver: BftDriver,
    opening: Step,
    mut feed: Feed,
    reporting: Reporting,
    rescue: Rescue,
) {
    let Reporting {
        metrics,
        checkpoint,
        status,
        evidence_dir,
    } = reporting;
    let Rescue {
        requests,
        setup,
        data_dir,
    } = rescue;
    let mut requests = requests;
    let mut events = network.subscribe_frames();
    let mut ticker = tokio::time::interval(TICK);
    let gossip_pool = network.mempool().clone();
    let pools = [&gossip_pool, &rpc_pool];
    let mut dropped = Dropped::default();
    act(opening, &network, &pools, &mut feed, &evidence_dir).await;
    loop {
        let step = tokio::select! {
            event = events.recv() => match event {
                Ok(frame) => {
                    // Checked before the chain lock and settled at once: gossip
                    // relays a frame only after this, so a forgery stops at the
                    // first honest node (audit P2P-N1).
                    let check = driver.check_frame(&frame.bytes);
                    if let Err(error) = network.settle_frame(&frame, check).await {
                        eprintln!("bft: could not settle a gossiped frame: {error}");
                    }
                    // The engine would refuse it, or ignore its epoch, anyway.
                    if check != FrameCheck::Authentic {
                        continue;
                    }
                    let mut guard = lock_chain(&chain);
                    driver.on_frame(&mut guard, now_ms(), &frame.bytes)
                }
                Err(RecvError::Lagged(lost)) => {
                    dropped.add(lost);
                    continue;
                }
                Err(RecvError::Closed) => return,
            },
            Some(url) = async {
                match requests.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                // A replay opens a signing engine: never while the listen
                // for another instance of this key is still running (ADR-182).
                if !driver.is_follower() || driver.is_listening() {
                    continue;
                }
                match replay_certificates(&url, &chain, &setup, &data_dir) {
                    Ok((mut replayed, mut opening)) => {
                        // The replacement signs: it keeps watching for
                        // another instance of this key (ADR-182).
                        replayed.adopt_live_watch(
                            &mut driver,
                            &lock_chain(&chain),
                            now_ms(),
                            &mut opening,
                        );
                        driver = replayed;
                        println!(
                            "catch-up:    replayed certificates from {url}; building again at height {}",
                            lock_chain(&chain).height()
                        );
                        Ok(opening)
                    }
                    // A conflicting copy found by the replay halts the node
                    // on disk (ADR-184). This engine keeps running beside it,
                    // so it must adopt the flag now: otherwise it signs on
                    // until the next restart.
                    Err(e) => match driver.adopt_halt() {
                        Some(halted) => {
                            eprintln!("catch-up: certificate replay from {url} failed: {e}");
                            Ok(halted)
                        }
                        None => {
                            eprintln!("catch-up: certificate replay from {url} failed: {e}; still following");
                            continue;
                        }
                    },
                }
            },
            _ = ticker.tick() => {
                for tx in feed.unannounced(&rpc_pool) {
                    // Best effort: a lone node has nobody to tell.
                    let _ = network.publish_transaction(&tx).await;
                }
                feed.feed(&mut driver, &pools);
                let mut guard = lock_chain(&chain);
                driver.on_tick(&mut guard, now_ms())
            }
        };
        // Height read before the book is locked: the two locks are never held together.
        let tip = lock_chain(&chain).height();
        publish_checkpoint(&driver, &checkpoint, tip);
        *status
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = driver.status();
        match step {
            Ok(step) => {
                if !step.blocks.is_empty() {
                    metrics.set_height(lock_chain(&chain).height());
                }
                let now = now_ms();
                for anchor in &step.anchor_times_ms {
                    metrics.record_import();
                    // u64 ms to f64 s: exact below 2^53 ms, i.e. ~285,000 years.
                    #[allow(clippy::cast_precision_loss)]
                    metrics.observe_finality(now.saturating_sub(*anchor) as f64 / 1_000.0);
                }
                act(step, &network, &pools, &mut feed, &evidence_dir).await;
            }
            // A storage fault here means a vote could not be made durable, so
            // it was not sent. Carry on: the next tick retries, and a disk
            // that stays broken is the operator's page, not a reason to sign
            // without a record.
            Err(error) => eprintln!("bft: {error}"),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::{Feed, PROBE_TIMEOUT, all_answering_agree, proposer_of, rank_catch_up_sources};
    use custom_l1_node::core::staking_payload::StakingAction;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn one_source_cannot_make_a_node_resume_building_alone() {
        // A "yes" from the source that served the import is not enough when
        // another source that answers says "no": the node follows instead.
        assert!(!all_answering_agree([Some(true), Some(false)]));
        assert!(!all_answering_agree([Some(false), None]));
        // Unreachable sources abstain rather than veto, so one dead source
        // does not strand a node that is in fact inside the window.
        assert!(all_answering_agree([Some(true), None]));
        // Nobody answered: nothing says the node is inside the window.
        assert!(!all_answering_agree([None, None]));
        assert!(!all_answering_agree(std::iter::empty()));
    }

    #[test]
    fn one_senders_transactions_always_have_one_proposer() {
        // Whatever the nonce or id, the proposer depends on the sender alone.
        for first in 0..=255u8 {
            let mut sender = [0u8; 32];
            sender[0] = first;
            let proposer = proposer_of(&sender, 5);
            assert!(proposer < 5);
            sender[31] = 0xAB; // other address bytes do not move it
            assert_eq!(proposer_of(&sender, 5), proposer);
        }
        // An empty committee is treated as one, not a division by zero.
        assert_eq!(proposer_of(&[9; 32], 0), 0);
    }

    #[test]
    fn senders_are_spread_across_the_committee() {
        let mut counts = [0usize; 5];
        for first in 0..=255u8 {
            let mut sender = [0u8; 32];
            sender[0] = first;
            counts[proposer_of(&sender, 5)] += 1;
        }
        assert!(counts.iter().all(|c| (51..=52).contains(c)), "{counts:?}");
    }

    /// A JSON-RPC peer that answers every request with `tip` as its height.
    async fn peer(tip: u64) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = vec![0u8; 4096];
                let _ = socket.read(&mut buf).await;
                let body = format!(r#"{{"jsonrpc":"2.0","id":0,"result":{tip}}}"#);
                let reply = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(reply.as_bytes()).await;
            }
        });
        url
    }

    /// A URL nothing listens on.
    async fn dead() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        format!("http://{}", listener.local_addr().unwrap())
    }

    /// A peer that accepts the connection and never answers (blackholed).
    async fn silent() -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                held.push(socket);
            }
        });
        url
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_source_behind_this_node_abstains_rather_than_vetoes() {
        // A restarted peer one block behind cannot measure our window; its
        // answer must not send a node that is in fact inside it to follow.
        let behind = peer(8).await;
        assert_eq!(
            super::within_engine_window(&behind, 9, [0; 32], 0).await,
            None
        );
        // So it leaves a "yes" from a source at or above us standing.
        assert!(all_answering_agree([Some(true), None]));
        // A source at our height whose blocks contradict ours still vetoes
        // (the fake answers every block request with a height, not a block).
        let level = peer(9).await;
        assert_eq!(
            super::within_engine_window(&level, 9, [0; 32], 0).await,
            Some(false)
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn catch_up_sources_are_empty_when_no_peer_answers() {
        let urls = vec![dead().await, dead().await];
        assert!(rank_catch_up_sources(&urls).await.is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn catch_up_sources_rank_reachable_peers_by_tip() {
        let (low, high) = (peer(5).await, peer(9).await);
        let urls = vec![dead().await, low.clone(), high.clone()];
        assert_eq!(rank_catch_up_sources(&urls).await, vec![high, low]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_silent_peer_costs_one_probe_timeout_not_the_client_timeout() {
        let live = peer(7).await;
        let urls = vec![silent().await, silent().await, live.clone()];
        let started = std::time::Instant::now();
        assert_eq!(rank_catch_up_sources(&urls).await, vec![live]);
        // Concurrent probes: two silent peers cost one timeout, not two.
        assert!(
            started.elapsed() < PROBE_TIMEOUT * 2,
            "took {:?}",
            started.elapsed()
        );
    }
    use custom_l1_node::core::{Transaction, TxKind};
    use custom_l1_node::crypto::validator_keys::{PUBLIC_KEY_LEN, SIGNATURE_LENGTH};

    fn tx(kind: TxKind) -> Transaction {
        let mut tx = Transaction::new(vec![], vec![], 0);
        tx.kind = kind;
        tx
    }

    fn register(bond: u64) -> Transaction {
        tx(TxKind::Staking(Box::new(StakingAction::Register {
            key: Box::new([0; PUBLIC_KEY_LEN]),
            bond: primitive_types::U256::from(bond),
            commission_bps: 0,
            possession: Box::new([0; SIGNATURE_LENGTH]),
        })))
    }

    #[test]
    fn only_a_registration_below_the_floor_is_held_back() {
        let feed = Feed::new(1, 1_000_000);
        assert!(feed.below_floor(&register(999_999)));
        assert!(!feed.below_floor(&register(1_000_000)));
        // Other staking actions and transfers pass: the floor is about seats.
        let delegate = tx(TxKind::Staking(Box::new(StakingAction::Delegate {
            validator: [1; 32],
            amount: primitive_types::U256::from(1),
        })));
        assert!(!feed.below_floor(&delegate));
        assert!(!feed.below_floor(&tx(TxKind::Transfer)));
    }

    #[test]
    fn a_zero_floor_holds_nothing_back() {
        assert!(!Feed::new(4, 0).below_floor(&register(0)));
    }

    fn rotation(urls: &[&str], rotate_after: u32) -> super::SourceRotation {
        let mut sources =
            super::SourceRotation::new(urls.iter().map(|u| (*u).to_owned()).collect(), urls[0]);
        sources.rotate_after = rotate_after;
        sources
    }

    #[test]
    fn a_lying_first_source_is_left_for_the_honest_second() {
        // The first source imports nothing for `rotate_after` rounds; the
        // second imports (progress), and the node stays on it.
        let mut sources = rotation(&["liar", "honest"], 3);
        assert_eq!(sources.url(), "liar");
        assert!(sources.record(true).is_none());
        assert!(sources.record(true).is_none());
        assert_eq!(sources.record(true).as_deref(), Some("honest"));
        assert_eq!(sources.url(), "honest");
        for _ in 0..100 {
            assert!(sources.record(false).is_none());
        }
        assert_eq!(sources.url(), "honest");
    }

    #[test]
    fn progress_resets_the_stall_count() {
        let mut sources = rotation(&["a", "b"], 3);
        assert!(sources.record(true).is_none());
        assert!(sources.record(true).is_none());
        assert!(sources.record(false).is_none());
        assert!(sources.record(true).is_none());
        assert!(sources.record(true).is_none());
        assert_eq!(sources.url(), "a");
    }

    #[test]
    fn all_sources_lying_rotates_forever_without_panic() {
        // Every source stalls: the node keeps moving round-robin and never
        // runs out of sources or indexes past the list.
        let mut sources = rotation(&["a", "b", "c"], 2);
        let mut moves = 0;
        for _ in 0..600 {
            if let Some(next) = sources.record(true) {
                moves += 1;
                assert!(["a", "b", "c"].contains(&next.as_str()));
            }
        }
        assert_eq!(moves, 300);
    }

    #[test]
    fn a_single_source_is_never_rotated() {
        let mut sources = rotation(&["only"], 1);
        for _ in 0..10 {
            assert!(sources.record(true).is_none());
        }
        assert_eq!(sources.url(), "only");
    }

    #[test]
    fn the_replay_back_off_keeps_growing_across_source_rotations() {
        // L-1: two followers as sources, both ahead and never moving us. The
        // loop's order: back-off first, then rotation. Rescue gaps must double
        // to the cap and rescues must never stop.
        let mut sources = rotation(&["a", "b"], super::FOLLOW_ROTATE_AFTER);
        let mut backoff = super::ReplayBackoff::new();
        let mut rescues = Vec::new();
        let mut rotations = 0;
        for round in 1..=4_000u32 {
            if backoff.behind().is_some() {
                rescues.push(round);
            }
            rotations += u32::from(sources.record(true).is_some());
        }
        assert!(rotations > 60, "{rotations}");
        let gaps: Vec<u32> = std::iter::once(rescues[0])
            .chain(rescues.windows(2).map(|w| w[1] - w[0]))
            .collect();
        assert_eq!(gaps[..7], [10, 20, 40, 80, 160, 320, 320]);
        assert!(gaps.iter().all(|g| *g <= super::STUCK_ROUNDS_MAX));
        assert!(rescues.len() > 12, "rescues keep coming: {rescues:?}");
        backoff.progress();
        assert_eq!(backoff.behind(), None);
        assert_eq!(backoff.patience, super::STUCK_ROUNDS, "progress resets it");
    }

    #[test]
    fn the_starting_source_is_added_when_missing() {
        let sources = super::SourceRotation::new(vec!["a".to_owned()], "b");
        assert_eq!(sources.url(), "b");
        assert_eq!(sources.urls.len(), 2);
    }

    /// Audit NEW-01: the remote-signer channel seed written into a folder that
    /// grants Everyone read on what is created in it must not inherit that
    /// entry; the node's own passphrase rule is the judge.
    #[cfg(windows)]
    #[test]
    fn a_new_signer_identity_in_a_folder_everyone_can_read_is_owner_only() {
        let shared = tempfile::tempdir().unwrap();
        let granted = std::process::Command::new("icacls")
            .arg(shared.path())
            .args(["/grant", "*S-1-1-0:(OI)(CI)R"])
            .status()
            .unwrap();
        assert!(granted.success());
        let path = shared.path().join("signer.identity");
        super::generate_signer_identity(&path).unwrap();
        maya_signer::owner_only::check(&path).unwrap();
        assert_eq!(std::fs::read(&path).unwrap().len(), 64, "hex seed");
    }
}
