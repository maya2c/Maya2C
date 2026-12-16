//! Share mining against a node's `get_mining_work` (ADR-044).
//!
//! Two engines behind one protocol. CPU threads hash in light mode: each digest
//! rebuilds its dataset items from the cache, which is what a validator does to
//! verify a share — slow, and real. `--gpu` (built with the `gpu` feature)
//! holds the full dataset on the device and mixes nonces in batches; see
//! `gpu_share`. Only the hashing differs, never the work, target or payout.
//!
//! With `--json` every line on stdout is one event, for the Hub GUI:
//! `{"event":"work"|"hashrate"|"share"|"idle"|"error", ...}`.

use std::cell::Cell;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use custom_l1_node::core::mining_payload::{MiningShare, WorkKind};
use custom_l1_node::core::payload::TxKind;
use custom_l1_node::core::transaction::{ChainTag, Transaction};
use custom_l1_node::crypto::dag::cache::Cache;
use custom_l1_node::crypto::dag::hashimoto::hashimoto_light;
use custom_l1_node::crypto::dag::registry::{CacheRegistry, DagConfig};
use custom_l1_node::crypto::hybrid::{HybridSigningKey, signing_key_from_seed};
use custom_l1_node::crypto::pow::meets_target;
use custom_l1_node::state::mining::DagProfile;
use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

/// How often the hash rate is reported.
const REPORT_EVERY: Duration = Duration::from_secs(2);
/// How often work is re-fetched; a new epoch replaces the header. Shares
/// mined after their epoch closed are refused, so this stays short.
const REFRESH_EVERY: Duration = Duration::from_secs(3);
/// How long to wait while mining has not opened.
const IDLE_WAIT: Duration = Duration::from_secs(15);
/// Largest JSON-RPC reply the miner will buffer. Real replies are a few hundred
/// bytes; the cap stops a broken or hostile node from growing the miner's memory.
const MAX_RPC_REPLY: u64 = 1 << 20;

/// What the miner was asked to do.
pub struct ShareArgs<'a> {
    pub rpc: &'a str,
    pub key_file: &'a Path,
    pub threads: usize,
    pub json: bool,
    /// Mine on this GPU instead of CPU threads.
    pub gpu: Option<GpuOpts>,
}

/// Which adapter, and how much work per dispatch.
/// Read only by the `gpu` engine; a CPU-only build refuses `--gpu` instead.
#[cfg_attr(not(feature = "gpu"), allow(dead_code))]
#[derive(Clone, Copy, Debug)]
pub struct GpuOpts {
    pub device: usize,
    pub batch: u32,
    pub workgroup_size: u32,
}

/// What does the hashing.
enum Engine {
    Cpu(usize),
    #[cfg(feature = "gpu")]
    Gpu(crate::gpu_share::GpuEngine),
}

impl Engine {
    fn new(args: &ShareArgs<'_>) -> Result<Self, String> {
        match args.gpu {
            None => Ok(Self::Cpu(args.threads.max(1))),
            #[cfg(feature = "gpu")]
            Some(opts) => Ok(Self::Gpu(crate::gpu_share::GpuEngine::new(opts))),
            #[cfg(not(feature = "gpu"))]
            Some(_) => Err("--gpu needs a build with the `gpu` feature: \
                 cargo build --release -p maya2c-gpu-miner --features gpu"
                .into()),
        }
    }

    /// The `start` event's description of this engine.
    fn describe(&self) -> Result<Value, String> {
        match self {
            Self::Cpu(threads) => Ok(json!({"mode": "cpu-light", "threads": threads})),
            #[cfg(feature = "gpu")]
            Self::Gpu(engine) => Ok(json!({"mode": "gpu", "device": engine.adapter_name()?})),
        }
    }
}

#[derive(Deserialize)]
struct Work {
    active: bool,
    epoch: u64,
    header: String,
    target: String,
    /// Empty while mining has not opened, so parsed only for active work.
    dag: String,
    dag_epoch: u64,
    /// Base units, 256-bit (ADR-046): a decimal string on the wire, carried
    /// through to the event stream unchanged.
    #[serde(deserialize_with = "decimal")]
    share_reward: String,
}

/// An amount as the node sends it: a base-10 string (ADR-046), or a JSON
/// number from an older node. Kept as text — the miner never does arithmetic
/// on it, only shows it — so no width is imposed here.
fn decimal<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    use serde::de::Error as _;
    match Value::deserialize(deserializer)? {
        Value::String(text) if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) => {
            Ok(text)
        }
        Value::Number(n) if n.is_u64() => Ok(n.to_string()),
        other => Err(D::Error::custom(format!("not a decimal amount: {other}"))),
    }
}

/// Whether a decimal from [`decimal`] is zero, leading zeros included
/// (`"00"` is zero too).
fn is_zero(text: &str) -> bool {
    text.bytes().all(|b| b == b'0')
}

#[derive(Deserialize)]
struct ChainInfo {
    genesis: String,
}

#[derive(Deserialize)]
struct Account {
    #[serde(deserialize_with = "decimal")]
    balance: String,
    nonce: u64,
}

#[derive(Deserialize)]
struct Submitted {
    txid: String,
}

struct Rpc {
    url: String,
    http: reqwest::blocking::Client,
}

/// One miner's connection: who it pays, which chain it signs for, and the
/// next transaction nonce, kept locally so two shares found in one block
/// do not both claim the account's committed nonce.
struct Session {
    rpc: Rpc,
    key: HybridSigningKey,
    chain: ChainTag,
    address: String,
    json: bool,
    next_nonce: Cell<u64>,
}

impl Rpc {
    fn call<T: for<'de> Deserialize<'de>>(&self, method: &str, params: Value) -> Result<T, String> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let response = self
            .http
            .post(&self.url)
            .json(&body)
            .send()
            .map_err(|e| format!("{method}: {e}"))?;
        let bytes = read_capped(response, MAX_RPC_REPLY).map_err(|e| format!("{method}: {e}"))?;
        let reply: Value = serde_json::from_slice(&bytes).map_err(|e| format!("{method}: {e}"))?;
        if let Some(error) = reply.get("error") {
            return Err(format!("{method}: {}", error["message"]));
        }
        serde_json::from_value(reply["result"].clone()).map_err(|e| format!("{method}: {e}"))
    }
}

/// Reads at most `limit` bytes. One byte past the limit is read so an oversized
/// reply is detected rather than silently truncated into invalid JSON.
fn read_capped(reader: impl std::io::Read, limit: u64) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let mut bytes = Vec::new();
    reader
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > limit {
        return Err(format!("reply is larger than {limit} bytes"));
    }
    Ok(bytes)
}

/// Emits one event: a JSON line, or a readable line for a person.
fn emit(json_mode: bool, event: &Value) {
    if json_mode {
        println!("{event}");
    } else {
        println!("{}", event.to_string().replace(['{', '}', '"'], ""));
    }
}

/// Loads the payout key's seed, or creates one. The address it derives is
/// where shares pay; the file is the wallet, so it is never printed.
fn load_or_create_seed(path: &Path) -> Result<Zeroizing<[u8; 32]>, String> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(seed.as_mut()).map_err(|e| e.to_string())?;
    if let Some(dir) = path.parent() {
        create_private_dir(dir)?;
        crate::key_file::check_folder(dir).map_err(|e| e.to_string())?;
    }
    // Create-or-fail, not check-then-write: whatever is already at the path
    // (an existing key, or a link) is read, never replaced or followed on write.
    let text = Zeroizing::new(hex::encode(seed.as_ref()));
    match crate::key_file::write_new(path, text.as_bytes()) {
        Ok(()) => return Ok(seed),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.to_string()),
    }
    let bytes = crate::key_file::read_existing(path).map_err(|e| e.to_string())?;
    let text = std::str::from_utf8(&bytes).map_err(|_| "key file is not 64 hex characters")?;
    hex::decode_to_slice(text.trim(), seed.as_mut())
        .map_err(|_| "key file is not 64 hex characters".to_string())?;
    Ok(seed)
}

/// Creates the data directory owner-only on Unix, so the umask cannot leave the
/// payout key's folder traversable by other local users.
fn create_private_dir(dir: &Path) -> Result<(), String> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir).map_err(|e| e.to_string())
}

fn decode32(value: &str, what: &str) -> Result<[u8; 32], String> {
    let mut out = [0u8; 32];
    hex::decode_to_slice(value, &mut out).map_err(|_| format!("{what} is not 32 hex bytes"))?;
    Ok(out)
}

/// Runs until the process is stopped.
///
/// # Errors
///
/// An unreadable key file or an unreachable node at startup.
pub fn run(args: &ShareArgs<'_>) -> Result<(), String> {
    let rpc = Rpc {
        url: args.rpc.to_string(),
        http: reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|e| e.to_string())?,
    };
    let seed = load_or_create_seed(args.key_file)?;
    let key = signing_key_from_seed(&seed).map_err(|e| e.to_string())?;
    let address = hex::encode(key.address());
    let info: ChainInfo = rpc.call("get_chain_info", json!([]))?;
    let chain = ChainTag::from_genesis(decode32(&info.genesis, "genesis")?);
    let session = Session {
        rpc,
        key,
        chain,
        address,
        json: args.json,
        next_nonce: Cell::new(0),
    };
    let mut engine = Engine::new(args)?;
    let mut start = engine.describe()?;
    start["event"] = "start".into();
    start["address"] = session.address.clone().into();
    session.emit(&start);

    let mut caches: Option<(DagProfile, u64, Arc<Cache>)> = None;
    loop {
        let work: Work = match session
            .rpc
            .call("get_mining_work", json!([session.address]))
        {
            Ok(work) => work,
            Err(error) => {
                session.emit(&json!({"event": "error", "message": error}));
                thread::sleep(IDLE_WAIT);
                continue;
            }
        };
        if !work.active {
            session.emit(&json!({"event": "idle",
                "reason": "mining opens at the first epoch boundary"}));
            thread::sleep(IDLE_WAIT);
            continue;
        }
        if is_zero(&work.share_reward) {
            session.emit(&json!({"event": "idle", "epoch": work.epoch,
                "reason": "this epoch's miner budget is spent; waiting for the next epoch"}));
            thread::sleep(REFRESH_EVERY);
            continue;
        }
        let dag: DagProfile = serde_json::from_value(json!(work.dag))
            .map_err(|e| format!("get_mining_work dag {:?}: {e}", work.dag))?;
        let cache = cache_for(&mut caches, dag, work.dag_epoch)?;
        session.emit(
            &json!({"event": "work", "epoch": work.epoch, "target": work.target,
            "share_reward": work.share_reward}),
        );
        if let Err(error) = session.mine_epoch(&work, dag, &cache, &mut engine) {
            session.emit(&json!({"event": "error", "message": error}));
            thread::sleep(IDLE_WAIT);
        }
    }
}

fn cache_for(
    slot: &mut Option<(DagProfile, u64, Arc<Cache>)>,
    dag: DagProfile,
    epoch: u64,
) -> Result<Arc<Cache>, String> {
    if let Some((d, e, cache)) = slot
        && *d == dag
        && *e == epoch
    {
        return Ok(Arc::clone(cache));
    }
    let registry = CacheRegistry::new(DagConfig {
        params: dag.params(),
        activation_height: 0,
        activation_target: [0xff; 32],
    });
    let cache = registry.cache_for_epoch(epoch).map_err(|e| e.to_string())?;
    *slot = Some((dag, epoch, Arc::clone(&cache)));
    Ok(cache)
}

impl Session {
    fn emit(&self, event: &Value) {
        emit(self.json, event);
    }

    /// Hashes one epoch's header until the node hands out different work.
    fn mine_epoch(
        &self,
        work: &Work,
        dag: DagProfile,
        cache: &Arc<Cache>,
        engine: &mut Engine,
    ) -> Result<(), String> {
        let header = decode32(&work.header, "header")?;
        let target = decode32(&work.target, "target")?;
        let stop = Arc::new(AtomicBool::new(false));
        let hashes = Arc::new(AtomicU64::new(0));
        let (found_tx, found_rx) = mpsc::channel::<u64>();
        let mut start = [0u8; 8];
        getrandom::fill(&mut start).map_err(|e| e.to_string())?;
        let base = u64::from_le_bytes(start);
        // Shares of the closed epoch were evicted from the pool, so nonces
        // handed to them never land; restart from the chain's count or every
        // later share waits behind the gap.
        self.next_nonce.set(0);
        let failure = Arc::new(std::sync::Mutex::new(None::<String>));

        let workers = match engine {
            Engine::Cpu(threads) => cpu_workers(
                *threads, base, header, target, &stop, &hashes, &found_tx, cache,
            ),
            #[cfg(feature = "gpu")]
            Engine::Gpu(gpu) => {
                let lane = crate::gpu_share::Lane {
                    header,
                    target,
                    base,
                    stop: Arc::clone(&stop),
                    hashes: Arc::clone(&hashes),
                    found: found_tx.clone(),
                    failure: Arc::clone(&failure),
                };
                vec![gpu.spawn(dag, work.dag_epoch, cache, lane)?]
            }
        };
        drop(found_tx);
        #[cfg(not(feature = "gpu"))]
        let _ = dag;

        self.watch(work, &hashes, &found_rx, &stop);
        stop.store(true, Ordering::Relaxed);
        for worker in workers {
            let _ = worker.join();
        }
        let failed = failure.lock().ok().and_then(|mut slot| slot.take());
        failed.map_or(Ok(()), Err)
    }
}

/// CPU light-mode workers, interleaving nonces from `base`.
#[allow(clippy::too_many_arguments)]
fn cpu_workers(
    threads: usize,
    base: u64,
    header: [u8; 32],
    target: [u8; 32],
    stop: &Arc<AtomicBool>,
    hashes: &Arc<AtomicU64>,
    found_tx: &mpsc::Sender<u64>,
    cache: &Arc<Cache>,
) -> Vec<thread::JoinHandle<()>> {
    let stride = threads as u64;
    (0..stride)
        .map(|lane| {
            let (stop, hashes, found, cache) = (
                Arc::clone(stop),
                Arc::clone(hashes),
                found_tx.clone(),
                Arc::clone(cache),
            );
            thread::spawn(move || {
                let mut nonce = base.wrapping_add(lane);
                while !stop.load(Ordering::Relaxed) {
                    let digest = hashimoto_light(&cache, &header, nonce).result;
                    hashes.fetch_add(1, Ordering::Relaxed);
                    if meets_target(&digest, &target) && found.send(nonce).is_err() {
                        return;
                    }
                    nonce = nonce.wrapping_add(stride);
                }
            })
        })
        .collect()
}

impl Session {
    /// Reports the rate, submits found shares, and returns when work changes
    /// or a worker stops on its own (a GPU failure sets `stop`).
    fn watch(
        &self,
        work: &Work,
        hashes: &AtomicU64,
        found: &mpsc::Receiver<u64>,
        stop: &AtomicBool,
    ) {
        let (mut last_report, mut last_refresh) = (Instant::now(), Instant::now());
        let mut counted = 0u64;
        while !stop.load(Ordering::Relaxed) {
            if let Ok(nonce) = found.recv_timeout(Duration::from_millis(200))
                && !self.submit(work, nonce)
            {
                // A refusal usually means the epoch closed or its budget is
                // spent: look now rather than hashing stale work.
                last_refresh = Instant::now()
                    .checked_sub(REFRESH_EVERY)
                    .unwrap_or(last_refresh);
            }
            if last_report.elapsed() >= REPORT_EVERY {
                let total = hashes.load(Ordering::Relaxed);
                // Display only: a rate for a person, never a consensus value.
                #[allow(clippy::cast_precision_loss)]
                let rate = (total - counted) as f64 / last_report.elapsed().as_secs_f64();
                self.emit(&json!({"event": "hashrate", "hps": rate, "total": total}));
                (counted, last_report) = (total, Instant::now());
            }
            if last_refresh.elapsed() >= REFRESH_EVERY {
                last_refresh = Instant::now();
                match self
                    .rpc
                    .call::<Work>("get_mining_work", json!([self.address]))
                {
                    // Same header but nothing left to pay: stop hashing too.
                    Ok(next)
                        if next.active
                            && next.header == work.header
                            && !is_zero(&next.share_reward) => {}
                    Ok(_) => return,
                    Err(error) => self.emit(&json!({"event": "error", "message": error})),
                }
            }
        }
    }

    /// Signs and sends one share. The node checks the work before the
    /// signature, so a refused share costs it 2 ms; the reason is reported,
    /// never retried. Returns whether the node accepted it.
    fn submit(&self, work: &Work, nonce: u64) -> bool {
        let result = self
            .rpc
            .call::<Account>("get_balance", json!([self.address]))
            .and_then(|account| {
                let tx_nonce = account.nonce.max(self.next_nonce.get());
                let mut tx = Transaction::new(vec![], vec![], tx_nonce);
                tx.kind = TxKind::MiningShare(MiningShare {
                    kind: WorkKind::DagPow,
                    epoch: work.epoch,
                    nonce,
                });
                tx.sign(&self.key, &self.chain).map_err(|e| e.to_string())?;
                let sent: Submitted = self
                    .rpc
                    .call("send_raw_transaction", json!([hex::encode(tx.to_bytes())]))?;
                self.next_nonce.set(tx_nonce + 1);
                Ok((sent.txid, account.balance))
            });
        let accepted = result.is_ok();
        let event = match result {
            Ok((txid, balance)) => json!({"event": "share", "accepted": true, "txid": txid,
                "reward": work.share_reward, "balance": balance, "epoch": work.epoch}),
            Err(reason) => json!({"event": "share", "accepted": false, "reason": reason,
                "epoch": work.epoch}),
        };
        self.emit(&event);
        accepted
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn a_new_key_file_is_created_once_and_read_back_the_same() {
        let dir = std::env::temp_dir().join(format!("maya-miner-key-{}", std::process::id()));
        let path = dir.join("miner.key");
        let first = load_or_create_seed(&path).unwrap();
        let again = load_or_create_seed(&path).unwrap();
        assert_eq!(*first, *again);
        assert_ne!(*first, [0u8; 32]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_new_key_file_is_owner_only_whatever_the_umask() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("maya-miner-mode-{}", std::process::id()));
        let path = dir.join("miner.key");
        load_or_create_seed(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        std::fs::remove_dir_all(dir).unwrap();
        assert_eq!(
            mode & 0o077,
            0,
            "key file is readable by group or others: {mode:o}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn a_new_key_file_has_no_inherited_access_on_windows() {
        let dir = std::env::temp_dir().join(format!("maya-miner-seed-acl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("miner.key");
        load_or_create_seed(&path).unwrap();
        let out = std::process::Command::new("icacls")
            .arg(&path)
            .output()
            .unwrap();
        std::fs::remove_dir_all(dir).unwrap();
        let acl = String::from_utf8_lossy(&out.stdout);
        // One line per entry, each `principal:(rights)`; `(I)` marks inherited.
        assert_eq!(acl.matches(":(").count(), 1, "expected one entry:\n{acl}");
        assert!(!acl.contains("(I)"), "an inherited entry survived:\n{acl}");
    }

    #[test]
    fn an_oversized_rpc_reply_is_refused_before_it_is_parsed() {
        assert_eq!(read_capped(&b"{}"[..], 8).unwrap(), b"{}".to_vec());
        assert!(read_capped(&[b' '; 9][..], 8).is_err());
    }

    #[test]
    fn a_damaged_key_file_is_refused_not_replaced() {
        let dir = std::env::temp_dir().join(format!("maya-miner-bad-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("miner.key");
        std::fs::write(&path, "not hex").unwrap();
        assert!(load_or_create_seed(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "not hex");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A folder only this account can use, holding a valid key the "attacker" knows.
    fn dir_with_known_key(name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("maya-miner-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        create_private_dir(&dir).unwrap();
        let known = dir.join("known.key");
        crate::key_file::write_new(&known, "ab".repeat(32).as_bytes()).unwrap();
        (dir, known)
    }

    #[cfg(unix)]
    #[test]
    fn a_planted_link_to_a_known_key_is_refused_not_loaded() {
        let (dir, known) = dir_with_known_key("planted-link");
        let path = dir.join("miner.key");
        std::os::unix::fs::symlink(&known, &path).unwrap();
        let result = load_or_create_seed(&path);
        std::fs::remove_dir_all(dir).unwrap();
        assert!(
            result.is_err(),
            "a key read through a planted link was loaded"
        );
    }

    #[cfg(windows)]
    #[test]
    fn a_planted_link_to_a_known_key_is_refused_not_loaded() {
        let (dir, known) = dir_with_known_key("planted-link");
        let path = dir.join("miner.key");
        if let Err(e) = std::os::windows::fs::symlink_file(&known, &path) {
            // Creating links needs Developer Mode or admin; nothing to check without one.
            eprintln!("skipped: cannot create a symlink here: {e}");
            std::fs::remove_dir_all(dir).unwrap();
            return;
        }
        let result = load_or_create_seed(&path);
        std::fs::remove_dir_all(dir).unwrap();
        assert!(
            result.is_err(),
            "a key read through a planted link was loaded"
        );
    }

    #[cfg(unix)]
    #[test]
    fn an_existing_key_others_can_read_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, known) = dir_with_known_key("open-key");
        std::fs::set_permissions(&known, std::fs::Permissions::from_mode(0o640)).unwrap();
        let result = load_or_create_seed(&known);
        std::fs::remove_dir_all(dir).unwrap();
        assert!(result.is_err(), "a group-readable key was accepted");
    }

    #[cfg(unix)]
    #[test]
    fn a_key_folder_others_can_write_into_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, known) = dir_with_known_key("open-dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o770)).unwrap();
        let existing = load_or_create_seed(&known);
        let fresh = load_or_create_seed(&dir.join("fresh.key"));
        let created = dir.join("fresh.key").exists();
        std::fs::remove_dir_all(dir).unwrap();
        assert!(
            existing.is_err(),
            "a key in a group-writable folder was accepted"
        );
        assert!(
            fresh.is_err() && !created,
            "a key was created in a group-writable folder"
        );
    }
}
