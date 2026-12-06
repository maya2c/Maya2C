//! Persistent account state backed by `RocksDB`.
//!
//! ## Atomicity model
//!
//! Block execution never writes to `RocksDB` incrementally. Every mutation lands
//! first in an in-memory overlay; only after *all* transactions in the block
//! have passed validation is that overlay flushed as a single
//! [`rocksdb::WriteBatch`]. A failure at any transaction returns `Err` before
//! the batch is ever handed to the database, so a rejected block leaves state
//! byte-for-byte unchanged. There is no partial application and nothing to undo.
//!
//! The overlay is also what makes intra-block double-spend detection work: each
//! transaction reads the effects of its predecessors in the same block, not the
//! stale on-disk values.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, OnceLock};

use crate::config::StorageConfig;
use crate::state::fees::MAX_BLOCK_BYTES;
use maya_crypto_pq::agility::SuitePolicy;
use maya_dex::batch::SwapIntent;
use maya_dex::types::PairId;
use maya_ledger_math as ledger_math;
use primitive_types::U256;
use rocksdb::{BlockBasedOptions, Cache, DB, IteratorMode, Options, WriteBatch};

use crate::core::block::{block_wire_len, transaction_wire_len, warmup_len};
use crate::core::payload::ChannelId;
use crate::core::{Block, ChainTag, Transaction};
use crate::error::{NodeError, Result};
use crate::state::account::{ACCOUNT_LEN, Account, Address};
use crate::state::balance_changes;
use crate::state::channel::ChannelRecord;
use crate::state::context::BlockContext;
use crate::state::merkle::{HASH_LEN, account_leaf, merkle_path, merkle_root};
use crate::state::proof::{AccountProof, LayerDigest, StateLayer};
use crate::state::root_cache;
use crate::state::shielded::ShieldedPool;
use crate::state::undo::{RecordUndo, UndoEntry, UndoRecord};

/// Key prefix for account records.
pub(crate) const ACCOUNT_PREFIX: &[u8] = b"acct:";

/// Key prefix for per-block undo journals.
pub(crate) const UNDO_PREFIX: &[u8] = b"undo:";

/// Key prefix for channel records.
pub(crate) const CHANNEL_PREFIX: &[u8] = b"chan:";

/// Key prefix for deployed contract code.
pub(crate) const CODE_PREFIX: &[u8] = b"code:";

/// Key prefix for contract storage: `cstate:<contract_id><key>`.
pub(crate) const CSTATE_PREFIX: &[u8] = b"cstate:";

/// Key prefix for spent shielded nullifiers.
///
/// One key per nullifier rather than a single set blob: double-spend detection
/// is then a point lookup, and the set only ever grows.
pub(crate) const NULLIFIER_PREFIX: &[u8] = b"null:";

/// Key holding the serialized shielded pool.
pub(crate) const POOL_KEY: &[u8] = b"shld:pool";

/// One block's staged contract storage, keyed by contract then key.
pub(crate) type StagedContractStorage = BTreeMap<(ChannelId, Vec<u8>), Vec<u8>>;

/// Committed contract storage keys this block's applied calls have read,
/// keyed by contract then key: a later read of one is warm (GAS-4).
pub(crate) type BlockStorageReads = BTreeSet<(ChannelId, Vec<u8>)>;

/// Staged mutations for one block.
///
/// Both maps are ordered so the Merkle root is a function of content rather
/// than of the order transactions happened to touch things.
#[derive(Clone, Debug, Default)]
pub(crate) struct Overlay {
    /// Accounts written by this block.
    pub(crate) accounts: BTreeMap<Address, Account>,
    /// Channel records created or modified by this block.
    pub(crate) channels: BTreeMap<ChannelId, ChannelRecord>,
    /// Contract code deployed by this block.
    pub(crate) code: BTreeMap<ChannelId, Vec<u8>>,
    /// Contract storage written by this block, keyed by contract then key.
    ///
    /// Shared, not owned: a contract call's host reads this block's earlier
    /// writes through it instead of copying them, and a builder trial's
    /// clone of the overlay is one reference count (PR #549 review: both
    /// copies were O(entries) work no gas price saw). Written through
    /// `Arc::make_mut`, which copies only while another clone is alive.
    pub(crate) contract_storage: Arc<StagedContractStorage>,
    /// Nullifiers spent by this block.
    ///
    /// Checked alongside the committed set, so two joinsplits in one block
    /// cannot spend the same note — the on-disk set would not show the first
    /// spend until after the batch lands.
    pub(crate) nullifiers: BTreeSet<[u8; HASH_LEN]>,
    /// Working copy of the shielded pool, loaded on the block's first
    /// joinsplit and left untouched by blocks that have none.
    pub(crate) shielded: Option<ShieldedPool>,
    /// Joinsplits staged so far, for the per-block verification budget.
    pub(crate) joinsplits: usize,
    /// Mining shares staged so far, against the per-block cap (ADR-044).
    pub(crate) mining_shares: u64,
    /// Every record the trading subsystem wrote, keyed by its storage key.
    /// `None` is a deletion.
    ///
    /// One generic map rather than five typed ones — assets, balances, pools,
    /// orders, and the order index. The three commit paths below have to write
    /// identically, and the note above `write_overlay` already records what
    /// happened the last time the number of state kinds grew. Five more maps
    /// would be five more chances for one path to forget one.
    ///
    /// Everything in it lives under the `d:` prefix, so it is also exactly what
    /// the state root and the undo journal need to fold over.
    pub(crate) records: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    /// Swaps staged against each pool, waiting for the end-of-block batch.
    ///
    /// Block-local and never persisted: a swap either settles before the block
    /// commits or is refunded before it commits. There is nothing here for a
    /// later block to find.
    pub(crate) swaps: BTreeMap<PairId, Vec<SwapIntent>>,
    /// Pools whose book or batch this block touched, and which therefore need
    /// an end-of-block pass. Ordered, so the pass visits them identically on
    /// every node.
    pub(crate) touched_pairs: BTreeSet<PairId>,
    /// Order fills produced so far, against the per-block ceiling.
    pub(crate) fills: usize,
    /// The VRF output proved for this block, if a valid proof arrived.
    ///
    /// Staged rather than folded where the transaction sits, because the
    /// accumulator must advance exactly once per block. Folding at the
    /// transaction would make the beacon a function of how many beacon
    /// transactions a miner chose to include.
    pub(crate) beacon_output: Option<Vec<u8>>,
    /// Feed submissions staged so far, against the per-block ceiling.
    ///
    /// Each carries up to a quorum of post-quantum signatures, so this is the
    /// bound on the most expensive verification work a block can demand.
    pub(crate) feed_submissions: usize,
    /// Governance transactions staged so far, against the per-block ceiling.
    pub(crate) governance_actions: usize,
    /// Whether this block has already credited its work to somebody.
    ///
    /// A block represents one unit of work, so it credits one beneficiary.
    /// Admitting a second claim would let a miner mint voting weight out of a
    /// single proof of work.
    pub(crate) work_claimed: bool,
    /// Envelopes this block has accepted, against the per-block ceiling.
    pub(crate) sealed_envelopes: usize,
    /// Decryption shares this block has accepted, against the per-block
    /// ceiling. Each one carries a proof every node verifies.
    pub(crate) reveal_shares: usize,
    /// Envelopes this block opened.
    ///
    /// Counted for the metric and for tests. It is deliberately not a ceiling:
    /// how many envelopes come due at a height was fixed up to
    /// `MAX_REVEAL_DELAY` blocks ago, so refusing to open some of them now
    /// would make the reveal a function of the block rather than of the
    /// commitment. `MAX_SEALED_PER_BLOCK` is where the queue is bounded.
    pub(crate) revealed: usize,
    /// The executing block's difficulty target.
    ///
    /// Staged here rather than added to `BlockContext` because it is needed by
    /// exactly one operation — crediting a work claim — and widening the
    /// context that every state transition takes would put a field in front of
    /// every reader for the sake of one.
    pub(crate) difficulty_target: [u8; HASH_LEN],
    /// Base fee owed by this block's transactions so far, to be burned at the
    /// end of the block (ADR-029). Zero where fees are not configured.
    pub(crate) fee_burn: U256,
    /// Serialized bytes of this block's transactions so far: what the next
    /// base fee steps from.
    pub(crate) fee_bytes: u64,
    /// The root-cache plan the accounts root came from (ADR-062a), so the
    /// commit stages the writes it already computed rather than walking the
    /// tree again. Set by `root_with_overlay`; checked against the write
    /// generation and the account changes before it is used.
    pub(crate) root_plan: Option<root_cache::Plan>,
    /// Contract gas this block has spent, calls and deployments together,
    /// against `vm.max_block_gas` (ADR-142, GAS-2).
    pub(crate) vm_gas: u64,
    /// Contracts already called in this block, compiled. A later call to one
    /// is warm (GAS-3): it reuses this module rather than compiling again, so
    /// the price follows the work regardless of any cache. Block-local.
    pub(crate) vm_modules: BTreeMap<ChannelId, maya_vm::Compiled>,
    /// Committed storage keys this block's applied calls have read. A later
    /// read of one is warm; the block's first is cold and pays
    /// `STORAGE_COLD_READ_FUEL` (GAS-4). Only calls that applied add to it,
    /// so a builder and a validator of the same block agree on it. Shared
    /// like `contract_storage`, so a call's host reads it without a copy.
    pub(crate) vm_reads: Arc<BlockStorageReads>,
    /// True while `settle_sealed` runs revealed actions. `vm_gas` then counts
    /// the revealed actions' own budget, `sealed_gas_budget` (GAS-2), not
    /// the plaintext transactions'.
    pub(crate) revealing: bool,
}

impl Overlay {
    pub(crate) fn new() -> Self {
        Self::default()
    }
}

fn storage_err(e: rocksdb::Error) -> NodeError {
    NodeError::Storage(e.to_string())
}

/// What every preview and apply returns once a cache repair found that this
/// node committed roots a full rebuild refutes (`StateDB::cache_refuted`).
fn diverged() -> NodeError {
    NodeError::Storage(
        "sparse root cache: blocks this node committed carry state roots a full rebuild \
         refutes; re-sync required (ADR-062a)"
            .to_string(),
    )
}

/// Where `StateDB::root_from` takes a sparse accounts root from (ADR-062a).
/// Both sources give the same value; they differ in cost. The periodic
/// node-by-node check of the cache is not a source: it runs on its own
/// thread (`root_cache::background`, owner decision 9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RootSource {
    /// A build over every account: the reference.
    Full,
    /// The root cache when it is valid.
    Cache,
}

/// `overlay`'s account writes as root-cache changes, in address order.
fn account_changes(overlay: &Overlay) -> Vec<root_cache::Change> {
    overlay
        .accounts
        .iter()
        .map(|(address, account)| (*address, Some(account.encode())))
        .collect()
}

fn account_key(address: &Address) -> Vec<u8> {
    let mut key = Vec::with_capacity(ACCOUNT_PREFIX.len() + address.len());
    key.extend_from_slice(ACCOUNT_PREFIX);
    key.extend_from_slice(address);
    key
}

pub(crate) fn code_key(contract: &ChannelId) -> Vec<u8> {
    let mut key = Vec::with_capacity(CODE_PREFIX.len() + contract.len());
    key.extend_from_slice(CODE_PREFIX);
    key.extend_from_slice(contract);
    key
}

pub(crate) fn contract_storage_key(contract: &ChannelId, storage_key: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(CSTATE_PREFIX.len() + contract.len() + storage_key.len());
    key.extend_from_slice(CSTATE_PREFIX);
    key.extend_from_slice(contract);
    key.extend_from_slice(storage_key);
    key
}

/// Prefix under which one contract's storage lives.
pub(crate) fn contract_storage_prefix(contract: &ChannelId) -> Vec<u8> {
    let mut key = Vec::with_capacity(CSTATE_PREFIX.len() + contract.len());
    key.extend_from_slice(CSTATE_PREFIX);
    key.extend_from_slice(contract);
    key
}

pub(crate) fn channel_key(channel_id: &ChannelId) -> Vec<u8> {
    let mut key = Vec::with_capacity(CHANNEL_PREFIX.len() + channel_id.len());
    key.extend_from_slice(CHANNEL_PREFIX);
    key.extend_from_slice(channel_id);
    key
}

pub(crate) fn nullifier_key_bytes(nullifier: &[u8; HASH_LEN]) -> Vec<u8> {
    let mut key = Vec::with_capacity(NULLIFIER_PREFIX.len() + nullifier.len());
    key.extend_from_slice(NULLIFIER_PREFIX);
    key.extend_from_slice(nullifier);
    key
}

/// Hashes one stored record into a Merkle leaf.
///
/// Length-prefixed on the key, so a key and value cannot be re-cut into a
/// different pair that hashes the same — the concatenation `ab‖c` and `a‖bc`
/// are one string otherwise, and two different states would share a root.
pub(crate) fn record_leaf(entry: (&Vec<u8>, &Vec<u8>)) -> [u8; HASH_LEN] {
    record_leaf_bytes(entry.0, entry.1)
}

/// [`record_leaf`] over borrowed bytes, for leaves hashed from a database
/// iterator or a write batch without copying the pair first.
pub(crate) fn record_leaf_bytes(key: &[u8], value: &[u8]) -> [u8; HASH_LEN] {
    let mut hasher = blake3::Hasher::new_derive_key("maya aux record leaf v1");
    hasher.update(&(key.len() as u64).to_le_bytes());
    hasher.update(key);
    hasher.update(value);
    *hasher.finalize().as_bytes()
}

pub(crate) fn undo_key(block_id: &[u8; HASH_LEN]) -> Vec<u8> {
    let mut key = Vec::with_capacity(UNDO_PREFIX.len() + block_id.len());
    key.extend_from_slice(UNDO_PREFIX);
    key.extend_from_slice(block_id);
    key
}

/// Persistent account state.
pub struct StateDB {
    /// Shared so a contract call's host can read storage one key at a time
    /// (ADR-142): wasmtime's store needs a `'static` host, which a borrow is not.
    db: Arc<DB>,
    /// The one VM every contract call and deployment on this state runs on,
    /// built on first use. One engine, so a module compiled for one call in a
    /// block can be run by the next (`Overlay::vm_modules`).
    vm: OnceLock<maya_vm::Vm>,
    /// Signatures already verified, shared by mempool admission, the DAG-BFT
    /// builder and block application (`state::verified`).
    verified: crate::state::verified::VerifiedCache,
    /// The last block preview, reused when that block is applied unchanged
    /// (`state::preview`), and the write generation it is checked against.
    preview: crate::state::preview::PreviewCache,
    /// The genesis block id of the chain this state is bound to.
    /// Set once on initialization and required for all transaction verification
    /// (ADR-036: chain-bound signatures).
    chain_tag: OnceLock<ChainTag>,
    /// DAG caches for mining shares (ADR-044), built on the first share so a
    /// chain that does not mine never pays for one.
    pub(crate) mining_dag: OnceLock<std::sync::Arc<crate::crypto::dag::registry::CacheRegistry>>,
    /// What the sparse root cache did since open (ADR-062a), and the
    /// periodic background check of both caches (`root_cache::background`).
    root_cache: root_cache::Counters,
    /// The contracts layer's leaves between blocks (`state::contracts_root`).
    pub(crate) contracts_root: crate::state::contracts_root::ContractsRoot,
    /// The root the last checked block this process committed declared, and
    /// the write generation its commit left: committed state is that block's
    /// post-state while the generation has not moved since. What a cache
    /// repair compares the full rebuild with (`StateDB::cache_refuted`).
    declared_tip: std::sync::Mutex<Option<(u64, [u8; HASH_LEN])>>,
    /// Share proofs of work hashed (`StateDB::share_proofs`): a diagnostic,
    /// never read by consensus.
    pub(crate) share_proofs: std::sync::atomic::AtomicU64,
}

impl StateDB {
    /// Opens (or creates) a state database at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Storage`] if the database cannot be opened.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self> {
        Self::open_tuned(path, &StorageConfig::default())
    }

    /// Opens the database with explicit engine tuning.
    ///
    /// # Why this exists
    ///
    /// [`StateDB::open`] used `Options::default()`, which leaves `RocksDB`'s own
    /// defaults in place — and `RocksDB`'s default block cache is 8 MiB. On a
    /// chain-state database that means almost every account read reaches the
    /// disk, and the node's throughput becomes a reading of storage latency
    /// rather than of anything it decided.
    ///
    /// The values come from `config.toml`, because the right ones depend on the
    /// chain's size and the node's traffic — properties of a deployment, not of
    /// the software.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Storage`] if the database cannot be opened.
    pub fn open_tuned<P: AsRef<Path>>(path: P, storage: &StorageConfig) -> Result<Self> {
        let mut opts = Options::default();
        opts.create_if_missing(true);

        // A shared block cache, sized by configuration. `LruCache` rather than
        // the default: the default is not just small, it is per-column-family,
        // and one shared cache is what makes the configured number mean the
        // total the process will use.
        let mut block_opts = BlockBasedOptions::default();
        let cache = Cache::new_lru_cache(storage.block_cache_mib * 1024 * 1024);
        block_opts.set_block_cache(&cache);
        // Index and filter blocks in the cache too, so the configured figure is
        // the real ceiling rather than the ceiling plus an unbounded amount of
        // metadata.
        block_opts.set_cache_index_and_filter_blocks(true);
        // No bloom filter. One was tried for absent-key reads (ADR-142
        // review) and measured: with the cache too small to keep a whole-file
        // filter, every lookup reread it, 580 us a hit against 73 us without
        // (`cold_point_reads_against_the_read_price`). The cold-read price
        // covers the read without one.
        opts.set_block_based_table_factory(&block_opts);

        opts.set_write_buffer_size(storage.write_buffer_mib * 1024 * 1024);
        opts.set_max_open_files(storage.max_open_files);

        let db = DB::open(&opts, path).map_err(storage_err)?;
        Ok(Self {
            db: Arc::new(db),
            vm: OnceLock::new(),
            verified: crate::state::verified::VerifiedCache::default(),
            preview: crate::state::preview::PreviewCache::default(),
            chain_tag: OnceLock::new(),
            mining_dag: OnceLock::new(),
            root_cache: root_cache::Counters::default(),
            contracts_root: crate::state::contracts_root::ContractsRoot::default(),
            declared_tip: std::sync::Mutex::new(None),
            share_proofs: std::sync::atomic::AtomicU64::new(0),
        })
    }

    /// Binds this state database to a chain by setting its genesis block id.
    ///
    /// Must happen before any verification: until then every signature check
    /// fails (ADR-036). Binding again to the same genesis is a no-op, so a
    /// caller may bind before `Chain::open` binds again; a different genesis
    /// is refused, so a database never verifies for two chains.
    ///
    /// # Errors
    ///
    /// [`NodeError::GenesisMismatch`] if it is already bound to another genesis.
    pub fn bind_chain(&self, tag: ChainTag) -> Result<()> {
        let bound = *self.chain_tag.get_or_init(|| tag);
        if bound == tag {
            return Ok(());
        }
        Err(NodeError::GenesisMismatch {
            stored: hex::encode(bound.as_bytes()),
            configured: hex::encode(tag.as_bytes()),
        })
    }

    /// Returns the chain tag this database is bound to, or an error if not yet bound.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Storage`] if `bind_chain` has not been called yet.
    pub(crate) fn get_chain_tag(&self) -> Result<&ChainTag> {
        self.chain_tag
            .get()
            .ok_or_else(|| NodeError::Storage("StateDB not bound to a chain".into()))
    }

    /// Reads an account, returning [`Account::default`] for an unknown address.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Storage`] on a read failure, or
    /// [`NodeError::InvalidLength`] if the stored record is corrupt.
    pub fn get_account(&self, address: &Address) -> Result<Account> {
        match self.db.get(account_key(address)).map_err(storage_err)? {
            Some(bytes) => Account::decode(&bytes),
            None => Ok(Account::default()),
        }
    }

    /// Writes a single account. Intended for genesis allocation and tests;
    /// block execution goes through [`StateDB::apply_block`].
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Storage`] on a write failure.
    pub fn put_account(&self, address: &Address, account: &Account) -> Result<()> {
        // Outside a commit path, so the root cache stops vouching for accounts.
        // A write like any other, so a kept preview or root-cache plan made
        // before it is not used after it.
        let _writing = self.preview.begin_write();
        let mut batch = WriteBatch::default();
        batch.put(account_key(address), account.encode());
        root_cache::stage_invalidate(&mut batch);
        self.db.write(batch).map_err(storage_err)
    }

    /// Raw read by key. Internal plumbing for sibling state modules.
    pub(crate) fn raw_get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.db.get(key).map_err(storage_err)
    }

    /// Raw write by key. Internal plumbing for sibling state modules.
    /// Writes a record straight to committed state, for tests that need a
    /// large fixture without paying for the transactions that would build it.
    ///
    /// Seeding ten thousand cap table entries through real transfers would take
    /// forty blocks and prove nothing the distribution test is about.
    ///
    /// It writes past every transition and every check, so it belongs in a
    /// fixture and nowhere else — `put_account` is public for the same reason.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Storage`] on a write failure.
    pub fn raw_put_for_test(&self, key: &[u8], value: &[u8]) -> Result<()> {
        self.raw_put(key, value)
    }

    /// The database handle, for a contract host that reads storage lazily
    /// (ADR-142). Reads only: every write still goes through an overlay.
    pub(crate) fn shared_db(&self) -> Arc<DB> {
        Arc::clone(&self.db)
    }

    /// The VM contract work on this state runs on, built on first use.
    ///
    /// # Errors
    ///
    /// [`NodeError::Storage`] if the deterministic engine cannot be built:
    /// a fault of this node, never a verdict on a transaction, so GAS-8
    /// cannot include a call as failed because one node's engine did not start.
    pub(crate) fn vm(&self) -> Result<&maya_vm::Vm> {
        if let Some(vm) = self.vm.get() {
            return Ok(vm);
        }
        let vm = maya_vm::Vm::new().map_err(|e| NodeError::Storage(format!("contract VM: {e}")))?;
        // A racing thread may have set one first; either is the same
        // configuration, and every caller from here on uses the one stored.
        let _ = self.vm.set(vm);
        self.vm
            .get()
            .ok_or_else(|| NodeError::Storage("the contract VM was not stored".into()))
    }

    pub(crate) fn raw_put(&self, key: &[u8], value: &[u8]) -> Result<()> {
        let _writing = self.preview.begin_write();
        let mut batch = WriteBatch::default();
        batch.put(key, value);
        if key.starts_with(ACCOUNT_PREFIX) {
            root_cache::stage_invalidate(&mut batch);
        }
        self.db.write(batch).map_err(storage_err)
    }

    /// Folds `f` over every pair under `prefix`, in key order, one pair at a
    /// time: [`StateDB::scan_prefix`] without collecting every pair first.
    /// The iterator still copies each key and value into a fresh allocation
    /// (rocksdb 0.25's `DBIterator`), so a fold is O(bytes) in copying, just
    /// not in memory held at once.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Storage`] on an iteration failure.
    pub(crate) fn fold_prefix<T>(
        &self,
        prefix: &[u8],
        init: T,
        mut f: impl FnMut(T, &[u8], &[u8]) -> T,
    ) -> Result<T> {
        let mode = IteratorMode::From(prefix, rocksdb::Direction::Forward);
        let mut acc = init;
        for item in self.db.iterator(mode) {
            let (key, value) = item.map_err(storage_err)?;
            if !key.starts_with(prefix) {
                break;
            }
            acc = f(acc, &key, &value);
        }
        Ok(acc)
    }

    /// The committed write generation (`state::preview`).
    pub(crate) fn write_generation(&self) -> u64 {
        self.preview.generation()
    }

    /// Every key/value pair under `prefix`, in key order.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Storage`] on an iteration failure.
    pub(crate) fn scan_prefix(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let mode = IteratorMode::From(prefix, rocksdb::Direction::Forward);
        let mut out = Vec::new();
        for item in self.db.iterator(mode) {
            let (key, value) = item.map_err(storage_err)?;
            if !key.starts_with(prefix) {
                break;
            }
            out.push((key.to_vec(), value.to_vec()));
        }
        Ok(out)
    }

    /// At most `limit` key/value pairs under `prefix` whose key, past the
    /// prefix, sorts strictly after `after`, in key order. Seeks straight to
    /// the page, so a page costs `limit` reads however many keys precede it.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Storage`] on an iteration failure.
    pub(crate) fn scan_prefix_page(
        &self,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let start = [prefix, after.unwrap_or_default()].concat();
        let mode = IteratorMode::From(&start, rocksdb::Direction::Forward);
        let mut out = Vec::new();
        for item in self.db.iterator(mode) {
            if out.len() >= limit {
                break;
            }
            let (key, value) = item.map_err(storage_err)?;
            if !key.starts_with(prefix) {
                break;
            }
            if after.is_some() && *key == *start {
                continue;
            }
            out.push((key.to_vec(), value.to_vec()));
        }
        Ok(out)
    }

    /// Reads every channel record in identifier order.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Storage`] on an iteration failure.
    pub fn all_channels(&self) -> Result<Vec<(ChannelId, ChannelRecord)>> {
        let mode = IteratorMode::From(CHANNEL_PREFIX, rocksdb::Direction::Forward);
        let mut channels = Vec::new();

        for item in self.db.iterator(mode) {
            let (key, value) = item.map_err(storage_err)?;
            if !key.starts_with(CHANNEL_PREFIX) {
                break;
            }
            let raw = &key[CHANNEL_PREFIX.len()..];
            let Ok(id) = <ChannelId>::try_from(raw) else {
                return Err(NodeError::InvalidLength {
                    what: "channel key",
                    expected: CHANNEL_PREFIX.len() + 32,
                    actual: key.len(),
                });
            };
            channels.push((id, ChannelRecord::decode(&value)?));
        }

        Ok(channels)
    }

    /// Reads every account in address order.
    ///
    /// `RocksDB` iterates lexicographically, and the shared prefix preserves that
    /// order over raw addresses, so no explicit sort is needed.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Storage`] on an iteration failure, or
    /// [`NodeError::InvalidLength`] if a stored record is corrupt.
    pub fn all_accounts(&self) -> Result<Vec<(Address, Account)>> {
        decode_accounts(self.db.iterator(account_scan()))
    }

    /// A point-in-time view of committed state (a `RocksDB` snapshot), for a
    /// long read that must not hold the chain lock. Taken while the caller
    /// holds that lock, it describes exactly the tip the lock shows: a block
    /// commits in one write batch, so later blocks are invisible to it.
    #[must_use]
    pub fn view(&self) -> StateView<'_> {
        StateView {
            snapshot: self.db.snapshot(),
        }
    }

    /// Computes the Merkle state root of the committed state.
    ///
    /// # Errors
    ///
    /// Propagates read failures from [`StateDB::all_accounts`].
    ///
    /// Always the full rebuild, never the root cache (ADR-062a): this is the
    /// reference the cache is checked against, at chain open and in tests.
    pub fn state_root(&self) -> Result<[u8; HASH_LEN]> {
        self.root_from(&Overlay::new(), RootSource::Full)
            .map(|(root, _)| root)
    }

    /// Computes the state root that *would* result from applying `overlay`,
    /// without writing anything.
    ///
    /// This is what allows a block's committed state root to be checked before
    /// the batch is durable. A sparse accounts root comes from the root cache
    /// when it is valid, rehashing only the overlay's paths, and the cache
    /// writes it implies are kept in `overlay.root_plan` for the commit
    /// (ADR-062a).
    pub(crate) fn root_with_overlay(&self, overlay: &mut Overlay) -> Result<[u8; HASH_LEN]> {
        self.root_into(overlay, RootSource::Cache)
    }

    fn root_into(&self, overlay: &mut Overlay, source: RootSource) -> Result<[u8; HASH_LEN]> {
        let (root, plan) = self.root_from(overlay, source)?;
        overlay.root_plan = plan;
        Ok(root)
    }

    /// The database itself, for the root-cache tests.
    #[cfg(test)]
    pub(crate) fn raw_db(&self) -> &DB {
        &self.db
    }

    /// A committed write's guard, for the tests that land a write under it.
    #[cfg(test)]
    pub(crate) fn begin_write_for_test(&self) -> crate::state::preview::WriteGuard<'_> {
        self.preview.begin_write()
    }

    /// The root after `overlay`, and, unless `source` is [`RootSource::Full`]
    /// and when the accounts are sparse, the root-cache plan its accounts root
    /// came from.
    pub(crate) fn root_from(
        &self,
        overlay: &Overlay,
        source: RootSource,
    ) -> Result<([u8; HASH_LEN], Option<root_cache::Plan>)> {
        // A cached root on a node that committed refuted roots (ADR-062a net
        // 4): either cache can set it, and a dense-accounts chain has no
        // `checked_plan` to refuse it, so the refusal is here for both.
        if source != RootSource::Full && self.root_cache.diverged() {
            return Err(diverged());
        }
        // Which tree is a fact about the state itself — the `sl:` marker — not
        // about a height, so `state_root()` answers without knowing one.
        let mut plan = None;
        let accounts_root = if self.sparse_accounts(overlay)? {
            if source == RootSource::Full {
                crate::state::stateless::sparse_accounts_root(&self.merged_accounts(overlay)?)?
            } else {
                let made = self.checked_plan(overlay)?;
                let root = made.root();
                plan = Some(made);
                root
            }
        } else {
            let leaves: Vec<[u8; HASH_LEN]> = self
                .merged_accounts(overlay)?
                .iter()
                .map(|(address, account)| account_leaf(address, account))
                .collect();
            merkle_root(&leaves)
        };

        let mut channels: BTreeMap<ChannelId, ChannelRecord> =
            self.all_channels()?.into_iter().collect();
        for (id, record) in &overlay.channels {
            channels.insert(*id, record.clone());
        }

        // Each layer folds in only once it holds anything, so every state root
        // a pre-existing chain committed to stays exactly what it was. With no
        // channels and no notes, the root is still just the accounts root.
        //
        // The domains and their order live in `state::proof::StateLayer`, not
        // here. A prover and a verifier that each kept their own copy of five
        // string literals would drift, and the drift would look like tampering.
        let mut root = accounts_root;
        for digest in self.state_layers_from(overlay, source)? {
            root = digest.layer.fold(&root, &digest.root);
        }

        Ok((root, plan))
    }

    /// The root-cache plan for `overlay`, checked against a full rebuild in a
    /// debug build (the root), rebuilt on a difference (ADR-062a). Unit tests
    /// panic on a root difference instead, so a cache bug fails them; a debug
    /// node repairs, as a release node does once its periodic check settles
    /// (`StateDB::settle_root_cache_check`).
    fn checked_plan(&self, overlay: &Overlay) -> Result<root_cache::Plan> {
        if self.root_cache.diverged() {
            return Err(diverged());
        }
        // The generation is read before the plan's snapshot, and it moves on
        // entry to and exit from every write, so any write that lands after
        // the snapshot makes the plan unfit for the commit.
        let made = root_cache::plan(
            &self.db,
            self.preview.generation(),
            account_changes(overlay),
            &self.root_cache,
        )?;
        if !made.walked() {
            return Ok(made);
        }
        // Every debug build, so every test that runs the sparse tree, checks
        // the cache against the full rebuild (O(N) a block).
        if cfg!(debug_assertions) && root_cache::cross_checked() {
            let full =
                crate::state::stateless::sparse_accounts_root(&self.merged_accounts(overlay)?)?;
            if made.root() != full {
                root_cache::cross_check_failed();
                self.cache_refuted("disagrees with a full rebuild (debug cross-check)")?;
                return made.rebuilt(&self.db, &self.root_cache);
            }
        }
        Ok(made)
    }

    /// The cache just gave a root a full rebuild refutes (ADR-062a nets 2-4):
    /// counts and logs the repair, then checks what this node already
    /// committed. While no state write has landed since the last checked
    /// commit, the full rebuild of committed state must be the root that
    /// block declared. If it is not, the node committed its cache's wrong
    /// roots, and a repair alone would put the right root in the next header
    /// on top of them, where no restart's `check_tip_state` would see it (PR
    /// #540 review). It stops instead, for the life of the process, without
    /// writing: so `check_tip_state` refuses to open the database afterwards.
    fn cache_refuted(&self, what: &str) -> Result<()> {
        self.root_cache.note_repair(what);
        self.committed_roots_hold()
    }

    /// [`StateDB::cache_refuted`]'s check of what this node committed, alone:
    /// also what a refuted contracts cache (`state::contracts_root`) asks,
    /// since a root it gave may be in a header this node already committed.
    pub(crate) fn committed_roots_hold(&self) -> Result<()> {
        let generation = self.preview.generation();
        let recorded = *self
            .declared_tip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some((at, declared)) = recorded else {
            return Ok(());
        };
        if at != generation {
            return Ok(());
        }
        let full = self.state_root()?;
        // A write that landed during the rebuild makes it inconclusive.
        if full != declared && self.preview.generation() == generation {
            self.root_cache.diverge();
            return Err(diverged());
        }
        Ok(())
    }

    /// Records, under the write guard that advanced from `generation`, that
    /// committed state is the post-state of a block declaring `root`.
    fn note_declared(&self, generation: u64, root: [u8; HASH_LEN]) {
        // The guard's drop moves the generation once more (`state::preview`).
        *self
            .declared_tip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((crate::state::preview::landed(generation), root));
    }

    /// Committed accounts with `overlay`'s written over them, in address order.
    fn merged_accounts(&self, overlay: &Overlay) -> Result<BTreeMap<Address, Account>> {
        let mut merged: BTreeMap<Address, Account> = self.all_accounts()?.into_iter().collect();
        for (address, account) in &overlay.accounts {
            merged.insert(*address, *account);
        }
        Ok(merged)
    }

    /// Stages the root cache for a commit whose account writes `changes`
    /// gives (sorted, distinct), in the same batch (ADR-062a): `planned` when it
    /// was made at `generation` for the same changes, else a fresh plan. A
    /// post-state that is not sparse has no cache, so a later activation
    /// starts from a rebuild. The caller holds the write guard `generation`
    /// came from, so nothing writes between the plan and the commit.
    ///
    /// `changes` is called only for a sparse post-state: on the dense genesis
    /// chain the change list (every touched account re-encoded) would be
    /// built under the write guard and dropped (PR #540 review).
    ///
    /// Returns the root the staged marker claims, `None` when it withdraws
    /// the cache.
    fn stage_root_cache(
        &self,
        batch: &mut WriteBatch,
        changes: impl FnOnce() -> Vec<root_cache::Change>,
        sparse_after: bool,
        planned: Option<&root_cache::Plan>,
        generation: u64,
    ) -> Result<Option<[u8; HASH_LEN]>> {
        if !sparse_after {
            root_cache::stage_invalidate(batch);
            return Ok(None);
        }
        let changes = changes();
        if let Some(plan) = planned
            && plan.fits(generation, &changes)
        {
            root_cache::stage(batch, plan);
            return Ok(Some(plan.root()));
        }
        let plan = root_cache::plan(&self.db, generation, changes, &self.root_cache)?;
        root_cache::stage(batch, &plan);
        Ok(Some(plan.root()))
    }

    /// Stages `overlay`'s writes and the root cache that follows them: what
    /// every apply path commits, besides its own journal. `generation` is what
    /// the caller's write guard advanced from. Returns the root the staged
    /// cache marker claims, as [`Self::stage_root_cache`].
    fn stage_commit(
        &self,
        batch: &mut WriteBatch,
        overlay: &Overlay,
        generation: u64,
    ) -> Result<Option<[u8; HASH_LEN]>> {
        self.write_overlay(batch, overlay);
        self.stage_root_cache(
            batch,
            || account_changes(overlay),
            self.sparse_accounts(overlay)?,
            overlay.root_plan.as_ref(),
            generation,
        )
    }

    /// Checks the root cache, node by node, against a full rebuild, and
    /// rebuilds it on any difference. Run when a chain opens, which is where a
    /// cache damaged on disk is caught. `true` when it held or was absent.
    ///
    /// O(N) reads and hashes, and O(N) memory for the account list (about
    /// 72 B an account), beside `check_tip_state`'s own full `state_root()`.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Storage`] on a read or write failure.
    pub fn verify_root_cache(&self) -> Result<bool> {
        if root_cache::marker(&self.db)?.is_none() || root_cache::holds(&self.db)? {
            return Ok(true);
        }
        self.root_cache
            .note_repair("disagrees with a full rebuild at open");
        // Straight to the database, not `write_batch`: the rebuild's
        // `delete_range` would read as an account write and withdraw it.
        let (writing, generation) = self.preview.begin_write_from();
        let plan = root_cache::rebuild(&self.db, generation, &self.root_cache)?;
        let mut batch = WriteBatch::default();
        root_cache::stage(&mut batch, &plan);
        self.land(batch, writing, generation)?;
        Ok(false)
    }

    /// What the root cache has done since this database opened (ADR-062a).
    #[must_use]
    pub fn root_cache_stats(&self) -> root_cache::RootCacheStats {
        self.root_cache.stats()
    }

    /// Starts the periodic full check of both root caches on its own thread
    /// when `height` is due for one (`root_cache::Counters::confirm_due`),
    /// after that height's root and before it commits. Writes are held off
    /// until the check's snapshot is taken, so the snapshot, the contracts
    /// cache's committed root and the last declared root describe one state:
    /// the one before `height`. It does not wait for the check (owner
    /// decision 9, 2026-11-30); the verdict is settled
    /// `root_cache::VERDICT_AFTER` heights later.
    ///
    /// On the consensus thread: a thread spawn and a handshake, plus the
    /// contracts cache's root with nothing staged, which is kept (O(1)) or
    /// one hash per contract entry, as a block that writes contract state
    /// already pays.
    pub(crate) fn start_root_cache_check(&self, height: u64) {
        if !self.root_cache.confirm_due(height) {
            return;
        }
        let writes_held = self.preview.begin_preview();
        let contracts = self
            .contracts_root_cached(&Overlay::default())
            .map_err(|error| error.to_string());
        self.root_cache.start_check(&self.db, height, contracts);
        drop(writes_held);
    }

    /// Acts on the pending periodic check when `height` is the one it settles
    /// at or past (`root_cache::background`), before that height's root is
    /// computed, waiting for its thread if it is still running. A height,
    /// never the thread's timing, decides which block's root a verdict can
    /// change, so every node with the same history acts on it at the same
    /// block (PR #764 review).
    ///
    /// - The accounts marker's root is refuted and a header this node
    ///   committed carries it: the node stops (ADR-062a net 4).
    /// - A cache found wrong: what this node committed is checked
    ///   (`committed_roots_hold`), then the cache is withdrawn, on disk for
    ///   accounts. The withdrawal lands now, not with the next commit, so a
    ///   preview this node then discards cannot lose it.
    /// - A check that could not decide: counted and logged
    ///   (`RootCacheStats::check_failures`), and both caches withdrawn, so
    ///   the next root is a full build whatever they hold.
    ///
    /// # Errors
    ///
    /// The re-sync stop, or a read or write failure.
    pub(crate) fn settle_root_cache_check(&self, height: u64) -> Result<()> {
        let Some(finding) = self.root_cache.settle_due(height) else {
            return Ok(());
        };
        if finding.stop {
            // A header this node committed folds a root the full rebuild
            // refutes; a repair alone would put the right root in the next
            // header on top of it (PR #540 review).
            self.root_cache.diverge();
            return Err(diverged());
        }
        let accounts_wrong = matches!(finding.accounts, Ok(root_cache::Verdict::Wrong { .. }));
        let contracts_wrong = finding.contracts_hold == Ok(false);
        let undecided = finding.failure().is_some();
        if accounts_wrong {
            self.root_cache
                .note_repair("failed its periodic check against a full rebuild");
        }
        if contracts_wrong {
            self.contracts_root
                .withdraw("failed its periodic check against a full fold");
        } else if undecided {
            self.contracts_root.forget();
        }
        if accounts_wrong || contracts_wrong {
            // Before the accounts withdrawal: its write moves the generation
            // the check of committed roots relies on.
            self.committed_roots_hold()?;
        }
        if accounts_wrong || undecided {
            let mut batch = WriteBatch::default();
            root_cache::stage_invalidate(&mut batch);
            let (writing, generation) = self.preview.begin_write_from();
            self.land(batch, writing, generation)?;
        }
        Ok(())
    }

    /// Waits for the pending background check of the root caches to finish,
    /// keeping its verdict for the height it settles at.
    #[cfg(test)]
    pub(crate) fn await_root_cache_check(&self) {
        self.root_cache.await_check();
    }

    /// What the contracts root cache has done since this database opened
    /// (`state::contracts_root`). `repairs` above zero means a full fold
    /// refuted the cache at least once: a cache bug, or a write it missed.
    #[must_use]
    pub fn contracts_root_stats(&self) -> crate::state::ContractsRootStats {
        self.contracts_root.stats()
    }

    /// Compares the root a block declares with the one staging computed. When
    /// they differ and the accounts root (the sparse cache) or the contracts
    /// layer (`state::contracts_root`) came from a cache, the full rebuild
    /// decides. A cache whose root the full rebuild refutes is withdrawn,
    /// whatever the block declares: kept, it would give this node's next
    /// preview the same wrong root. If the full rebuild matches the
    /// declaration the block is accepted on it; otherwise it is refused on the
    /// rebuild's root. A wrong cache then costs one rebuild, not a validator
    /// that refuses every honest block (PR #540 review).
    ///
    /// The cost is asymmetric: accepting a valid block costs its touched
    /// paths, refusing one whose root the cache does not give costs a full
    /// rebuild first (what every block cost before ADR-062a). What bounds how
    /// often a peer can make a node pay that is the header check that runs
    /// before execution: `Chain::insert_block_inner` checks proof of work
    /// before `apply_body` on a chain with `verify_pow`. A DAG-BFT chain
    /// (`ChainConfig::dag_bft`, `verify_pow = false`) has no such check: a
    /// builder applies its own blocks (`consensus::bft::builder::build_block`),
    /// whose declared root is its own preview's, but a follower or a node in
    /// catch-up applies peer-served blocks (`consensus::bft::catchup`), and a
    /// wrong root there costs a walk plus a full rebuild before it is
    /// refused: every account, and the full contracts fold over all contract
    /// code and storage (`merged_contracts`), whichever layer the mismatch is
    /// in. That is the cost every block had before ADR-062a and the contracts
    /// cache. Catch-up
    /// sources are the operator's (`--catch-up-from`), and the attested path
    /// imports only blocks under a quorum-signed checkpoint.
    pub(crate) fn check_declared_root(
        &self,
        overlay: &mut Overlay,
        computed: [u8; HASH_LEN],
        declared: &[u8; HASH_LEN],
    ) -> Result<[u8; HASH_LEN]> {
        if computed == *declared {
            return Ok(computed);
        }
        // The contracts layer of every non-full root came from its cache
        // (`state::contracts_root`), so the full rebuild is asked whenever the
        // roots differ, not only after a walked plan: one more full root to
        // refuse a block, which is what every block cost before either cache.
        let walked = overlay
            .root_plan
            .as_ref()
            .is_some_and(root_cache::Plan::walked);
        let (full, _) = self.root_from(overlay, RootSource::Full)?;
        if full != computed {
            // Memory only: withdrawing it moves no generation.
            let contracts = self.contracts_cache_refuted(overlay)?;
            if walked {
                // The accounts cache is withdrawn even when the contracts one
                // alone was wrong: the root cannot say which layer differed,
                // and a spurious withdrawal costs one rebuild. Before the
                // withdrawal: its write moves the generation the check of
                // committed roots relies on.
                self.cache_refuted("gave a root that the full rebuild refutes")?;
            } else if contracts {
                self.committed_roots_hold()?;
            }
            if walked {
                let mut batch = WriteBatch::default();
                root_cache::stage_invalidate(&mut batch);
                let (writing, generation) = self.preview.begin_write_from();
                self.land(batch, writing, generation)?;
                overlay.root_plan = None;
            }
        }
        if full == *declared {
            return Ok(full);
        }
        Err(NodeError::StateRootMismatch {
            expected: hex::encode(declared),
            actual: hex::encode(full),
        })
    }

    /// Builds a proof that `address` holds what committed state says it holds.
    ///
    /// Returns `None` for an address with no account record. That is not the
    /// same as a zero balance — an absent account and one holding zero are
    /// indistinguishable in this model, and proving *absence* would need the two
    /// neighbouring leaves and an ordering argument this node does not have.
    ///
    /// The proof is built against committed state only. Proving against an
    /// overlay would be proving against a block that has not been accepted, and
    /// a light client cannot check a root no header commits to.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Storage`] on a read failure.
    pub fn account_proof(&self, address: &Address) -> Result<Option<AccountProof>> {
        // A dense-tree path against a sparse root would verify against nothing
        // and read as tampering. Say which proof this state takes instead.
        if self.sparse_accounts(&Overlay::new())? {
            return Err(NodeError::MalformedProof {
                reason: "accounts are a sparse tree here; use StateDB::transaction_witness"
                    .to_string(),
            });
        }

        // The whole account set, because a Merkle path is a statement about a
        // leaf's position among all the others. There is no cheaper way to say
        // where something sits in a tree than to know the tree.
        let accounts = self.all_accounts()?;
        let Some(index) = accounts
            .iter()
            .position(|(candidate, _)| candidate == address)
        else {
            return Ok(None);
        };
        let account = accounts[index].1;

        let leaves: Vec<[u8; HASH_LEN]> = accounts
            .iter()
            .map(|(address, account)| account_leaf(address, account))
            .collect();
        let path = merkle_path(&leaves, index).ok_or_else(|| {
            // Unreachable: the index came from the same slice. Reported rather
            // than unwrapped, because a panic here would be a node crashing on
            // an RPC call.
            NodeError::MalformedProof {
                reason: "account index fell outside its own leaf set".to_string(),
            }
        })?;

        Ok(Some(AccountProof {
            address: *address,
            account,
            path,
            layers: self.state_layers(&Overlay::new())?,
        }))
    }

    /// The subsystem layers present in this state, in fold order.
    ///
    /// Only the ones that hold something. An absent layer folds nothing, which
    /// is what keeps a chain that has never traded at the root it would have had
    /// before trading existed — and it is why a proof carries a *list* rather
    /// than a fixed five digests.
    pub(crate) fn state_layers(&self, overlay: &Overlay) -> Result<Vec<LayerDigest>> {
        self.state_layers_from(overlay, RootSource::Cache)
    }

    /// [`StateDB::state_layers`], with the contracts layer from `source`
    /// (`state::contracts_root`): every source gives the same digests.
    pub(crate) fn state_layers_from(
        &self,
        overlay: &Overlay,
        source: RootSource,
    ) -> Result<Vec<LayerDigest>> {
        let mut layers = Vec::new();

        // Escrowed value that no commitment covers is value a light client
        // cannot verify, so channels get folded in under their own domain.
        let mut channels: BTreeMap<ChannelId, ChannelRecord> =
            self.all_channels()?.into_iter().collect();
        for (id, record) in &overlay.channels {
            channels.insert(*id, record.clone());
        }
        if !channels.is_empty() {
            let leaves: Vec<[u8; HASH_LEN]> = channels
                .iter()
                .map(|(id, record)| record.leaf(id))
                .collect();
            layers.push(LayerDigest {
                layer: StateLayer::Channels,
                root: merkle_root(&leaves),
            });
        }

        // Trading, oracle, governance, and the sealed mempool are each one
        // layer over every record under their own prefix, ordered by key so the root is a function of
        // content rather than of the order transactions touched things.
        //
        // The list is `RECORD_LAYERS`, the one source the write-path assertion
        // and the snapshot rules also read, so the three cannot drift.
        for &(prefix, layer) in crate::state::commitments::RECORD_LAYERS {
            let records = self.merged_records(overlay, prefix)?;
            if !records.is_empty() {
                let leaves: Vec<[u8; HASH_LEN]> = records.iter().map(record_leaf).collect();
                layers.push(LayerDigest {
                    layer,
                    root: merkle_root(&leaves),
                });
            }
        }

        // The shielded pool is a second Merkle tree over a different hash —
        // Poseidon, because BLAKE3 is unusable inside a SNARK circuit — so it
        // enters as one opaque commitment rather than as leaves. The commitment
        // covers the whole stored pool, anchors and balance included; see
        // `ShieldedPool::commitment` for what folding the bare root missed.
        //
        // Folded whenever the pool differs from an empty one, not only once it
        // holds a note. Otherwise a stored pool with no notes and an invented
        // anchor would escape the root.
        let pool = self.load_pool(overlay)?;
        let commitment = pool.commitment();
        if commitment != ShieldedPool::new().commitment() {
            layers.push(LayerDigest {
                layer: StateLayer::Shielded,
                root: commitment,
            });
        }

        // Last, after every layer a pre-existing chain could hold, so adding
        // them moved no root that had already been committed. See
        // `state::commitments` for why they were missing.
        layers.extend(self.contracts_layer(overlay, source)?);
        layers.extend(self.nullifiers_layer(overlay)?);

        Ok(layers)
    }

    /// Stages every overlay mutation into `batch`.
    ///
    /// Extracted because the three commit paths must write *identically*; a
    /// fifth and sixth kind of state made keeping three copies in step a matter
    /// of time rather than care.
    fn write_overlay(&self, batch: &mut WriteBatch, overlay: &Overlay) {
        for (address, account) in &overlay.accounts {
            batch.put(account_key(address), account.encode());
        }
        for (id, record) in &overlay.channels {
            batch.put(channel_key(id), record.encode());
        }
        for (id, code) in &overlay.code {
            batch.put(code_key(id), code);
        }
        for ((contract, key), value) in overlay.contract_storage.iter() {
            batch.put(contract_storage_key(contract, key), value);
        }
        for nullifier in &overlay.nullifiers {
            // The value is irrelevant; presence of the key is the whole record.
            batch.put(nullifier_key_bytes(nullifier), []);
        }
        for (key, value) in &overlay.records {
            // A record under a prefix no layer folds would be state the root
            // does not commit to. Caught here in every debug build and test,
            // at the moment a new subsystem first writes one.
            //
            // Covers the generic `records` map only. The typed fields above
            // build their keys through fixed helpers under committed
            // prefixes; a new typed field is caught by `uncovered_keys` in the
            // tests of whichever subsystem writes it.
            debug_assert!(
                crate::state::commitments::RECORD_LAYERS
                    .iter()
                    .any(|(prefix, _)| key.starts_with(prefix)),
                "record {} is under no committed prefix",
                hex::encode(key)
            );
            match value {
                Some(bytes) => batch.put(key, bytes),
                None => batch.delete(key),
            }
        }
        if let Some(pool) = &overlay.shielded {
            // Sealing here rather than at append time means one anchor per
            // block, not one per joinsplit, so the window spans blocks rather
            // than being consumed by a single busy one.
            let mut sealed = pool.clone();
            sealed.seal_anchor();
            batch.put(POOL_KEY, sealed.encode());
        }
    }

    /// Reads an account through the overlay, falling back to committed state.
    pub(crate) fn load(&self, overlay: &Overlay, address: &Address) -> Result<Account> {
        match overlay.accounts.get(address) {
            Some(account) => Ok(*account),
            None => self.get_account(address),
        }
    }

    /// Reads a trading record through the overlay, falling back to committed
    /// state.
    ///
    /// A key the overlay maps to `None` reads as absent, not as unwritten: a
    /// cancelled order must not be visible to a later transaction in the same
    /// block simply because the deletion has not reached disk.
    pub(crate) fn record(&self, overlay: &Overlay, key: &[u8]) -> Result<Option<Vec<u8>>> {
        match overlay.records.get(key) {
            Some(staged) => Ok(staged.clone()),
            None => self.raw_get(key),
        }
    }

    /// Stages a trading record.
    pub(crate) fn put_record(overlay: &mut Overlay, key: Vec<u8>, value: Vec<u8>) {
        overlay.records.insert(key, Some(value));
    }

    /// Stages the deletion of a trading record.
    pub(crate) fn delete_record(overlay: &mut Overlay, key: Vec<u8>) {
        overlay.records.insert(key, None);
    }

    /// Committed records under `prefix`, merged with an overlay's changes.
    ///
    /// The overlay's staging map is prefix-agnostic — one generic
    /// `key -> value` area serves every subsystem — so it is the *fold* that
    /// separates them, by scanning one prefix at a time. That is what lets a
    /// new subsystem cost one root layer rather than a parallel overlay map, an
    /// undo section, and three commit paths kept in step by hand.
    pub(crate) fn merged_records(
        &self,
        overlay: &Overlay,
        prefix: &[u8],
    ) -> Result<BTreeMap<Vec<u8>, Vec<u8>>> {
        let mut merged: BTreeMap<Vec<u8>, Vec<u8>> =
            self.scan_prefix(prefix)?.into_iter().collect();
        for (key, value) in &overlay.records {
            if !key.starts_with(prefix) {
                continue;
            }
            match value {
                Some(bytes) => merged.insert(key.clone(), bytes.clone()),
                None => merged.remove(key),
            };
        }
        Ok(merged)
    }

    /// Validates and stages one transaction against `overlay`.
    ///
    /// Order matters: the sender is debited and re-staged *before* recipients
    /// are credited, so a self-transfer nets to zero instead of minting value.
    fn stage_transaction(
        &self,
        overlay: &mut Overlay,
        tx: &Transaction,
        context: BlockContext,
        policy: &SuitePolicy,
    ) -> Result<()> {
        // Nonce before signatures (audit 2026-11-01): the sender is a hash of the
        // keys the transaction carries, and the nonce is one read, so a wrong
        // nonce is refused without paying for the hybrid verify below. The
        // accept set is unchanged: a transaction still applies only if its nonce
        // matches, its signatures verify and its fee and vault checks pass. Only
        // the error returned by a transaction that fails several checks changes.
        let sender_address = tx.sender();
        let expected = self.load(overlay, &sender_address)?.nonce;
        if tx.nonce != expected {
            return Err(NodeError::InvalidNonce {
                address: hex::encode(sender_address),
                expected,
                actual: tx.nonce,
            });
        }

        // Authorization — an unsigned or forged transaction must never reach
        // the balance rules.
        //
        // This one call is the chain's post-quantum rule. `Transaction::verify`
        // passes only when *both* the ML-DSA-65 (FIPS 204) and the
        // SLH-DSA-SHA2-128s (FIPS 205) proofs check out, so a transaction that
        // satisfies one scheme and not the other is rejected here, before it
        // can move a single unit of value. There is deliberately no branch, no
        // configuration flag, and no legacy path that would accept one proof:
        // an adversary who broke either scheme in isolation gets nothing.
        //
        // `verify_at` rather than `verify` because a suite-tagged (v7) or
        // multisig (v8) frame needs the height and the policy to be judged at
        // all, and `verify` has neither so it refuses them outright. For a
        // v5/v6 hybrid frame the two are the same function: `verify_at` falls
        // through to `verify`, and the both-schemes rule above is unchanged.
        // ADR-013. Chain tag is required for signature verification (ADR-036).
        self.verified
            .verify(tx, context.height, policy, self.get_chain_tag()?)?;
        self.charge_fee(overlay, tx)?;

        // The sender above is derived from the keys the signatures were just
        // checked against, never read from a wire field. A transaction able to
        // name a sender independently of the keys that signed it would authorize
        // spending from an account it does not control. The address hashes both
        // keys, so a forged half paired with an attacker-chosen partner key
        // resolves to an account that holds nothing.
        // A vault account may send only in-limit transfers and vault actions
        // (ADR-030), checked before a unit moves.
        if let Some(vault) = self.vault_check(overlay, tx, &sender_address, context.height)? {
            StateDB::store_vault(overlay, &sender_address, &vault);
        }
        // The double-spend guard is the nonce check above: the first spend bumps
        // the nonce, so a replay of the same transaction no longer matches.
        let mut sender = self.load(overlay, &sender_address)?;

        // Outputs are 256-bit on the wire (ADR-046); ledger-math's proved fold
        // sums them and refuses any intermediate overflow.
        let total_out = ledger_math::total_outputs(
            tx.outputs
                .iter()
                .map(|output| maya_stateless_core::amount::to_amount(output.amount)),
        )
        .map(maya_stateless_core::amount::to_u256)
        .ok_or(NodeError::BalanceOverflow)?;

        if sender.balance < total_out {
            return Err(NodeError::InsufficientBalance {
                address: hex::encode(sender_address),
                required: total_out,
                available: sender.balance,
            });
        }

        // Debit and advance the nonce. The subtraction cannot underflow given
        // the check above, but stay explicit rather than relying on it.
        sender.balance = sender
            .balance
            .checked_sub(total_out)
            .ok_or(NodeError::BalanceOverflow)?;
        sender.nonce =
            ledger_math::advance_nonce(sender.nonce).ok_or(NodeError::BalanceOverflow)?;
        overlay.accounts.insert(sender_address, sender);

        // Credit recipients, reading back through the overlay so a self-
        // transfer sees the already-debited balance.
        for output in &tx.outputs {
            let mut recipient = self.load(overlay, &output.recipient)?;
            recipient.balance = recipient
                .balance
                .checked_add(output.amount)
                .ok_or(NodeError::BalanceOverflow)?;
            overlay.accounts.insert(output.recipient, recipient);
        }

        // Typed payloads run last, against an overlay that already reflects the
        // nonce bump and any transfer outputs. A channel operation therefore
        // sees the same account state a following transaction would.
        self.apply_kind(overlay, tx, context)
    }

    /// Stages every transaction in `block`, then runs the end-of-block trading
    /// pass.
    ///
    /// Extracted for the same reason `write_overlay` was: the three commit
    /// paths below have to execute *identically*, and a block whose swaps
    /// cleared on one path and not another would produce two state roots for
    /// one block. That is a fork, not a bug report.
    ///
    /// The pass runs after every transaction has been staged because that is
    /// what makes a batch a batch. A swap settles against the whole block's
    /// flow, not against whatever happened to precede it — see
    /// [`maya_dex::batch`].
    fn stage_block(&self, block: &Block, context: BlockContext) -> Result<Overlay> {
        // ADR-072: every apply path stages through here, so the cap holds for
        // a block that was never imported as well as for one that was.
        block.check_size()?;
        let mut overlay = Overlay::new();
        // Here and not in a commit path, so all four agree on which accounts
        // tree this block's root is built from.
        self.mark_sparse_accounts(&mut overlay, context)?;
        // Taken from the header rather than from any transaction, so a work
        // claim credits the difficulty the block was actually mined against
        // and not a number its beneficiary chose.
        overlay.difficulty_target = block.header.difficulty_target;

        // Once per block, not once per transaction: it is a constant, and
        // building it inside the loop would suggest it could differ between two
        // transactions of one block.
        let policy = crate::crypto::suites::verification_policy(&context.suite_sunsets)?;
        for tx in &block.transactions {
            self.stage_transaction(&mut overlay, tx, context, &policy)?;
        }

        // Before trading, and after every plaintext transaction. Both halves
        // matter: a revealed swap must reach the same uniform-price batch as
        // the block's plaintext swaps, and a miner who learns a plaintext while
        // assembling this block must not be able to place a transaction ahead
        // of it. See `crate::state::sealed_exec`.
        self.settle_sealed(&mut overlay, context)?;

        self.settle_trading(&mut overlay, context)?;
        // After trading, so a contract or a swap in this block sees the
        // *previous* block's randomness. A beacon folded before execution would
        // be a value the block's own transactions could have been written
        // against, which defeats the point of it being unpredictable.
        self.settle_oracle(&mut overlay, context)?;
        // Last. A rule change applied earlier would mean this block's own
        // transactions executing under two different sets of rules depending on
        // where they sat, which is a state divergence rather than a subtlety.
        self.settle_governance(&mut overlay, context)?;
        // Right after: a validity change promoted here binds the next block.
        self.activate_parameters(&mut overlay, context)?;
        // Burn the base fee before staking runs, so an epoch's reward pool is
        // the tips alone.
        self.settle_fees(&mut overlay)?;
        // Before staking: an epoch boundary moves the committee's mining reward
        // into the collector, which staking then pays out with the tips.
        self.settle_mining(&mut overlay, &block.header, context)?;
        // After governance and before the invariants: the epoch boundary moves
        // bonds, rewards and slashes, which the conservation check must see.
        self.settle_staking(&mut overlay, &block.header, context)?;

        // Last, over the finished overlay. Running it earlier would check
        // a half-built block: the trading pass moves reserves and the
        // governance pass returns deposits, and a conservation equation
        // evaluated between the two is not the block's equation.
        self.check_invariants(&mut overlay, context)?;

        Ok(overlay)
    }

    /// Executes `block` and commits it atomically.
    ///
    /// Returns the new state root on success. On any failure — bad signature,
    /// wrong nonce, insufficient funds — nothing is written and committed state
    /// is unchanged.
    ///
    /// # Errors
    ///
    /// Returns the first validation error encountered, or
    /// [`NodeError::Storage`] if the final batch write fails.
    pub fn apply_block(&self, block: &Block, context: BlockContext) -> Result<[u8; HASH_LEN]> {
        let mut overlay = self.stage_block(block, context)?;

        let new_root = self.root_with_overlay(&mut overlay)?;

        // Single atomic write. Until this line runs, the database has not been
        // touched by this block at all.
        let (writing, generation) = self.preview.begin_write_from();
        let mut batch = WriteBatch::default();
        self.stage_commit(&mut batch, &overlay, generation)?;
        self.land(batch, writing, generation)?;

        Ok(new_root)
    }

    /// Captures the prior value of every account an overlay would overwrite.
    fn capture_undo(&self, overlay: &Overlay) -> Result<UndoRecord> {
        let mut entries = Vec::with_capacity(overlay.accounts.len());
        for address in overlay.accounts.keys() {
            // Distinguish "absent" from "present with zero balance": restoring
            // the wrong one changes the Merkle root after a revert.
            let previous = match self.db.get(account_key(address)).map_err(storage_err)? {
                Some(bytes) => Some(Account::decode(&bytes)?),
                None => None,
            };
            entries.push(UndoEntry {
                address: *address,
                previous,
            });
        }

        // Only blocks that touched the pool need to record it, so an ordinary
        // block's journal is exactly what it was before shielded transactions
        // existed.
        let shielded = if overlay.shielded.is_some() {
            Some(self.stored_pool()?.encode())
        } else {
            None
        };

        // Trading records go in the same way accounts do: prior value, or
        // absent. Without this a reorg would leave pool reserves at whatever
        // the abandoned chain traded them to, which is the one kind of
        // corruption that looks like ordinary state.
        let mut records = Vec::with_capacity(overlay.records.len());
        for key in overlay.records.keys() {
            records.push(RecordUndo {
                key: key.clone(),
                previous: self.db.get(key).map_err(storage_err)?,
            });
        }

        // Contract code and storage, by the same key/previous rule. They were
        // missing: a reorg that reverted a contract-writing block left the
        // abandoned branch's storage behind, which is invariant 8's failure
        // for contracts. Now that they are under the state root it would also
        // fail the next block's root check and stall the node.
        let contract_keys = overlay.code.keys().map(code_key).chain(
            overlay
                .contract_storage
                .keys()
                .map(|(contract, key)| contract_storage_key(contract, key)),
        );
        for key in contract_keys {
            records.push(RecordUndo {
                previous: self.db.get(&key).map_err(storage_err)?,
                key,
            });
        }

        // Channel records, by the same rule. They were written by the block and
        // missing here, so a reorg gave the escrow back to the account and left
        // the channel open: invariants 8 and 25.
        for id in overlay.channels.keys() {
            let key = channel_key(id);
            records.push(RecordUndo {
                previous: self.db.get(&key).map_err(storage_err)?,
                key,
            });
        }

        Ok(UndoRecord {
            entries,
            shielded,
            nullifiers: overlay.nullifiers.iter().copied().collect(),
            records,
        })
    }

    /// Verifies `tx` at `height`, answering from the verified-signature cache
    /// when these exact bytes verified before (`state::verified`). The cache key
    /// includes the chain tag (ADR-036), so a transaction cached on one chain
    /// will not hit for another.
    ///
    /// # Errors
    ///
    /// As `Transaction::verify_at`.
    pub fn verify_cached(&self, tx: &Transaction, height: u64, policy: &SuitePolicy) -> Result<()> {
        self.verified
            .verify(tx, height, policy, self.get_chain_tag()?)
    }

    /// Full signature verifications run through [`StateDB::verify_cached`]
    /// (cache misses and every v8 frame). Diagnostic only: tests use it to show
    /// a path does not re-verify.
    #[must_use]
    pub fn signature_verifications(&self) -> u64 {
        self.verified.verifications()
    }

    /// Mining-share proofs of work hashed so far (ADR-044). Diagnostic only,
    /// like [`StateDB::signature_verifications`].
    #[must_use]
    pub fn share_proofs(&self) -> u64 {
        self.share_proofs.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The longest prefix-closed subsequence of `transactions` that executes,
    /// in the order given: each transaction is staged on top of the ones kept
    /// before it, and one that fails is dropped rather than failing the rest.
    ///
    /// What a DAG-BFT block builder needs (ADR-027). The committed sub-DAG is
    /// an order, not a block: validators propose from their own mempools
    /// concurrently, so it can carry a double spend, a stale nonce or the same
    /// transaction twice. Every node runs this on the same state and the same
    /// order, so every node drops the same transactions — the filter is part
    /// of the ordering rule, not a local policy.
    ///
    /// Each trial stages onto a copy of the overlay, because a transaction can
    /// fail after it has written (a typed payload rejected after the debit).
    /// That is a copy per transaction: linear in the overlay, so quadratic in
    /// a block's touched state. Measured in `reports/12-performance.md` before
    /// anyone calls it free.
    ///
    /// # Errors
    ///
    /// [`NodeError::Storage`] if this database is not bound to a chain
    /// (ADR-036). Every signature would then fail, and quietly returning an
    /// empty selection would let a misconfigured node build empty blocks
    /// instead of saying what is wrong.
    pub fn select_applicable(
        &self,
        transactions: Vec<Transaction>,
        context: BlockContext,
        difficulty_target: [u8; HASH_LEN],
    ) -> Result<Vec<Transaction>> {
        self.select_applicable_within(transactions, context, difficulty_target, MAX_BLOCK_BYTES)
    }

    /// [`StateDB::select_applicable`] under an explicit wire-byte `cap`, which
    /// the node passes as [`MAX_BLOCK_BYTES`] (ADR-072).
    ///
    /// Admission is first-fit in order: a transaction that would take the block
    /// over `cap` is passed over and the ones after it are still considered.
    /// Transactions that do not execute cost no room. Whatever is left out stays
    /// with its proposer and is proposed again; the nonce rule keeps a
    /// transaction from executing twice, and a later transaction from the same
    /// sender fails on its nonce while an earlier one is left out.
    ///
    /// # Errors
    ///
    /// As [`StateDB::select_applicable`].
    pub fn select_applicable_within(
        &self,
        transactions: Vec<Transaction>,
        context: BlockContext,
        difficulty_target: [u8; HASH_LEN],
        cap: u64,
    ) -> Result<Vec<Transaction>> {
        self.get_chain_tag()?;
        let mut overlay = Overlay::new();
        self.mark_sparse_accounts(&mut overlay, context)?;
        overlay.difficulty_target = difficulty_target;
        let policy = crate::crypto::suites::verification_policy(&context.suite_sunsets)?;
        // Verification is cache-only: a failure is not cached and the pass below
        // verifies again through the same cache. Warming only the cap's worth of
        // bytes bounds the work before the cut; later ones verify when reached.
        let warm = warmup_len(transactions.iter().map(|t| t.to_bytes().len()), cap);
        self.prewarm_verification(&transactions[..warm], context.height, &policy)?;
        let mut kept = Vec::with_capacity(transactions.len());
        let mut wire = block_wire_len(std::iter::empty::<usize>());
        // Senders whose contract call or deployment already failed in this
        // selection. Their later transactions here would fail on the nonce
        // anyway, except another version of the same nonce: a sub-DAG can
        // carry several, from different proposers, and each one tried would be
        // free contract work (PR #549 review). One failed trial per sender.
        let mut failed_senders = std::collections::BTreeSet::new();
        // Contract gas of the trials that failed, kept apart from
        // `overlay.vm_gas` (what applied calls are admitted against, GAS-2):
        // a failed call is never in the block, so its work must bound the
        // builder without taking room from the calls that apply (PR #549
        // review). Never in the block; `builder_may_try` bounds the two
        // together. Both counts and `failed_senders` are GAS-9: under DAG-BFT
        // they decide the derived block, so they are consensus, not policy.
        let mut failed_gas: u64 = 0;
        for tx in transactions {
            let len = transaction_wire_len(tx.to_bytes().len());
            // First-fit (ADR-072): one too big for the room left is passed over
            // whether or not it would execute, so it is not staged, costs nothing
            // and changes no state. Staging it and rolling back would give the same block.
            if wire.saturating_add(len) > cap {
                continue;
            }
            let contract = matches!(
                tx.kind,
                crate::core::TxKind::CallContract(_) | crate::core::TxKind::DeployContract(_)
            );
            if contract
                && (failed_senders.contains(&tx.sender())
                    || !self.builder_may_try(&overlay, failed_gas, &tx.kind)?)
            {
                continue;
            }
            let gas_before = overlay.vm_gas;
            let staged = if contract || matches!(tx.kind, crate::core::TxKind::Transfer) {
                // A plain transfer writes only its sender's and recipients'
                // accounts and the fee tallies, so those are saved and put
                // back on failure instead of copying the whole overlay: the
                // copy made building a 900-transaction block quadratic.
                //
                // A contract call or deployment writes the same, then stages
                // its own writes only once it has succeeded, so it takes the
                // same path. What a failed one leaves behind is the contract
                // gas it spent (`Overlay::vm_gas`), moved to `failed_gas`
                // below: every validator runs this selection on the same
                // sub-DAG, so a failed call that cost nothing here let K of
                // them cost K x the cap (PR #549 review).
                self.stage_transfer_or_undo(&mut overlay, &tx, context, &policy)?
            } else {
                let mut trial = overlay.clone();
                match self.stage_transaction(&mut trial, &tx, context, &policy) {
                    Ok(()) => {
                        overlay = trial;
                        true
                    }
                    Err(e @ NodeError::Storage(_)) => return Err(e),
                    Err(_) => false,
                }
            };
            if staged {
                wire = wire.saturating_add(len);
                kept.push(tx);
            } else if contract && overlay.vm_gas > gas_before {
                // Only a failure that did contract work: one refused at the
                // nonce (a replay of the sender's old transaction, which
                // anyone can put in a sub-DAG) must not shut the sender out.
                failed_senders.insert(tx.sender());
                // Off the applied count, so the block's count is exactly what
                // a validator of the kept transactions counts.
                failed_gas = failed_gas.saturating_add(overlay.vm_gas - gas_before);
                overlay.vm_gas = gas_before;
            }
        }
        Ok(kept)
    }

    /// Verifies `transactions` on every core, filling the verified-signature
    /// cache, before the sequential pass that decides the block.
    ///
    /// Verification is a pure function of a transaction's bytes, so running it
    /// out of order and in parallel cannot change what the sequential pass
    /// decides — that pass still calls `verify_at` through the cache for every
    /// transaction, in order, and a failure here is simply not cached.
    /// Measured on the DAG-BFT builder: first-time verification was the
    /// largest part of building a 909-transaction block.
    fn prewarm_verification(
        &self,
        transactions: &[Transaction],
        height: u64,
        policy: &SuitePolicy,
    ) -> Result<()> {
        const MIN_PER_THREAD: usize = 32;
        let threads = std::thread::available_parallelism()
            .map_or(1, usize::from)
            .min(transactions.len() / MIN_PER_THREAD)
            .max(1);
        if threads == 1 {
            return Ok(());
        }
        let chunk = transactions.len().div_ceil(threads);
        let chain = self.get_chain_tag()?;
        std::thread::scope(|scope| {
            for part in transactions.chunks(chunk) {
                scope.spawn(move || {
                    for tx in part {
                        // Failures are the sequential pass's to report.
                        let _ = self.verified.verify(tx, height, policy, chain);
                    }
                });
            }
        });
        Ok(())
    }

    /// Stages a plain transfer, a contract call or a deployment, restoring
    /// exactly what it could have written if it fails, except the contract
    /// gas a failed call or deployment spent, which stays spent (ADR-142,
    /// GAS-2). `call_contract` and `deploy_contract` write nothing else
    /// before their last check. Returns whether it was kept; a storage failure is an error,
    /// not a reason to drop the transaction, or this node would build a block
    /// its peers' state does not match.
    fn stage_transfer_or_undo(
        &self,
        overlay: &mut Overlay,
        tx: &Transaction,
        context: BlockContext,
        policy: &SuitePolicy,
    ) -> Result<bool> {
        let touched: Vec<Address> = std::iter::once(tx.sender())
            .chain(tx.outputs.iter().map(|o| o.recipient))
            .collect();
        let saved: Vec<(Address, Option<Account>)> = touched
            .iter()
            .map(|a| (*a, overlay.accounts.get(a).copied()))
            .collect();
        let fees = (overlay.fee_burn, overlay.fee_bytes);
        // A vault sender's window is charged in `stage_transaction` after the
        // nonce check (audit finding 3) and before the transfer's own checks, so
        // a transfer that then fails would leave its spend behind and starve the
        // valid transfer after it.
        let vault_key = crate::state::vault::record_key(&tx.sender());
        let vault_saved = overlay.records.get(&vault_key).cloned();
        let failure = match self.stage_transaction(overlay, tx, context, policy) {
            Ok(()) => return Ok(true),
            Err(e) => e,
        };
        match vault_saved {
            Some(previous) => overlay.records.insert(vault_key, previous),
            None => overlay.records.remove(&vault_key),
        };
        for (address, previous) in saved.into_iter().rev() {
            match previous {
                Some(account) => overlay.accounts.insert(address, account),
                None => overlay.accounts.remove(&address),
            };
        }
        (overlay.fee_burn, overlay.fee_bytes) = fees;
        match failure {
            NodeError::Storage(_) => Err(failure),
            _ => Ok(false),
        }
    }

    /// The state root `block` would produce, without writing anything.
    ///
    /// What a block producer puts in `header.state_root`: the root *after* the
    /// block executes, at the height it will land at. The chain refuses any
    /// other value, so a candidate built from the pre-block root is a block
    /// nobody accepts.
    ///
    /// # Errors
    ///
    /// Returns the first validation error `block` would hit if applied.
    pub fn preview_root(&self, block: &Block, context: BlockContext) -> Result<[u8; HASH_LEN]> {
        // First, outside the preview lock its withdrawal write would wait on:
        // a verdict due at this height decides this block's root.
        self.settle_root_cache_check(context.height)?;
        // Read before staging: a write during the staging makes the kept
        // preview stale, and `keep` then declines it.
        let staging = self.preview.begin_preview();
        let generation = self.preview.generation();
        let mut overlay = self.stage_block(block, context)?;
        let root = self.root_into(&mut overlay, RootSource::Cache)?;
        drop(staging);
        self.preview.keep(block, context, generation, overlay, root);
        // The root this node puts in its own header: nothing it does later
        // refutes it, so the caches are checked every `CONFIRM_EVERY` heights
        // (ADR-062a), on their own thread, acted on `VERDICT_AFTER` heights
        // later (owner decision 9).
        self.start_root_cache_check(context.height);
        Ok(root)
    }

    /// Executes `block`, checks the state root its header declares, commits
    /// it, and records an undo journal under `block_id` so the block can later
    /// be reverted.
    ///
    /// This is the chain's path, so it is the checked one. Before the check
    /// existed a miner could write any `state_root`, and every full node would
    /// accept it — while `light-client` verifies account proofs against exactly
    /// that field.
    ///
    /// The journal and the state changes land in the same [`WriteBatch`]: a
    /// committed block always has a usable undo record, and a rejected one
    /// leaves neither behind.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::StateRootMismatch`] if execution disagrees with the
    /// header, in which case nothing is written. Otherwise as
    /// [`StateDB::apply_block`].
    pub fn apply_block_journaled(
        &self,
        block: &Block,
        block_id: &[u8; HASH_LEN],
        context: BlockContext,
    ) -> Result<[u8; HASH_LEN]> {
        self.apply_journaled_with(block, block_id, context, |_| ())
    }

    /// [`StateDB::apply_block_journaled`], with `extra` writes in the same
    /// batch: how the block store moves the tip and the canonical index
    /// atomically with the state they describe.
    pub(crate) fn apply_journaled_with(
        &self,
        block: &Block,
        block_id: &[u8; HASH_LEN],
        context: BlockContext,
        extra: impl FnOnce(&mut WriteBatch),
    ) -> Result<[u8; HASH_LEN]> {
        let (overlay, new_root) = self.stage_checked(block, context)?;
        self.commit_journaled_declaring(&overlay, block_id, extra, Some(new_root))?;
        Ok(new_root)
    }

    /// Commits a staged `overlay` with its undo journal under `block_id`: the
    /// write half of [`StateDB::apply_journaled_with`], which the root-cache
    /// tests drive with overlays no signed block needs to produce. Test-only:
    /// production commits go through `apply_journaled_with`, which always
    /// records the declared root.
    #[cfg(test)]
    pub(crate) fn commit_journaled(
        &self,
        overlay: &Overlay,
        block_id: &[u8; HASH_LEN],
        extra: impl FnOnce(&mut WriteBatch),
    ) -> Result<()> {
        self.commit_journaled_declaring(overlay, block_id, extra, None)
    }

    /// [`StateDB::commit_journaled`], recording `declared` as the root of the
    /// committed block when it is one a header declared (`note_declared`).
    fn commit_journaled_declaring(
        &self,
        overlay: &Overlay,
        block_id: &[u8; HASH_LEN],
        extra: impl FnOnce(&mut WriteBatch),
        declared: Option<[u8; HASH_LEN]>,
    ) -> Result<()> {
        let undo = self.capture_undo(overlay)?;

        // The Mesh Data API's view of the block (`state::balance_changes`):
        // every balance it moved, from the same before/after pair the journal
        // and the overlay already hold.
        let moved = balance_changes::changes(&undo.entries, |address| {
            overlay.accounts.get(address).map(|a| a.balance)
        });

        let (writing, generation) = self.preview.begin_write_from();
        let mut batch = WriteBatch::default();
        let staged = self.stage_commit(&mut batch, overlay, generation)?;
        if declared.is_some() {
            // Under the write guard: a background check's snapshot is taken
            // with writes held off, so it sees this marker only with it noted
            // (`root_cache::background`).
            self.root_cache.note_declared(staged);
        }
        batch.put(undo_key(block_id), undo.encode());
        batch.put(
            balance_changes::balance_changes_key(block_id),
            balance_changes::encode(&moved),
        );
        extra(&mut batch);
        self.land_declaring(batch, writing, generation, declared)
    }

    /// `(reused, recomputed)`: checked applies that took the block's kept
    /// preview, and those that staged afresh (`state::preview`).
    #[must_use]
    pub fn preview_stats(&self) -> (u64, u64) {
        self.preview.stats()
    }

    /// Writes a batch of **block-store** keys (`blk:` headers and bodies)
    /// without advancing the preview generation (`state::preview`).
    ///
    /// Staging never reads the block store — no state module loads a header,
    /// a body or the canonical index — so storing the block a node just
    /// previewed cannot change what applying it computes. Advancing here made
    /// every preview stale: `insert_block` stores the body before it applies.
    /// Only `state::blocks` calls this, for header and body writes.
    ///
    /// For the same reason the contracts root cache (`state::contracts_root`)
    /// does not follow this write. A batch that carries a contract entry, or
    /// an operation that could hide one, is refused rather than trusted to
    /// this comment: landed here, it would leave the cache vouching for state
    /// the database no longer holds (PR #643 review).
    ///
    /// # Errors
    ///
    /// [`NodeError::Storage`] for such a batch, or on a write failure.
    pub(crate) fn write_block_store(&self, batch: WriteBatch) -> Result<()> {
        if crate::state::contracts_root::changes(&batch).is_none_or(|changes| !changes.is_empty()) {
            return Err(NodeError::Storage(
                "a block-store write may not carry contract state (code:, cstate:)".to_string(),
            ));
        }
        self.db.write(batch).map_err(storage_err)
    }

    /// Writes a batch built elsewhere in the crate.
    pub(crate) fn write_batch(&self, mut batch: WriteBatch) -> Result<()> {
        // Accounts written here bypass the root cache (snapshot import, a
        // purge), so it stops vouching for them until a commit rebuilds it.
        if root_cache::touches_accounts(&batch) {
            root_cache::stage_invalidate(&mut batch);
        }
        let (writing, generation) = self.preview.begin_write_from();
        self.land(batch, writing, generation)
    }

    /// Writes `batch`, a committed write under `writing` (taken from
    /// `generation`), and moves the contracts root cache past it by the
    /// batch's own contract writes (`state::contracts_root`), before the
    /// guard's second bump lets the next write start.
    fn land(
        &self,
        batch: WriteBatch,
        writing: crate::state::preview::WriteGuard<'_>,
        generation: u64,
    ) -> Result<()> {
        self.land_declaring(batch, writing, generation, None)
    }

    /// [`StateDB::land`], also recording, still under the guard, that the
    /// landed state is the post-state of a block declaring `declared` when it
    /// is one (`note_declared`).
    fn land_declaring(
        &self,
        batch: WriteBatch,
        writing: crate::state::preview::WriteGuard<'_>,
        generation: u64,
        declared: Option<[u8; HASH_LEN]>,
    ) -> Result<()> {
        let changes = crate::state::contracts_root::changes(&batch);
        let written = self.db.write(batch).map_err(storage_err);
        if written.is_ok() {
            self.contracts_root.follow(
                generation,
                crate::state::preview::landed(generation),
                changes,
            );
            if let Some(root) = declared {
                self.note_declared(generation, root);
            }
        }
        drop(writing);
        written
    }

    /// Writes a `RocksDB` checkpoint of the whole database to `path`: hard
    /// links where the filesystem allows, so it is cheap and immediate, and a
    /// consistent point-in-time copy.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Storage`] if the checkpoint cannot be made, for
    /// example because `path` already exists.
    pub fn create_checkpoint(&self, path: impl AsRef<Path>) -> Result<()> {
        rocksdb::checkpoint::Checkpoint::new(&*self.db)
            .and_then(|checkpoint| checkpoint.create_checkpoint(path))
            .map_err(storage_err)
    }

    /// Reverses a previously journaled block.
    ///
    /// Restores every touched account to its prior value, deletes accounts that
    /// did not exist before the block, and drops the journal — atomically.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Storage`] if no journal exists for `block_id`,
    /// which means the block was never applied through
    /// [`StateDB::apply_block_journaled`] or has already been reverted.
    pub fn revert_block(&self, block_id: &[u8; HASH_LEN]) -> Result<()> {
        self.revert_block_with(block_id, |_| ())
    }

    /// [`StateDB::revert_block`], with `extra` writes in the same batch.
    pub(crate) fn revert_block_with(
        &self,
        block_id: &[u8; HASH_LEN],
        extra: impl FnOnce(&mut WriteBatch),
    ) -> Result<()> {
        let key = undo_key(block_id);
        let encoded = self.db.get(&key).map_err(storage_err)?.ok_or_else(|| {
            NodeError::Storage(format!(
                "no undo journal for block {}",
                hex::encode(block_id)
            ))
        })?;

        let undo = UndoRecord::decode(&encoded)?;

        let mut batch = WriteBatch::default();
        for entry in &undo.entries {
            match &entry.previous {
                Some(account) => batch.put(account_key(&entry.address), account.encode()),
                None => batch.delete(account_key(&entry.address)),
            }
        }

        // Restoring the frontier rewinds the commitment tree; deleting the
        // nullifiers makes those notes spendable again, which is correct
        // because on the chain we are reverting to they were never spent.
        if let Some(pool) = &undo.shielded {
            batch.put(POOL_KEY, pool);
        }
        for nullifier in &undo.nullifiers {
            batch.delete(nullifier_key_bytes(nullifier));
        }

        for record in &undo.records {
            match &record.previous {
                Some(bytes) => batch.put(&record.key, bytes),
                None => batch.delete(&record.key),
            }
        }

        // The root cache follows the restored accounts. Sparse afterwards if
        // the `sl:` marker survives the revert: restored by it, or untouched.
        let changes = || {
            let restored: BTreeMap<Address, Option<[u8; ACCOUNT_LEN]>> = undo
                .entries
                .iter()
                .map(|entry| {
                    (
                        entry.address,
                        entry.previous.map(|account| account.encode()),
                    )
                })
                .collect();
            restored.into_iter().collect::<Vec<root_cache::Change>>()
        };
        let sparse_after = match undo
            .records
            .iter()
            .find(|record| record.key == crate::state::stateless::SPARSE_ACCOUNTS_KEY)
        {
            Some(record) => record.previous.is_some(),
            None => self.sparse_accounts(&Overlay::new())?,
        };
        let (writing, generation) = self.preview.begin_write_from();
        self.stage_root_cache(&mut batch, changes, sparse_after, None, generation)?;

        batch.delete(&key);
        batch.delete(balance_changes::balance_changes_key(block_id));
        extra(&mut batch);
        self.land(batch, writing, generation)?;

        Ok(())
    }

    /// Every balance `block_id` moved, before and after, in address order;
    /// `None` for a block this node did not apply through the journaled path
    /// (genesis) or has pruned.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Storage`] on a read or decode failure.
    pub fn balance_changes(
        &self,
        block_id: &[u8; HASH_LEN],
    ) -> Result<Option<Vec<balance_changes::BalanceChange>>> {
        self.db
            .get(balance_changes::balance_changes_key(block_id))
            .map_err(storage_err)?
            .map(|bytes| balance_changes::decode(&bytes))
            .transpose()
    }

    /// Whether an undo journal exists for `block_id`.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Storage`] on a read failure.
    pub fn has_undo(&self, block_id: &[u8; HASH_LEN]) -> Result<bool> {
        Ok(self
            .db
            .get(undo_key(block_id))
            .map_err(storage_err)?
            .is_some())
    }

    /// Executes `block` and commits it only if the resulting state root matches
    /// the root committed in the block header.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::StateRootMismatch`] if execution disagrees with the
    /// header, in which case nothing is written. Otherwise propagates the same
    /// errors as [`StateDB::apply_block`].
    pub fn apply_block_checked(
        &self,
        block: &Block,
        context: BlockContext,
    ) -> Result<[u8; HASH_LEN]> {
        let (overlay, new_root) = self.stage_checked(block, context)?;

        let (writing, generation) = self.preview.begin_write_from();
        let mut batch = WriteBatch::default();
        let staged = self.stage_commit(&mut batch, &overlay, generation)?;
        self.root_cache.note_declared(staged);
        self.land_declaring(batch, writing, generation, Some(new_root))?;

        Ok(new_root)
    }

    /// Stages `block` and checks the state root its header declares, writing
    /// nothing. The one place the comparison lives, shared by both checked
    /// apply paths so they cannot drift apart.
    fn stage_checked(
        &self,
        block: &Block,
        context: BlockContext,
    ) -> Result<(Overlay, [u8; HASH_LEN])> {
        if self.root_cache.diverged() {
            return Err(diverged());
        }
        let (mut overlay, computed) = if let Some(kept) = self.preview.take(block, context) {
            kept
        } else {
            // A node that only imports never previews, so the periodic check
            // settles and starts here too, around the root as in
            // `preview_root`: otherwise a wrong cached root that blocks also
            // declare is never refuted on it (PR #549 review R-4; the
            // contracts cache is live from genesis).
            self.settle_root_cache_check(context.height)?;
            let mut overlay = self.stage_block(block, context)?;
            let root = self.root_into(&mut overlay, RootSource::Cache)?;
            self.start_root_cache_check(context.height);
            (overlay, root)
        };
        let new_root =
            self.check_declared_root(&mut overlay, computed, &block.header.state_root)?;
        Ok((overlay, new_root))
    }
}

impl Drop for StateDB {
    /// Waits for a running background check of the root caches: its thread
    /// holds the database open, and RocksDB's LOCK file with it, so a reopen
    /// in this process (or a test's `TempDir` cleanup) would find it held.
    /// Shutdown waits for at most one check.
    fn drop(&mut self) {
        self.root_cache.abandon_check();
    }
}

/// Committed state as of one moment ([`StateDB::view`]).
pub struct StateView<'a> {
    snapshot: rocksdb::Snapshot<'a>,
}

impl StateView<'_> {
    /// [`StateDB::all_accounts`] as of this view.
    ///
    /// # Errors
    ///
    /// As [`StateDB::all_accounts`].
    pub fn all_accounts(&self) -> Result<Vec<(Address, Account)>> {
        decode_accounts(self.snapshot.iterator(account_scan()))
    }

    /// [`StateDB::stored_pool`] as of this view.
    ///
    /// # Errors
    ///
    /// A storage failure or a pool record that does not decode.
    pub fn stored_pool(&self) -> Result<crate::state::shielded::ShieldedPool> {
        use crate::state::shielded::ShieldedPool;
        self.get(POOL_KEY)?
            .map_or_else(|| Ok(ShieldedPool::new()), |b| ShieldedPool::decode(&b))
    }

    /// [`StateDB::committed_staking`] as of this view.
    ///
    /// # Errors
    ///
    /// A storage failure or a staking record that does not decode.
    pub fn committed_staking(&self) -> Result<Option<crate::state::staking::StakingRecord>> {
        self.get(crate::state::staking::STATE_KEY)?
            .map(|b| crate::state::staking::StakingRecord::decode(&b))
            .transpose()
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.snapshot.get(key).map_err(storage_err)
    }
}

/// Where a scan of every account starts.
fn account_scan() -> IteratorMode<'static> {
    IteratorMode::From(ACCOUNT_PREFIX, rocksdb::Direction::Forward)
}

/// The accounts an iterator from [`account_scan`] yields, in address order.
///
/// `RocksDB` iterates lexicographically, and the shared prefix preserves that
/// order over raw addresses, so no explicit sort is needed.
fn decode_accounts(
    items: impl Iterator<Item = std::result::Result<(Box<[u8]>, Box<[u8]>), rocksdb::Error>>,
) -> Result<Vec<(Address, Account)>> {
    let mut accounts = Vec::new();
    for item in items {
        let (key, value) = item.map_err(storage_err)?;
        // Seeking positions the cursor at the prefix; stop once past it.
        if !key.starts_with(ACCOUNT_PREFIX) {
            break;
        }
        let raw = &key[ACCOUNT_PREFIX.len()..];
        let Ok(address) = <Address>::try_from(raw) else {
            return Err(NodeError::InvalidLength {
                what: "account key",
                expected: ACCOUNT_PREFIX.len() + 32,
                actual: key.len(),
            });
        };
        accounts.push((address, Account::decode(&value)?));
    }
    Ok(accounts)
}
