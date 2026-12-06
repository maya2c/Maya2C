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
use crate::state::account::{Account, Address};
use crate::state::balance_changes;
use crate::state::channel::ChannelRecord;
use crate::state::context::BlockContext;
use crate::state::merkle::{HASH_LEN, account_leaf, merkle_path, merkle_root};
use crate::state::proof::{AccountProof, LayerDigest, StateLayer};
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
    let (key, value) = entry;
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
        self.db
            .put(account_key(address), account.encode())
            .map_err(storage_err)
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
        self.db.put(key, value).map_err(storage_err)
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
    pub fn state_root(&self) -> Result<[u8; HASH_LEN]> {
        self.root_with_overlay(&Overlay::new())
    }

    /// Computes the state root that *would* result from applying `overlay`,
    /// without writing anything.
    ///
    /// This is what allows a block's committed state root to be checked before
    /// the batch is durable.
    fn root_with_overlay(&self, overlay: &Overlay) -> Result<[u8; HASH_LEN]> {
        let mut merged: BTreeMap<Address, Account> = self.all_accounts()?.into_iter().collect();
        for (address, account) in &overlay.accounts {
            merged.insert(*address, *account);
        }

        // Which tree is a fact about the state itself — the `sl:` marker — not
        // about a height, so `state_root()` answers without knowing one.
        let accounts_root = if self.sparse_accounts(overlay)? {
            crate::state::stateless::sparse_accounts_root(&merged)?
        } else {
            let leaves: Vec<[u8; HASH_LEN]> = merged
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
        for digest in self.state_layers(overlay)? {
            root = digest.layer.fold(&root, &digest.root);
        }

        Ok(root)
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
        layers.extend(self.contracts_layer(overlay)?);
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

    /// [`Self::merged_records`] limited to keys below `end`.
    ///
    /// Returns only the live keys below `end`, so the decoding cost is the size
    /// of the answer rather than of the prefix: what an ordered index such as
    /// governance's due list (`g:due:`) needs. The iterator still steps over
    /// the tombstones of keys already deleted under the prefix until RocksDB
    /// compacts them, so the read is not strictly bounded by the answer.
    ///
    /// At most `limit` live keys, the smallest first. The committed read stops
    /// once `limit` live keys are in hand, so a caller that bounds its work per
    /// block bounds this read with it (plus whatever keys the overlay itself
    /// deleted). The cut depends only on committed state and the overlay, so
    /// every node draws it at the same key.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Storage`] on an iteration failure.
    pub(crate) fn merged_records_before(
        &self,
        overlay: &Overlay,
        prefix: &[u8],
        end: &[u8],
        limit: usize,
    ) -> Result<BTreeMap<Vec<u8>, Vec<u8>>> {
        let mut merged = BTreeMap::new();
        // `BTreeMap::range` panics on an inverted range.
        if end <= prefix {
            return Ok(merged);
        }
        let mut full = false;
        for item in self
            .db
            .iterator(IteratorMode::From(prefix, rocksdb::Direction::Forward))
        {
            let (key, value) = item.map_err(storage_err)?;
            if !key.starts_with(prefix) || &*key >= end {
                break;
            }
            if merged.len() == limit {
                full = true;
                break;
            }
            // A key this block deleted does not count against `limit`, or a
            // run of deletions could hide every live key behind it.
            match overlay.records.get(&*key) {
                Some(None) => {}
                Some(Some(bytes)) => {
                    merged.insert(key.to_vec(), bytes.clone());
                }
                None => {
                    merged.insert(key.to_vec(), value.to_vec());
                }
            }
        }
        // When the committed read stopped at `limit`, a committed key past the
        // last one read was never seen, so an overlay key above that point
        // could sort after it. Leaving such keys out keeps the answer a prefix
        // of the live keys in order.
        let upper = if full {
            merged.keys().next_back().cloned()
        } else {
            None
        };
        for (key, value) in overlay.records.range(prefix.to_vec()..end.to_vec()) {
            if !key.starts_with(prefix) || upper.as_ref().is_some_and(|upper| key > upper) {
                break;
            }
            match value {
                Some(bytes) => merged.insert(key.clone(), bytes.clone()),
                None => merged.remove(key),
            };
        }
        while merged.len() > limit {
            merged.pop_last();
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
        // The certified time governance's windows read (decision 15, ADR-158),
        // from the header and never from a caller, as the difficulty below is:
        // every apply path stages through here, so all of them agree on it.
        let context = context.with_timestamp(block.header.timestamp);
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
        let overlay = self.stage_block(block, context)?;

        let new_root = self.root_with_overlay(&overlay)?;

        // Single atomic write. Until this line runs, the database has not been
        // touched by this block at all.
        let mut batch = WriteBatch::default();
        self.write_overlay(&mut batch, &overlay);
        let writing = self.preview.begin_write();
        let written = self.db.write(batch).map_err(storage_err);
        drop(writing);
        written?;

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
        // Read before staging: a write during the staging makes the kept
        // preview stale, and `keep` then declines it.
        let staging = self.preview.begin_preview();
        let generation = self.preview.generation();
        let overlay = self.stage_block(block, context)?;
        let root = self.root_with_overlay(&overlay)?;
        drop(staging);
        self.preview.keep(block, context, generation, overlay, root);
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
        let undo = self.capture_undo(&overlay)?;

        // The Mesh Data API's view of the block (`state::balance_changes`):
        // every balance it moved, from the same before/after pair the journal
        // and the overlay already hold.
        let moved = balance_changes::changes(&undo.entries, |address| {
            overlay.accounts.get(address).map(|a| a.balance)
        });

        let mut batch = WriteBatch::default();
        self.write_overlay(&mut batch, &overlay);
        batch.put(undo_key(block_id), undo.encode());
        batch.put(
            balance_changes::balance_changes_key(block_id),
            balance_changes::encode(&moved),
        );
        extra(&mut batch);
        let writing = self.preview.begin_write();
        let written = self.db.write(batch).map_err(storage_err);
        drop(writing);
        written?;

        Ok(new_root)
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
    pub(crate) fn write_block_store(&self, batch: WriteBatch) -> Result<()> {
        self.db.write(batch).map_err(storage_err)
    }

    /// Writes a batch built elsewhere in the crate.
    pub(crate) fn write_batch(&self, batch: WriteBatch) -> Result<()> {
        let writing = self.preview.begin_write();
        let written = self.db.write(batch).map_err(storage_err);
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

        batch.delete(&key);
        batch.delete(balance_changes::balance_changes_key(block_id));
        extra(&mut batch);
        let writing = self.preview.begin_write();
        let written = self.db.write(batch).map_err(storage_err);
        drop(writing);
        written?;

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

        let mut batch = WriteBatch::default();
        self.write_overlay(&mut batch, &overlay);
        let writing = self.preview.begin_write();
        let written = self.db.write(batch).map_err(storage_err);
        drop(writing);
        written?;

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
        let (overlay, new_root) = if let Some(kept) = self.preview.take(block, context) {
            kept
        } else {
            let overlay = self.stage_block(block, context)?;
            let root = self.root_with_overlay(&overlay)?;
            (overlay, root)
        };
        if new_root != block.header.state_root {
            return Err(NodeError::StateRootMismatch {
                expected: hex::encode(block.header.state_root),
                actual: hex::encode(new_root),
            });
        }
        Ok((overlay, new_root))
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
