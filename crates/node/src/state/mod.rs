//! Persistent account state: RocksDB-backed storage, the account state
//! transition rules, and the Merkle state root.
//!
//! ## Account model
//!
//! State transitions are account-based: a transaction's `public_key` is the
//! sender, its `outputs` are credits, and its `nonce` is that sender's sequence
//! number. [`Transaction::inputs`] belongs to a UTXO model and is carried
//! through the structure but not consumed here; spending authority comes from
//! the signature plus the nonce, not from referenced outputs.
//!
//! [`Transaction::inputs`]: crate::core::Transaction::inputs

pub mod account;
pub mod amount_serde;
pub mod asset;
pub mod balance_changes;
pub mod blocks;
pub mod channel;
pub mod commitments;
/// A stake-weighted committee's frozen weights and seats (CON-20, STK-24).
pub mod committee_votes;
pub mod context;
pub mod contracts;
pub mod council;
pub mod db;
pub mod dex;
pub mod dex_exec;
pub mod fee_exec;
pub mod fees;
pub mod governance_exec;
pub mod htlc;
pub mod htlc_exec;
pub mod identity;
pub mod identity_exec;
pub mod invariant_guard;
pub mod iot;
pub mod iot_exec;
pub mod merkle;
pub mod mining;
pub mod mining_exec;
pub mod oracle_exec;
pub(crate) mod preview;
pub mod proof;
pub mod rwa;
pub mod rwa_exec;
pub mod sealed_exec;
pub mod settlement;
pub mod shielded;
pub mod staking;
pub mod staking_exec;
pub mod stateless;
pub mod threat;
pub mod threat_exec;
pub mod undo;
pub mod upgrades;
pub mod vault;
pub mod verified;
pub mod vm_exec;
/// Per-operator committee weight cap (CON-06).
pub mod weight_cap;
pub mod zkml;

// Re-exported so that a caller wiring up a trade does not have to take a
// direct dependency on `maya-dex` to name a direction or a side. The engine is
// an implementation detail of this crate's state transition; its vocabulary is
// not.
pub use maya_dex::amm::Pool;
pub use maya_dex::book::{Order, OrderId, Side};
pub use maya_dex::types::{Direction, NATIVE_ASSET, PRICE_SCALE};

pub use account::{ACCOUNT_LEN, AUTH_KIND_KEY, Account, Address};
pub use asset::{AssetId, AssetRecord, derive_asset_id};
pub use channel::{ChannelRecord, ChannelStatus};
pub use context::BlockContext;
pub use db::StateDB;
pub use dex::{OrderRecord, PoolRecord, canonical_pair, derive_lp_asset, derive_pair_id};
pub use invariant_guard::{BreakerRecord, Invariant, MODULES, Module};
pub use merkle::{PathStep, account_leaf, merkle_path, merkle_root, verify_path};
pub use proof::{AccountProof, LayerDigest, StateLayer};
pub use shielded::{MAX_SHIELDED_PER_BLOCK, ShieldedPool};
pub use stateless::{
    STATELESS_ACTIVATION_HEIGHT, StateWitness, StatelessError, verify_block, verify_block_under,
};
pub use undo::{UndoEntry, UndoRecord};
