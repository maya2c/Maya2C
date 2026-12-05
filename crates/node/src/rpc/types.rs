//! JSON-RPC wire types.
//!
//! These are deliberately *not* `serde` derives on the core consensus structs.
//! The consensus encoding is a hash preimage: changing a field name or ordering
//! there changes block and transaction hashes. Keeping the JSON representation
//! in its own layer lets the API evolve — renamed fields, added conveniences
//! like `height` — without touching anything a signature or proof-of-work
//! commits to.
//!
//! Byte arrays cross the wire as lowercase hex strings, since JSON has no byte
//! type and numeric arrays are both larger and harder to read.

use primitive_types::U256;
use serde::{Deserialize, Serialize};

use crate::core::{Block, BlockHeader, ChainTag, Transaction};
use crate::error::NodeError;
use crate::state::Account;

/// The fee market as a wallet needs it (ADR-029).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FeeInfo {
    /// Whether this chain charges fees at all.
    pub active: bool,
    /// Base fee per serialized byte for the next block, as a decimal string
    /// (ADR-066: 256-bit).
    pub base_fee: String,
    /// Hex address a transaction pays its fee to, as an ordinary output.
    pub collector: String,
}

/// One miner's work for the current mining epoch (ADR-044).
///
/// `active` is false on a chain that does not mine, and while epoch 0 runs:
/// mining opens at the first epoch boundary. Every other field is then zero
/// or empty, and a miner should poll again later.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct MiningWork {
    /// Whether a share submitted now can be paid.
    pub active: bool,
    /// The mining epoch a share must name.
    pub epoch: u64,
    /// Hex header to hash; already binds the chain, epoch, anchor and payee.
    pub header: String,
    /// Hex big-endian share target; a digest at or below it is a share.
    pub target: String,
    /// `"mainnet"` (4 GiB dataset) or `"testing"` (4 MiB).
    pub dag: String,
    /// The DAG epoch whose cache and dataset the header hashes against.
    pub dag_epoch: u64,
    /// Base units the next accepted share earns, as a decimal string
    /// (ADR-046: 256-bit).
    #[serde(with = "crate::state::amount_serde")]
    pub share_reward: U256,
    /// Shares accepted so far this epoch, and the number the target aims for.
    pub shares: u64,
    /// Target shares per epoch.
    pub target_shares: u64,
    /// Blocks per epoch.
    pub epoch_blocks: u64,
    /// Most shares one block may carry.
    pub max_shares_per_block: u64,
}

/// Chain identification for offline signers (ADR-036).
///
/// Offline signers need the chain's genesis block id to sign transactions that
/// commit to the chain and are not replayed on other chains.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChainInfo {
    /// Hex-encoded genesis block id (32 bytes), used as the chain tag for signatures.
    pub genesis: String,
    /// The network's name (`maya-testnet-1`) where the node was given one;
    /// `null` otherwise. A label for people: only `genesis` is signed.
    pub chain_id: Option<String>,
    /// The node's tip height when it answered: how a wallet shows the chain
    /// is alive without a second call. Absent from older nodes (`0`).
    #[serde(default)]
    pub height: u64,
}

impl ChainInfo {
    /// The tag signatures for this chain commit to (ADR-036), parsed from
    /// [`Self::genesis`].
    ///
    /// # Errors
    ///
    /// [`NodeError::Decode`] if `genesis` is not 64 hex characters.
    pub fn chain_tag(&self) -> crate::error::Result<ChainTag> {
        let bytes = hex::decode(&self.genesis)
            .map_err(|e| NodeError::Decode(format!("genesis is not hex: {e}")))?;
        let id = <[u8; 32]>::try_from(bytes.as_slice())
            .map_err(|_| NodeError::Decode(format!("genesis is {} bytes, not 32", bytes.len())))?;
        Ok(ChainTag::from_genesis(id))
    }
}

/// One page of a peer's certificate log, as `get_certificates` serves it
/// (ADR-052). Each record is hex of the stored certificate bytes; the caller
/// decodes and verifies every one before it counts.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CertPageInfo {
    /// Hex records, at most the requested count and about `PAGE_BYTES` in all.
    pub records: Vec<String>,
    /// Byte offset to ask from next.
    pub next: u64,
    /// No record follows `next`.
    pub done: bool,
}

/// What this node's DAG-BFT engine is doing, as `get_bft_status` serves it:
/// whether consensus is moving, and whether this node takes part.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BftStatus {
    /// Staking epoch the engine runs.
    pub epoch: u64,
    /// Round this node last proposed in (0 for an observer).
    pub round: u64,
    /// Round of the last anchor committed.
    pub committed_round: u64,
    /// This node's committee index; `None` for an observer.
    pub validator: Option<u16>,
    /// Committee size.
    pub committee: u16,
    /// Following attested blocks after a catch-up (ADR-038), rather than
    /// building its own.
    pub follower: bool,
}

/// The newest quorum-attested block (ADR-038), as `get_checkpoint` serves
/// it. A node that fell behind imports up to it; it checks every signature
/// against the committee it already trusts, so the serving node is trusted
/// for nothing.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckpointInfo {
    /// Staking epoch of the attesting committee.
    pub epoch: u64,
    /// Height of the block.
    pub height: u64,
    /// Hex block id.
    pub block: String,
    /// Hex digest of the rules every signature was made under (hook X12):
    /// what a light client reports, and what a full node compares with the
    /// rules it runs before it imports on this checkpoint's word.
    pub rules_digest: String,
    /// `(committee index, hex ML-DSA-87 validator signature)`, ordered by index.
    pub signatures: Vec<(u16, String)>,
}

impl From<&crate::consensus::bft::attest::Checkpoint> for CheckpointInfo {
    fn from(c: &crate::consensus::bft::attest::Checkpoint) -> Self {
        Self {
            epoch: c.epoch,
            height: c.height,
            block: hex::encode(c.block),
            rules_digest: hex::encode(c.rules_digest),
            signatures: c
                .signatures
                .iter()
                .map(|(v, s)| (*v, hex::encode(s)))
                .collect(),
        }
    }
}

impl CheckpointInfo {
    /// The checkpoint, decoded but not yet verified.
    ///
    /// # Errors
    ///
    /// [`NodeError::Decode`] for a block id or signature that is not hex of
    /// the right length.
    pub fn checkpoint(&self) -> crate::error::Result<crate::consensus::bft::attest::Checkpoint> {
        let bytes32 = |text: &str, what: &str| {
            hex::decode(text)
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .ok_or_else(|| {
                    NodeError::Decode(format!("checkpoint {what} is not 32 bytes of hex"))
                })
        };
        let block = bytes32(&self.block, "block")?;
        let rules_digest = bytes32(&self.rules_digest, "rules digest")?;
        let mut signatures = std::collections::BTreeMap::new();
        for (validator, sig) in &self.signatures {
            let sig = hex::decode(sig)
                .map_err(|e| NodeError::Decode(format!("checkpoint signature: {e}")))?;
            signatures.insert(*validator, sig);
        }
        Ok(crate::consensus::bft::attest::Checkpoint {
            epoch: self.epoch,
            height: self.height,
            block,
            rules_digest,
            signatures,
        })
    }
}

/// An account's spendable balance and replay counter.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountInfo {
    /// Hex-encoded account address.
    pub address: String,
    /// Spendable balance in base units.
    #[serde(with = "crate::state::amount_serde")]
    pub balance: U256,
    /// Nonce the next transaction from this account must carry.
    pub nonce: u64,
    /// The same account as Bech32m text (ADR-081), when the node's chain id
    /// is registered. Additive: `address` stays hex for existing clients.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_text: Option<String>,
}

impl AccountInfo {
    /// Builds a response for `address`, with its text form on `network`.
    #[must_use]
    pub fn new(
        address: &[u8; 32],
        account: &Account,
        network: Option<maya_address::Network>,
    ) -> Self {
        Self {
            address: hex::encode(address),
            balance: account.balance,
            nonce: account.nonce,
            address_text: network.map(|n| maya_address::encode(n, address)),
        }
    }
}

/// An account read together with the tip it was read at, under one lock, so
/// a reconciler can pin the balance to a block (the Mesh Data API).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccountAtTip {
    /// The account.
    #[serde(flatten)]
    pub account: AccountInfo,
    /// Height of the tip the account was read at.
    pub height: u64,
    /// Hex-encoded id of that tip.
    pub block_id: String,
}

/// One account's balance across one block.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BalanceChangeInfo {
    /// Hex-encoded address.
    pub address: String,
    /// Balance before the block.
    #[serde(with = "crate::state::amount_serde")]
    pub before: U256,
    /// Balance after the block.
    #[serde(with = "crate::state::amount_serde")]
    pub after: U256,
}

/// Every balance a block moved (`state::balance_changes`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BalanceChangesInfo {
    /// Block height.
    pub height: u64,
    /// Hex-encoded block id.
    pub block_id: String,
    /// The changes, in address order.
    pub changes: Vec<BalanceChangeInfo>,
}

/// A transaction output.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OutputInfo {
    /// Hex-encoded recipient address.
    pub recipient: String,
    /// Amount transferred, as a decimal string (ADR-046: 256-bit).
    #[serde(with = "crate::state::amount_serde")]
    pub amount: U256,
}

/// A transaction as returned by the API.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TransactionInfo {
    /// Hex-encoded transaction id.
    pub txid: String,
    /// Hex-encoded sender address, i.e. the hash of both public keys.
    ///
    /// Added with hybrid signing. Clients used to derive the sender themselves
    /// by hashing the one public key the API returned; there are two now, and
    /// making every client reimplement the v3 address derivation to find out
    /// who sent a transaction would be a needless way to spread a consensus
    /// rule into userland.
    pub sender: String,
    /// Hex-encoded ML-DSA-65 (FIPS 204) public key.
    pub lattice_public_key: String,
    /// Hex-encoded SLH-DSA-SHA2-128s (FIPS 205) public key.
    pub hash_public_key: String,
    /// Sender's nonce.
    pub nonce: u64,
    /// Outputs created.
    pub outputs: Vec<OutputInfo>,
    /// Whether the transaction carries its signature pair.
    ///
    /// Both proofs or neither — there is no half-signed transaction — so this
    /// stays a single flag.
    pub signed: bool,
    /// For a suite-tagged (v7) transaction, its suite byte and hex public key;
    /// the two hybrid key fields are then empty. Absent for every v5/v6
    /// transaction, so existing clients see the same JSON as before (ADR-007).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suite: Option<SuiteKeyInfo>,
    /// For a multisig (v8) transaction, its policy and who approved; the
    /// hybrid key fields are then empty. Absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multisig: Option<MultisigInfo>,
    /// The transaction kind's name, e.g. `transfer` or `place_order`. Empty from
    /// a node that predates it.
    #[serde(default)]
    pub kind: String,
    /// What the transaction does, in one sentence, from the same words every
    /// wallet shows (`core::describe`). Empty from a node that predates it.
    #[serde(default)]
    pub summary: String,
    /// Whether a signer should look twice: it moves value, locks funds, runs
    /// code, or changes who controls something.
    #[serde(default)]
    pub careful: bool,
}

/// A multisig transaction's policy, as the API reports it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MultisigInfo {
    /// `m`.
    pub threshold: usize,
    /// Every listed key, in policy order.
    pub keys: Vec<SuiteKeyInfo>,
    /// Indices of the keys whose approvals the transaction carries.
    pub approved_by: Vec<u8>,
}

/// A suite-tagged transaction's key, as the API reports it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SuiteKeyInfo {
    /// The registry byte (ADR-007), e.g. `0x11` for ML-DSA-87.
    pub id: u8,
    /// Hex-encoded public key.
    pub public_key: String,
}

impl From<&Transaction> for TransactionInfo {
    fn from(tx: &Transaction) -> Self {
        let described = crate::core::describe::describe(tx);
        Self {
            txid: hex::encode(tx.txid()),
            sender: hex::encode(tx.sender()),
            lattice_public_key: if tx.suite_auth.is_some() || tx.multisig.is_some() {
                String::new()
            } else {
                hex::encode(tx.public_key.lattice)
            },
            hash_public_key: if tx.suite_auth.is_some() || tx.multisig.is_some() {
                String::new()
            } else {
                hex::encode(tx.public_key.hash_based)
            },
            nonce: tx.nonce,
            outputs: tx
                .outputs
                .iter()
                .map(|output| OutputInfo {
                    recipient: hex::encode(output.recipient),
                    amount: output.amount,
                })
                .collect(),
            signed: match (&tx.multisig, &tx.suite_auth) {
                (Some(auth), _) => auth.approvals().len() >= auth.policy().threshold(),
                (None, Some(auth)) => auth.signature.is_some(),
                (None, None) => tx.signature.is_some(),
            },
            suite: tx.suite_auth.as_ref().map(|auth| SuiteKeyInfo {
                id: auth.suite.to_byte(),
                public_key: hex::encode(&auth.public_key),
            }),
            multisig: tx.multisig.as_ref().map(|auth| MultisigInfo {
                threshold: auth.policy().threshold(),
                keys: auth
                    .policy()
                    .keys()
                    .iter()
                    .map(|key| SuiteKeyInfo {
                        id: key.suite.to_byte(),
                        public_key: hex::encode(&key.public_key),
                    })
                    .collect(),
                approved_by: auth.approvals().iter().map(|a| a.index).collect(),
            }),
            kind: tx.kind.label().to_owned(),
            summary: described.summary,
            careful: described.review == crate::core::describe::Review::Careful,
        }
    }
}

/// A block header as returned by the API.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HeaderInfo {
    /// Hex-encoded header id.
    pub id: String,
    /// Hex-encoded parent header id.
    pub prev_hash: String,
    /// Hex-encoded Merkle state root.
    pub state_root: String,
    /// Unix seconds.
    pub timestamp: u64,
    /// Proof-of-work nonce.
    pub nonce: u64,
    /// Hex-encoded 256-bit difficulty target.
    pub difficulty_target: String,
    /// Hex-encoded Merkle root of the block's transaction ids.
    pub tx_root: String,
}

impl From<&BlockHeader> for HeaderInfo {
    fn from(header: &BlockHeader) -> Self {
        Self {
            id: hex::encode(header.id()),
            prev_hash: hex::encode(header.prev_hash),
            state_root: hex::encode(header.state_root),
            timestamp: header.timestamp,
            nonce: header.nonce,
            difficulty_target: hex::encode(header.difficulty_target),
            tx_root: hex::encode(header.tx_root),
        }
    }
}

/// A block as returned by the API.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockInfo {
    /// Distance from genesis.
    pub height: u64,
    /// The block header.
    pub header: HeaderInfo,
    /// Transactions included.
    pub transactions: Vec<TransactionInfo>,
    /// Hex-encoded raw block, suitable for `submit_block`.
    pub raw: String,
}

impl BlockInfo {
    /// Builds a response for a block at `height`.
    #[must_use]
    pub fn new(height: u64, block: &Block) -> Self {
        Self {
            height,
            header: HeaderInfo::from(&block.header),
            transactions: block
                .transactions
                .iter()
                .map(TransactionInfo::from)
                .collect(),
            raw: hex::encode(block.to_bytes()),
        }
    }
}

/// Work handed to a miner.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MiningCandidate {
    /// Height the solved block would occupy.
    pub height: u64,
    /// Header to mine, with `nonce` left at zero.
    pub header: HeaderInfo,
    /// Hex-encoded target the proof-of-work digest must not exceed.
    pub difficulty_target: String,
    /// Hex-encoded serialized header, the exact preimage to hash.
    ///
    /// Supplied so a miner never has to reimplement header serialization: any
    /// disagreement over field order would produce valid-looking work that the
    /// node rejects.
    pub header_bytes: String,
}

/// Outcome of submitting a block.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubmitBlockResult {
    /// What the chain did: `extended`, `reorganized`, `side_branch`, or
    /// `duplicate`.
    pub outcome: String,
    /// Hex-encoded active chain tip after the submission.
    pub tip: String,
    /// Active chain height after the submission.
    pub height: u64,
}

/// Outcome of accepting a transaction.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SubmitTransactionResult {
    /// Hex-encoded transaction id.
    pub txid: String,
    /// `false` when the transaction was already pooled — normal, not an error.
    pub accepted: bool,
}

/// An HTLC lock, as `htlc_get_lock` reports it.
///
/// Carries the unlock once claimed: that is the field a counterparty's
/// watcher is polling for.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HtlcLockInfo {
    /// Hex-encoded lock id.
    pub lock_id: String,
    /// Hex-encoded sender, whom a refund repays.
    pub sender: String,
    /// Hex-encoded recipient, whom a claim pays.
    pub recipient: String,
    /// Escrowed base units, as a decimal string (ADR-046: 256-bit).
    #[serde(with = "crate::state::amount_serde")]
    pub amount: U256,
    /// Height of the locking block.
    pub created_height: u64,
    /// First height at which a claim is refused.
    pub expiry_height: u64,
    /// Hex-encoded lock id — what the two legs of a swap compare
    /// (`maya_htlc_lattice::Lock::id`).
    pub commitment_id: String,
    /// `sha3-256`, `blake3`, `sha256` or `lattice`.
    pub lock_kind: String,
    /// Hex-encoded digest, for a hash lock — what another chain's script
    /// locks under to be the other leg.
    pub hash_digest: Option<String>,
    /// `locked`, `claimed` or `refunded`.
    pub status: String,
    /// Height of the settling block, once settled.
    pub settled_height: Option<u64>,
    /// Hex-encoded unlock (`maya_htlc_lattice::Unlock` encoding: a tag, then
    /// the preimage or the opening), once claimed.
    pub unlock: Option<String>,
}

impl HtlcLockInfo {
    /// Builds a response for one lock.
    #[must_use]
    pub fn new(lock_id: &[u8; 32], record: &maya_htlc_lattice::LockRecord) -> Self {
        use maya_htlc_lattice::{HashFunction, Lock, Settlement};
        let (status, settled_height, unlock) = match &record.settlement {
            Settlement::Open => ("locked", None, None),
            Settlement::Claimed { height, unlock } => {
                let mut bytes = Vec::new();
                unlock.encode_into(&mut bytes);
                ("claimed", Some(*height), Some(hex::encode(bytes)))
            }
            Settlement::Refunded { height } => ("refunded", Some(*height), None),
        };
        Self {
            lock_id: hex::encode(lock_id),
            sender: hex::encode(record.sender),
            recipient: hex::encode(record.recipient),
            amount: maya_stateless_core::amount::to_u256(record.amount),
            created_height: record.created_height,
            expiry_height: record.expiry_height,
            commitment_id: hex::encode(record.lock.id()),
            lock_kind: match &record.lock {
                Lock::Hash { function, .. } => match function {
                    HashFunction::Sha3_256 => "sha3-256",
                    HashFunction::Blake3 => "blake3",
                    HashFunction::Sha256 => "sha256",
                },
                Lock::Lattice(_) => "lattice",
            }
            .to_owned(),
            hash_digest: match &record.lock {
                Lock::Hash { digest, .. } => Some(hex::encode(digest)),
                Lock::Lattice(_) => None,
            },
            status: status.to_owned(),
            settled_height,
            unlock,
        }
    }
}

/// A threat indicator, as `threat_indicators` reports it.
///
/// Carries an author and a peer id, never an address: which address a peer id
/// connects from is each node's own knowledge (`threat_peer_addresses`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThreatIndicatorInfo {
    /// Hex-encoded ed25519 author key.
    pub author: String,
    /// The author's libp2p peer id.
    pub peer_id: String,
    /// Score as of `last_height`.
    pub score: u64,
    /// Distinct offences recorded.
    pub offences: u32,
    /// Height of the first recorded offence.
    pub first_height: u64,
    /// Height of the latest recorded offence.
    pub last_height: u64,
    /// Whether the author is quarantined at the height the node answered at.
    pub active: bool,
    /// First height at which the quarantine lifts, if one is in force.
    pub until_height: Option<u64>,
}

impl ThreatIndicatorInfo {
    /// Builds a response for one indicator, judged at `height`.
    #[must_use]
    pub fn new(
        author: &maya_threat_intel::Author,
        indicator: &maya_threat_intel::ThreatIndicator,
        height: u64,
    ) -> Self {
        let peer_id = libp2p::PeerId::from_bytes(&maya_threat_intel::peer_id_bytes(author))
            .map(|peer| peer.to_string())
            .expect("peer_id_bytes is an identity multihash, which is always a valid peer id");
        let active = indicator.is_active(height);
        Self {
            author: hex::encode(author),
            peer_id,
            score: indicator.score,
            offences: indicator.offences,
            first_height: indicator.first_height,
            last_height: indicator.last_height,
            active,
            until_height: indicator.until_height().filter(|_| active),
        }
    }
}

/// A peer and the address of this node's most recent connection to it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerAddressInfo {
    /// The peer's libp2p id.
    pub peer_id: String,
    /// Hex-encoded ed25519 author key the peer id inlines, or `None` for any
    /// other key type — which can never carry an indicator.
    pub author: Option<String>,
    /// The connection's IP address.
    pub ip: String,
}

/// An `IoT` anchor device, as `iot_device` reports it: status and the latest
/// batch, never readings.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct IotDeviceInfo {
    /// Hex-encoded device id.
    pub device: String,
    /// Hex-encoded owner address.
    pub owner: String,
    /// `energy_meter` or `cold_chain_temperature`.
    pub class: String,
    /// `active`, `tampered`, `compromised` or `revoked`.
    pub status: String,
    /// No batch for `SILENT_AFTER_BLOCKS` heights. Not evidence of tampering.
    pub silent: bool,
    /// Height of enrollment.
    pub enrolled_height: u64,
    /// Batches recorded.
    pub batches: u64,
    /// Of those, outside the declared bounds.
    pub anomalies: u64,
    /// Latest batch's first counter.
    pub first_counter: Option<u64>,
    /// Latest batch's last counter.
    pub last_counter: Option<u64>,
    /// Latest batch's lowest reading.
    pub min: Option<i64>,
    /// Latest batch's highest reading.
    pub max: Option<i64>,
    /// Height that recorded the latest batch.
    pub last_height: Option<u64>,
}

impl IotDeviceInfo {
    /// Builds a response for one device, judged at `height`.
    #[must_use]
    pub fn new(
        device: &maya_iot_anchor::DeviceId,
        record: &maya_iot_anchor::DeviceRecord,
        height: u64,
    ) -> Self {
        use maya_iot_anchor::SensorClass;
        let progress = &record.progress;
        let latest = |value| progress.has_batch.then_some(value);
        Self {
            device: hex::encode(device),
            owner: hex::encode(record.owner),
            class: match record.class {
                SensorClass::EnergyMeter => "energy_meter",
                SensorClass::ColdChainTemperature => "cold_chain_temperature",
            }
            .to_owned(),
            status: record.status.label().to_owned(),
            silent: maya_iot_anchor::rules::is_silent(progress, record.enrolled_height, height),
            enrolled_height: record.enrolled_height,
            batches: progress.batches,
            anomalies: progress.anomalies,
            first_counter: latest(progress.first),
            last_counter: latest(progress.last),
            min: progress.has_batch.then_some(progress.min),
            max: progress.has_batch.then_some(progress.max),
            last_height: latest(progress.height),
        }
    }
}
