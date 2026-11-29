//! Block headers, blocks, and their proof-of-work binding.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::core::codec::ByteReader;
use crate::core::transaction::{MAX_TX_BYTES, Transaction};
use crate::crypto::argon_blake::{HASH_LEN, argon_blake_hash};
use crate::crypto::dag::hashimoto::hashimoto_light;
use crate::crypto::dag::registry::CacheRegistry;
use crate::crypto::pow::meets_target;
use crate::error::{NodeError, Result};
use crate::state::fees::MAX_BLOCK_BYTES;
use crate::state::merkle::{PathStep, merkle_path, merkle_root};

/// Wire bytes a block takes before its first transaction: the header and the
/// transaction count, as [`Block::to_bytes`] writes them.
const BLOCK_OVERHEAD: u64 = HEADER_LEN as u64 + 8;

// A maximal transaction must fit a block alone (ADR-072), or it blocks the queue.
const _: () = assert!(MAX_BLOCK_BYTES >= BLOCK_OVERHEAD + 8 + MAX_TX_BYTES as u64);

/// Wire bytes one transaction of `encoded_len` bytes adds to a block: its
/// length prefix and its encoding.
#[must_use]
pub fn transaction_wire_len(encoded_len: usize) -> u64 {
    8u64.saturating_add(u64::try_from(encoded_len).unwrap_or(u64::MAX))
}

/// Wire bytes of a block whose transactions have the given encoded lengths.
pub fn block_wire_len(encoded_lens: impl IntoIterator<Item = usize>) -> u64 {
    encoded_lens.into_iter().fold(BLOCK_OVERHEAD, |sum, len| {
        sum.saturating_add(transaction_wire_len(len))
    })
}

/// Indices of the transactions first-fit admits from `encoded_lens`, in
/// order, if every one of them executes. A transaction that does not fit the
/// room left is passed over and the rest are still considered (ADR-072), so
/// one large transaction cannot hold back the small ones behind it.
#[must_use]
pub fn first_fit(encoded_lens: &[usize], cap: u64) -> Vec<usize> {
    let mut total = BLOCK_OVERHEAD;
    let mut admitted = Vec::new();
    for (index, len) in encoded_lens.iter().enumerate() {
        let next = total.saturating_add(transaction_wire_len(*len));
        if next <= cap {
            total = next;
            admitted.push(index);
        }
    }
    admitted
}

/// How many leading transactions to verify ahead of the selection pass: the
/// longest prefix whose encodings fit `cap`. Those are the transactions the
/// pass is most likely to admit; the rest are verified when it reaches them.
#[must_use]
pub fn warmup_len(encoded_lens: impl IntoIterator<Item = usize>, cap: u64) -> usize {
    let mut total = BLOCK_OVERHEAD;
    let mut count = 0;
    for len in encoded_lens {
        total = total.saturating_add(transaction_wire_len(len));
        if total > cap {
            break;
        }
        count += 1;
    }
    count
}

/// How many of `payload_lens` the DAG-BFT builder decodes (CON-13): the
/// longest prefix whose raw bytes fit `budget`. The walk stops at the first
/// payload that would take the total over, rather than passing it over as
/// first-fit does, so the bytes decoded per block are bounded by `budget`.
#[must_use]
pub fn decode_cut(payload_lens: impl IntoIterator<Item = usize>, budget: u64) -> usize {
    let mut total = 0_u64;
    let mut count = 0;
    for len in payload_lens {
        total = total.saturating_add(len as u64);
        if total > budget {
            break;
        }
        count += 1;
    }
    count
}

/// The per-author quantum of [`decode_plan`]: `budget / committee_size`, at least
/// one byte. The committee size, not the number of active authors, sets it.
#[must_use]
pub fn decode_quantum(budget: u64, committee_size: usize) -> u64 {
    let quantum = budget / committee_size.max(1) as u64;
    if quantum == 0 { 1 } else { quantum }
}

/// CON-13 fair share: which payloads the DAG-BFT builder decodes, as indices into
/// `entries` in commit order. `entries` are `(author, length, key)`; `key` is
/// what identifies a payload's bytes, so a repeat has the same key. Deficit
/// round-robin over authors in ascending index: each turn adds the quantum
/// `budget / committee_size` to every author still waiting, and an author admits
/// from the front of its queue while the next payload fits its deficit and the
/// budget left. An author finishes when its queue is empty or its next payload
/// is larger than the budget left, so an admitted set is always a prefix of the
/// author's queue. Returns the admitted indices and the bytes charged.
///
/// The committee size, not the number of active authors, sets the quantum: an
/// honest author's first-turn credit is then at least `budget / committee_size`
/// whatever the others do (ADR-072, "Fair share").
#[must_use]
pub fn decode_plan<K: Ord + Copy>(
    entries: &[(u16, usize, K)],
    committee_size: usize,
    budget: u64,
) -> (Vec<usize>, u64) {
    let mut queues: BTreeMap<u16, VecDeque<usize>> = BTreeMap::new();
    for (index, (author, _, _)) in entries.iter().enumerate() {
        queues.entry(*author).or_default().push_back(index);
    }
    let quantum = decode_quantum(budget, committee_size);
    let mut deficit: BTreeMap<u16, u64> = BTreeMap::new();
    let mut remaining = budget;
    let mut seen: BTreeSet<K> = BTreeSet::new();
    let mut admitted: Vec<usize> = Vec::new();
    while !queues.is_empty() {
        let mut finished = Vec::new();
        for (author, queue) in &mut queues {
            let d = deficit.entry(*author).or_insert(0);
            *d = d.saturating_add(quantum);
            loop {
                let Some(&index) = queue.front() else {
                    finished.push(*author);
                    break;
                };
                let (_, len, key) = entries[index];
                if seen.contains(&key) {
                    // A repeat costs nothing and is never decoded.
                    queue.pop_front();
                    continue;
                }
                let len = len as u64;
                if len > remaining {
                    finished.push(*author);
                    break;
                }
                if len > *d {
                    break;
                }
                *d -= len;
                remaining -= len;
                seen.insert(key);
                admitted.push(index);
                queue.pop_front();
            }
        }
        for author in finished {
            queues.remove(&author);
        }
    }
    admitted.sort_unstable();
    (admitted, budget - remaining)
}

/// Domain separator for the seed a DAG hash is searched against.
const POW_SEED_CONTEXT: &str = "custom-l1-node 2026-08-31 dag pow seed v1";

/// Domain separator for a transaction's leaf in the header's `tx_root` tree.
///
/// Keyed rather than tagged, so a transaction leaf can never be mistaken for an
/// account leaf from the state tree, which shares the internal-node rule.
const TX_LEAF_CONTEXT: &str = "custom-l1-node tx leaf v1";

/// Serialized length of a [`BlockHeader`]: 32 + 32 + 8 + 8 + 32 + 32 + 1, then
/// the 32-byte extension root ([`EXTENSION_ROOT_RANGE`]).
pub const HEADER_LEN: usize = 177;

/// Byte range of the header's reserved extension root (ADR-155 §4: C12, B5,
/// B6): inside the bytes the block id and the proof of work cover.
///
/// All zeros, and a header with any other value is refused, until an
/// activation height defines it as the root of a versioned extension record:
/// the ADR-053 ordered-set root, the body chunk root, the certificate root.
/// Reserved now so the header's width, its id and its proof-of-work input are
/// final from genesis: the GPU kernels and the block store keep their layout
/// when a root is defined. Tools that decode or build headers still need a
/// release then: [`BlockHeader::from_bytes`] refuses any non-zero root (so the
/// light client, the pool and the bootstrap client must learn the new rule),
/// and Stratum V2's `NewMiningJob` carries neither this root nor the version
/// byte, so an SV2 miner builds both as zero. Appended after the version byte
/// for the reason `tx_root` was: no earlier range moved, and 177 bytes still
/// hash in three BLAKE3 blocks.
pub const EXTENSION_ROOT_RANGE: std::ops::Range<usize> = 145..177;

// The extension root is the header's tail: it starts just past the version
// byte and ends at the header's end. A layout change that broke either would
// leave the zero check reading the wrong bytes.
const _: () = assert!(
    EXTENSION_ROOT_RANGE.start == VERSION_OFFSET + 1 && EXTENSION_ROOT_RANGE.end == HEADER_LEN
);

/// Header layout version a node of this build produces and accepts (ADR-063).
///
/// Zero today. It is reserved so a later header can be told apart by its own
/// bytes rather than guessed from its length, and any other value is refused
/// until a build that understands it exists. It is the layout nibble of the
/// version byte; the high nibble is the [`HashId`], also 0.
pub const HEADER_VERSION: u8 = 0;

/// The bits of the version byte that are the layout; the high nibble is the
/// [`HashId`] (CON-16, ADR-143).
const HEADER_LAYOUT_MASK: u8 = 0x0F;

/// The hash a header's block id, proof-of-work seed, `tx_root` and
/// `state_root` are computed under: the high nibble of its version byte.
///
/// Closed, like `SuiteId` (invariant 29): an unknown id is a decode error,
/// never a fallback, because a hash some nodes know and others do not is a
/// fork. A migration off BLAKE3 (`docs/CRYPTO_WATCH.md` §4) defines a new id
/// and schedules it; it never changes what 0 means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum HashId {
    /// BLAKE3, the only hash this build computes.
    Blake3 = 0,
}

impl HashId {
    /// The id named by `byte`.
    ///
    /// # Errors
    ///
    /// The byte itself, when it names no hash this build computes.
    pub const fn from_byte(byte: u8) -> std::result::Result<Self, u8> {
        match byte {
            0 => Ok(Self::Blake3),
            other => Err(other),
        }
    }

    /// The id's byte value.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        self as u8
    }
}

/// Byte the header version occupies in a serialized header.
///
/// Appended after every field that existed before it, for the reason `tx_root`
/// was: [`NONCE_RANGE`] and [`TX_ROOT_RANGE`] did not move, so a GPU kernel
/// that rewrites the nonce in place needed no change. Only the reserved
/// extension root ([`EXTENSION_ROOT_RANGE`], ADR-155) follows it.
pub const VERSION_OFFSET: usize = 144;

/// Byte range the transaction root occupies in a serialized header.
///
/// Appended after every pre-existing field rather than placed beside
/// `state_root`, so [`NONCE_RANGE`] did not move when the field arrived and a
/// GPU kernel that rewrites the nonce in place needed no change.
pub const TX_ROOT_RANGE: std::ops::Range<usize> = 112..144;

/// Byte range the nonce occupies in a serialized header.
///
/// Named because three places depend on it: the encoder, the DAG seed that
/// zeroes it, and the GPU miner that rewrites it in place without
/// reserializing (`hal/cuda-miner/src/hash.rs`). A silent disagreement between them
/// would be a miner searching a field the validator does not read.
pub const NONCE_RANGE: std::ops::Range<usize> = 72..80;

/// The proof-of-work committed portion of a block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockHeader {
    /// `ArgonBlake` digest of the parent header.
    pub prev_hash: [u8; HASH_LEN],
    /// Commitment to post-execution chain state.
    pub state_root: [u8; HASH_LEN],
    /// Unix seconds.
    pub timestamp: u64,
    /// Value varied by miners to search for a satisfying digest.
    pub nonce: u64,
    /// 256-bit big-endian threshold the digest must not exceed.
    pub difficulty_target: [u8; HASH_LEN],
    /// Merkle root of the block's transaction ids. See [`Block::tx_root`].
    ///
    /// The field that makes a block's id and proof of work cover its
    /// transactions. Without it both hashed the header alone, so anyone could
    /// swap an honest block's transactions for their own under the same id and
    /// the same work. [`Block::new`] sets it; a block decoded from the wire
    /// keeps the value it arrived with, so that `Chain::insert_block` can refuse
    /// a body that disagrees.
    pub tx_root: [u8; HASH_LEN],
    /// Header version byte: `hash_id << 4 | layout` (ADR-063, ADR-143).
    /// [`HEADER_VERSION`] today (layout 0, [`HashId::Blake3`]); a header with
    /// any other value is refused.
    pub version: u8,
}

impl BlockHeader {
    /// The hash this header names in its version byte's high nibble.
    ///
    /// # Errors
    ///
    /// The nibble, when it names no hash this build computes.
    pub const fn hash_id(&self) -> std::result::Result<HashId, u8> {
        HashId::from_byte(self.version >> 4)
    }

    /// Canonical fixed-width header encoding.
    ///
    /// Every field has a constant size, so the layout is unambiguous without
    /// length prefixes.
    #[must_use]
    pub fn serialize(&self) -> [u8; HEADER_LEN] {
        let mut buf = [0u8; HEADER_LEN];
        buf[0..32].copy_from_slice(&self.prev_hash);
        buf[32..64].copy_from_slice(&self.state_root);
        buf[64..72].copy_from_slice(&self.timestamp.to_le_bytes());
        buf[NONCE_RANGE].copy_from_slice(&self.nonce.to_le_bytes());
        buf[80..112].copy_from_slice(&self.difficulty_target);
        buf[TX_ROOT_RANGE].copy_from_slice(&self.tx_root);
        buf[VERSION_OFFSET] = self.version;
        // EXTENSION_ROOT_RANGE stays zero: nothing defines it yet (ADR-155).
        buf
    }

    /// Reads the fixed-width header fields from `reader`, leaving it just past
    /// them. Shared by [`BlockHeader::from_bytes`] and [`Block::from_bytes`] so
    /// the layout is written down once.
    fn read_from(reader: &mut ByteReader<'_>) -> Result<Self> {
        let header = Self {
            prev_hash: reader.read_array::<HASH_LEN>()?,
            state_root: reader.read_array::<HASH_LEN>()?,
            timestamp: reader.read_u64()?,
            nonce: reader.read_u64()?,
            difficulty_target: reader.read_array::<HASH_LEN>()?,
            tx_root: reader.read_array::<HASH_LEN>()?,
            version: reader.read_u8()?,
        };
        // Read now, judged last: the length is CON-10's first question, and
        // the layout must be judged before any byte after the version, since
        // a later layout may define those bytes differently. An old build
        // meeting such a header then says "unsupported header version", not
        // that a root it does not know is reserved.
        let extension_root = reader.read_array::<HASH_LEN>()?;
        // Strict: a header of a layout this build does not know is not read as
        // if it were one it does (ADR-063). Layout first, so a byte wrong in
        // both nibbles keeps the error CON-10's vectors name.
        if header.version & HEADER_LAYOUT_MASK != HEADER_VERSION {
            return Err(crate::error::NodeError::Decode(format!(
                "unsupported header version {}",
                header.version
            )));
        }
        // Nor under a hash it does not compute (CON-16, ADR-143).
        if let Err(id) = header.hash_id() {
            return Err(crate::error::NodeError::Decode(format!(
                "unknown header hash id {id}"
            )));
        }
        // The reserved extension root (ADR-155): zero is the only value this
        // build accepts, so a header naming a root no rule defines yet is not
        // read as one that names none.
        if extension_root != [0; HASH_LEN] {
            return Err(crate::error::NodeError::Decode(
                "header extension root is reserved and must be zero".to_string(),
            ));
        }
        Ok(header)
    }

    /// Decodes a header from its canonical serialization.
    ///
    /// The inverse of [`BlockHeader::serialize`]. A miner that receives raw
    /// header bytes from `get_mining_candidate` needs this to set a nonce and
    /// rebuild the block, without reimplementing the field layout and risking
    /// a disagreement the node would reject.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::NodeError::Decode`] if the input is not exactly
    /// [`HEADER_LEN`] bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut reader = ByteReader::new(bytes);
        let header = Self::read_from(&mut reader)?;
        reader.finish()?;
        Ok(header)
    }

    /// Cheap content-addressed identifier for this header.
    ///
    /// Deliberately *not* the proof-of-work hash: [`BlockHeader::pow_hash`]
    /// costs a 32 MiB Argon2id pass, which is far too expensive to pay every
    /// time a block is looked up in an index. A plain BLAKE3 over the same
    /// bytes is equally collision-resistant for identity purposes and is
    /// effectively free.
    #[must_use]
    pub fn id(&self) -> [u8; HASH_LEN] {
        let mut hasher = blake3::Hasher::new_derive_key("custom-l1-node header id v1");
        hasher.update(&self.serialize());
        *hasher.finalize().as_bytes()
    }

    /// The 32 bytes a DAG search is run against: this header with its nonce
    /// zeroed.
    ///
    /// Zeroing the nonce is what makes the seed constant across a search, so a
    /// miner — and a GPU kernel, which is handed these 32 bytes and nothing
    /// else — hashes the header once per job rather than once per attempt. The
    /// nonce is bound back in inside [`hashimoto_light`], so nothing is lost:
    /// the digest still commits to every field.
    #[must_use]
    pub fn pow_seed(&self) -> [u8; HASH_LEN] {
        let mut bytes = self.serialize();
        bytes[NONCE_RANGE].fill(0);

        let mut hasher = blake3::Hasher::new_derive_key(POW_SEED_CONTEXT);
        hasher.update(&bytes);
        *hasher.finalize().as_bytes()
    }

    /// Computes the header's `ArgonBlake` proof-of-work digest.
    ///
    /// The **pre-fork** rule. Blocks below [`DAG_ACTIVATION_HEIGHT`] are
    /// checked with this and always will be — a node syncing from genesis has
    /// to be able to check the chain as it was. At or above that height the
    /// rule is [`BlockHeader::pow_hash_at`], and consensus code should call
    /// that one, which dispatches.
    ///
    /// [`DAG_ACTIVATION_HEIGHT`]: crate::crypto::dag::DAG_ACTIVATION_HEIGHT
    ///
    /// # Errors
    ///
    /// Propagates failures from [`argon_blake_hash`].
    pub fn pow_hash(&self) -> Result<[u8; HASH_LEN]> {
        argon_blake_hash(&self.serialize())
    }

    /// Computes the header's proof-of-work digest under the rule that applies
    /// at `height`.
    ///
    /// Below the registry's activation height this is `ArgonBlake`; at or above
    /// it, hashimoto against the epoch's verification cache. This is the only
    /// function consensus should call: the height decides the rule, and the
    /// height is the validator's, not the header's — which is why the header
    /// carries no epoch field for a miner to lie about.
    ///
    /// # Errors
    ///
    /// Propagates failures from [`argon_blake_hash`], or from generating the
    /// epoch's cache.
    pub fn pow_hash_at(&self, height: u64, dag: &CacheRegistry) -> Result<[u8; HASH_LEN]> {
        if !dag.is_active(height) {
            return self.pow_hash();
        }

        let cache = dag.cache_for_height(height)?;
        Ok(hashimoto_light(&cache, &self.pow_seed(), self.nonce).result)
    }

    /// Reports whether this header's `ArgonBlake` digest satisfies its own
    /// difficulty target.
    ///
    /// The pre-fork rule; see [`BlockHeader::pow_hash`].
    ///
    /// # Errors
    ///
    /// Propagates failures from [`BlockHeader::pow_hash`].
    pub fn meets_difficulty(&self) -> Result<bool> {
        Ok(meets_target(&self.pow_hash()?, &self.difficulty_target))
    }

    /// Reports whether this header satisfies its own difficulty target under
    /// the rule that applies at `height`.
    ///
    /// # Errors
    ///
    /// Propagates failures from [`BlockHeader::pow_hash_at`].
    pub fn meets_difficulty_at(&self, height: u64, dag: &CacheRegistry) -> Result<bool> {
        Ok(meets_target(
            &self.pow_hash_at(height, dag)?,
            &self.difficulty_target,
        ))
    }
}

/// A header together with the transactions it commits to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    /// Proof-of-work header.
    pub header: BlockHeader,
    /// Transactions included in this block.
    pub transactions: Vec<Transaction>,
}

/// Hashes a transaction id into its leaf of the `tx_root` tree.
#[must_use]
pub fn transaction_leaf(txid: &[u8; HASH_LEN]) -> [u8; HASH_LEN] {
    let mut hasher = blake3::Hasher::new_derive_key(TX_LEAF_CONTEXT);
    hasher.update(txid);
    *hasher.finalize().as_bytes()
}

impl Block {
    /// Builds a block from a header and its transactions, committing the header
    /// to them.
    ///
    /// `header.tx_root` is overwritten with [`Block::tx_root`] of
    /// `transactions`, so a block built here cannot disagree with itself. Set
    /// the transactions before mining: changing them afterwards changes the
    /// header, and with it the proof of work. A block that deliberately
    /// disagrees — a test of the refusal — is built as a struct literal.
    #[must_use]
    pub fn new(mut header: BlockHeader, transactions: Vec<Transaction>) -> Self {
        header.tx_root = Self::root_of(&transactions);
        Self {
            header,
            transactions,
        }
    }

    /// Merkle root over the leaves of the contained transaction ids, in block
    /// order.
    ///
    /// The tree is `state::merkle`'s: tagged internal nodes and a promoted,
    /// never duplicated, odd node, so two different transaction lists cannot
    /// share a root (the CVE-2012-2459 shape). Each txid covers the whole
    /// transaction, signatures included. An empty block roots to all zeros.
    #[must_use]
    pub fn tx_root(&self) -> [u8; HASH_LEN] {
        Self::root_of(&self.transactions)
    }

    fn leaves(transactions: &[Transaction]) -> Vec<[u8; HASH_LEN]> {
        transactions
            .iter()
            .map(|transaction| transaction_leaf(&transaction.txid()))
            .collect()
    }

    fn root_of(transactions: &[Transaction]) -> [u8; HASH_LEN] {
        merkle_root(&Self::leaves(transactions))
    }

    /// Inclusion path for the transaction at `index`, against the header's
    /// `tx_root`.
    ///
    /// Check it with `state::merkle::verify_path(&transaction_leaf(&txid), &path)`,
    /// which must reproduce `tx_root`. Returns `None` if `index` is out of range.
    #[must_use]
    pub fn tx_inclusion_path(&self, index: usize) -> Option<Vec<PathStep>> {
        merkle_path(&Self::leaves(&self.transactions), index)
    }

    /// Checks that the transactions carried are the ones the header commits
    /// to.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::TxRootMismatch`] if they are not.
    pub fn check_tx_root(&self) -> Result<()> {
        let actual = self.tx_root();
        if actual != self.header.tx_root {
            return Err(NodeError::TxRootMismatch {
                expected: hex::encode(self.header.tx_root),
                actual: hex::encode(actual),
            });
        }
        Ok(())
    }

    /// Refuses a block whose wire form is over [`MAX_BLOCK_BYTES`] (ADR-072),
    /// and returns that wire length otherwise, so a caller that also needs it
    /// does not encode the block a second time.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::BlockTooLarge`] if it is.
    pub fn check_size(&self) -> Result<u64> {
        let bytes = block_wire_len(self.transactions.iter().map(|tx| tx.to_bytes().len()));
        if bytes > MAX_BLOCK_BYTES {
            return Err(NodeError::BlockTooLarge {
                bytes,
                cap: MAX_BLOCK_BYTES,
            });
        }
        Ok(bytes)
    }

    /// Encodes the block for the wire.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(HEADER_LEN + 8 + self.transactions.len() * 128);
        buf.extend_from_slice(&self.header.serialize());
        buf.extend_from_slice(&(self.transactions.len() as u64).to_le_bytes());
        for tx in &self.transactions {
            let encoded = tx.to_bytes();
            // Length-prefix each transaction: they are variable-width, so the
            // decoder needs an explicit boundary.
            buf.extend_from_slice(&(encoded.len() as u64).to_le_bytes());
            buf.extend_from_slice(&encoded);
        }
        buf
    }

    /// Decodes a block received from a peer.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::NodeError::Decode`] for a truncated, over-long, or otherwise
    /// malformed frame.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut reader = ByteReader::new(bytes);

        // Not checked against the body here: a decoder that refused a mismatch
        // would be a second place the rule lived. `Chain::insert_block` owns it.
        let header = BlockHeader::read_from(&mut reader)?;

        // Minimum encoded transaction is 8 bytes of length prefix plus a small
        // body; use the prefix width as the per-element floor.
        let count = reader.read_collection_len(8)?;
        let mut transactions = Vec::with_capacity(count);
        for _ in 0..count {
            let len = reader.read_byte_len(MAX_TX_BYTES)?;
            let frame = reader.read_slice(len)?;
            transactions.push(Transaction::from_bytes(frame)?);
        }

        reader.finish()?;

        Ok(Self {
            header,
            transactions,
        })
    }

    /// Verifies every transaction signature in the block at `height` under
    /// `policy` — the same `verify_at` the apply path runs.
    ///
    /// It takes the height and the policy because the height-less
    /// `Transaction::verify` refuses every suite-tagged (v7) and multisig (v8)
    /// frame (invariant 31), so a pre-check built on it would reject valid
    /// blocks. Pass [`crate::crypto::suites::verification_policy`] to judge as
    /// consensus does.
    ///
    /// # Errors
    ///
    /// Returns the first verification failure encountered.
    pub fn verify_transactions(
        &self,
        height: u64,
        policy: &maya_crypto_pq::agility::SuitePolicy,
        chain: &crate::core::ChainTag,
    ) -> Result<()> {
        for transaction in &self.transactions {
            transaction.verify_at(height, policy, chain)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod fair_share_tests {
    use super::*;

    /// Deterministic generator for the property test: no `proptest` dependency.
    struct Lcg(u64);

    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            self.0 >> 33
        }
    }

    #[test]
    fn one_author_matches_the_old_prefix_cut() {
        // A single author is the old cut: a prefix that stops at the first misfit.
        let lens = [300_usize, 900, 200, 5_000, 10];
        let entries: Vec<(u16, usize, u64)> = lens
            .iter()
            .enumerate()
            .map(|(i, len)| (7, *len, i as u64))
            .collect();
        let (admitted, _) = decode_plan(&entries, 16, 1_500);
        let old = decode_cut(lens, 1_500);
        assert_eq!(admitted, (0..old).collect::<Vec<_>>());
    }

    #[test]
    fn random_orders_respect_the_budget_the_prefix_rule_and_work_conservation() {
        let mut rng = Lcg(0x5eed);
        for case in 0..2_000 {
            let committee = 1 + (rng.next() % 8) as usize;
            let budget = 1 + rng.next() % 10_000;
            let count = (rng.next() % 40) as usize;
            let entries: Vec<(u16, usize, u64)> = (0..count)
                .map(|i| {
                    let author = (rng.next() % committee as u64) as u16;
                    let len = 1 + (rng.next() % 4_000) as usize;
                    (author, len, i as u64)
                })
                .collect();
            let (admitted, charged) = decode_plan(&entries, committee, budget);
            assert!(charged <= budget, "case {case}: budget");
            let sum: u64 = admitted.iter().map(|&i| entries[i].1 as u64).sum();
            assert_eq!(charged, sum, "case {case}: charged is the admitted bytes");
            let remaining = budget - charged;
            for author in 0..committee as u16 {
                let queue: Vec<usize> = (0..count).filter(|&i| entries[i].0 == author).collect();
                let got: Vec<usize> = admitted
                    .iter()
                    .copied()
                    .filter(|&i| entries[i].0 == author)
                    .collect();
                assert_eq!(got, queue[..got.len()].to_vec(), "case {case}: prefix");
                if let Some(&next) = queue.get(got.len()) {
                    // Work conservation: the author stopped only because the next
                    // payload did not fit what was left, and what was left only shrank.
                    assert!(
                        entries[next].1 as u64 > remaining,
                        "case {case}: conservation"
                    );
                }
            }
        }
    }
}
