//! JSON-RPC server.
//!
//! Handlers are registered as synchronous methods. Most are a short `RocksDB`
//! read or an in-memory index lookup — microseconds — so dispatching them to a
//! blocking pool would cost more in scheduling than it saves. The exceptions
//! run on blocking threads: `submit_block`, which verifies proof of work (a
//! 32 MiB Argon2id pass that would stall the reactor), and the reads that walk
//! many records or load whole blocks (`get_supply`, `get_balance_at_height`,
//! `get_certificates`, `get_block_by_height`, `get_blocks_by_height_range`,
//! `get_balance_changes` and the bootstrap reads), which would otherwise hold
//! a runtime worker each. Those take a slot of
//! [`crate::rpc::admission::BLOCKING_SLOTS`] first, so they cannot fill the
//! blocking pool the node's own relay and catch-up work runs on.
//!
//! The chain sits behind a `Mutex` because fork choice mutates it and the reorg
//! path must be serialized — two concurrent reorgs would interleave undo
//! journals and corrupt state.

use primitive_types::U256;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use jsonrpsee::server::{RpcModule, Server, ServerHandle};
use jsonrpsee::types::ErrorObjectOwned;

use crate::rpc::admission::{Connections, RegisterBounded};

use crate::consensus::{Chain, InsertOutcome};
use crate::core::{Block, Transaction};
use crate::network::{Mempool, NodeHandle};
use crate::rpc::bootstrap::SnapshotService;
use crate::rpc::types::{
    AccountInfo, BlockInfo, ChainInfo, HeaderInfo, IotDeviceInfo, MiningCandidate, PeerAddressInfo,
    SubmitBlockResult, SubmitTransactionResult, ThreatIndicatorInfo,
};
use crate::state_pruner::cold::ColdBlocks;

/// JSON-RPC error code for a malformed argument.
const INVALID_PARAMS: i32 = -32_602;

/// JSON-RPC error code for a request the node refused.
const REJECTED: i32 = -32_000;

/// JSON-RPC error code for an item that does not exist.
const NOT_FOUND: i32 = -32_001;

/// How far back `get_balance_at_height` walks, two reads per height.
///
/// Its own constant rather than the prune depth (which `--prune-depth` can
/// raise) or the DAG epoch: this bounds what one public, unauthenticated call
/// costs, so no retention or epoch change may widen it (ADR-082 amendment
/// 2026-11-15).
const MAX_BALANCE_REWIND: u64 = 30_000;

/// What one archive fetch costs against [`RpcContext::reads`]: half a burst,
/// so one client gets two back to back and then about three a second at most.
/// Not measured: a fetch is one archive read, priced far above an index read.
pub const COLD_FETCH_READS: u64 = READ_BURST as u64 / 2;

/// The refusal a client gets while another archive fetch is running.
pub const COLD_FETCH_BUSY: &str = "an archive fetch is already running; retry later";

/// The block at `height` as the RPC reports it, and whether it came from the
/// archive: from the canonical index, or, if `cold_allowed`, fetched back
/// from the archive when pruned here. Shared by `get_block_by_height` and
/// `get_blocks_by_height_range`.
///
/// The chain lock is held only to copy the state handle. Block apply and
/// commit take the same lock, and a block load (or an archive fetch over the
/// network) under it stalled both for every caller. A body is immutable by
/// id, so reading it unlocked cannot see it torn.
fn block_info_at(
    ctx: &RpcContext,
    client: IpAddr,
    height: u64,
    cold_allowed: bool,
) -> Result<(BlockInfo, bool), ErrorObjectOwned> {
    let state = Arc::clone(ctx.chain().state());

    // The canonical index, not a walk from the tip: one read instead of
    // one per block of history.
    let id = state
        .canonical_id(height)
        .map_err(internal)?
        .ok_or_else(|| not_found(format!("no block at height {height}")))?;
    if let Some(block) = state.load_block(&id).map_err(internal)? {
        return Ok((BlockInfo::new(height, &block), false));
    }
    // Pruned here: fetched back from the archive and verified against the
    // header this node kept, or refused.
    let pruned = || not_found(format!("height {height} is pruned on this node"));
    let cold = ctx
        .cold
        .as_ref()
        .filter(|_| cold_allowed)
        .ok_or_else(pruned)?;
    // One fetch at a time, in turns (`admission::ColdTurns`).
    let Some(_turn) = ctx.cold_turns.claim(client) else {
        return Err(rejected(COLD_FETCH_BUSY));
    };
    if !ctx.reads.charge(client, COLD_FETCH_READS) {
        return Err(rejected(READ_BUDGET_EXHAUSTED));
    }
    let block = cold.fetch(&state, height).map_err(|e| {
        // The detail names stores and CIDs: the operator's log, not a public
        // caller's business.
        eprintln!("rpc: cold fetch of height {height} failed: {e}");
        not_found(format!(
            "height {height} is pruned and no archived copy verified"
        ))
    })?;
    Ok((BlockInfo::new(height, &block), true))
}

/// The client a method call is charged to.
fn client_of(extensions: &hyper::http::Extensions) -> IpAddr {
    extensions
        .get::<ClientAddr>()
        .map_or(UNKNOWN_CLIENT, |c| c.0)
}

/// Most blocks `get_blocks_by_height_range` returns in one answer.
const MAX_RANGE_BLOCKS: u64 = 32;

/// Most hex-encoded block bytes one `get_blocks_by_height_range` answer
/// carries before it stops short. A quarter of the response cap: each block
/// is sent hex-encoded and again as decoded transactions. One block is always
/// served, so a maximal block still has a way out.
pub const MAX_RANGE_RAW_HEX: usize = RPC_RESPONSE_LIMIT as usize / 4;

/// Whether a block of `next` hex bytes still fits an answer already holding
/// `held` bytes.
fn range_has_room(held: usize, next: usize) -> bool {
    held == 0 || held.saturating_add(next) <= MAX_RANGE_RAW_HEX
}

/// Most indicators one `threat_indicators` answer carries. One per author is
/// a few hundred bytes of JSON, so a page stays far below the response cap
/// however many authors the chain records.
pub const MAX_INDICATOR_PAGE: usize = 256;

fn invalid_params(message: impl Into<String>) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(INVALID_PARAMS, message.into(), None::<()>)
}

fn rejected(message: impl Into<String>) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(REJECTED, message.into(), None::<()>)
}

fn not_found(message: impl Into<String>) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(NOT_FOUND, message.into(), None::<()>)
}

/// JSON-RPC error code for a fault inside the node.
const INTERNAL: i32 = -32_603;

/// A storage fault: the detail goes to the operator's log, the caller gets a
/// fixed message and a code that is not `REJECTED`. Reusing `REJECTED` told
/// clients (and the gateway, which maps it to a non-retryable 400) that a
/// corrupt or unreadable record was their mistake.
///
/// Generic so a channel or task failure (a stopped network task, a panicked
/// submission) goes the same way as a storage one; `bootstrap` and `peers`
/// share it.
#[allow(clippy::needless_pass_by_value)] // used as `.map_err(internal)`
pub(crate) fn internal(error: impl std::fmt::Display) -> ErrorObjectOwned {
    eprintln!("rpc: internal error: {error}");
    ErrorObjectOwned::owned(INTERNAL, "internal node error", None::<()>)
}

/// `address`'s balance after the block at `height`, and that block's id: the
/// current balance with each later block's recorded change undone.
///
/// The walk runs **outside** the chain lock. Block production takes the same
/// mutex, and holding it for up to `MAX_BALANCE_REWIND` reads would stall
/// fork choice for every caller. The tip, its id and the current balance are
/// read under the lock; afterwards the lock is taken again only to confirm
/// that tip is still canonical at its height — any reorg at or below it would
/// have replaced it, and the answer is refused rather than served torn. Not
/// caught: a reorg away and back to the same tip within one walk. A DAG-BFT
/// chain does not reorg committed blocks at all.
fn balance_at_height(
    ctx: &RpcContext,
    client: IpAddr,
    address: &[u8; 32],
    height: u64,
) -> Result<(U256, [u8; 32]), ErrorObjectOwned> {
    let (state, tip, tip_id, mut balance) = {
        let chain = ctx.chain();
        let balance = chain
            .state()
            .get_account(address)
            .map_err(internal)?
            .balance;
        (
            Arc::clone(chain.state()),
            chain.height(),
            chain.tip(),
            balance,
        )
    };
    if height > tip {
        return Err(not_found(format!("height {height} is above the tip {tip}")));
    }
    if tip - height > MAX_BALANCE_REWIND {
        return Err(invalid_params(format!(
            "more than {MAX_BALANCE_REWIND} blocks back from the tip"
        )));
    }
    // Two reads per height walked, and three more. Charged before the walk, so
    // a client past its budget costs no read.
    if !ctx.reads.charge(client, 2 * (tip - height) + 3) {
        return Err(rejected(READ_BUDGET_EXHAUSTED));
    }
    let canonical = |h: u64| {
        state
            .canonical_id(h)
            .map_err(internal)?
            .ok_or_else(|| not_found(format!("no block at height {h}")))
    };
    for h in (height + 1..=tip).rev() {
        let changes = state
            .balance_changes(&canonical(h)?)
            .map_err(internal)?
            .ok_or_else(|| not_found(format!("changes for height {h} are not kept")))?;
        balance = crate::state::balance_changes::before_block(&changes, address, balance);
    }
    let id = canonical(height)?;
    let still = ctx.chain().state().canonical_id(tip).map_err(internal)?;
    if still != Some(tip_id) {
        return Err(rejected("the chain reorganized during the lookup; retry"));
    }
    Ok((balance, id))
}

/// Decodes a hex string into a fixed-size array.
fn decode_array<const N: usize>(value: &str, what: &str) -> Result<[u8; N], ErrorObjectOwned> {
    let bytes = hex::decode(value.trim_start_matches("0x"))
        .map_err(|e| invalid_params(format!("{what} is not valid hex: {e}")))?;
    <[u8; N]>::try_from(bytes.as_slice())
        .map_err(|_| invalid_params(format!("{what} must be {N} bytes, got {}", bytes.len())))
}

/// The network this node's text addresses belong to. `None` for a chain id
/// with no registered prefix: such a node serves and accepts hex only.
fn text_network(ctx: &RpcContext) -> Option<maya_address::Network> {
    ctx.network
        .as_deref()
        .and_then(maya_address::Network::for_chain_id)
}

/// Decodes an account address given as hex (optionally `0x`) or as Bech32m.
/// A text address must name this node's network: one for another network is
/// refused, never reinterpreted (ADR-081).
fn decode_address_param(
    ctx: &RpcContext,
    value: &str,
    what: &str,
) -> Result<[u8; 32], ErrorObjectOwned> {
    let trimmed = value.trim();
    let raw = trimmed.strip_prefix("0x").unwrap_or(trimmed);
    if raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return decode_array::<32>(raw, what);
    }
    let network = text_network(ctx).ok_or_else(|| {
        invalid_params(format!(
            "{what} is not hex, and this node has no registered network for text addresses"
        ))
    })?;
    maya_address::decode(network, trimmed).map_err(|e| invalid_params(format!("{what}: {e}")))
}

/// Shared state the RPC handlers read and mutate.
#[derive(Clone)]
pub struct RpcContext {
    /// Block index and fork choice.
    pub chain: Arc<Mutex<Chain>>,
    /// Pending transaction pool.
    pub mempool: Mempool,
    /// Snapshots this node serves to pruned nodes bootstrapping from it.
    pub snapshots: Option<Arc<SnapshotService>>,
    /// Where pruned bodies are fetched back from for `get_block_by_height`.
    pub cold: Option<Arc<ColdBlocks>>,
    /// The running node, for `threat_peer_addresses`. Absent unless the
    /// operator wires it: peer addresses are this node's private knowledge,
    /// so bind an RPC that carries them to a local interface.
    pub peers: Option<NodeHandle>,
    /// The running node, for `get_peers`: connections without addresses,
    /// so unlike `peers` it may be served on any interface.
    pub network_view: Option<NodeHandle>,
    /// Whether `submit_block` accepts blocks. False on a DAG-BFT network,
    /// where a block is derived from certificates and a submitted one is only
    /// somebody's claim (`consensus::bft`); the chain there verifies no work,
    /// so accepting one would let anyone write the tip.
    pub accepts_blocks: bool,
    /// The network's name (`maya-testnet-1`), for `get_chain_info`. A label
    /// for people: what a signature binds to is the genesis id (ADR-036).
    pub network: Option<String>,
    /// Each recent epoch's newest attested checkpoint, kept current by the
    /// DAG-BFT loop, for `get_checkpoint` (ADR-038). Absent on a node that
    /// runs no DAG-BFT.
    pub checkpoint: Option<Arc<Mutex<crate::consensus::bft::attest::CheckpointBook>>>,
    /// The engine's status, kept current by the DAG-BFT loop, for
    /// `get_bft_status`.
    pub bft_status: Option<Arc<Mutex<crate::rpc::types::BftStatus>>>,
    /// The DAG-BFT data directory, for serving certificate pages
    /// (`get_certificates`, ADR-052). Absent on a node that runs no DAG-BFT.
    pub bft_dir: Option<std::path::PathBuf>,
    /// The size of one certificate page served (ADR-052). The production
    /// value; tests shrink it to make paging run.
    pub page_limits: crate::consensus::bft::certsync::PageLimits,
    /// Certificate-page bytes each client may take, weighed per call (ADR-052).
    pub cert_bytes: Arc<crate::rpc::limit::RateLimiter>,
    /// The clients with a certificate page in flight: one at a time each.
    pub cert_gate: Arc<CertGate>,
    /// Storage reads each client may cause through the methods that walk many
    /// records, weighed per call: the request limiter counts calls, and one
    /// `get_balance_at_height` call may cost tens of thousands of reads.
    pub reads: Arc<crate::rpc::limit::RateLimiter>,
    /// `get_supply`, computed once per tip and shared by every caller.
    pub supply: Arc<crate::rpc::market::SupplyCache>,
    /// Blocking handlers running at once, bounded by
    /// [`crate::rpc::admission::BLOCKING_SLOTS`].
    pub blocking: Arc<tokio::sync::Semaphore>,
    /// The one archive fetch at a time, shared in turns.
    pub cold_turns: Arc<crate::rpc::admission::ColdTurns>,
}

/// Bytes of certificate pages one client may take per second, sustained.
/// Chosen so a rejoin is not slowed by it in normal use, and a client that
/// asks for pages without end is refused. Tune with measured epoch sizes
/// (ADR-052: the byte size of a mainnet epoch is not yet measured).
pub const CERT_BYTES_PER_SECOND: u32 = 32 * 1024 * 1024;
/// Bytes of certificate pages one client may take in a burst.
pub const CERT_BYTE_BURST: u32 = 128 * 1024 * 1024;

/// Storage reads one client may cause per second, sustained, through the
/// methods weighed by [`RpcContext::reads`]. Not measured against a disk yet:
/// set so a wallet's history lookups never meet it and a loop of deepest-walk
/// calls is held to about one and a half a second.
pub const READS_PER_SECOND: u32 = 100_000;
/// Storage reads one client may cause in a burst. At least the deepest single
/// walk, or that call could never be paid.
pub const READ_BURST: u32 = 131_072;
const _: () = assert!(
    READ_BURST as u64 >= 2 * MAX_BALANCE_REWIND + 3,
    "the deepest balance walk must fit one burst"
);

/// The refusal a client gets when its read budget is spent.
pub const READ_BUDGET_EXHAUSTED: &str = "read budget used up for this client; retry later";

/// Largest request body accepted: one maximal transaction, hex-encoded, plus
/// room for the JSON-RPC envelope. jsonrpsee's default is 10 MiB, which the
/// node never needs, and every byte of it is memory an upload can hold.
#[allow(clippy::cast_possible_truncation)] // 8 MiB and change: fits u32
pub const MAX_REQUEST_BODY: u32 = 2 * crate::core::MAX_TX_BYTES as u32 + 64 * 1024;

/// How long a client has to deliver a request body. A body is read whole
/// before dispatch, so a client trickling one byte at a time would otherwise
/// hold its memory and a connection slot for as long as it liked. At the
/// deadline a maximal body needs about 280 KB/s.
pub const BODY_READ_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

/// The address a request without a known peer is charged to.
const UNKNOWN_CLIENT: IpAddr = IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);

/// The connecting client's address, carried into method calls on the request's
/// extensions.
#[derive(Debug, Clone, Copy)]
pub struct ClientAddr(pub IpAddr);

/// Clients with a certificate page in flight. A client may hold one at a time,
/// so one caller cannot tie up every blocking thread with reads.
#[derive(Debug, Default)]
pub struct CertGate {
    busy: Mutex<HashSet<IpAddr>>,
}

/// A claim on [`CertGate`]; released on drop.
#[derive(Debug)]
pub struct CertClaim<'a> {
    gate: &'a CertGate,
    client: IpAddr,
}

impl CertGate {
    /// Claims the gate for `client`, or `None` if it already holds one.
    pub fn claim(&self, client: IpAddr) -> Option<CertClaim<'_>> {
        let mut busy = self
            .busy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // An explicit branch: a claim built and then dropped on the refused
        // path would lock `busy` again while this guard still holds it.
        if busy.insert(client) {
            Some(CertClaim { gate: self, client })
        } else {
            None
        }
    }
}

impl Drop for CertClaim<'_> {
    fn drop(&mut self) {
        let mut busy = self
            .gate
            .busy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        busy.remove(&self.client);
    }
}

/// Largest JSON-RPC response this node accepts or sends. jsonrpsee's default is
/// 10 MiB; a certificate page is at most 4 MiB encoded
/// ([`crate::consensus::bft::certsync::PAGE_ENCODED_BYTES`]), so 16 MiB leaves
/// room for framing. Set on both ends: the client refuses what the server would
/// send.
pub const RPC_RESPONSE_LIMIT: u32 = 32 * 1024 * 1024;

const _: () = assert!(
    RPC_RESPONSE_LIMIT as usize >= 2 * crate::consensus::bft::certsync::PAGE_ENCODED_BYTES,
    "two full pages must fit one response"
);
const _: () = assert!(
    RPC_RESPONSE_LIMIT as usize >= crate::consensus::bft::store::MAX_ENCODED_RECORD + 1024 * 1024,
    "one maximal record, hex-encoded, must fit one response with room to spare"
);

/// The refusal a client gets when its certificate byte budget is spent. Clients
/// match it to back off and retry (`rpc::bootstrap`).
pub const BUDGET_EXHAUSTED: &str = "certificate byte budget used up for this client; retry later";

/// Proof-of-work passes `submit_block` runs at once, across all clients.
static POW_PASSES: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);

/// The refusal a client gets when it already holds a page in flight.
pub const PAGE_BUSY: &str = "one certificate page at a time per client";

/// The server configuration with [`RPC_RESPONSE_LIMIT`] (jsonrpsee 0.26 takes
/// the limit through its config, not the builder).
///
/// HTTP only, no batches (pre-audit S-012): the per-IP limiter charges one
/// token per HTTP request, so a batch or one WebSocket connection would carry
/// unlimited calls for one token. No client of the node RPC uses either.
/// Connections the RPC holds open at once, across all peers. The per-IP limiter
/// cannot bound sockets: behind the tunnel every public client is one peer, and
/// a flood of idle sockets never reaches the limiter. Enforced by the accept loop
/// in [`serve_metered`]; jsonrpsee's own accept loop is not used there.
pub const MAX_RPC_CONNECTIONS: u32 = 1024;

/// How long a connection may wait for, or take to send, the head of its next
/// request, the first one included. Hyper enforces it only with a timer set.
/// Without it a socket that sent one request and then went idle held its slot
/// for good, and 1024 such sockets locked every client out.
pub const HEADER_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// How long one connection is served, however busy. A client that keeps one
/// open longer reconnects, which costs it a handshake and frees the slot for
/// a moment; one that never reads its answers is cut off.
pub const CONNECTION_LIFETIME: std::time::Duration = std::time::Duration::from_secs(300);

/// How long a connection past its lifetime (or at shutdown) may take to finish
/// the request it is on before it is dropped. Room for a maximal response to a
/// slow reader.
const CONNECTION_GRACE: std::time::Duration = std::time::Duration::from_secs(60);

/// How long a connection shed for a newcomer (`admission::Connections`) may
/// take to finish the request it is on. Short: the table is full.
const SHED_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

fn server_config() -> jsonrpsee::server::ServerConfig {
    jsonrpsee::server::ServerConfig::builder()
        .max_connections(MAX_RPC_CONNECTIONS)
        .max_request_body_size(MAX_REQUEST_BODY)
        .max_response_body_size(RPC_RESPONSE_LIMIT)
        .set_batch_request_config(jsonrpsee::server::BatchRequestConfig::Disabled)
        .http_only()
        .build()
}

impl RpcContext {
    /// Builds a context over a chain and mempool, serving no snapshots and
    /// no pruned blocks.
    #[must_use]
    pub fn new(chain: Arc<Mutex<Chain>>, mempool: Mempool) -> Self {
        Self {
            chain,
            mempool,
            snapshots: None,
            cold: None,
            peers: None,
            network_view: None,
            accepts_blocks: true,
            network: None,
            checkpoint: None,
            bft_status: None,
            bft_dir: None,
            page_limits: crate::consensus::bft::certsync::PAGE,
            cert_bytes: Arc::new(crate::rpc::limit::RateLimiter::new(
                CERT_BYTES_PER_SECOND,
                CERT_BYTE_BURST,
            )),
            cert_gate: Arc::new(CertGate::default()),
            reads: Arc::new(crate::rpc::limit::RateLimiter::new(
                READS_PER_SECOND,
                READ_BURST,
            )),
            supply: Arc::default(),
            blocking: Arc::new(tokio::sync::Semaphore::new(
                crate::rpc::admission::BLOCKING_SLOTS,
            )),
            cold_turns: Arc::default(),
        }
    }

    /// The same context, charging walked reads to `budget` (tests set it tiny
    /// to see the refusal).
    #[must_use]
    pub fn with_read_budget(self, budget: Arc<crate::rpc::limit::RateLimiter>) -> Self {
        Self {
            reads: budget,
            ..self
        }
    }

    /// The same context, serving certificate pages from `dir` (ADR-052).
    #[must_use]
    pub fn with_bft_dir(self, dir: std::path::PathBuf) -> Self {
        Self {
            bft_dir: Some(dir),
            ..self
        }
    }

    /// The same context, charging certificate pages to `budget` (tests set it
    /// tiny to see the refusal).
    #[must_use]
    pub fn with_cert_budget(self, budget: Arc<crate::rpc::limit::RateLimiter>) -> Self {
        Self {
            cert_bytes: budget,
            ..self
        }
    }

    /// The same context, serving pages of `limits` (tests use tiny ones).
    #[must_use]
    pub fn with_page_limits(self, limits: crate::consensus::bft::certsync::PageLimits) -> Self {
        Self {
            page_limits: limits,
            ..self
        }
    }

    /// The same context, serving `slot` from `get_bft_status`.
    #[must_use]
    pub fn with_bft_status(self, slot: Arc<Mutex<crate::rpc::types::BftStatus>>) -> Self {
        Self {
            bft_status: Some(slot),
            ..self
        }
    }

    /// The same context, serving `slot` from `get_checkpoint`.
    #[must_use]
    pub fn with_checkpoints(
        self,
        slot: Arc<Mutex<crate::consensus::bft::attest::CheckpointBook>>,
    ) -> Self {
        Self {
            checkpoint: Some(slot),
            ..self
        }
    }

    /// The same context, naming its network in `get_chain_info`.
    #[must_use]
    pub fn with_network(self, name: impl Into<String>) -> Self {
        Self {
            network: Some(name.into()),
            ..self
        }
    }

    /// The same context, serving snapshots from `service`.
    #[must_use]
    pub fn with_snapshots(self, service: Arc<SnapshotService>) -> Self {
        Self {
            snapshots: Some(service),
            ..self
        }
    }

    /// The same context, fetching pruned blocks back through `cold`.
    #[must_use]
    pub fn with_cold_blocks(self, cold: Arc<ColdBlocks>) -> Self {
        Self {
            cold: Some(cold),
            ..self
        }
    }

    /// The same context, refusing `submit_block` (a DAG-BFT node).
    #[must_use]
    pub fn refusing_blocks(self) -> Self {
        Self {
            accepts_blocks: false,
            ..self
        }
    }

    /// The same context, answering `get_peers` from `node`.
    #[must_use]
    pub fn with_network_view(self, node: NodeHandle) -> Self {
        Self {
            network_view: Some(node),
            ..self
        }
    }

    /// The same context, answering `threat_peer_addresses` from `node`.
    #[must_use]
    pub fn with_peers(self, node: NodeHandle) -> Self {
        Self {
            peers: Some(node),
            ..self
        }
    }

    /// Recovers the chain guard if a previous holder panicked.
    ///
    /// A poisoned chain lock is not automatically safe to ignore, but the
    /// alternative — refusing every subsequent request — takes the node down
    /// permanently. State itself is protected by `RocksDB`'s atomic batches, so
    /// the worst case is an index that lags committed state.
    pub(crate) fn chain(&self) -> std::sync::MutexGuard<'_, Chain> {
        self.chain
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Builds the RPC module with every method registered.
///
/// # Errors
///
/// Returns an error if two methods are registered under the same name.
pub fn build_module(context: RpcContext) -> Result<RpcModule<RpcContext>, ErrorObjectOwned> {
    let mut module = RpcModule::new(context);

    module
        .register_method("get_balance", |params, ctx, _| {
            let address_hex: String = params.one().map_err(|e| invalid_params(e.to_string()))?;
            let address = decode_address_param(ctx, &address_hex, "address")?;

            let account = ctx
                .chain()
                .state()
                .get_account(&address)
                .map_err(internal)?;

            Ok::<_, ErrorObjectOwned>(AccountInfo::new(&address, &account, text_network(ctx)))
        })
        .map_err(|e| rejected(e.to_string()))?;

    module
        .register_method("get_node_version", |_params, _ctx, _| {
            // What an operator's tools (the Hub, the status page) compare with
            // the signed release channel to say an upgrade is out. The node
            // itself never calls out to look: a validator phoning a fixed URL
            // leaks its address, and installs go by activation height anyway.
            Ok::<_, ErrorObjectOwned>(serde_json::json!({
                "version": env!("CARGO_PKG_VERSION"),
                "protocol": crate::upgrade::SUPPORTED_PROTOCOL_VERSION,
                "header_version": crate::core::block::HEADER_VERSION,
            }))
        })
        .map_err(|e| rejected(e.to_string()))?;

    module
        .register_method("get_bft_status", |_params, ctx, _| {
            let status = ctx.bft_status.as_ref().map(|slot| {
                *slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
            });
            Ok::<_, ErrorObjectOwned>(status)
        })
        .map_err(|e| rejected(e.to_string()))?;

    module
        .register_method("get_checkpoint", |params, ctx, _| {
            // No parameter: the newest checkpoint. `[epoch]`: that epoch's
            // final one, for a node catching up across a boundary.
            let epoch: Option<u64> = params
                .sequence()
                .optional_next()
                .map_err(|e| invalid_params(e.to_string()))?;
            let held = ctx.checkpoint.as_ref().and_then(|slot| {
                let book = slot
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                match epoch {
                    Some(e) => book.of_epoch(e),
                    None => book.newest(),
                }
                .map(crate::rpc::types::CheckpointInfo::from)
            });
            Ok::<_, ErrorObjectOwned>(held)
        })
        .map_err(|e| rejected(e.to_string()))?;

    module
        .register_bounded("get_certificates", |params, ctx, extensions| {
            // `[epoch, offset, max]`: one bounded page of that epoch's
            // certificate log (ADR-052). The rate limiter gates every method;
            // the page bounds are the server's, whatever the caller asks.
            let (epoch, offset, max): (u64, u64, usize) =
                params.parse().map_err(|e| invalid_params(e.to_string()))?;
            let dir = ctx
                .bft_dir
                .as_ref()
                .ok_or_else(|| rejected("this node serves no certificates".to_string()))?;
            let client = extensions
                .get::<ClientAddr>()
                .map_or(UNKNOWN_CLIENT, |c| c.0);
            // One page in flight per client, and a byte budget per client
            // (ADR-052). The rate limiter counts calls; this weighs what a call
            // returns, so a client cannot take unbounded data at one request a
            // second.
            let _claim = ctx
                .cert_gate
                .claim(client)
                .ok_or_else(|| rejected(PAGE_BUSY.to_string()))?;
            // Reserve the largest page this call can return before the disk read,
            // so a client past its budget costs no read, then return the unused
            // part. A page's first record may exceed the budget; the excess is
            // charged after.
            let limits = ctx.page_limits;
            let reserved = u64::try_from(limits.encoded_bytes).unwrap_or(u64::MAX);
            if !ctx.cert_bytes.charge(client, reserved) {
                return Err(rejected(BUDGET_EXHAUSTED.to_string()));
            }
            let page = crate::consensus::bft::store::read_certificate_page(
                dir,
                epoch,
                offset,
                max.min(limits.records),
                limits.encoded_bytes,
            )
            .map_err(internal)?;
            let bytes: u64 = page
                .records
                .iter()
                .map(|r| {
                    u64::try_from(crate::consensus::bft::store::encoded_len(r.len()))
                        .unwrap_or(u64::MAX)
                })
                .sum();
            if bytes > reserved {
                // Over the reservation: charged now. A refusal here is not an
                // error, the page is already read and is returned.
                let _ = ctx.cert_bytes.charge(client, bytes - reserved);
            } else {
                ctx.cert_bytes.refund(client, reserved - bytes);
            }
            Ok::<_, ErrorObjectOwned>(crate::rpc::types::CertPageInfo {
                records: page.records.iter().map(hex::encode).collect(),
                next: page.next,
                done: page.done,
            })
        })
        .map_err(|e| rejected(e.to_string()))?;

    module
        .register_method("get_chain_info", |_params, ctx, _| {
            let chain = ctx.chain();
            Ok::<_, ErrorObjectOwned>(ChainInfo {
                genesis: hex::encode(chain.genesis()),
                chain_id: ctx.network.clone(),
                height: chain.height(),
            })
        })
        .map_err(|e| rejected(e.to_string()))?;

    module
        .register_bounded("get_balance_at_height", |params, ctx, extensions| {
            let (address_hex, height): (String, u64) =
                params.parse().map_err(|e| invalid_params(e.to_string()))?;
            let address = decode_address_param(&ctx, &address_hex, "address")?;
            let client = extensions
                .get::<ClientAddr>()
                .map_or(UNKNOWN_CLIENT, |c| c.0);
            let (balance, id) = balance_at_height(&ctx, client, &address, height)?;
            Ok::<_, ErrorObjectOwned>(serde_json::json!({
                "address": hex::encode(address),
                "balance": balance.to_string(),
                "height": height,
                "block_id": hex::encode(id),
            }))
        })
        .map_err(|e| rejected(e.to_string()))?;

    module
        .register_method("vault_get", |params, ctx, _| {
            let address_hex: String = params.one().map_err(|e| invalid_params(e.to_string()))?;
            let address = decode_address_param(ctx, &address_hex, "address")?;
            let chain = ctx.chain();
            let state = chain.state();
            let Some(vault) = state.committed_vault(&address).map_err(internal)? else {
                return Ok::<_, ErrorObjectOwned>(serde_json::Value::Null);
            };
            let height = chain.height();
            let config = vault.effective(height);
            let requests: Vec<serde_json::Value> = state
                .committed_withdrawals(&address)
                .map_err(internal)?
                .iter()
                .map(|(id, w)| {
                    serde_json::json!({
                        "id": id, "to": hex::encode(w.to), "amount": w.amount.to_string(),
                        "ready_height": w.ready_height,
                    })
                })
                .collect();
            Ok(serde_json::json!({
                "delay_blocks": config.delay_blocks,
                "limit": config.limit.to_string(),
                "guardians": config.guardians.iter().map(hex::encode).collect::<Vec<_>>(),
                "pending_reconfiguration_height": vault.pending.as_ref().map(|(_, ready)| *ready),
                "open_requests": vault.open,
                "requests": requests,
            }))
        })
        .map_err(|e| rejected(e.to_string()))?;

    module
        .register_method("get_account_at_tip", |params, ctx, _| {
            let address_hex: String = params.one().map_err(|e| invalid_params(e.to_string()))?;
            let address = decode_address_param(ctx, &address_hex, "address")?;
            // One guard for the tip and the read: blocks commit under it.
            let chain = ctx.chain();
            let account = chain.state().get_account(&address).map_err(internal)?;
            Ok::<_, ErrorObjectOwned>(crate::rpc::types::AccountAtTip {
                account: AccountInfo::new(&address, &account, text_network(ctx)),
                height: chain.height(),
                block_id: hex::encode(chain.tip()),
            })
        })
        .map_err(|e| rejected(e.to_string()))?;

    module
        .register_bounded("get_balance_changes", |params, ctx, _| {
            let height: u64 = params.one().map_err(|e| invalid_params(e.to_string()))?;
            // Lock held only to copy the handle: a block's changes are a
            // whole block's worth of reads and encoding.
            let state = Arc::clone(ctx.chain().state());
            let id = state
                .canonical_id(height)
                .map_err(internal)?
                .ok_or_else(|| not_found(format!("no block at height {height}")))?;
            let changes = state
                .balance_changes(&id)
                .map_err(internal)?
                .ok_or_else(|| {
                    not_found(format!(
                        "no balance changes kept for height {height} (genesis or pruned)"
                    ))
                })?;
            Ok::<_, ErrorObjectOwned>(crate::rpc::types::BalanceChangesInfo {
                height,
                block_id: hex::encode(id),
                changes: changes
                    .iter()
                    .map(|c| crate::rpc::types::BalanceChangeInfo {
                        address: hex::encode(c.address),
                        before: c.before,
                        after: c.after,
                    })
                    .collect(),
            })
        })
        .map_err(|e| rejected(e.to_string()))?;

    module
        .register_method("get_fee_info", |_params, ctx, _| {
            let fees = ctx.chain().state().committed_fees().map_err(internal)?;
            Ok::<_, ErrorObjectOwned>(crate::rpc::types::FeeInfo {
                active: fees.is_some(),
                base_fee: fees.map_or_else(|| "0".to_string(), |f| f.base_fee.to_string()),
                collector: hex::encode(crate::state::fees::FEE_COLLECTOR),
            })
        })
        .map_err(|e| rejected(e.to_string()))?;

    module
        .register_method("get_mining_work", |params, ctx, _| {
            let miner_hex: String = params.one().map_err(|e| invalid_params(e.to_string()))?;
            let miner = decode_address_param(ctx, &miner_hex, "miner")?;
            mining_work(ctx, &miner)
        })
        .map_err(|e| rejected(e.to_string()))?;

    module
        .register_method("send_raw_transaction", |params, ctx, _| {
            let raw: String = params.one().map_err(|e| invalid_params(e.to_string()))?;
            let bytes = hex::decode(raw.trim_start_matches("0x"))
                .map_err(|e| invalid_params(format!("transaction is not valid hex: {e}")))?;

            let tx = Transaction::from_bytes(&bytes)
                .map_err(|e| invalid_params(format!("malformed transaction: {e}")))?;
            let txid = hex::encode(tx.txid());

            // The mempool re-validates against committed state: signature,
            // nonce, and balance. A transaction that fails here never enters
            // the pool and is never relayed.
            let accepted = ctx
                .mempool
                .insert(tx)
                .map_err(|e| rejected(e.to_string()))?;

            Ok::<_, ErrorObjectOwned>(SubmitTransactionResult { txid, accepted })
        })
        .map_err(|e| rejected(e.to_string()))?;

    module
        .register_bounded("get_block_by_height", |params, ctx, extensions| {
            let height: u64 = params.one().map_err(|e| invalid_params(e.to_string()))?;
            block_info_at(&ctx, client_of(&extensions), height, true).map(|(info, _)| info)
        })
        .map_err(|e| rejected(e.to_string()))?;

    // Catch-up is bound by round trips: a node hours behind asks for thousands
    // of blocks, and one request per block ran at ~5 blocks/s over a 0.7 s link.
    // Stops at the first height this node lacks, so a short answer means "that
    // is all I have", which the caller treats as an error, never a gap.
    module
        .register_bounded("get_blocks_by_height_range", |params, ctx, extensions| {
            let (from, count): (u64, u64) =
                params.parse().map_err(|e| invalid_params(e.to_string()))?;
            if count == 0 || count > MAX_RANGE_BLOCKS {
                return Err(invalid_params(format!(
                    "count must be 1..={MAX_RANGE_BLOCKS}"
                )));
            }
            let client = client_of(&extensions);
            let mut out = Vec::new();
            let mut held = 0usize;
            // At most one archive fetch per answer: after it, a pruned height
            // ends the answer short, as a missing one does.
            let mut cold_allowed = true;
            for height in from..from.saturating_add(count) {
                match block_info_at(&ctx, client, height, cold_allowed) {
                    Ok((info, cold)) => {
                        if !range_has_room(held, info.raw.len()) {
                            break;
                        }
                        held += info.raw.len();
                        cold_allowed &= !cold;
                        out.push(info);
                    }
                    Err(_) if !out.is_empty() => break,
                    Err(e) => return Err(e),
                }
            }
            Ok::<_, ErrorObjectOwned>(out)
        })
        .map_err(|e| rejected(e.to_string()))?;

    module
        .register_method("get_validators", |_params, ctx, _| {
            let chain = ctx.chain();
            let record = chain.state().committed_staking().map_err(internal)?;
            Ok::<_, ErrorObjectOwned>(record.as_ref().map(super::validators::validators_info))
        })
        .map_err(|e| rejected(e.to_string()))?;

    module
        .register_method("get_mining_candidate", |_params, ctx, _| {
            // A candidate is a state-root preview under the chain lock, and on
            // a DAG-BFT network nobody can submit it (pre-audit S-017); miners
            // there use `get_mining_work`.
            if !ctx.accepts_blocks {
                return Err(rejected(
                    "this network is ordered by DAG-BFT; mine shares with get_mining_work"
                        .to_string(),
                ));
            }
            let chain = ctx.chain();

            // Timestamps come from the node clock, which is what a miner would
            // otherwise have to guess and get wrong.
            let timestamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());

            let header = chain.candidate_header(timestamp).map_err(internal)?;

            Ok::<_, ErrorObjectOwned>(MiningCandidate {
                height: chain.height() + 1,
                difficulty_target: hex::encode(header.difficulty_target),
                header_bytes: hex::encode(header.serialize()),
                header: HeaderInfo::from(&header),
            })
        })
        .map_err(|e| rejected(e.to_string()))?;

    module
        .register_bounded("get_supply", |_params, ctx, _| {
            ctx.supply
                .get(&ctx.chain)
                .map_err(internal)?
                .ok_or_else(|| rejected(crate::rpc::market::SUPPLY_BUSY))
        })
        .map_err(|e| rejected(e.to_string()))?;

    // Read-only view of the pool, for the sentinel's stranding check. Node-local:
    // the public gateway does not forward it.
    module
        .register_method("get_mempool_info", |_params, ctx, _| {
            let (size, bytes) = ctx.mempool.usage();
            Ok::<_, ErrorObjectOwned>(serde_json::json!({ "size": size, "bytes": bytes }))
        })
        .map_err(|e| rejected(e.to_string()))?;

    module
        .register_async_method("submit_block", |params, ctx, _| async move {
            if !ctx.accepts_blocks {
                return Err(rejected(
                    "this network is ordered by DAG-BFT; blocks are derived from                      certificates, not submitted"
                        .to_string(),
                ));
            }
            let raw: String = params.one().map_err(|e| invalid_params(e.to_string()))?;
            let bytes = hex::decode(raw.trim_start_matches("0x"))
                .map_err(|e| invalid_params(format!("block is not valid hex: {e}")))?;
            let block = Block::from_bytes(&bytes)
                .map_err(|e| invalid_params(format!("malformed block: {e}")))?;

            // Proof-of-work verification is a 32 MiB Argon2id pass. Running it
            // inline would block the reactor for tens of milliseconds and stall
            // every other connection.
            // At most POW_PASSES at once (pre-audit S-014): a pass is 32 MiB
            // and any block naming a known parent and the right target earns
            // one, so excess submissions are refused rather than queued.
            // The cheap checks (known parent, declared target) come first, so
            // a block that fails them never holds a slot an honest miner needs.
            let check = ctx
                .chain()
                .pow_check(&block)
                .map_err(|e| rejected(e.to_string()))?;
            let Ok(permit) = POW_PASSES.try_acquire() else {
                return Err(rejected("busy verifying other blocks; retry".to_string()));
            };
            let context = ctx.clone();
            let result = tokio::task::spawn_blocking(move || {
                let _permit = permit;
                // Work is checked with no lock held: a request with a wrong
                // nonce costs the sender nothing, and under the lock it would
                // hold every other reader of the chain for the whole pass.
                let proof = check.run(&block.header)?;
                let mut chain = context.chain();
                let outcome = chain.insert_block_prechecked(block, proof)?;
                Ok::<_, crate::error::NodeError>((outcome, chain.tip(), chain.height()))
            })
            .await
            .map_err(internal)?;

            let (outcome, tip, height) = result.map_err(|e| rejected(e.to_string()))?;

            let label = match outcome {
                InsertOutcome::Extended { .. } => "extended",
                InsertOutcome::Reorganized { .. } => "reorganized",
                InsertOutcome::SideBranch { .. } => "side_branch",
                InsertOutcome::Duplicate { .. } => "duplicate",
            };

            Ok::<_, ErrorObjectOwned>(SubmitBlockResult {
                outcome: label.to_string(),
                tip: hex::encode(tip),
                height,
            })
        })
        .map_err(|e| rejected(e.to_string()))?;

    module
        .register_method("htlc_get_lock", |params, ctx, _| {
            let id_hex: String = params.one().map_err(|e| invalid_params(e.to_string()))?;
            let lock_id = decode_array::<32>(&id_hex, "lock_id")?;
            let record = ctx
                .chain()
                .state()
                .stored_htlc_lock(&lock_id)
                .map_err(internal)?;
            Ok::<_, ErrorObjectOwned>(
                record.map(|record| crate::rpc::types::HtlcLockInfo::new(&lock_id, &record)),
            )
        })
        .map_err(|e| rejected(e.to_string()))?;

    module
        .register_method("stateless_transaction_witness", |params, ctx, _| {
            // Research branch: refused until stateless accounts are active,
            // which is never on any network today. The witness is against the
            // current tip and goes stale with the next block.
            let raw: String = params.one().map_err(|e| invalid_params(e.to_string()))?;
            let bytes = hex::decode(raw.trim_start_matches("0x"))
                .map_err(|e| invalid_params(format!("transaction is not valid hex: {e}")))?;
            let tx = Transaction::from_bytes(&bytes)
                .map_err(|e| invalid_params(format!("malformed transaction: {e}")))?;
            let witness = ctx
                .chain()
                .state()
                .transaction_witness(&tx)
                .map_err(|e| rejected(e.to_string()))?;
            Ok::<_, ErrorObjectOwned>(hex::encode(witness.encode()))
        })
        .map_err(|e| rejected(e.to_string()))?;

    module
        .register_bounded("threat_indicators", |params, ctx, _| {
            // Indicators, lifted ones included, judged at the tip, in author
            // order: optional `[after, limit]` pages through them (authors
            // strictly after the hex author `after`, at most `limit`, capped at
            // `MAX_INDICATOR_PAGE`). A caller has the whole set when a page is
            // shorter than the limit it asked for. The page is read by seeking
            // to it, outside the chain lock (only the height is read under it),
            // so a page costs `limit` reads, not one per stored indicator.
            let mut seq = params.sequence();
            let after: Option<String> = seq.optional_next()?;
            let limit: Option<usize> = seq.optional_next()?;
            let after = after
                .map(|a| hex::decode(a.trim_start_matches("0x")))
                .transpose()
                .map_err(|e| invalid_params(format!("after is not valid hex: {e}")))?;
            let limit = limit.unwrap_or(MAX_INDICATOR_PAGE).min(MAX_INDICATOR_PAGE);
            let (height, state) = {
                let chain = ctx.chain();
                (chain.height(), Arc::clone(chain.state()))
            };
            let indicators = state
                .threat_indicators_page(after.as_deref(), limit)
                .map_err(internal)?;
            Ok::<_, ErrorObjectOwned>(
                indicators
                    .iter()
                    .map(|(author, indicator)| ThreatIndicatorInfo::new(author, indicator, height))
                    .collect::<Vec<_>>(),
            )
        })
        .map_err(|e| rejected(e.to_string()))?;

    module
        .register_async_method("threat_peer_addresses", |_params, ctx, _| async move {
            let Some(node) = ctx.peers.clone() else {
                return Err(rejected("this node does not serve peer addresses"));
            };
            let addresses = node.peer_addresses().await.map_err(internal)?;
            Ok::<_, ErrorObjectOwned>(
                addresses
                    .into_iter()
                    .map(|(peer, ip)| PeerAddressInfo {
                        peer_id: peer.to_string(),
                        author: maya_threat_intel::author_of_peer_id(&peer.to_bytes())
                            .map(hex::encode),
                        ip: ip.to_string(),
                    })
                    .collect::<Vec<_>>(),
            )
        })
        .map_err(|e| rejected(e.to_string()))?;

    module
        .register_method("iot_device", |params, ctx, _| {
            // Status and the latest batch, judged at the tip. Never readings:
            // those stay off chain.
            let id_hex: String = params.one().map_err(|e| invalid_params(e.to_string()))?;
            let device = decode_array::<32>(&id_hex, "device")?;
            let chain = ctx.chain();
            let height = chain.height();
            let record = chain.state().stored_iot_device(&device).map_err(internal)?;
            Ok::<_, ErrorObjectOwned>(
                record.map(|record| IotDeviceInfo::new(&device, &record, height)),
            )
        })
        .map_err(|e| rejected(e.to_string()))?;

    crate::rpc::bootstrap::register(&mut module)?;
    crate::rpc::peers::register(&mut module)?;

    Ok(module)
}

/// A running RPC server.
pub struct RpcServer {
    /// Address the server is bound to. Resolved, so a `:0` request reports the
    /// port actually assigned.
    pub address: SocketAddr,
    /// Handle keeping the server alive; dropping it stops the server.
    pub handle: ServerHandle,
}

/// Starts the JSON-RPC server on `address`, without metrics or a per-call rate
/// limit (tests and tools). It shares the path of [`serve_metered`], so every
/// request carries its client address (`ClientAddr`) for the byte budget.
///
/// Pass port `0` to let the OS assign one and read it back from
/// [`RpcServer::address`].
///
/// # Errors
///
/// Returns [`crate::error::NodeError::Network`] if the address cannot be bound,
/// the module cannot be built, or a context wired with
/// [`RpcContext::with_peers`] is asked to listen beyond loopback.
pub async fn serve(address: SocketAddr, context: RpcContext) -> crate::error::Result<RpcServer> {
    // The same path as `serve_metered`, so the client address reaches the methods
    // that charge by client (`ClientAddr`). Metrics are discarded and per-call
    // rate limiting is off, which is what tests and tools want.
    serve_metered(
        address,
        context,
        Arc::new(crate::metrics::Metrics::new()),
        Arc::new(crate::rpc::limit::RateLimiter::new(0, 0)),
        Vec::new(),
    )
    .await
}

/// [`serve`], recording every call in `metrics` (SLO rpc-availability and
/// rpc-latency) and refusing callers over `limiter`'s per-address rate with
/// HTTP 429. Batched calls are passed through unmetered, and a batch costs
/// one token.
///
/// The limiter needs each caller's address, which jsonrpsee's own server
/// keeps to itself, so this runs the accept loop and hands every connection
/// to jsonrpsee's service. Until it did, `rpc.rate_limit_per_second` was read
/// from the config, printed at startup, and enforced nowhere.
///
/// # Errors
///
/// As [`serve`].
pub async fn serve_metered(
    address: SocketAddr,
    context: RpcContext,
    metrics: std::sync::Arc<crate::metrics::Metrics>,
    limiter: Arc<crate::rpc::limit::RateLimiter>,
    trusted_proxies: Vec<std::net::IpAddr>,
) -> crate::error::Result<RpcServer> {
    check_peer_exposure(address, context.peers.is_some())?;
    let trusted: Arc<[std::net::IpAddr]> = trusted_proxies.into();
    let connections = Arc::new(Connections::new(MAX_RPC_CONNECTIONS as usize));
    let module =
        build_module(context).map_err(|e| crate::error::NodeError::Network(e.to_string()))?;
    let known: std::sync::Arc<std::collections::BTreeSet<String>> =
        std::sync::Arc::new(module.method_names().map(str::to_string).collect());
    let middleware =
        jsonrpsee::server::middleware::rpc::RpcServiceBuilder::new().layer_fn(move |service| {
            crate::rpc::metered::Metered::new(
                service,
                std::sync::Arc::clone(&metrics),
                std::sync::Arc::clone(&known),
            )
        });
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .map_err(|e| crate::error::NodeError::Network(format!("bind {address}: {e}")))?;
    let local_address = listener
        .local_addr()
        .map_err(|e| crate::error::NodeError::Network(format!("local address: {e}")))?;
    let builder = Server::builder()
        .set_config(server_config())
        .set_rpc_middleware(middleware)
        .to_service_builder();
    let methods: jsonrpsee::server::Methods = module.into();
    let (stop, handle) = jsonrpsee::server::stop_channel();

    tokio::spawn(async move {
        loop {
            let (socket, remote) = tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok(pair) => pair,
                    Err(error) => {
                        eprintln!("rpc: accept failed: {error}");
                        continue;
                    }
                },
                () = stop.clone().shutdown() => break,
            };
            // Over a peer's or network's share, the socket is dropped
            // unanswered: a 429 would still cost a task and a parse for every
            // excess connection. A full table sheds an old connection instead.
            let peer = remote.ip().to_canonical();
            let exempt = crate::rpc::client_ip::is_trusted(peer, &trusted);
            let Some(slot) = Connections::claim(&connections, peer, exempt) else {
                drop(socket);
                continue;
            };
            let (builder, methods, stop2, limiter, trusted) = (
                builder.clone(),
                methods.clone(),
                stop.clone(),
                Arc::clone(&limiter),
                Arc::clone(&trusted),
            );
            let service =
                tower::service_fn(move |mut request: hyper::Request<hyper::body::Incoming>| {
                    let headers = request.headers();
                    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
                    let client = crate::rpc::client_ip::client_ip(
                        remote.ip(),
                        &trusted,
                        header("cf-connecting-ip"),
                        header("x-forwarded-for"),
                    );
                    let allowed = limiter.check(client);
                    // Methods that weigh their cost by client (`get_certificates`)
                    // read the address from the request's extensions.
                    request.extensions_mut().insert(ClientAddr(client));
                    let mut inner = builder.clone().build(methods.clone(), stop2.clone());
                    async move {
                        if !allowed {
                            return Ok(jsonrpsee::server::http::response::too_many_requests());
                        }
                        let request = match read_body(request).await {
                            Ok(request) => request,
                            Err(refusal) => return Ok(*refusal),
                        };
                        tower::Service::call(&mut inner, request).await
                    }
                });
            // Passed straight to `spawn`, not awaited inside an `async` block:
            // held across an await there, the connection's type cannot be
            // proved `Send` (a higher-ranked lifetime on its error bound).
            tokio::spawn(serve_connection(
                socket,
                service,
                stop.clone().shutdown(),
                slot,
            ));
        }
    });

    Ok(RpcServer {
        address: local_address,
        handle,
    })
}

/// Serves one connection with [`HEADER_READ_TIMEOUT`] and
/// [`CONNECTION_LIFETIME`]; at the lifetime or when `stopped` resolves, the
/// request in flight gets [`CONNECTION_GRACE`] to finish, and when `slot` is
/// shed for a newcomer, [`SHED_GRACE`].
///
/// jsonrpsee's own `serve_with_graceful_shutdown` builds hyper without a timer,
/// so hyper's header timeout is off, and after the first request it waits on a
/// connection forever. `slot` (the connection table's claim) is held until
/// the connection ends, so the table counts live sockets.
async fn serve_connection<S, B>(
    socket: tokio::net::TcpStream,
    service: S,
    stopped: impl std::future::Future<Output = ()>,
    slot: crate::rpc::admission::ConnectionSlot,
) where
    S: tower::Service<hyper::Request<hyper::body::Incoming>, Response = hyper::Response<B>>
        + Clone
        + Send
        + 'static,
    S::Future: Send,
    S::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    B: hyper::body::Body<Data = hyper::body::Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let connection = hyper::server::conn::http1::Builder::new()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT)
        .serve_connection(
            hyper_util::rt::TokioIo::new(socket),
            hyper_util::service::TowerToHyperService::new(service),
        );
    tokio::pin!(connection);
    let grace = tokio::select! {
        // Done, a slow head refused, or the client hung up.
        _ = &mut connection => return,
        () = stopped => CONNECTION_GRACE,
        () = tokio::time::sleep(CONNECTION_LIFETIME) => CONNECTION_GRACE,
        () = slot.shed() => SHED_GRACE,
    };
    connection.as_mut().graceful_shutdown();
    let _ = tokio::time::timeout(grace, connection).await;
}

/// Reads `request`'s whole body within [`BODY_READ_DEADLINE`] and
/// [`MAX_REQUEST_BODY`], refusing it otherwise, so a slow or oversized upload
/// is cut off here rather than holding memory and a connection slot.
async fn read_body(
    request: hyper::Request<hyper::body::Incoming>,
) -> Result<
    hyper::Request<http_body_util::Full<hyper::body::Bytes>>,
    Box<jsonrpsee::server::HttpResponse>,
> {
    use http_body_util::BodyExt;
    let (parts, body) = request.into_parts();
    let limited = http_body_util::Limited::new(body, MAX_REQUEST_BODY as usize);
    match tokio::time::timeout(BODY_READ_DEADLINE, limited.collect()).await {
        Ok(Ok(collected)) => Ok(hyper::Request::from_parts(
            parts,
            http_body_util::Full::new(collected.to_bytes()),
        )),
        Ok(Err(error)) if error.is::<http_body_util::LengthLimitError>() => Err(Box::new(
            jsonrpsee::server::http::response::too_large(MAX_REQUEST_BODY),
        )),
        // A body that broke off or did not arrive in time is not a request.
        Ok(Err(_)) | Err(_) => Err(Box::new(jsonrpsee::server::http::response::malformed())),
    }
}

/// Refuses to serve `threat_peer_addresses` anywhere but this host.
///
/// The method lists where peers connect from, and it shares a module with the
/// public methods. A comment saying "bind it locally" is a promise; this is the
/// check. `build_module` stays usable for in-process tests, which bind nothing.
fn check_peer_exposure(address: SocketAddr, serves_peers: bool) -> crate::error::Result<()> {
    if serves_peers && !address.ip().is_loopback() {
        return Err(crate::error::NodeError::Network(format!(
            "refusing to serve threat_peer_addresses on {address}: an RPC wired with peer \
             addresses must bind a loopback address"
        )));
    }
    Ok(())
}

/// The work `miner` should hash now; inactive where the chain does not mine
/// or mining has not opened yet.
fn mining_work(
    ctx: &RpcContext,
    miner: &[u8; 32],
) -> Result<crate::rpc::types::MiningWork, ErrorObjectOwned> {
    let chain = ctx.chain();
    let state = chain.state();
    let record = state.committed_mining().map_err(internal)?;
    let Some(record) = record.filter(|r| r.epoch > 0) else {
        return Ok(crate::rpc::types::MiningWork::default());
    };
    let (header, dag_epoch) = state
        .committed_share_work(&record, miner)
        .map_err(internal)?;
    let dag = match record.dag {
        crate::state::mining::DagProfile::Mainnet => "mainnet",
        crate::state::mining::DagProfile::Testing => "testing",
    };
    Ok(crate::rpc::types::MiningWork {
        active: true,
        epoch: record.epoch,
        header: hex::encode(header),
        target: hex::encode(record.target),
        dag: dag.to_string(),
        dag_epoch,
        share_reward: maya_stateless_core::amount::to_u256(record.share_reward()),
        shares: record.shares,
        target_shares: record.target_shares,
        epoch_blocks: record.epoch_blocks,
        max_shares_per_block: record.max_shares_per_block,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    #[test]
    fn peer_addresses_are_served_on_loopback_only() {
        let public: SocketAddr = "0.0.0.0:8545".parse().expect("address");
        let local: SocketAddr = "127.0.0.1:8545".parse().expect("address");
        let local_v6: SocketAddr = "[::1]:8545".parse().expect("address");
        assert!(check_peer_exposure(public, true).is_err());
        assert!(check_peer_exposure(local, true).is_ok());
        assert!(check_peer_exposure(local_v6, true).is_ok());
        assert!(check_peer_exposure(public, false).is_ok());
    }

    #[test]
    fn a_range_answer_stops_at_its_byte_budget_but_always_serves_one_block() {
        assert!(range_has_room(0, MAX_RANGE_RAW_HEX * 2), "the first block");
        assert!(range_has_room(1, MAX_RANGE_RAW_HEX - 1));
        assert!(!range_has_room(1, MAX_RANGE_RAW_HEX));
        assert!(!range_has_room(usize::MAX, 1), "no overflow");
    }

    #[test]
    fn the_balance_rewind_bound_is_its_own_and_stays_small() {
        // A public method walks up to this many heights, two reads each; a
        // rescale of the prune depth or the DAG epoch must not widen it.
        assert_eq!(MAX_BALANCE_REWIND, 30_000);
        assert_ne!(MAX_BALANCE_REWIND, crate::crypto::dag::EPOCH_LENGTH);
    }
}
