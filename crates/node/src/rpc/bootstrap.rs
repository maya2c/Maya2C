//! Serving and fetching what a pruned node bootstraps from, over JSON-RPC.
//!
//! Server: `get_tip_height`, `get_headers`, `get_snapshot_manifest` and
//! `get_snapshot_chunk`, next to the existing `get_block_by_height`.
//! Client: [`RpcBootstrapSource`], a
//! [`crate::state_pruner::snapshot::BootstrapSource`] over those methods.
//!
//! JSON-RPC rather than a libp2p protocol for now, as `backfill_loop` already
//! does for history. Nothing here is trusted: the bootstrap validates every
//! header, checks every chunk against the manifest, and checks the imported
//! state against the header's root.

use std::sync::{Arc, Mutex};

use jsonrpsee::RpcModule;
use jsonrpsee::core::client::ClientT;
use jsonrpsee::http_client::{HttpClient, HttpClientBuilder};
use jsonrpsee::rpc_params;
use jsonrpsee::types::ErrorObjectOwned;

use crate::core::{Block, BlockHeader};
use crate::error::{NodeError, Result};
use crate::rpc::server::{
    BUDGET_EXHAUSTED, ClientAddr, PAGE_BUSY, READ_BUDGET_EXHAUSTED, RPC_RESPONSE_LIMIT, RpcContext,
    UNKNOWN_CLIENT, internal,
};
use crate::rpc::types::BlockInfo;
use crate::state_pruner::snapshot::{
    BootstrapSource, HEADER_BATCH, MAX_CHUNK_BYTES, SnapshotManifest, Snapshots,
};

/// JSON-RPC error code for a request the node refused.
const REJECTED: i32 = -32_000;

fn rejected(message: impl Into<String>) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(REJECTED, message.into(), None::<()>)
}

/// Loaded snapshots kept in memory: one per checkpoint the node keeps on disk.
///
/// At least as many as are kept, or a caller alternating between two heights
/// forces a full reopen and re-scan of the state on every request. That was an
/// unauthenticated way to make the node do unbounded work.
const LOADED_SNAPSHOTS: usize = 2;

/// A loaded snapshot: its manifest and every chunk.
type Loaded = (SnapshotManifest, Vec<Vec<u8>>);

/// What a node serves snapshots from, and the snapshots it has loaded.
///
/// The cache matters: a chunk request would otherwise reopen and re-scan the
/// whole checkpoint once per chunk.
pub struct SnapshotService {
    snapshots: Snapshots,
    min_depth: u64,
    /// Most recently used last.
    cache: Mutex<Vec<Arc<Loaded>>>,
}

impl SnapshotService {
    /// Serves the newest snapshot in `snapshots` at least `min_depth` deep.
    #[must_use]
    pub fn new(snapshots: Snapshots, min_depth: u64) -> Self {
        Self {
            snapshots,
            min_depth,
            cache: Mutex::new(Vec::new()),
        }
    }

    /// The snapshots directory.
    #[must_use]
    pub fn snapshots(&self) -> &Snapshots {
        &self.snapshots
    }

    /// A snapshot, shared: a hit clones a pointer, never the snapshot. Every
    /// `get_snapshot_chunk` call comes here, and with validators serving
    /// snapshots by default (ADR-043) a whole-state copy per request was a
    /// cheap way to make one spend memory and CPU.
    fn loaded(&self, height: u64) -> Result<Arc<Loaded>> {
        if let Some(hit) = self.cached(height) {
            return Ok(hit);
        }
        // Only a checkpoint that exists: a made-up height costs a directory
        // listing, never a state scan. Loaded without holding the lock, so a
        // slow disk read does not stall requests for cached snapshots.
        if !self.snapshots.heights()?.contains(&height) {
            return Err(NodeError::Network(format!(
                "no snapshot at height {height}"
            )));
        }
        let loaded = Arc::new(self.snapshots.load(height)?);
        let mut cache = self.lock_cache();
        if !cache.iter().any(|l| l.0.height == height) {
            if cache.len() == LOADED_SNAPSHOTS {
                cache.remove(0);
            }
            cache.push(Arc::clone(&loaded));
        }
        Ok(loaded)
    }

    fn cached(&self, height: u64) -> Option<Arc<Loaded>> {
        let mut cache = self.lock_cache();
        let index = cache.iter().position(|l| l.0.height == height)?;
        let hit = cache.remove(index);
        cache.push(Arc::clone(&hit));
        Some(hit)
    }

    fn lock_cache(&self) -> std::sync::MutexGuard<'_, Vec<Arc<Loaded>>> {
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// A snapshot lookup's failure as the caller sees it. "No snapshot at that
/// height" (`SnapshotService::loaded`) is an answer about the data and stays
/// a refusal; anything else is the node's own fault, which a joining client
/// retries (`is_transient`) and whose detail stays in the operator's log.
fn snapshot_error(error: NodeError) -> ErrorObjectOwned {
    match error {
        NodeError::Network(message) => rejected(message),
        other => internal(other),
    }
}

/// Registers the bootstrap methods on `module`.
///
/// # Errors
///
/// Returns an error if a method name is already registered.
pub fn register(module: &mut RpcModule<RpcContext>) -> std::result::Result<(), ErrorObjectOwned> {
    module
        .register_method("get_tip_height", |_, ctx, _| {
            Ok::<_, ErrorObjectOwned>(ctx.chain().height())
        })
        .map_err(|e| rejected(e.to_string()))?;

    module
        .register_blocking_method("get_headers", |params, ctx, extensions| {
            let (from, to): (u64, u64) = params.parse().map_err(|e| rejected(e.to_string()))?;
            if to < from || to - from >= HEADER_BATCH {
                return Err(rejected(format!("ask for at most {HEADER_BATCH} headers")));
            }
            // Two reads a header, charged before any: one request token
            // alone let a client cause 4,000 reads per call.
            let client = extensions
                .get::<ClientAddr>()
                .map_or(UNKNOWN_CLIENT, |c| c.0);
            if !ctx.reads.charge(client, 2 * (to - from + 1)) {
                return Err(rejected(READ_BUDGET_EXHAUSTED));
            }
            // Read outside the chain lock: up to `HEADER_BATCH` lookups held
            // block apply and DAG-BFT commit for as long as they took. The
            // caller links the headers itself, so a block applied mid-read
            // costs it a retry, not a wrong answer.
            let state = Arc::clone(ctx.chain().state());
            (from..=to)
                .map(|height| {
                    let id = state
                        .canonical_id(height)
                        .map_err(internal)?
                        .ok_or_else(|| rejected(format!("no block at height {height}")))?;
                    let stored = state
                        .stored_header(&id)
                        .map_err(internal)?
                        .ok_or_else(|| rejected(format!("no header at height {height}")))?;
                    Ok(hex::encode(stored.header.serialize()))
                })
                .collect::<std::result::Result<Vec<String>, ErrorObjectOwned>>()
        })
        .map_err(|e| rejected(e.to_string()))?;

    module
        // Both may load a whole snapshot from disk: blocking threads.
        .register_blocking_method("get_snapshot_manifest", |_, ctx, _| {
            let service = ctx
                .snapshots
                .as_ref()
                .ok_or_else(|| rejected("this node serves no snapshots"))?;
            let tip = ctx.chain().height();
            let height = service
                .snapshots
                .serveable(tip, service.min_depth)
                .map_err(internal)?
                .ok_or_else(|| rejected("no snapshot is deep enough yet"))?;
            let loaded = service.loaded(height).map_err(snapshot_error)?;
            Ok::<_, ErrorObjectOwned>(hex::encode(loaded.0.encode()))
        })
        .map_err(|e| rejected(e.to_string()))?;

    module
        .register_blocking_method("get_snapshot_chunk", |params, ctx, _| {
            let (height, index): (u64, usize) =
                params.parse().map_err(|e| rejected(e.to_string()))?;
            let service = ctx
                .snapshots
                .as_ref()
                .ok_or_else(|| rejected("this node serves no snapshots"))?;
            let loaded = service.loaded(height).map_err(snapshot_error)?;
            let chunk = loaded
                .1
                .get(index)
                .ok_or_else(|| rejected(format!("no chunk {index}")))?;
            Ok::<_, ErrorObjectOwned>(hex::encode(chunk))
        })
        .map_err(|e| rejected(e.to_string()))?;

    Ok(())
}

/// A bootstrap source over another node's JSON-RPC endpoint.
///
/// Synchronous, to match [`BootstrapSource`]. Run the bootstrap on a blocking
/// thread (`tokio::task::spawn_blocking`); each call blocks on the runtime
/// handle it was built with.
pub struct RpcBootstrapSource {
    url: String,
    client: HttpClient,
    runtime: tokio::runtime::Handle,
    snapshot_height: Arc<Mutex<Option<u64>>>,
}

impl RpcBootstrapSource {
    /// A source reading from the node at `url`.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Network`] for a URL the client cannot use.
    pub fn new(url: &str, runtime: tokio::runtime::Handle) -> Result<Self> {
        Ok(Self {
            url: url.to_owned(),
            client: HttpClientBuilder::default()
                .max_response_size(RPC_RESPONSE_LIMIT)
                .build(url)
                .map_err(|e| NodeError::Network(format!("{url}: {e}")))?,
            runtime,
            snapshot_height: Arc::default(),
        })
    }

    /// The peer's tip height in one attempt, without the retries of
    /// [`Self::call`]: for choosing among catch-up sources (ADR-043), where a
    /// peer that is down must cost one refused connection, not 92 s.
    ///
    /// # Errors
    ///
    /// [`NodeError::Network`] if the peer does not answer.
    pub fn probe_tip_height(&self) -> Result<u64> {
        self.runtime
            .block_on(self.client.request("get_tip_height", rpc_params![]))
            .map_err(|e| NodeError::Network(format!("get_tip_height: {e}")))
    }

    /// The peer's newest checkpoint in one attempt, bounded by
    /// [`PROBE_TIMEOUT`]. Unlike [`Self::call`] it does not retry: the start-up
    /// rejoin guard asks every source, and one that hangs must not hold the
    /// node for the whole retry deadline.
    ///
    /// # Errors
    ///
    /// [`NodeError::Network`] if the peer does not answer in time or with an error.
    pub fn probe_checkpoint(&self) -> Result<Option<crate::consensus::bft::attest::Checkpoint>> {
        let answer = self.runtime.block_on(async {
            tokio::time::timeout(
                PROBE_TIMEOUT,
                self.client
                    .request::<Option<crate::rpc::types::CheckpointInfo>, _>(
                        "get_checkpoint",
                        rpc_params![],
                    ),
            )
            .await
        });
        let info = answer
            .map_err(|_| {
                NodeError::Network(format!(
                    "get_checkpoint: no answer within {PROBE_TIMEOUT:?}"
                ))
            })?
            .map_err(|e| NodeError::Network(format!("get_checkpoint: {e}")))?;
        info.map(|i| i.checkpoint()).transpose()
    }

    /// One request, retried with backoff when the transport fails: a public
    /// bootstrap endpoint rate-limits per client (HTTP 429), and a joining
    /// node that gave up on the first refusal would have to start over. A
    /// JSON-RPC error from the peer is an answer, not a failure, and is
    /// returned at once. Blocks this thread while it waits; every caller runs
    /// on `spawn_blocking` (see the type's docs).
    fn call<T: serde::de::DeserializeOwned>(
        &self,
        method: &str,
        params: &jsonrpsee::core::params::ArrayParams,
    ) -> Result<T> {
        self.try_call(method, params)
            .map_err(|e| NodeError::Network(format!("{method}: {e}")))
    }

    /// [`Self::call`], keeping the client's error, for a caller that acts on
    /// its JSON-RPC code rather than its text.
    fn try_call<T: serde::de::DeserializeOwned>(
        &self,
        method: &str,
        params: &jsonrpsee::core::params::ArrayParams,
    ) -> std::result::Result<T, jsonrpsee::core::ClientError> {
        let mut wait = RETRY_FIRST_WAIT;
        let mut attempt = 1;
        let started = std::time::Instant::now();
        loop {
            match self
                .runtime
                .block_on(self.client.request(method, params.clone()))
            {
                Ok(value) => return Ok(value),
                Err(e)
                    if is_transient(&e)
                        && attempt < RETRY_ATTEMPTS
                        && started.elapsed() + wait < RETRY_DEADLINE =>
                {
                    std::thread::sleep(wait);
                    wait = (wait * 2).min(RETRY_MAX_WAIT);
                    attempt += 1;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// Attempts per request before a transport failure is final. The waits
/// between them add up to about 92 s (0.5, 1, 2, 4, 8, 16, then 20 s each).
const RETRY_ATTEMPTS: u32 = 10;
/// However many attempts remain, a request is given up after this long, so a
/// peer that answers each request slowly cannot hold one for ten timeouts.
const RETRY_DEADLINE: std::time::Duration = std::time::Duration::from_secs(180);
/// One probe of a source for the rejoin guard (B49). Long enough for a loaded
/// public endpoint, short enough that a start-up with several dead sources
/// waits about a minute, not one retry deadline per source.
pub const PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const RETRY_FIRST_WAIT: std::time::Duration = std::time::Duration::from_millis(500);
const RETRY_MAX_WAIT: std::time::Duration = std::time::Duration::from_secs(20);

/// A failure worth retrying: the request never got an answer (refused,
/// rate-limited, timed out, connection lost), as opposed to an answer. A
/// client that needs a restart is not transient: the same client can never
/// succeed again.
fn is_transient(e: &jsonrpsee::core::ClientError) -> bool {
    use jsonrpsee::core::ClientError;
    match e {
        ClientError::Transport(_) | ClientError::RequestTimeout => true,
        // A certificate page refused for the caller's own budget or its one
        // page in flight: the server answered, and the answer is "later". Back
        // off with the same schedule as a lost connection.
        // The read budget `get_headers` and the block range charge is the
        // same kind of answer.
        ClientError::Call(err)
            if err.message() == BUDGET_EXHAUSTED
                || err.message() == PAGE_BUSY
                || err.message() == READ_BUDGET_EXHAUSTED =>
        {
            true
        }
        // JSON-RPC "internal error": the server failed, it did not answer
        // about the data. The public gateway reports any upstream hiccup this
        // way ("upstream node error"); a joining Windows CI node died on one
        // during get_headers (2026-10-12) and the same call succeeded seconds
        // later. Every other error code is an answer and is not retried.
        ClientError::Call(object) => object.code() == INTERNAL_ERROR_CODE,
        _ => false,
    }
}

/// JSON-RPC 2.0 "Internal error".
const INTERNAL_ERROR_CODE: i32 = -32603;

/// How to fetch a block range after the range method failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RangeFallback {
    /// The peer has no range method: one request per block.
    OneByOne,
    /// The answer was over the response cap: ask for smaller ranges.
    Split,
}

/// The fallback for a failed `get_blocks_by_height_range`, judged on the
/// error code, never its text: the gateway answers "method not found" with
/// its own message, and the text a client prints for a code is its Debug
/// form, so matching on "Method not found" never fired there.
fn range_fallback(e: &jsonrpsee::core::ClientError) -> Option<RangeFallback> {
    use jsonrpsee::types::error::{METHOD_NOT_FOUND_CODE, OVERSIZED_RESPONSE_CODE};
    match e {
        jsonrpsee::core::ClientError::Call(object) => match object.code() {
            METHOD_NOT_FOUND_CODE => Some(RangeFallback::OneByOne),
            OVERSIZED_RESPONSE_CODE => Some(RangeFallback::Split),
            _ => None,
        },
        _ => None,
    }
}

fn unhex(text: &str) -> Result<Vec<u8>> {
    hex::decode(text).map_err(|e| NodeError::Decode(format!("bad hex from peer: {e}")))
}

impl crate::consensus::bft::certsync::CertSource for RpcBootstrapSource {
    fn current_epoch(&self) -> Result<u64> {
        let status: Option<crate::rpc::types::BftStatus> =
            self.call("get_bft_status", &rpc_params![])?;
        status
            .map(|s| s.epoch)
            .ok_or_else(|| NodeError::Decode("peer runs no DAG-BFT".to_string()))
    }

    fn page(
        &self,
        epoch: u64,
        offset: u64,
        max_records: usize,
    ) -> Result<crate::consensus::bft::store::CertPage> {
        let info: crate::rpc::types::CertPageInfo =
            self.call("get_certificates", &rpc_params![epoch, offset, max_records])?;
        let records = info
            .records
            .iter()
            .map(|r| unhex(r))
            .collect::<Result<Vec<_>>>()?;
        Ok(crate::consensus::bft::store::CertPage {
            records,
            next: info.next,
            done: info.done,
        })
    }

    fn checkpoint_of(
        &self,
        epoch: u64,
    ) -> Result<Option<crate::consensus::bft::attest::Checkpoint>> {
        crate::consensus::bft::catchup::CheckpointSource::checkpoint_of(self, epoch)
    }
}

impl crate::consensus::bft::catchup::CheckpointSource for RpcBootstrapSource {
    fn peer(&self) -> String {
        self.url.clone()
    }

    fn checkpoint(&self) -> Result<Option<crate::consensus::bft::attest::Checkpoint>> {
        let info: Option<crate::rpc::types::CheckpointInfo> =
            self.call("get_checkpoint", &rpc_params![])?;
        info.map(|i| i.checkpoint()).transpose()
    }

    fn checkpoint_of(
        &self,
        epoch: u64,
    ) -> Result<Option<crate::consensus::bft::attest::Checkpoint>> {
        let info: Option<crate::rpc::types::CheckpointInfo> =
            self.call("get_checkpoint", &rpc_params![epoch])?;
        info.map(|i| i.checkpoint()).transpose()
    }

    fn block(&self, height: u64) -> Result<Block> {
        BootstrapSource::block(self, height)
    }

    fn tip_height(&self) -> Result<u64> {
        BootstrapSource::tip_height(self)
    }

    fn headers(&self, from: u64, to: u64) -> Result<Vec<crate::core::BlockHeader>> {
        BootstrapSource::headers(self, from, to)
    }

    fn blocks(&self, from: u64, to: u64) -> Result<Vec<Block>> {
        let batch: std::result::Result<Vec<BlockInfo>, _> = self.try_call(
            "get_blocks_by_height_range",
            &rpc_params![from, to - from + 1],
        );
        let error = match batch {
            Ok(infos) => {
                return infos
                    .iter()
                    .map(|i| Block::from_bytes(&unhex(&i.raw)?))
                    .collect();
            }
            Err(e) => e,
        };
        match range_fallback(&error) {
            // A peer from before the method existed, or the public gateway,
            // which does not route it: ask block by block.
            Some(RangeFallback::OneByOne) => (from..=to)
                .map(|h| BootstrapSource::block(self, h))
                .collect(),
            // The answer outgrew the response cap (a stretch of large
            // blocks): ask for each half, down to one block.
            Some(RangeFallback::Split) if to > from => {
                let mid = from + (to - from) / 2;
                let mut out = self.blocks(from, mid)?;
                // A short half is "that is all I have": appending the other
                // half would leave a gap.
                if out.len() as u64 == mid - from + 1 {
                    out.extend(self.blocks(mid + 1, to)?);
                }
                Ok(out)
            }
            Some(RangeFallback::Split) => BootstrapSource::block(self, from).map(|b| vec![b]),
            None => Err(NodeError::Network(format!(
                "get_blocks_by_height_range: {error}"
            ))),
        }
    }
}

impl BootstrapSource for RpcBootstrapSource {
    fn tip_height(&self) -> Result<u64> {
        self.call("get_tip_height", &rpc_params![])
    }

    fn headers(&self, from: u64, to: u64) -> Result<Vec<BlockHeader>> {
        let headers: Vec<String> = self.call("get_headers", &rpc_params![from, to])?;
        headers
            .iter()
            .map(|text| BlockHeader::from_bytes(&unhex(text)?))
            .collect()
    }

    fn snapshot_manifest(&self) -> Result<SnapshotManifest> {
        let text: String = self.call("get_snapshot_manifest", &rpc_params![])?;
        let manifest = SnapshotManifest::decode(&unhex(&text)?)?;
        *self
            .snapshot_height
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(manifest.height);
        Ok(manifest)
    }

    fn snapshot_chunk(&self, index: usize) -> Result<Vec<u8>> {
        let height = self
            .snapshot_height
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .ok_or_else(|| NodeError::Network("chunk asked for before the manifest".into()))?;
        let text: String = self.call("get_snapshot_chunk", &rpc_params![height, index])?;
        if text.len() > 2 * MAX_CHUNK_BYTES {
            return Err(NodeError::Network(format!(
                "snapshot chunk {index} arrived as {} hex characters, over the cap",
                text.len()
            )));
        }
        unhex(&text)
    }

    fn block(&self, height: u64) -> Result<Block> {
        let info: BlockInfo = self.call("get_block_by_height", &rpc_params![height])?;
        Block::from_bytes(&unhex(&info.raw)?)
    }
}

#[cfg(test)]
mod tests {
    use super::is_transient;
    use jsonrpsee::core::ClientError;
    use jsonrpsee::types::ErrorObjectOwned;

    #[test]
    fn a_snapshot_storage_fault_keeps_its_detail_in_the_log() {
        use crate::error::NodeError;
        // A missing snapshot is an answer about the data: the caller sees it.
        let missing = super::snapshot_error(NodeError::Network("no snapshot at height 9".into()));
        assert_eq!(missing.message(), "no snapshot at height 9");
        // A disk fault describes this host, not the request.
        let fault = super::snapshot_error(NodeError::Storage(r"D:\node\db\000123.sst".into()));
        assert_eq!(fault.code(), -32_603);
        assert_eq!(fault.message(), "internal node error");
        assert!(fault.data().is_none());
    }

    #[test]
    fn a_refused_or_timed_out_request_is_retried_and_an_answer_is_not() {
        // HTTP 429 from a rate-limited gateway surfaces as a transport error.
        let rate_limited = ClientError::Transport("Request rejected `429`".into());
        assert!(is_transient(&rate_limited));
        assert!(is_transient(&ClientError::RequestTimeout));
        // The peer answered "no": asking again gets the same answer.
        let answered = ClientError::Call(ErrorObjectOwned::owned(
            -32601,
            "no such method",
            None::<()>,
        ));
        assert!(!is_transient(&answered));
        // The gateway's "upstream node error" is a failure, not an answer.
        let upstream = ClientError::Call(ErrorObjectOwned::owned(
            -32603,
            "upstream node error",
            None::<()>,
        ));
        assert!(is_transient(&upstream));
        let read_budget = ClientError::Call(ErrorObjectOwned::owned(
            -32000,
            crate::rpc::server::READ_BUDGET_EXHAUSTED,
            None::<()>,
        ));
        assert!(is_transient(&read_budget), "a spent read budget is 'later'");
        let dead = ClientError::RestartNeeded(std::sync::Arc::new(ClientError::RequestTimeout));
        assert!(!is_transient(&dead), "a dead client is not retried");
    }

    #[test]
    fn a_range_refusal_falls_back_on_its_code_not_its_text() {
        use super::{RangeFallback, range_fallback};
        let call = |code, message: &str| {
            ClientError::Call(ErrorObjectOwned::owned(
                code,
                message.to_owned(),
                None::<()>,
            ))
        };
        // The bootstrap gateway's own wording for -32601 (api-gateway).
        let gateway = call(-32601, "method not available through the gateway");
        assert_eq!(range_fallback(&gateway), Some(RangeFallback::OneByOne));
        // A stretch of large blocks over the response cap: split, not fail.
        let too_big = call(-32008, "Response is too big");
        assert_eq!(range_fallback(&too_big), Some(RangeFallback::Split));
        // Any other answer is final.
        assert_eq!(range_fallback(&call(-32602, "count must be 1..=32")), None);
        assert_eq!(range_fallback(&ClientError::RequestTimeout), None);
    }
}
