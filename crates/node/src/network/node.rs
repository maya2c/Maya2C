//! Node swarm construction and the event loop driving it.
//!
//! A node owns a libp2p `Swarm` and a [`Mempool`]. Because a `Swarm` is not
//! `Sync` and must be polled from a single place, the node runs as one spawned
//! task and is controlled through an mpsc command channel; observers subscribe
//! to a broadcast channel of [`NodeEvent`]. That keeps all swarm access on one
//! thread while still letting many callers publish and watch.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures::StreamExt;
use libp2p::gossipsub::{self, IdentTopic, MessageId};
use libp2p::multiaddr::Protocol;
use libp2p::request_response::OutboundRequestId;
use libp2p::swarm::{ConnectionId, SwarmEvent};
use libp2p::{Multiaddr, PeerId, Swarm, kad};
use tokio::sync::{broadcast, mpsc, oneshot};

use crate::core::Block;
use crate::error::{NodeError, Result};
use crate::network::behaviour::{NodeBehaviour, NodeBehaviourEvent};
use crate::network::dial_policy::DialPolicy;
use crate::network::mempool::{Mempool, TxHash};
use crate::network::peer_health::{GuardConfig, Offence, PeerHealth, PeerReport};
use crate::network::pq::rotation::{MIN_SESSION_AGE_SWEEPS, SessionStart};
use crate::network::pq::{EpochClock, SessionStats};
use crate::network::sync::RateLimiter;
use crate::network::topics::{blocks_topic, txs_topic};
use crate::state::StateDB;

/// Addresses taken from one peer's identify announcement.
const MAX_LEARNED_ADDRESSES: usize = 8;

/// Capacity of the inbound command channel.
const COMMAND_CHANNEL_CAPACITY: usize = 64;

/// Connection failures seen, by direction, for sampled logging.
static OUTGOING_FAILURES: AtomicU64 = AtomicU64::new(0);
static INCOMING_FAILURES: AtomicU64 = AtomicU64::new(0);

/// Counts one more failure; `Some(n)` when `n` is a power of two, the counts
/// worth a log line (1, 2, 4, 8, ...), so a flood logs O(log n) lines.
fn sampled(counter: &AtomicU64) -> Option<u64> {
    let n = counter.fetch_add(1, Ordering::Relaxed).saturating_add(1);
    n.is_power_of_two().then_some(n)
}

/// How long an idle connection is kept open. Generous, because a quiet mesh
/// should not tear down links it will immediately need again.
const IDLE_CONNECTION_TIMEOUT: Duration = Duration::from_secs(60);

/// How often the driver checks for sessions whose post-quantum keys are stale.
///
/// The rotation interval is measured in hours, so this only has to be small
/// against that. Thirty seconds keeps the check off the hot path entirely while
/// bounding overshoot to a rounding error.
pub const ROTATION_CHECK_INTERVAL: Duration = Duration::from_secs(30);

/// How often expired quarantines are lifted. Quarantines last minutes, so a
/// second of overshoot is nothing.
const GUARD_TICK: Duration = Duration::from_secs(1);

mod build;
mod guard;
mod links;
mod relay;
mod threat;
mod txcheck;

pub use links::{PeerLink, Transport};

pub use relay::{RelayConfig, RelayIngress};

/// A pending block-sync request: who was asked, for what, and who waits.
type PendingSync = (PeerId, Vec<[u8; 32]>, oneshot::Sender<Result<Vec<Block>>>);

/// Observable node activity.
#[derive(Clone, Debug)]
pub enum NodeEvent {
    /// The node began listening on an address.
    Listening(Multiaddr),
    /// A connection to a peer was established.
    PeerConnected(PeerId),
    /// A peer disconnected.
    PeerDisconnected(PeerId),
    /// A gossiped transaction passed validation and entered the mempool.
    TransactionAccepted(TxHash),
    /// A gossiped transaction was refused. Carries the reason.
    TransactionRejected(String),
    /// A gossiped block was received, decoded, and matched its `tx_root`.
    BlockReceived {
        /// The block.
        block: Box<Block>,
        /// The peer that relayed it: who to ask for its parent.
        source: PeerId,
        /// The peer that signed the gossip message: who answers if the block
        /// proves invalid on import.
        ///
        /// Not the relay. A relay accepts a block on stateless checks, so an
        /// honest one forwards a block whose proof of work or state root is
        /// wrong; blaming it would let anyone get honest relays quarantined
        /// with blocks that cost nothing to make. The author signed the message
        /// and cannot be impersonated.
        author: Option<PeerId>,
    },
    /// A peer crossed the quarantine threshold and was cut off.
    PeerQuarantined {
        /// The peer.
        peer: PeerId,
        /// Quarantines so far, this one included.
        strikes: u32,
    },
    /// A quarantine expired.
    PeerReleased(PeerId),
    /// A peer an active on-chain threat indicator names is now refused
    /// (`NodeHandle::enforce_mitigations`).
    PeerConvicted(PeerId),
    /// A convicted peer's indicator lifted. It is re-admitted unless the
    /// local peer guard is also holding it.
    PeerAcquitted(PeerId),
    /// A gossip author signed a frame that fails a check any node can re-run:
    /// evidence ready to wrap in a `TxKind::AttestAttack`. The node holds no
    /// chain key and submits nothing itself (`node::threat`).
    AttackEvidence(Box<maya_threat_intel::AttackAttestation>),
    /// Block relay keys were agreed with a peer (`network::relay_key`).
    RelayKeyEstablished(PeerId),
    /// A block body arrived over the relay and is being handed to the gossip
    /// block path, which emits [`NodeEvent::BlockReceived`] if it passes.
    BlockRelayed {
        /// The authenticated sender.
        peer: PeerId,
        /// The id the body's header gives it.
        block_id: [u8; 32],
    },
    /// The relay could not send or receive. Carries the reason. Nothing about
    /// the chain depends on the relay, so this is never fatal.
    RelayFailure(String),
    /// Kademlia inserted or refreshed a routing table entry.
    RoutingUpdated(PeerId),
    /// A peer subscribed to one of our topics.
    PeerSubscribed {
        /// The subscribing peer.
        peer: PeerId,
        /// Topic subscribed to.
        topic: String,
    },
}

/// Commands accepted by a running node.
enum Command {
    Publish {
        topic: IdentTopic,
        data: Vec<u8>,
        reply: oneshot::Sender<Result<MessageId>>,
    },
    Dial {
        address: Multiaddr,
        reply: oneshot::Sender<Result<()>>,
    },
    AddPeerAddress {
        peer: PeerId,
        address: Multiaddr,
    },
    Bootstrap {
        reply: oneshot::Sender<Result<()>>,
    },
    ConnectedPeers {
        reply: oneshot::Sender<Vec<PeerId>>,
    },
    ReportOffence {
        peer: PeerId,
        offence: Offence,
    },
    SettleFrame {
        id: MessageId,
        relay: PeerId,
        author: Option<PeerId>,
        check: super::FrameCheck,
    },
    RequestBlocks {
        peer: PeerId,
        ids: Vec<[u8; 32]>,
        reply: oneshot::Sender<Result<Vec<Block>>>,
    },
    PeerReport {
        peer: PeerId,
        reply: oneshot::Sender<Option<PeerReport>>,
    },
    RelayBlock {
        data: Vec<u8>,
        reply: oneshot::Sender<usize>,
    },
    PeerAddresses {
        reply: oneshot::Sender<Vec<(PeerId, IpAddr)>>,
    },
    PeerLinks {
        reply: oneshot::Sender<Vec<(PeerLink, Option<PeerReport>)>>,
    },
    EnforceMitigations {
        peers: HashSet<PeerId>,
    },
}

/// Handle to a running node.
///
/// Cloning yields another handle to the same node.
#[derive(Clone)]
pub struct NodeHandle {
    peer_id: PeerId,
    commands: mpsc::Sender<Command>,
    events: super::bus::Bus,
    mempool: Mempool,
}

impl NodeHandle {
    /// This node's peer id.
    #[must_use]
    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// Shared mempool.
    #[must_use]
    pub fn mempool(&self) -> &Mempool {
        &self.mempool
    }

    /// Subscribes to node events.
    ///
    /// Subscribe *before* triggering the activity you want to observe;
    /// broadcast receivers only see messages sent after they subscribe.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<NodeEvent> {
        self.events.subscribe()
    }

    /// Subscribes to DAG-BFT frames from the consensus topic, on a channel of
    /// their own so other events cannot push them out (`network::bus`).
    #[must_use]
    pub fn subscribe_frames(&self) -> broadcast::Receiver<std::sync::Arc<super::Frame>> {
        self.events.subscribe_frames()
    }

    async fn send(&self, command: Command) -> Result<()> {
        self.commands
            .send(command)
            .await
            .map_err(|_| NodeError::Network("node event loop has stopped".to_string()))
    }

    async fn await_reply<T>(receiver: oneshot::Receiver<T>) -> Result<T> {
        receiver
            .await
            .map_err(|_| NodeError::Network("node dropped the reply channel".to_string()))
    }

    /// Publishes a transaction on `/l1/txs/1.0.0`.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Network`] if the node has stopped or gossipsub
    /// refuses the message — most often because no peer has joined the mesh
    /// for this topic yet.
    pub async fn publish_transaction(&self, tx: &crate::core::Transaction) -> Result<MessageId> {
        self.publish(txs_topic(), tx.to_bytes()).await
    }

    /// Publishes a block on `/l1/blocks/1.0.0`.
    ///
    /// # Errors
    ///
    /// As [`NodeHandle::publish_transaction`].
    pub async fn publish_block(&self, block: &crate::core::Block) -> Result<MessageId> {
        self.publish(blocks_topic(), block.to_bytes()).await
    }

    /// Publishes a DAG-BFT frame on `/l1/bft/1.0.0`.
    ///
    /// # Errors
    ///
    /// As [`NodeHandle::publish_transaction`].
    pub async fn publish_bft(&self, frame: Vec<u8>) -> Result<MessageId> {
        self.publish(crate::network::topics::bft_topic(), frame)
            .await
    }

    async fn publish(&self, topic: IdentTopic, data: Vec<u8>) -> Result<MessageId> {
        let (reply, receiver) = oneshot::channel();
        self.send(Command::Publish { topic, data, reply }).await?;
        Self::await_reply(receiver).await?
    }

    /// Dials a peer address.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Network`] if the dial cannot be initiated.
    pub async fn dial(&self, address: Multiaddr) -> Result<()> {
        let (reply, receiver) = oneshot::channel();
        self.send(Command::Dial { address, reply }).await?;
        Self::await_reply(receiver).await?
    }

    /// Adds a known peer address to the Kademlia routing table.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Network`] if the node has stopped.
    pub async fn add_peer_address(&self, peer: PeerId, address: Multiaddr) -> Result<()> {
        self.send(Command::AddPeerAddress { peer, address }).await
    }

    /// Starts a Kademlia bootstrap query.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Network`] if no known peers are available to
    /// bootstrap against.
    pub async fn bootstrap(&self) -> Result<()> {
        let (reply, receiver) = oneshot::channel();
        self.send(Command::Bootstrap { reply }).await?;
        Self::await_reply(receiver).await?
    }

    /// Lists currently connected peers.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Network`] if the node has stopped.
    pub async fn connected_peers(&self) -> Result<Vec<PeerId>> {
        let (reply, receiver) = oneshot::channel();
        self.send(Command::ConnectedPeers { reply }).await?;
        Self::await_reply(receiver).await
    }

    /// Records an offence the node found after gossip validation — a block
    /// the chain refused for a reason inside the block.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Network`] if the node has stopped.
    pub async fn report_offence(&self, peer: PeerId, offence: Offence) -> Result<()> {
        self.send(Command::ReportOffence { peer, offence }).await
    }

    /// Settles a frame from [`NodeHandle::subscribe_frames`]: gossip holds it
    /// unrelayed until this says what its signatures are worth.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Network`] if the node has stopped.
    pub async fn settle_frame(&self, frame: &super::Frame, check: super::FrameCheck) -> Result<()> {
        self.send(Command::SettleFrame {
            id: frame.id.clone(),
            relay: frame.relay,
            author: frame.author,
            check,
        })
        .await
    }

    /// Asks `peer` for blocks by header id (`network::sync`).
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Network`] for a request outside the bounds, a
    /// quarantined peer, a failed or timed-out request, or a response carrying
    /// blocks nobody asked for — which also scores the peer.
    pub async fn request_blocks(&self, peer: PeerId, ids: Vec<[u8; 32]>) -> Result<Vec<Block>> {
        let (reply, receiver) = oneshot::channel();
        self.send(Command::RequestBlocks { peer, ids, reply })
            .await?;
        Self::await_reply(receiver).await?
    }

    /// The guard's record of `peer`, if it has one.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Network`] if the node has stopped.
    pub async fn peer_report(&self, peer: PeerId) -> Result<Option<PeerReport>> {
        let (reply, receiver) = oneshot::channel();
        self.send(Command::PeerReport { peer, reply }).await?;
        Self::await_reply(receiver).await
    }

    /// The address of each peer's most recent connection, remembered past
    /// disconnection (`node::threat`). This node's own knowledge, never
    /// anything a peer claimed: what a firewall worker blocks by.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Network`] if the node has stopped.
    pub async fn peer_addresses(&self) -> Result<Vec<(PeerId, IpAddr)>> {
        let (reply, receiver) = oneshot::channel();
        self.send(Command::PeerAddresses { reply }).await?;
        Self::await_reply(receiver).await
    }

    /// Every connected peer with how and since when it connected, and its
    /// health report: what the live network dashboard shows. Carries no
    /// addresses (`node::links`).
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Network`] if the node has stopped.
    pub async fn peer_links(&self) -> Result<Vec<(PeerLink, Option<PeerReport>)>> {
        let (reply, receiver) = oneshot::channel();
        self.send(Command::PeerLinks { reply }).await?;
        Self::await_reply(receiver).await
    }

    /// Refuses exactly the peers `mitigations` name, re-admitting any
    /// convicted before whose indicator has since lifted.
    ///
    /// The node reads no chain height itself: whatever applies blocks knows
    /// the tip, computes `StateDB::active_mitigations` there, and calls this —
    /// the arrangement `EpochClock::set_height` already uses. Each call
    /// replaces the whole set, so a missed call is corrected by the next.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Network`] if the node has stopped.
    pub async fn enforce_mitigations(
        &self,
        mitigations: &[maya_threat_intel::AutomatedMitigation],
    ) -> Result<()> {
        let peers = mitigations
            .iter()
            .filter_map(|mitigation| {
                PeerId::from_bytes(&maya_threat_intel::peer_id_bytes(&mitigation.author)).ok()
            })
            .collect();
        self.send(Command::EnforceMitigations { peers }).await
    }
}

/// A node that has been built but not yet spawned.
pub struct Node {
    swarm: Swarm<NodeBehaviour>,
    mempool: Mempool,
    state: Arc<StateDB>,
    guard: GuardConfig,
    epoch: EpochClock,
    rotation_check: Duration,
    stats: SessionStats,
    relay: Option<relay::RelayState>,
    /// Keep non-routable learned addresses (a local network only). Off unless
    /// the operator asks for it; see [`routable`].
    allow_private_addresses: bool,
    /// What the transport dials (`network::dial_policy`).
    dial_policy: Arc<DialPolicy>,
    /// Report every `/l1/blocks` message `Ignore` (a DAG-BFT node).
    ignore_block_gossip: bool,
}

impl Node {
    /// Neither relays nor surfaces gossiped blocks. For a DAG-BFT node: it
    /// imports no gossiped block (only the proof-of-work miner publishes on
    /// `/l1/blocks`), so relaying them handed any peer free amplification:
    /// each re-nonced or re-signed copy is new bytes, passes the frame check,
    /// reaches every mesh, and is never imported, so its sender is never
    /// scored. Ignoring changes no state, since nothing would import them.
    pub fn ignore_block_gossip(&mut self) {
        self.ignore_block_gossip = true;
    }

    /// Lets this node dial and keep private, loopback and link-local addresses
    /// its peers advertise. For a local devnet only: on a public network these
    /// addresses are unreachable from elsewhere.
    pub fn allow_private_peer_addresses(&mut self) {
        self.allow_private_addresses = true;
        self.dial_policy.allow_private();
    }

    /// Exempts `peer` from the per-source caps. For the operator's pinned
    /// bootnodes: a flood from their address must not refuse the links the
    /// node was told to keep (`network::ip_limits`). Deliberately not a
    /// `connection_limits` bypass: that skipped the per-peer cap and every
    /// total for the peer while its links still filled the totals others
    /// meet, so a pinned peer that turned hostile could take every slot.
    pub fn reserve_peer(&mut self, peer: PeerId) {
        self.swarm.behaviour_mut().ip_limits.reserve(peer);
    }

    /// The clock driving session rotation.
    ///
    /// Cloneable, and the handle carries the same one. Whatever applies blocks
    /// should call [`EpochClock::set_height`] on it; without that the node falls
    /// back to the wall clock, which still rotates but on a schedule unrelated
    /// to the chain.
    #[must_use]
    pub fn epoch_clock(&self) -> EpochClock {
        self.epoch.clone()
    }

    /// Running totals for the post-quantum transport, for the metrics exporter.
    #[must_use]
    pub fn session_stats(&self) -> SessionStats {
        self.stats.clone()
    }

    /// This node's peer id.
    #[must_use]
    pub fn peer_id(&self) -> PeerId {
        *self.swarm.local_peer_id()
    }

    /// Shared mempool.
    #[must_use]
    pub fn mempool(&self) -> &Mempool {
        &self.mempool
    }

    /// Begins listening on `address`.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Network`] if the address cannot be bound.
    pub fn listen_on(&mut self, address: Multiaddr) -> Result<()> {
        self.swarm
            .listen_on(address)
            .map(|_| ())
            // Debug formatting: several libp2p transport errors carry an empty
            // Display, which turns a real failure into a blank message.
            .map_err(|e| NodeError::Network(format!("listen: {e:?}")))
    }

    /// Spawns the event loop, returning a handle to the running node.
    #[must_use]
    pub fn spawn(self) -> NodeHandle {
        let (command_tx, command_rx) = mpsc::channel(COMMAND_CHANNEL_CAPACITY);
        let bus = super::bus::Bus::new();

        let handle = NodeHandle {
            peer_id: *self.swarm.local_peer_id(),
            commands: command_tx,
            events: bus.clone(),
            mempool: self.mempool.clone(),
        };

        let pool = self.mempool;
        let driver = NodeDriver {
            swarm: self.swarm,
            tx_checks: txcheck::TxChecks::new(Arc::new(move |data| pool.insert_encoded(data))),
            events: bus,
            epoch: self.epoch,
            rotation_check: self.rotation_check,
            stats: self.stats,
            sessions: HashMap::new(),
            state: self.state,
            health: PeerHealth::new(self.guard),
            sync_limits: RateLimiter::default(),
            pending_sync: HashMap::new(),
            relay: self.relay,
            addresses: threat::AddressBook::default(),
            links: links::LinkBook::default(),
            convicted: HashSet::new(),
            allow_private_addresses: self.allow_private_addresses,
            dial_policy: self.dial_policy,
            recent_blocks: guard::RecentBlocks::default(),
            ignore_block_gossip: self.ignore_block_gossip,
        };
        tokio::spawn(driver.run(command_rx));

        handle
    }
}

/// Owns the swarm and pumps it. Lives on exactly one task.
struct NodeDriver {
    swarm: Swarm<NodeBehaviour>,
    /// Gossiped transactions being checked off this task (`node::txcheck`).
    tx_checks: txcheck::TxChecks,
    events: super::bus::Bus,
    /// Drives post-quantum session rotation.
    epoch: EpochClock,
    /// How often to sweep for stale sessions.
    rotation_check: Duration,
    /// Counters the metrics exporter samples.
    stats: SessionStats,
    /// When, and in which rotation epoch, each live connection was established.
    ///
    /// Keyed by [`ConnectionId`] rather than [`PeerId`] because a peer may hold
    /// several connections opened at different times, and rotating one must not
    /// be mistaken for rotating them all.
    sessions: HashMap<ConnectionId, SessionStart>,
    /// Block store, for answering sync requests.
    state: Arc<StateDB>,
    /// Evidence and quarantines (`network::peer_health`).
    health: PeerHealth,
    /// Sync requests each peer may make.
    sync_limits: RateLimiter,
    /// Outbound sync requests awaiting an answer.
    pending_sync: HashMap<OutboundRequestId, PendingSync>,
    /// The block relay, if enabled (`node::relay`).
    relay: Option<relay::RelayState>,
    /// Where each peer last connected from (`node::threat`).
    addresses: threat::AddressBook,
    /// Connected peers, for the live dashboard (`node::links`).
    links: links::LinkBook,
    /// Peers refused for an on-chain conviction (`node::threat`).
    convicted: HashSet<PeerId>,
    /// Copied from [`Node`]: keep non-routable learned addresses (local network only).
    allow_private_addresses: bool,
    /// Shared with the transport: what may be dialled.
    dial_policy: Arc<DialPolicy>,
    /// Blocks already accepted from gossip (`node::guard`).
    recent_blocks: guard::RecentBlocks,
    /// Copied from [`Node`]: every gossiped block is ignored (DAG-BFT).
    ignore_block_gossip: bool,
}

impl NodeDriver {
    /// A send failure only means nobody is subscribed, which is not an error.
    fn emit(&self, event: NodeEvent) {
        self.events.emit(event);
    }

    async fn run(mut self, mut commands: mpsc::Receiver<Command>) {
        let mut rotation = tokio::time::interval(self.rotation_check);
        // The first tick of a tokio interval fires immediately. Skipping the
        // burst behaviour keeps a lagging check from firing repeatedly to
        // "catch up" after the task has been starved.
        rotation.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut guard = tokio::time::interval(GUARD_TICK);
        guard.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                command = commands.recv() => match command {
                    Some(command) => self.handle_command(command),
                    // Every handle dropped: nothing can drive this node again.
                    None => return,
                },
                event = self.swarm.select_next_some() => self.handle_swarm_event(event),
                Some(done) = self.tx_checks.finished() => self.finish_tx_check(done),
                _ = rotation.tick() => self.rotate_stale_sessions(),
                _ = guard.tick() => self.release_expired(),
                inbound = relay::next_inbound(&mut self.relay) => self.handle_relay_inbound(inbound),
            }
        }
    }

    /// Closes connections whose post-quantum session predates the current epoch.
    ///
    /// Closing is the whole mechanism. libp2p redials on its own — Kademlia and
    /// gossipsub both want the peer back — and the redial runs the ML-KEM
    /// upgrade again, which is what puts fresh keys in place. Nothing has to be
    /// negotiated with the peer, and nothing breaks if the peer disagrees about
    /// what epoch it is: see [`crate::network::pq::rotation`].
    fn rotate_stale_sessions(&mut self) {
        let min_age = self.rotation_check.saturating_mul(MIN_SESSION_AGE_SWEEPS);
        let due = self.epoch.due(
            self.sessions.iter().map(|(id, start)| (*id, *start)),
            min_age,
            std::time::Instant::now(),
        );

        for connection in due {
            // The entry is dropped here rather than waiting for
            // `ConnectionClosed`, so a connection that refuses to die is not
            // re-closed on every tick. `false` from `close_connection` means
            // the connection is no longer established, and its keys went with
            // it: there is nothing to retry.
            self.sessions.remove(&connection);
            self.stats.record_rotated();
            let _ = self.swarm.close_connection(connection);
        }
    }

    fn handle_command(&mut self, command: Command) {
        match command {
            Command::Publish { topic, data, reply } => {
                if topic.hash() == blocks_topic().hash() {
                    self.relay_block(&data);
                }
                let result = self
                    .swarm
                    .behaviour_mut()
                    .gossipsub
                    .publish(topic, data)
                    .map_err(|e| NodeError::Network(format!("publish: {e}")));
                let _ = reply.send(result);
            }
            Command::Dial { address, reply } => {
                // A fresh source port, not the listen port (libp2p's default):
                // two validators started together dial each other from their
                // listen ports, TCP simultaneous open leaves both as noise
                // initiators ("Handshake failed: input error"), and every
                // redial of that same 4-tuple then hits TIME_WAIT (os error
                // 10048) for minutes. Port reuse only serves NAT hole
                // punching, which this node does not do (genesis rehearsal,
                // 2026-10-10).
                // The operator's address (a bootnode), so the transport dials it
                // even if it is a DNS name or private (`network::dial_policy`).
                self.dial_policy.trust(&address);
                let opts = libp2p::swarm::dial_opts::DialOpts::unknown_peer_id()
                    .address(address)
                    .allocate_new_port()
                    .build();
                let result = self
                    .swarm
                    .dial(opts)
                    .map_err(|e| NodeError::Network(format!("dial: {e}")));
                let _ = reply.send(result);
            }
            Command::AddPeerAddress { peer, address } => {
                self.swarm
                    .behaviour_mut()
                    .kademlia
                    .add_address(&peer, address);
            }
            Command::Bootstrap { reply } => {
                let result = self
                    .swarm
                    .behaviour_mut()
                    .kademlia
                    .bootstrap()
                    .map(|_| ())
                    .map_err(|e| NodeError::Network(format!("bootstrap: {e}")));
                let _ = reply.send(result);
            }
            Command::ConnectedPeers { reply } => {
                let peers = self.swarm.connected_peers().copied().collect();
                let _ = reply.send(peers);
            }
            Command::ReportOffence { peer, offence } => self.punish(peer, offence),
            Command::SettleFrame {
                id,
                relay,
                author,
                check,
            } => self.settle_frame(&id, relay, author, check),
            Command::RequestBlocks { peer, ids, reply } => self.request_blocks(peer, ids, reply),
            Command::PeerReport { peer, reply } => {
                let _ = reply.send(self.health.report(&peer, std::time::Instant::now()));
            }
            Command::RelayBlock { data, reply } => {
                let _ = reply.send(self.relay_block(&data));
            }
            Command::PeerAddresses { reply } => {
                let _ = reply.send(self.addresses.snapshot());
            }
            Command::PeerLinks { reply } => {
                let now = std::time::Instant::now();
                let links = self
                    .links
                    .snapshot(now)
                    .into_iter()
                    .map(|l| {
                        let report = self.health.report(&l.peer, now);
                        (l, report)
                    })
                    .collect();
                let _ = reply.send(links);
            }
            Command::EnforceMitigations { peers } => self.enforce_convictions(peers),
        }
    }

    fn handle_swarm_event(&mut self, event: SwarmEvent<NodeBehaviourEvent>) {
        match event {
            SwarmEvent::NewListenAddr { address, .. } => {
                self.emit(NodeEvent::Listening(address));
            }
            SwarmEvent::ConnectionEstablished {
                peer_id,
                connection_id,
                endpoint,
                ..
            } => {
                self.relay_connected(peer_id, &endpoint);
                self.links
                    .opened(peer_id, &endpoint, std::time::Instant::now());
                if let Some(ip) =
                    crate::network::relay_key::connection_ip(endpoint.get_remote_address())
                {
                    self.addresses.note(peer_id, ip);
                }
                // Note the epoch this session's ML-KEM keys were derived in, so
                // the rotation sweep can tell when they have aged out.
                self.sessions.insert(
                    connection_id,
                    self.epoch.session_start(std::time::Instant::now()),
                );
                self.stats.record_established();

                // Tell gossipsub explicitly: on memory transport there is no
                // discovery protocol to introduce peers to each other.
                self.swarm
                    .behaviour_mut()
                    .gossipsub
                    .add_explicit_peer(&peer_id);
                self.emit(NodeEvent::PeerConnected(peer_id));
            }
            SwarmEvent::ConnectionClosed {
                peer_id,
                connection_id,
                num_established,
                ..
            } => {
                self.sessions.remove(&connection_id);
                self.links.closed(peer_id, num_established);
                self.relay_disconnected(peer_id, num_established);
                self.emit(NodeEvent::PeerDisconnected(peer_id));
            }
            SwarmEvent::Behaviour(event) => self.handle_behaviour_event(event),
            // Logged, not swallowed: validators started together sat with no
            // peers for good and nothing said why (genesis rehearsal,
            // 2026-10-10). Sampled at counts 1, 2, 4, 8, ...: anyone can open
            // junk connections to the p2p port, so a line per failure would
            // be a remote-triggered log flood.
            SwarmEvent::OutgoingConnectionError { error, .. } => {
                if let Some(n) = sampled(&OUTGOING_FAILURES) {
                    eprintln!(
                        "p2p: outgoing connection failure #{n}: {error} (a refused handshake usually means a peer on another genesis)"
                    );
                }
            }
            SwarmEvent::IncomingConnectionError { send_back_addr, .. } => {
                if let Some(n) = sampled(&INCOMING_FAILURES) {
                    eprintln!(
                        "p2p: incoming connection failure #{n} (latest from {send_back_addr}; a refused handshake usually means a peer on another genesis)"
                    );
                }
            }
            _ => {}
        }
    }

    fn handle_behaviour_event(&mut self, event: NodeBehaviourEvent) {
        match event {
            NodeBehaviourEvent::Gossipsub(gossipsub::Event::Message {
                propagation_source,
                message_id,
                message,
            }) => {
                self.handle_gossip_message(propagation_source, &message_id, &message);
            }
            NodeBehaviourEvent::Sync(event) => self.handle_sync_event(event),
            NodeBehaviourEvent::RelayKey(event) => self.handle_relay_key_event(event),
            NodeBehaviourEvent::Gossipsub(gossipsub::Event::Subscribed { peer_id, topic }) => {
                self.emit(NodeEvent::PeerSubscribed {
                    peer: peer_id,
                    topic: topic.to_string(),
                });
            }
            NodeBehaviourEvent::Identify(libp2p::identify::Event::Received {
                peer_id,
                info,
                ..
            }) => {
                // Feed observed addresses into Kademlia. This is what turns a
                // known peer id into a dialable routing entry.
                // A peer's own claims, so filtered: no DNS names (an
                // attacker's name can resolve to an internal address at
                // dial time; only operator-configured bootnodes may be
                // names) and a handful of addresses at most.
                let allow_private = self.allow_private_addresses;
                for address in info
                    .listen_addrs
                    .into_iter()
                    .filter(|a| {
                        !a.iter().any(|p| {
                            matches!(
                                p,
                                Protocol::Dns(_)
                                    | Protocol::Dns4(_)
                                    | Protocol::Dns6(_)
                                    | Protocol::Dnsaddr(_)
                            )
                        })
                    })
                    // A private address is dialled only by a node on that
                    // network, so it stays out of the table unless opted in.
                    .filter(|a| allow_private || super::routable::is_routable(a))
                    .take(MAX_LEARNED_ADDRESSES)
                {
                    self.swarm
                        .behaviour_mut()
                        .kademlia
                        .add_address(&peer_id, address);
                }
                self.emit(NodeEvent::RoutingUpdated(peer_id));
            }
            NodeBehaviourEvent::Kademlia(kad::Event::RoutingUpdated {
                peer, addresses, ..
            }) => {
                // The identify filter above covers what a peer claims; this
                // covers what the DHT learned another way (audit P2P-03), so
                // the table never hands on an address this node would not
                // dial: a private one, or a DNS name the operator did not
                // configure. The dial itself is refused in the transport.
                for address in addresses.iter().filter(|a| !self.dial_policy.permits(a)) {
                    self.swarm
                        .behaviour_mut()
                        .kademlia
                        .remove_address(&peer, address);
                }
                self.emit(NodeEvent::RoutingUpdated(peer));
            }
            _ => {}
        }
    }
}
