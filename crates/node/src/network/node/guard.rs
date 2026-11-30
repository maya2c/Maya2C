//! The driver's half of the peer guard: gossip verdicts, quarantine, and block
//! sync.
//!
//! What is scored, and why lateness and double proposals are not, is in
//! [`crate::network::peer_health`]. The fetch protocol and its bounds are in
//! [`crate::network::sync`]. Split from `node.rs` to keep that file within the
//! project's size limit; it is a child module so it can reach the driver's
//! private state.

use std::collections::{HashSet, VecDeque};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use libp2p::PeerId;
use libp2p::gossipsub::{Message as GossipMessage, MessageId};
use libp2p::request_response::{self, Message};
use tokio::sync::oneshot;

use super::txcheck::{Finished, TxJob};
use super::{NodeDriver, NodeEvent};
use crate::core::{Block, MAX_TX_BYTES, Transaction};
use crate::error::{NodeError, Result};
use crate::network::peer_health::{
    Action, Offence, Verdict, classify_block_frame, classify_transaction,
};
use crate::network::sync::{self, BlockRequest, BlockResponse, MAX_BLOCKS_PER_REQUEST};
use crate::network::topics::{bft_topic, blocks_topic, txs_topic};
use crate::network::{FrameCheck, evidence_tap};

/// Largest DAG-BFT frame worth buffering: a proposal carries at most
/// `MAX_BATCH_BYTES` (4 MiB) of payload plus its signature and parents, so
/// anything bigger is not from an honest validator. Gossip itself allows 8 MiB,
/// and the frame channel holds hundreds of frames, so without this bound a
/// flood of maximum-size junk could pin gigabytes before the engine looks.
pub(crate) const MAX_BFT_FRAME_BYTES: usize = 5 * 1024 * 1024;

/// Gossiped block messages remembered, so the same one is relayed once.
const RECENT_BLOCKS: usize = 4096;

/// Digests of the block messages this node already accepted from gossip.
///
/// Gossipsub's message id is the author and sequence number, never the data
/// (`network::evidence_tap`), so a block re-published under a fresh sequence
/// number is a new message to it, and every node relayed every copy. Keyed on
/// the whole message, not the block id: the id does not commit to multisig
/// approvals (`Transaction::txid` leaves them out on purpose), so a copy with
/// other approvals shares the honest block's id, and keying on the id would
/// let whichever copy arrived first shut the other out network-wide. Bounded
/// by count; evicted oldest first.
#[derive(Default)]
pub(super) struct RecentBlocks {
    order: VecDeque<[u8; 32]>,
    ids: HashSet<[u8; 32]>,
}

impl RecentBlocks {
    fn contains(&self, id: &[u8; 32]) -> bool {
        self.ids.contains(id)
    }

    fn insert(&mut self, id: [u8; 32]) {
        if !self.ids.insert(id) {
            return;
        }
        self.order.push_back(id);
        if self.order.len() > RECENT_BLOCKS
            && let Some(oldest) = self.order.pop_front()
        {
            self.ids.remove(&oldest);
        }
    }
}

/// The gossip verdict on a DAG-BFT topic message, before any signature.
fn classify_bft_frame(data: &[u8]) -> Verdict {
    use crate::consensus::bft::{Envelope, attest, wire::WIRE_VERSION};
    if data.len() > MAX_BFT_FRAME_BYTES {
        return Verdict::Ignore;
    }
    // Engine frames, or block attestations (ADR-038), which carry their own
    // first byte so neither can parse as the other.
    let decodes = match data.first().copied() {
        Some(WIRE_VERSION) => Envelope::decode(data).is_ok(),
        Some(attest::ATTEST_FRAME) => attest::Attestation::decode(data).is_ok(),
        _ => return Verdict::Ignore,
    };
    if decodes {
        Verdict::Accept
    } else {
        Verdict::Reject(Offence::MalformedFrame)
    }
}

/// The gossip verdict on a held frame once the BFT loop has checked it.
///
/// A forgery is blamed only on a relay that also signed the gossip message,
/// which is the one case where the frame came from the peer on the link.
/// Never on the author alone: any keypair can sign a gossip message, and a
/// frame an honest validator really signed can be replayed by anyone, so
/// blaming the author let one peer get an honest validator blacklisted
/// network-wide. Never on a relay forwarding another author's frame either: a
/// node still on a version that relays frames on decoding alone forwards
/// forgeries honestly.
fn settled(check: FrameCheck, relay: PeerId, author: Option<PeerId>) -> Verdict {
    match check {
        FrameCheck::Authentic => Verdict::Accept,
        FrameCheck::Forged if author == Some(relay) => Verdict::Reject(Offence::MalformedFrame),
        FrameCheck::Forged | FrameCheck::Unjudged => Verdict::Ignore,
    }
}

impl NodeDriver {
    /// Validates one gossiped message and tells gossipsub what to do with it.
    ///
    /// Every path ends in [`NodeDriver::report`]: with validation on, a message
    /// nobody reports is never forwarded and sits in gossipsub's cache until
    /// it ages out.
    pub(super) fn handle_gossip_message(
        &mut self,
        source: PeerId,
        id: &MessageId,
        message: &GossipMessage,
    ) {
        // Every delivered message went through `EvidenceTap`, which put the
        // author's signature in front of the frame.
        let Some((signature, data)) = evidence_tap::split(&message.data) else {
            self.report(source, id, Verdict::Ignore);
            return;
        };
        let author = message.source;
        let now = Instant::now();
        if self.health.is_quarantined(&source, now) {
            // Gossipsub drops a blacklisted peer's messages before they get
            // here. This covers the moment between the verdict and the close.
            self.health.note_dropped(&source);
            self.report(source, id, Verdict::Ignore);
            return;
        }
        if message.topic == txs_topic().hash() {
            if data.len() > MAX_TX_BYTES {
                // `Transaction::from_bytes` refuses it anyway; refused here,
                // before up to a gossip message's 8 MiB is copied into a job.
                self.report(source, id, Verdict::Reject(Offence::MalformedFrame));
                return;
            }
            // Checked off this task; reported when the check finishes.
            let job = TxJob {
                source,
                id: id.clone(),
                author,
                sequence_number: message.sequence_number,
                signature: signature.to_vec(),
                data: data.to_vec(),
            };
            if !self.tx_checks.submit(job) {
                self.report(source, id, Verdict::Ignore);
            }
            return;
        }
        let verdict = if message.topic == blocks_topic().hash() {
            self.gossiped_block_once(source, author, data, now)
        } else if message.topic == bft_topic().hash() {
            match self.gossiped_bft(source, id, author, data) {
                Some(verdict) => verdict,
                // Held: the BFT loop settles it (`NodeDriver::settle_frame`).
                None => return,
            }
        } else {
            Verdict::Ignore
        };
        self.report(source, id, verdict);
        self.attest(verdict, author, message.sequence_number, signature, data);
    }

    /// Hands a DAG-BFT frame that decodes to the BFT loop and holds its
    /// verdict, returning `None`, until the loop has checked its signatures
    /// (`consensus::bft::BftDriver::check_frame`). What cannot be a frame is
    /// refused here. It once checked only the first byte, so every node
    /// relayed and buffered 5 MiB of random bytes behind a valid version byte
    /// (pre-audit S-003). Relayed on decoding alone, a forged frame reached
    /// every node and could only be blamed on its gossip author, which costs
    /// nothing to vary (audit P2P-N1).
    fn gossiped_bft(
        &mut self,
        relay: PeerId,
        id: &MessageId,
        author: Option<PeerId>,
        data: &[u8],
    ) -> Option<Verdict> {
        let verdict = classify_bft_frame(data);
        if verdict != Verdict::Accept {
            return Some(verdict);
        }
        let frame = std::sync::Arc::new(crate::network::Frame {
            author,
            relay,
            id: id.clone(),
            bytes: data.to_vec(),
        });
        // Over the byte budget or a share of it, or no BFT loop to check it:
        // neither kept nor relayed, and not the relay's fault.
        if self.events.emit_frame(frame) {
            None
        } else {
            Some(Verdict::Ignore)
        }
    }

    /// Reports the BFT loop's check of a held frame to gossipsub, which
    /// relays it only if it is authentic.
    pub(super) fn settle_frame(
        &mut self,
        id: &MessageId,
        relay: PeerId,
        author: Option<PeerId>,
        check: FrameCheck,
    ) {
        self.report(relay, id, settled(check, relay, author));
    }

    /// Reports a gossiped transaction's verdict once its check (`node::txcheck`)
    /// has finished, as the inline check used to.
    pub(super) fn finish_tx_check(&mut self, done: Finished) {
        // Fill the freed worker first, skipping jobs whose relay was
        // quarantined while they waited: its messages are dropped unchecked,
        // as they would have been had they arrived now.
        let now = Instant::now();
        let health = &self.health;
        let skipped = self
            .tx_checks
            .start_waiting(|peer| health.is_quarantined(peer, now));
        for job in skipped {
            self.health.note_dropped(&job.source);
            self.report(job.source, &job.id, Verdict::Ignore);
        }
        let (job, result) = match done {
            Ok(done) => done,
            Err(error) => {
                // The job went with the worker; gossipsub ages the unreported
                // message out unrelayed.
                eprintln!("a transaction check stopped: {error}");
                return;
            }
        };
        let verdict = classify_transaction(&result);
        let data = &job.data;
        match result {
            // The hash is recomputed from the decoded transaction rather than
            // taken from anything the sender supplied.
            Ok(true) => match Transaction::from_bytes(data) {
                Ok(tx) => self.emit(NodeEvent::TransactionAccepted(tx.txid())),
                Err(e) => self.emit(NodeEvent::TransactionRejected(e.to_string())),
            },
            // Already pooled: normal in a gossip mesh, not worth an event.
            Ok(false) => {}
            Err(e) => self.emit(NodeEvent::TransactionRejected(e.to_string())),
        }
        self.report(job.source, &job.id, verdict);
        self.attest(
            verdict,
            job.author,
            job.sequence_number,
            &job.signature,
            data,
        );
    }

    /// [`NodeDriver::gossiped_block`] for the gossip topic, relaying each exact
    /// block message once. Remembered only once accepted, and by its bytes:
    /// neither a junk body nor other multisig approvals under an honest header
    /// can shut the honest block out. On a DAG-BFT node every block message is
    /// ignored: nothing there imports one (`Node::ignore_block_gossip`).
    fn gossiped_block_once(
        &mut self,
        source: PeerId,
        author: Option<PeerId>,
        data: &[u8],
        now: Instant,
    ) -> Verdict {
        if self.ignore_block_gossip {
            return Verdict::Ignore;
        }
        let digest = *blake3::hash(data).as_bytes();
        if self.recent_blocks.contains(&digest) {
            return Verdict::Ignore;
        }
        let verdict = self.gossiped_block(source, author, data, now);
        if verdict == Verdict::Accept {
            self.recent_blocks.insert(digest);
        }
        verdict
    }

    pub(super) fn gossiped_block(
        &mut self,
        source: PeerId,
        author: Option<PeerId>,
        data: &[u8],
        now: Instant,
    ) -> Verdict {
        let decoded = Block::from_bytes(data);
        let verdict = classify_block_frame(&decoded);
        match decoded {
            Ok(block) if verdict == Verdict::Accept => {
                // Monitoring only. The timestamp is the miner's claim and the
                // clock is ours, so this is skew plus propagation, never scored.
                let age = unix_now().saturating_sub(block.header.timestamp);
                self.health
                    .observe_latency(source, Duration::from_secs(age), now);
                self.emit(NodeEvent::BlockReceived {
                    block: Box::new(block),
                    source,
                    author,
                });
            }
            Ok(_) => self.emit(NodeEvent::TransactionRejected(
                "gossiped block body does not match its tx_root".to_string(),
            )),
            Err(e) => self.emit(NodeEvent::TransactionRejected(e.to_string())),
        }
        verdict
    }

    /// Reports `verdict` to gossipsub and scores the sender for a rejection.
    fn report(&mut self, source: PeerId, id: &MessageId, verdict: Verdict) {
        // `false` means the message is no longer cached — a duplicate that
        // gossipsub already resolved. Nothing to do either way.
        let _ = self
            .swarm
            .behaviour_mut()
            .gossipsub
            .report_message_validation_result(id, &source, verdict.acceptance());
        if let Some(offence) = verdict.offence() {
            self.punish(source, offence);
        }
    }

    /// Records `offence` and quarantines `peer` if it crossed the line.
    ///
    /// Quarantine is four things at once: gossipsub drops everything the peer
    /// relays or authored, it stops being an explicit peer that messages are
    /// always pushed to, the block list closes its connections and refuses
    /// new ones, and its source refuses handshakes from a fresh identity
    /// until the quarantine ends (`network::ip_limits`, audit P2P-05).
    pub(super) fn punish(&mut self, peer: PeerId, offence: Offence) {
        let now = Instant::now();
        let Action::Quarantine { strikes, until } = self.health.record(peer, offence, now) else {
            return;
        };
        let ip = self.addresses.ip_of(&peer);
        let behaviour = self.swarm.behaviour_mut();
        if let Some(ip) = ip {
            behaviour.ip_limits.ban(peer, ip, until, now);
        }
        behaviour.gossipsub.blacklist_peer(&peer);
        behaviour.gossipsub.remove_explicit_peer(&peer);
        behaviour.block_list.block_peer(peer);
        self.relay_quarantined(peer, until);
        self.emit(NodeEvent::PeerQuarantined { peer, strikes });
    }

    /// Lifts every quarantine that has run its course.
    ///
    /// A peer also convicted on chain stays refused (`node::threat`): the local
    /// quarantine ending says nothing about the conviction.
    pub(super) fn release_expired(&mut self) {
        for peer in self.health.release_expired(Instant::now()) {
            if !self.convicted.contains(&peer) {
                let behaviour = self.swarm.behaviour_mut();
                behaviour.gossipsub.remove_blacklisted_peer(&peer);
                behaviour.block_list.unblock_peer(peer);
            }
            self.relay_released(peer);
            self.emit(NodeEvent::PeerReleased(peer));
        }
    }

    /// Sends a block-sync request, answering `reply` when it resolves.
    pub(super) fn request_blocks(
        &mut self,
        peer: PeerId,
        ids: Vec<[u8; 32]>,
        reply: oneshot::Sender<Result<Vec<Block>>>,
    ) {
        if ids.is_empty() || ids.len() > MAX_BLOCKS_PER_REQUEST {
            let _ = reply.send(Err(NodeError::Network(format!(
                "a block-sync request names 1 to {MAX_BLOCKS_PER_REQUEST} blocks, not {}",
                ids.len()
            ))));
            return;
        }
        if self.health.is_quarantined(&peer, Instant::now()) {
            let _ = reply.send(Err(NodeError::Network(format!("{peer} is quarantined"))));
            return;
        }
        let request_id = self
            .swarm
            .behaviour_mut()
            .sync
            .send_request(&peer, BlockRequest { ids: ids.clone() });
        self.pending_sync.insert(request_id, (peer, ids, reply));
    }

    pub(super) fn handle_sync_event(
        &mut self,
        event: request_response::Event<BlockRequest, BlockResponse>,
    ) {
        match event {
            request_response::Event::Message {
                peer,
                message:
                    Message::Request {
                        request, channel, ..
                    },
                ..
            } => {
                let now = Instant::now();
                let budget = if self.health.is_quarantined(&peer, now) {
                    None
                } else {
                    self.sync_limits.admit(peer, now, self.links.dialed(&peer))
                };
                let response = match budget {
                    Some(budget) => {
                        let response =
                            sync::serve_within(&request, budget, |id| self.state.block_bytes(id));
                        self.sync_limits.spend(peer, response.payload_len());
                        response
                    }
                    None => BlockResponse { blocks: Vec::new() },
                };
                // Fails only if the requester has already gone.
                let _ = self
                    .swarm
                    .behaviour_mut()
                    .sync
                    .send_response(channel, response);
            }
            request_response::Event::Message {
                message:
                    Message::Response {
                        request_id,
                        response,
                    },
                ..
            } => {
                let Some((peer, ids, reply)) = self.pending_sync.remove(&request_id) else {
                    return;
                };
                let result = sync::accept_response(&ids, response).map_err(|offence| {
                    self.punish(peer, offence);
                    NodeError::Network(format!("{peer} sent a {} response", offence.label()))
                });
                let _ = reply.send(result);
            }
            request_response::Event::OutboundFailure {
                request_id, error, ..
            } => {
                if let Some((_, _, reply)) = self.pending_sync.remove(&request_id) {
                    let _ = reply.send(Err(NodeError::Network(format!("block sync: {error}"))));
                }
            }
            _ => {}
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

// Checked at compile time: the bound must hold a full batch and sit under the
// gossip limit, or the guard would drop honest proposals or protect nothing.
const _: () = {
    assert!(MAX_BFT_FRAME_BYTES > crate::consensus::bft::store::MAX_BATCH_BYTES);
    assert!(MAX_BFT_FRAME_BYTES < crate::network::behaviour::MAX_GOSSIP_MESSAGE_BYTES);
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::bft::wire::WIRE_VERSION;

    #[test]
    fn a_frame_that_does_not_decode_is_never_relayed() {
        let mut junk = vec![0x5a_u8; 4096];
        junk[0] = WIRE_VERSION;
        assert_eq!(
            classify_bft_frame(&junk),
            Verdict::Reject(Offence::MalformedFrame)
        );
        let mut attest = junk.clone();
        attest[0] = crate::consensus::bft::attest::ATTEST_FRAME;
        assert_eq!(
            classify_bft_frame(&attest),
            Verdict::Reject(Offence::MalformedFrame)
        );
        assert_eq!(classify_bft_frame(&[0xEE, 1, 2]), Verdict::Ignore);
        let fetch = crate::consensus::bft::Envelope {
            epoch: 3,
            from: 1,
            to: crate::consensus::bft::wire::BROADCAST,
            message: maya_dag_bft::Message::Fetch([7; 32]),
        };
        assert_eq!(classify_bft_frame(&fetch.encode()), Verdict::Accept);
        assert_eq!(
            classify_bft_frame(&vec![WIRE_VERSION; MAX_BFT_FRAME_BYTES + 1]),
            Verdict::Ignore
        );
    }

    #[test]
    fn a_forged_frame_is_blamed_only_on_a_relay_that_signed_it() {
        let (relay, author) = (PeerId::random(), PeerId::random());
        // Replayed from another chain, or signed with a throwaway key: the
        // author proves nothing and the relay may be forwarding honestly.
        assert_eq!(
            settled(FrameCheck::Forged, relay, Some(author)),
            Verdict::Ignore
        );
        assert_eq!(settled(FrameCheck::Forged, relay, None), Verdict::Ignore);
        assert_eq!(
            settled(FrameCheck::Forged, relay, Some(relay)),
            Verdict::Reject(Offence::MalformedFrame)
        );
        assert_eq!(
            settled(FrameCheck::Unjudged, relay, Some(relay)),
            Verdict::Ignore,
            "what was not checked is neither relayed nor blamed"
        );
        assert_eq!(
            settled(FrameCheck::Authentic, relay, Some(author)),
            Verdict::Accept
        );
    }

    #[test]
    fn a_block_id_is_remembered_until_the_bound_evicts_it() {
        let mut recent = RecentBlocks::default();
        recent.insert([1; 32]);
        recent.insert([1; 32]);
        assert!(recent.contains(&[1; 32]));
        assert_eq!(recent.order.len(), 1);
        for n in 0..RECENT_BLOCKS as u64 {
            let mut id = [0; 32];
            id[..8].copy_from_slice(&n.to_le_bytes());
            id[31] = 2;
            recent.insert(id);
        }
        assert!(!recent.contains(&[1; 32]), "the oldest id is evicted first");
        assert_eq!(recent.order.len(), RECENT_BLOCKS);
        assert_eq!(recent.ids.len(), RECENT_BLOCKS);
    }
}
