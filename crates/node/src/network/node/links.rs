//! Who this node is connected to, how, and since when: the data behind the
//! live network dashboard (`get_peers`).
//!
//! Deliberately not here: IP addresses. The address book in `threat.rs`
//! holds those for the threat engine, on a local-only RPC. This book is what
//! a node may show the world. A peer id is public (it is in every gossip
//! message), and "connected over WebSocket for 40 minutes" says nothing
//! about where a helper lives.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use libp2p::core::ConnectedPoint;
use libp2p::multiaddr::Protocol;
use libp2p::{Multiaddr, PeerId};

/// How a connection reached this node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    /// Plain TCP (validators on a LAN, the attacknet).
    Tcp,
    /// WebSocket, usually through the public `wss://p2p.maya2c.dev` relay.
    WebSocket,
    /// In-process memory transport (tests).
    Memory,
    /// Anything else.
    Other,
}

impl Transport {
    /// A short name for JSON.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::WebSocket => "websocket",
            Self::Memory => "memory",
            Self::Other => "other",
        }
    }

    /// Classifies an address by its outermost meaningful protocol.
    #[must_use]
    pub fn of(address: &Multiaddr) -> Self {
        let mut seen = Self::Other;
        for p in address {
            match p {
                Protocol::Ws(_) | Protocol::Wss(_) => return Self::WebSocket,
                Protocol::Memory(_) => return Self::Memory,
                Protocol::Tcp(_) => seen = Self::Tcp,
                _ => {}
            }
        }
        seen
    }
}

/// One connected peer, as the dashboard shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerLink {
    /// The peer.
    pub peer: PeerId,
    /// True when the peer dialed this node.
    pub inbound: bool,
    /// How its first open connection arrived.
    pub transport: Transport,
    /// How long it has been continuously connected.
    pub connected_for: Duration,
    /// Open connections to it (libp2p may hold more than one).
    pub connections: u32,
}

#[derive(Clone, Copy, Debug)]
struct Link {
    since: Instant,
    inbound: bool,
    transport: Transport,
    connections: u32,
    /// Live connections this node dialed. Counted separately so the dialed
    /// status ends with the last outbound connection, not the first one.
    outbound: u32,
}

/// Connected peers, kept by the swarm task from connection events.
#[derive(Debug, Default)]
pub struct LinkBook {
    links: HashMap<PeerId, Link>,
}

impl LinkBook {
    /// A connection to `peer` opened. The first one fixes direction,
    /// transport and start time; later ones only add to the counts.
    pub fn opened(&mut self, peer: PeerId, endpoint: &ConnectedPoint, now: Instant) {
        let (inbound, address) = match endpoint {
            ConnectedPoint::Dialer { address, .. } => (false, address),
            ConnectedPoint::Listener { send_back_addr, .. } => (true, send_back_addr),
        };
        let outbound = u32::from(!inbound);
        self.links
            .entry(peer)
            .and_modify(|l| {
                l.connections = l.connections.saturating_add(1);
                l.outbound = l.outbound.saturating_add(outbound);
            })
            .or_insert(Link {
                since: now,
                inbound,
                transport: Transport::of(address),
                connections: 1,
                outbound,
            });
    }

    /// Whether this node dialed `peer`: its first connection was outbound and
    /// an outbound connection to it is still open. Block-sync serving keeps a
    /// share of its budget for these.
    ///
    /// "Dialed" means any outbound dial, not only a configured bootnode or
    /// static peer: a Kademlia query dials the identities it finds, so a peer
    /// advertised in the DHT can become dialed. What it cannot do is keep the
    /// status over a connection it opened itself once the dial has closed.
    #[must_use]
    pub fn dialed(&self, peer: &PeerId) -> bool {
        self.links
            .get(peer)
            .is_some_and(|link| !link.inbound && link.outbound > 0)
    }

    /// A connection to `peer` over `endpoint` closed, leaving `remaining` open.
    pub fn closed(&mut self, peer: PeerId, endpoint: &ConnectedPoint, remaining: u32) {
        if remaining == 0 {
            self.links.remove(&peer);
        } else if let Some(l) = self.links.get_mut(&peer) {
            l.connections = remaining;
            if endpoint.is_dialer() {
                l.outbound = l.outbound.saturating_sub(1);
            }
        }
    }

    /// Every connected peer, longest-connected first; ties by peer id, so the
    /// order is stable from one poll to the next.
    #[must_use]
    pub fn snapshot(&self, now: Instant) -> Vec<PeerLink> {
        let mut out: Vec<PeerLink> = self
            .links
            .iter()
            .map(|(peer, l)| PeerLink {
                peer: *peer,
                inbound: l.inbound,
                transport: l.transport,
                connected_for: now.saturating_duration_since(l.since),
                connections: l.connections,
            })
            .collect();
        out.sort_by(|a, b| {
            b.connected_for
                .cmp(&a.connected_for)
                .then_with(|| a.peer.to_bytes().cmp(&b.peer.to_bytes()))
        });
        out
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use libp2p::core::Endpoint;
    use libp2p::core::transport::PortUse;

    fn dialer(addr: &str) -> ConnectedPoint {
        ConnectedPoint::Dialer {
            address: addr.parse().unwrap(),
            role_override: Endpoint::Dialer,
            port_use: PortUse::Reuse,
        }
    }

    fn listener(addr: &str) -> ConnectedPoint {
        ConnectedPoint::Listener {
            local_addr: "/ip4/127.0.0.1/tcp/31100".parse().unwrap(),
            send_back_addr: addr.parse().unwrap(),
        }
    }

    #[test]
    fn transports_are_told_apart() {
        assert_eq!(
            Transport::of(&"/ip4/1.2.3.4/tcp/31100".parse().unwrap()),
            Transport::Tcp
        );
        assert_eq!(
            Transport::of(&"/dns4/p2p.maya2c.dev/tcp/443/wss".parse().unwrap()),
            Transport::WebSocket
        );
        assert_eq!(
            Transport::of(&"/ip4/127.0.0.1/tcp/31101/ws".parse().unwrap()),
            Transport::WebSocket
        );
        assert_eq!(
            Transport::of(&"/memory/7".parse().unwrap()),
            Transport::Memory
        );
    }

    #[test]
    fn only_a_peer_this_node_dialed_first_counts_as_dialed() {
        let (out, inn, now) = (PeerId::random(), PeerId::random(), Instant::now());
        let mut book = LinkBook::default();
        book.opened(out, &dialer("/ip4/10.0.0.1/tcp/1"), now);
        book.opened(inn, &listener("/ip4/10.0.0.2/tcp/1"), now);
        // A later outbound connection does not turn an inbound peer around.
        book.opened(inn, &dialer("/ip4/10.0.0.2/tcp/1"), now);
        assert!(book.dialed(&out));
        assert!(!book.dialed(&inn));
        assert!(!book.dialed(&PeerId::random()));
        book.closed(out, &dialer("/ip4/10.0.0.1/tcp/1"), 0);
        assert!(!book.dialed(&out), "a gone peer is not dialed");
    }

    /// A peer reached once by an outbound dial must not keep the dialed share
    /// over an inbound connection it opened itself after that dial closed.
    #[test]
    fn a_dialed_peer_whose_outbound_connection_closed_is_no_longer_dialed() {
        let (peer, now) = (PeerId::random(), Instant::now());
        let mut book = LinkBook::default();
        book.opened(peer, &dialer("/ip4/10.0.0.1/tcp/1"), now);
        book.opened(peer, &listener("/ip4/10.0.0.1/tcp/2"), now);
        assert!(book.dialed(&peer));
        book.closed(peer, &dialer("/ip4/10.0.0.1/tcp/1"), 1);
        assert!(
            !book.dialed(&peer),
            "the dialed status outlived the outbound connection"
        );
    }

    #[test]
    fn a_peer_appears_on_its_first_connection_and_leaves_with_its_last() {
        let (a, now) = (PeerId::random(), Instant::now());
        let mut book = LinkBook::default();
        book.opened(a, &listener("/ip4/127.0.0.1/tcp/5000/ws"), now);
        book.opened(a, &dialer("/ip4/127.0.0.1/tcp/31100"), now);
        let s = book.snapshot(now);
        assert_eq!(s.len(), 1);
        // The first connection decides direction and transport.
        assert!(s[0].inbound);
        assert_eq!(s[0].transport, Transport::WebSocket);
        assert_eq!(s[0].connections, 2);

        book.closed(a, &listener("/ip4/127.0.0.1/tcp/5000/ws"), 1);
        assert_eq!(book.snapshot(now)[0].connections, 1);
        book.closed(a, &dialer("/ip4/127.0.0.1/tcp/31100"), 0);
        assert!(book.snapshot(now).is_empty());
    }

    #[test]
    fn the_longest_connected_peer_is_listed_first() {
        let start = Instant::now();
        let (old, new) = (PeerId::random(), PeerId::random());
        let mut book = LinkBook::default();
        book.opened(old, &dialer("/ip4/10.0.0.1/tcp/1"), start);
        book.opened(
            new,
            &dialer("/ip4/10.0.0.2/tcp/1"),
            start + Duration::from_secs(5),
        );
        let s = book.snapshot(start + Duration::from_secs(9));
        assert_eq!(s[0].peer, old);
        assert_eq!(s[0].connected_for, Duration::from_secs(9));
        assert_eq!(s[1].connected_for, Duration::from_secs(4));
    }
}
