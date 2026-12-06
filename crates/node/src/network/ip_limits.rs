//! Per-source connection caps.
//!
//! `connection_limits` bounds totals: established, pending and per peer. A
//! peer id costs one keygen, so totals alone let one host with fresh
//! identities hold every inbound slot, or every pending handshake slot, and
//! crowd out honest peers. This behaviour adds two caps per source: handshakes
//! in flight, and established inbound connections. A source is one IPv4
//! address, or one IPv6 /56 (a cloud customer's usual allocation: a /64 per
//! source would hand one VPS 256 sources of its /56, and a /48 per source
//! merged unrelated tenants of one region). An IPv6 /48 as a whole holds at
//! most [`SOURCES_PER_IPV6_SITE`] sources' worth, so one site stays bounded.
//!
//! Loopback is exempt. A node behind a tunnel (cloudflared) and a network run
//! on one machine see every peer arrive from 127.0.0.1, and a cap there would
//! bind honest peers, not an attacker. Addresses with no IP (the in-memory
//! transport) are not counted either. A load balancer in front of the node
//! must therefore pass the client's address through (the AWS seed Services
//! set `preserve_client_ip`), or every peer shares the balancer's source.
//!
//! Reserved peers (operator-pinned bootnodes) are exempt from the per-source
//! caps: a flood from their address must not refuse the links the node was
//! told to keep. They are not exempt from anything else. Each still holds at
//! most [`MAX_CONNECTIONS_PER_RESERVED_PEER`] connections, and they count
//! against `connection_limits`' totals like any peer: a pinned peer that
//! turns hostile then gets two links, not every slot. The node's own dial to
//! a bootnode still has room under an inbound flood, because inbound is
//! capped at 192 of the 256 established slots.
//!
//! A source is also remembered when a peer connected from it is quarantined
//! (audit P2P-05): quarantine is per peer id, and a fresh keypair costs
//! nothing, so without this the host came straight back under a new identity.
//! Its handshakes are refused until the quarantine would have ended. The table
//! is bounded; when full, the entry that ends soonest makes room. A NAT shared
//! with the offender shares the wait, which is the price of a per-IP rule.

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::task::{Context, Poll};
use std::time::Instant;

use libp2p::core::transport::PortUse;
use libp2p::core::{ConnectedPoint, Endpoint};
use libp2p::multiaddr::Protocol;
use libp2p::swarm::behaviour::{ConnectionEstablished, ListenFailure};
use libp2p::swarm::{
    ConnectionClosed, ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, THandler,
    THandlerInEvent, THandlerOutEvent, ToSwarm, dummy,
};
use libp2p::{Multiaddr, PeerId};

/// Inbound handshakes in flight from one source. Honest peers open one, two
/// when both sides dial at once; the slack covers a NAT with a few nodes.
pub const MAX_PENDING_PER_SOURCE: usize = 4;

/// Established inbound connections from one source. Allows a NAT or a small
/// operator with several nodes behind one address.
pub const MAX_ESTABLISHED_PER_SOURCE: usize = 8;

/// Sources remembered for a quarantined peer, at most.
pub const MAX_BANNED_SOURCES: usize = 1024;

/// How many sources' worth one IPv6 site (/48) may hold in all. Clouds hand
/// each customer a /56 (AWS) or a /64 out of shared regional /48s, so a /48
/// per source let one tenant's 8 links shut out its neighbours; a /56 per
/// source with a site cap of four sources keeps a whole /48 bounded.
pub const SOURCES_PER_IPV6_SITE: usize = 4;

/// Established connections reserved peers may each hold, the same as the
/// per-peer cap every other peer meets in `connection_limits`. Reserved peers
/// skip the per-source caps only: a pinned peer that turns hostile must not
/// get an unbounded share of the totals everyone else is checked against.
pub const MAX_CONNECTIONS_PER_RESERVED_PEER: usize =
    crate::network::behaviour::MAX_CONNECTIONS_PER_PEER as usize;

/// Bits of an IPv6 address that name a source: a /56.
const IPV6_SOURCE_BITS: u32 = 56;

/// Bits of an IPv6 address that name a site: a /48.
const IPV6_SITE_BITS: u32 = 48;

fn ipv6_prefix(v6: Ipv6Addr, bits: u32) -> Ipv6Addr {
    let mask = u128::MAX.checked_shl(128 - bits).unwrap_or(0);
    Ipv6Addr::from(u128::from(v6) & mask)
}

/// The IPv6 site (/48) a source belongs to; `None` for IPv4.
fn site_of(source: IpAddr) -> Option<IpAddr> {
    match source {
        IpAddr::V6(v6) => Some(IpAddr::V6(ipv6_prefix(v6, IPV6_SITE_BITS))),
        IpAddr::V4(_) => None,
    }
}

/// The key a ban is held under: the whole site for IPv6, so a quarantined
/// host cannot step to the next /56 of its own /48.
fn ban_key(source: IpAddr) -> IpAddr {
    site_of(source).unwrap_or(source)
}

/// The source an address is counted against, or `None` when it is not
/// counted (loopback, or no IP at all). IPv4-mapped IPv6 counts as its IPv4.
#[must_use]
pub fn source_of(address: &Multiaddr) -> Option<IpAddr> {
    let ip = address.iter().find_map(|protocol| match protocol {
        Protocol::Ip4(v4) => Some(IpAddr::V4(v4)),
        Protocol::Ip6(v6) => Some(IpAddr::V6(v6)),
        _ => None,
    })?;
    source_of_ip(ip)
}

/// [`source_of`] for a bare IP.
#[must_use]
pub fn source_of_ip(ip: IpAddr) -> Option<IpAddr> {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    };
    if ip.is_loopback() {
        return None;
    }
    Some(match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => IpAddr::V6(ipv6_prefix(v6, IPV6_SOURCE_BITS)),
    })
}

/// A connection refused because its source is at a cap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceLimitExceeded {
    /// The source, as counted.
    pub source: IpAddr,
    /// The cap that was reached.
    pub limit: usize,
    /// Whether the cap was on established connections (else handshakes).
    pub established: bool,
}

/// A handshake refused because a peer from its source is quarantined.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceQuarantined {
    /// The source, as counted.
    pub source: IpAddr,
}

impl fmt::Display for SourceQuarantined {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} is quarantined", self.source)
    }
}

impl std::error::Error for SourceQuarantined {}

impl fmt::Display for SourceLimitExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = if self.established {
            "established inbound connections"
        } else {
            "inbound handshakes"
        };
        write!(
            f,
            "{} reached the cap of {} {kind}",
            self.source, self.limit
        )
    }
}

impl std::error::Error for SourceLimitExceeded {}

/// A reserved peer's connection refused because it holds its share already.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReservedPeerLimit {
    /// The reserved peer.
    pub peer: PeerId,
}

impl fmt::Display for ReservedPeerLimit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "reserved peer {} already holds {MAX_CONNECTIONS_PER_RESERVED_PEER} connections",
            self.peer
        )
    }
}

impl std::error::Error for ReservedPeerLimit {}

/// The behaviour. Compose it beside `connection_limits`.
#[derive(Debug, Default)]
pub struct Behaviour {
    reserved: HashSet<PeerId>,
    pending: HashMap<ConnectionId, IpAddr>,
    established: HashMap<ConnectionId, IpAddr>,
    /// Established connections of reserved peers, either direction.
    reserved_links: HashMap<ConnectionId, PeerId>,
    /// Sources refused until the time given. Looked up; iterated only to
    /// pick an entry to evict, where order does not matter.
    banned: HashMap<IpAddr, Instant>,
}

impl Behaviour {
    /// Exempts `peer` from the per-source caps. It still holds at most
    /// [`MAX_CONNECTIONS_PER_RESERVED_PEER`] connections.
    pub fn reserve(&mut self, peer: PeerId) {
        self.reserved.insert(peer);
    }

    /// Refuses a reserved peer's connection past its per-peer share.
    fn check_reserved(&self, peer: PeerId) -> Result<(), ConnectionDenied> {
        let held = self.reserved_links.values().filter(|p| **p == peer).count();
        if held >= MAX_CONNECTIONS_PER_RESERVED_PEER {
            return Err(ConnectionDenied::new(ReservedPeerLimit { peer }));
        }
        Ok(())
    }

    /// Refuses handshakes from `ip`'s source until `until`, because `peer`,
    /// connected from it, was quarantined. Loopback and reserved peers are
    /// never banned: the first would refuse every tunnelled peer, the second
    /// a link the operator told the node to keep.
    pub fn ban(&mut self, peer: PeerId, ip: IpAddr, until: Instant, now: Instant) {
        let Some(source) = source_of_ip(ip).map(ban_key) else {
            return;
        };
        if self.reserved.contains(&peer) {
            return;
        }
        self.banned.retain(|_, end| *end > now);
        if self.banned.len() >= MAX_BANNED_SOURCES && !self.banned.contains_key(&source) {
            let soonest = self
                .banned
                .iter()
                .min_by_key(|(_, end)| **end)
                .map(|(s, _)| *s);
            if let Some(soonest) = soonest {
                self.banned.remove(&soonest);
            }
        }
        let end = self.banned.entry(source).or_insert(until);
        *end = (*end).max(until);
    }

    fn is_banned(&self, source: IpAddr, now: Instant) -> bool {
        self.banned
            .get(&ban_key(source))
            .is_some_and(|end| *end > now)
    }

    /// Refuses `source` at `limit`, and its IPv6 site at
    /// [`SOURCES_PER_IPV6_SITE`] times that.
    fn check(
        table: &HashMap<ConnectionId, IpAddr>,
        source: IpAddr,
        limit: usize,
        established: bool,
    ) -> Result<(), ConnectionDenied> {
        let refuse = |source, limit| {
            Err(ConnectionDenied::new(SourceLimitExceeded {
                source,
                limit,
                established,
            }))
        };
        if table.values().filter(|counted| **counted == source).count() >= limit {
            return refuse(source, limit);
        }
        if let Some(site) = site_of(source) {
            let site_limit = limit * SOURCES_PER_IPV6_SITE;
            let held = table
                .values()
                .filter(|counted| site_of(**counted) == Some(site))
                .count();
            if held >= site_limit {
                return refuse(site, site_limit);
            }
        }
        Ok(())
    }
}

impl NetworkBehaviour for Behaviour {
    type ConnectionHandler = dummy::ConnectionHandler;
    type ToSwarm = Infallible;

    fn handle_pending_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        _local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        let Some(source) = source_of(remote_addr) else {
            return Ok(());
        };
        if self.is_banned(source, Instant::now()) {
            return Err(ConnectionDenied::new(SourceQuarantined { source }));
        }
        Self::check(&self.pending, source, MAX_PENDING_PER_SOURCE, false)?;
        self.pending.insert(connection_id, source);
        Ok(())
    }

    fn handle_established_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        _local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.pending.remove(&connection_id);
        if self.reserved.contains(&peer) {
            self.check_reserved(peer)?;
            return Ok(dummy::ConnectionHandler);
        }
        if let Some(source) = source_of(remote_addr) {
            Self::check(&self.established, source, MAX_ESTABLISHED_PER_SOURCE, true)?;
        }
        Ok(dummy::ConnectionHandler)
    }

    fn handle_pending_outbound_connection(
        &mut self,
        _connection_id: ConnectionId,
        _maybe_peer: Option<PeerId>,
        _addresses: &[Multiaddr],
        _effective_role: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        Ok(Vec::new())
    }

    fn handle_established_outbound_connection(
        &mut self,
        _connection_id: ConnectionId,
        peer: PeerId,
        _addr: &Multiaddr,
        _role_override: Endpoint,
        _port_use: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        if self.reserved.contains(&peer) {
            self.check_reserved(peer)?;
        }
        Ok(dummy::ConnectionHandler)
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        match event {
            // Counted here, not when admitted: a later behaviour may still
            // deny the connection, and then no `ConnectionClosed` follows.
            FromSwarm::ConnectionEstablished(ConnectionEstablished {
                peer_id,
                connection_id,
                endpoint,
                ..
            }) => {
                if self.reserved.contains(&peer_id) {
                    self.reserved_links.insert(connection_id, peer_id);
                } else if let ConnectedPoint::Listener { send_back_addr, .. } = endpoint
                    && let Some(source) = source_of(send_back_addr)
                {
                    self.established.insert(connection_id, source);
                }
            }
            FromSwarm::ConnectionClosed(ConnectionClosed { connection_id, .. }) => {
                self.established.remove(&connection_id);
                self.reserved_links.remove(&connection_id);
            }
            FromSwarm::ListenFailure(ListenFailure { connection_id, .. }) => {
                self.pending.remove(&connection_id);
            }
            _ => {}
        }
    }

    fn on_connection_handler_event(
        &mut self,
        _peer: PeerId,
        _connection: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        match event {}
    }

    fn poll(&mut self, _: &mut Context<'_>) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn addr(text: &str) -> Multiaddr {
        text.parse().unwrap()
    }

    fn id(n: usize) -> ConnectionId {
        ConnectionId::new_unchecked(n)
    }

    fn local() -> Multiaddr {
        addr("/ip4/0.0.0.0/tcp/30333")
    }

    /// Admits an inbound connection end to end, as the swarm would.
    fn establish(b: &mut Behaviour, n: usize, peer: PeerId, remote: &Multiaddr) -> bool {
        if b.handle_pending_inbound_connection(id(n), &local(), remote)
            .is_err()
        {
            return false;
        }
        if b.handle_established_inbound_connection(id(n), peer, &local(), remote)
            .is_err()
        {
            return false;
        }
        let endpoint = ConnectedPoint::Listener {
            local_addr: local(),
            send_back_addr: remote.clone(),
        };
        b.on_swarm_event(FromSwarm::ConnectionEstablished(ConnectionEstablished {
            peer_id: peer,
            connection_id: id(n),
            endpoint: &endpoint,
            failed_addresses: &[],
            other_established: 0,
        }));
        true
    }

    #[test]
    fn one_source_cannot_hold_more_than_its_share_of_inbound_slots() {
        let mut b = Behaviour::default();
        let attacker = addr("/ip4/203.0.113.9/tcp/40000");
        let admitted = (0..100)
            .filter(|n| establish(&mut b, *n, PeerId::random(), &attacker))
            .count();
        assert_eq!(admitted, MAX_ESTABLISHED_PER_SOURCE);
        // Another source is unaffected.
        assert!(establish(
            &mut b,
            1_000,
            PeerId::random(),
            &addr("/ip4/198.51.100.1/tcp/1")
        ));
    }

    #[test]
    fn handshakes_in_flight_are_capped_per_source() {
        let mut b = Behaviour::default();
        let attacker = addr("/ip4/203.0.113.9/tcp/40000");
        let started = (0..100)
            .filter(|n| {
                b.handle_pending_inbound_connection(id(*n), &local(), &attacker)
                    .is_ok()
            })
            .count();
        assert_eq!(started, MAX_PENDING_PER_SOURCE);
    }

    #[test]
    fn an_ipv6_slash_56_is_one_source() {
        let mut b = Behaviour::default();
        let admitted = (0..100u16)
            .filter(|n| {
                let remote = addr(&format!("/ip6/2001:db8:1:{n:x}::1/tcp/1"));
                establish(&mut b, usize::from(*n), PeerId::random(), &remote)
            })
            .count();
        assert_eq!(admitted, MAX_ESTABLISHED_PER_SOURCE);
    }

    #[test]
    fn tenants_of_one_ipv6_slash_48_have_their_own_share_up_to_a_site_cap() {
        // Why: a /48 per source let one cloud tenant's 8 links shut out the
        // others in its region's /48 (review of #655).
        let mut b = Behaviour::default();
        let mut n = 0;
        let mut admitted_from = |b: &mut Behaviour, tenant: u16| {
            (0..100)
                .filter(|_| {
                    n += 1;
                    let remote = addr(&format!("/ip6/2001:db8:1:{:x}::1/tcp/1", tenant << 8));
                    establish(b, n, PeerId::random(), &remote)
                })
                .count()
        };
        assert_eq!(admitted_from(&mut b, 1), MAX_ESTABLISHED_PER_SOURCE);
        assert_eq!(
            admitted_from(&mut b, 2),
            MAX_ESTABLISHED_PER_SOURCE,
            "another /56 of the same /48 is another source"
        );
        let rest: usize = (3..20).map(|tenant| admitted_from(&mut b, tenant)).sum();
        assert_eq!(
            rest,
            MAX_ESTABLISHED_PER_SOURCE * (SOURCES_PER_IPV6_SITE - 2),
            "the /48 as a whole is capped"
        );
        // Another site is unaffected.
        assert!(establish(
            &mut b,
            100_000,
            PeerId::random(),
            &addr("/ip6/2001:db8:2::1/tcp/1")
        ));
    }

    #[test]
    fn a_closed_connection_frees_its_slot() {
        let mut b = Behaviour::default();
        let attacker = addr("/ip4/203.0.113.9/tcp/40000");
        for n in 0..MAX_ESTABLISHED_PER_SOURCE {
            assert!(establish(&mut b, n, PeerId::random(), &attacker));
        }
        assert!(!establish(&mut b, 99, PeerId::random(), &attacker));
        let endpoint = ConnectedPoint::Listener {
            local_addr: local(),
            send_back_addr: attacker.clone(),
        };
        b.on_swarm_event(FromSwarm::ConnectionClosed(ConnectionClosed {
            peer_id: PeerId::random(),
            connection_id: id(0),
            endpoint: &endpoint,
            cause: None,
            remaining_established: 0,
        }));
        assert!(establish(&mut b, 100, PeerId::random(), &attacker));
    }

    #[test]
    fn a_reserved_peer_is_admitted_past_the_cap() {
        let mut b = Behaviour::default();
        let shared = addr("/ip4/203.0.113.9/tcp/40000");
        for n in 0..MAX_ESTABLISHED_PER_SOURCE {
            assert!(establish(&mut b, n, PeerId::random(), &shared));
        }
        let bootnode = PeerId::random();
        b.reserve(bootnode);
        assert!(establish(&mut b, 50, bootnode, &shared));
    }

    #[test]
    fn a_reserved_peers_third_connection_is_refused() {
        // Why: reserving a bootnode used to bypass every connection cap, so
        // a pinned peer that turned hostile could open links without end and
        // fill the totals every other peer is checked against (review of
        // #655). It keeps its exemption from the per-source caps only.
        let mut b = Behaviour::default();
        let bootnode = PeerId::random();
        b.reserve(bootnode);
        let remote = addr("/ip4/203.0.113.9/tcp/40000");
        let admitted = (0..10)
            .filter(|n| establish(&mut b, *n, bootnode, &remote))
            .count();
        assert_eq!(admitted, MAX_CONNECTIONS_PER_RESERVED_PEER);
        // Outbound counts toward the same share.
        assert!(
            b.handle_established_outbound_connection(
                id(99),
                bootnode,
                &remote,
                Endpoint::Dialer,
                PortUse::New,
            )
            .is_err()
        );
        // A closed link frees its place.
        let endpoint = ConnectedPoint::Listener {
            local_addr: local(),
            send_back_addr: remote.clone(),
        };
        b.on_swarm_event(FromSwarm::ConnectionClosed(ConnectionClosed {
            peer_id: bootnode,
            connection_id: id(0),
            endpoint: &endpoint,
            cause: None,
            remaining_established: 1,
        }));
        assert!(establish(&mut b, 100, bootnode, &remote));
    }

    #[test]
    fn loopback_and_ip_less_addresses_are_not_counted() {
        assert_eq!(source_of(&addr("/ip4/127.0.0.1/tcp/1")), None);
        assert_eq!(source_of(&addr("/ip6/::1/tcp/1")), None);
        assert_eq!(source_of(&addr("/ip6/::ffff:127.0.0.1/tcp/1")), None);
        assert_eq!(source_of(&addr("/memory/7")), None);
        let mut b = Behaviour::default();
        let tunnel = addr("/ip4/127.0.0.1/tcp/40000/ws");
        let admitted = (0..100)
            .filter(|n| establish(&mut b, *n, PeerId::random(), &tunnel))
            .count();
        assert_eq!(admitted, 100);
    }

    #[test]
    fn a_fresh_identity_from_a_quarantined_source_is_refused() {
        // Audit P2P-05: quarantine was per peer id only.
        let mut b = Behaviour::default();
        let now = Instant::now();
        let until = now + std::time::Duration::from_secs(600);
        b.ban(PeerId::random(), "203.0.113.9".parse().unwrap(), until, now);
        assert!(!establish(
            &mut b,
            1,
            PeerId::random(),
            &addr("/ip4/203.0.113.9/tcp/40001")
        ));
        // The same /48 is one source for IPv6 as well.
        b.ban(
            PeerId::random(),
            "2001:db8:1:2::1".parse().unwrap(),
            until,
            now,
        );
        assert!(!establish(
            &mut b,
            2,
            PeerId::random(),
            &addr("/ip6/2001:db8:1:9::5/tcp/1")
        ));
        // Others are unaffected.
        assert!(establish(
            &mut b,
            3,
            PeerId::random(),
            &addr("/ip4/198.51.100.1/tcp/1")
        ));
    }

    #[test]
    fn a_ban_ends_when_the_quarantine_would() {
        let mut b = Behaviour::default();
        let now = Instant::now();
        let source: IpAddr = "203.0.113.9".parse().unwrap();
        b.ban(PeerId::random(), source, now, now);
        assert!(!b.is_banned(source, now));
        b.ban(
            PeerId::random(),
            source,
            now + std::time::Duration::from_secs(1),
            now,
        );
        assert!(b.is_banned(source, now));
        assert!(!b.is_banned(source, now + std::time::Duration::from_secs(1)));
    }

    #[test]
    fn loopback_and_reserved_peers_are_never_banned() {
        let mut b = Behaviour::default();
        let now = Instant::now();
        let until = now + std::time::Duration::from_secs(600);
        b.ban(PeerId::random(), "127.0.0.1".parse().unwrap(), until, now);
        assert!(establish(
            &mut b,
            1,
            PeerId::random(),
            &addr("/ip4/127.0.0.1/tcp/1/ws")
        ));
        let bootnode = PeerId::random();
        b.reserve(bootnode);
        b.ban(bootnode, "198.51.100.7".parse().unwrap(), until, now);
        assert!(establish(
            &mut b,
            2,
            PeerId::random(),
            &addr("/ip4/198.51.100.7/tcp/1")
        ));
    }

    #[test]
    fn the_ban_table_is_bounded() {
        let mut b = Behaviour::default();
        let now = Instant::now();
        for n in 0..=u32::try_from(MAX_BANNED_SOURCES).unwrap() {
            let ip = IpAddr::V4(std::net::Ipv4Addr::from(0x0b00_0000 + n));
            let until = now + std::time::Duration::from_secs(u64::from(n) + 1);
            b.ban(PeerId::random(), ip, until, now);
        }
        assert_eq!(b.banned.len(), MAX_BANNED_SOURCES);
        // The one that would have ended soonest made room.
        assert!(!b.is_banned(IpAddr::V4(std::net::Ipv4Addr::from(0x0b00_0000)), now));
    }

    #[test]
    fn ipv4_mapped_ipv6_counts_as_its_ipv4() {
        assert_eq!(
            source_of(&addr("/ip6/::ffff:203.0.113.9/tcp/1")),
            source_of(&addr("/ip4/203.0.113.9/tcp/1"))
        );
    }
}
