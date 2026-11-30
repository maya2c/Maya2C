//! [`ThreatSource`] over a co-located node's JSON-RPC.
//!
//! Point it at a node on this host. `threat_peer_addresses` answers only when
//! the node was started with its handle wired into RPC, and should be bound to
//! a local interface: it lists where peers connect from.

use std::net::IpAddr;

use async_trait::async_trait;
use jsonrpsee::core::client::ClientT;
use jsonrpsee::http_client::{HttpClient, HttpClientBuilder};
use jsonrpsee::rpc_params;

use custom_l1_node::rpc::server::MAX_INDICATOR_PAGE as INDICATOR_PAGE;
use custom_l1_node::rpc::{PeerAddressInfo, ThreatIndicatorInfo};
use maya_threat_intel::{Author, INDICATOR_BYTES, ThreatIndicator};

use crate::error::{FirewallError, Result};
use crate::source::{Observation, ThreatSource};

/// A node reached over HTTP JSON-RPC.
#[derive(Debug, Clone)]
pub struct RpcSource {
    client: HttpClient,
    url: String,
}

impl RpcSource {
    /// Connects to a node's JSON-RPC endpoint.
    ///
    /// # Errors
    ///
    /// [`FirewallError::Rpc`] if the URL is unusable.
    pub fn connect(url: &str) -> Result<Self> {
        let client = HttpClientBuilder::default()
            .build(url)
            .map_err(|e| FirewallError::Rpc(format!("connecting to {url}: {e}")))?;
        Ok(Self {
            client,
            url: url.to_owned(),
        })
    }

    async fn call<T: serde::de::DeserializeOwned>(&self, method: &str) -> Result<T> {
        self.client
            .request(method, rpc_params![])
            .await
            .map_err(|e| FirewallError::Rpc(format!("{} {method}: {e}", self.url)))
    }

    /// Every indicator, a page at a time, in author order.
    ///
    /// Stops on a short page, or on a page that adds no author past the last
    /// one held: a node from before paging ignores the parameters and returns
    /// the whole set every time, which ends the loop after one repeat.
    async fn all_indicators(&self) -> Result<Vec<ThreatIndicatorInfo>> {
        page_through(|after| async move {
            self.client
                .request("threat_indicators", rpc_params![after, INDICATOR_PAGE])
                .await
                .map_err(|e| FirewallError::Rpc(format!("{} threat_indicators: {e}", self.url)))
        })
        .await
    }
}

/// The paging loop of [`RpcSource::all_indicators`], over any page fetch:
/// `fetch(after)` returns the page of authors strictly after `after`.
async fn page_through<F, Fut>(mut fetch: F) -> Result<Vec<ThreatIndicatorInfo>>
where
    F: FnMut(Option<String>) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<ThreatIndicatorInfo>>>,
{
    let mut all: Vec<ThreatIndicatorInfo> = Vec::new();
    loop {
        let after = all.last().map(|i| i.author.clone());
        let page = fetch(after.clone()).await?;
        let full = page.len() >= INDICATOR_PAGE;
        let held = all.len();
        // Authors are lowercase hex of one length: string order is key order.
        all.extend(
            page.into_iter()
                .filter(|i| after.as_ref().is_none_or(|a| i.author > *a)),
        );
        if !full || all.len() == held {
            return Ok(all);
        }
    }
}

#[async_trait]
impl ThreatSource for RpcSource {
    async fn observe(&self) -> Result<Observation> {
        let height: u64 = self.call("get_tip_height").await?;
        let indicators = self.all_indicators().await?;
        let peers: Vec<PeerAddressInfo> = self.call("threat_peer_addresses").await?;
        Ok(Observation {
            height,
            indicators: indicators
                .iter()
                .map(indicator_from_info)
                .collect::<Result<_>>()?,
            addresses: peers
                .iter()
                .filter_map(|info| address_from_info(info).transpose())
                .collect::<Result<_>>()?,
        })
    }
}

/// The stored indicator an RPC response describes, refused unless it is one
/// the chain could hold.
///
/// # Errors
///
/// [`FirewallError::Rpc`] for a malformed author or a non-canonical record.
pub fn indicator_from_info(info: &ThreatIndicatorInfo) -> Result<(Author, ThreatIndicator)> {
    let author = author_from_hex(&info.author)?;
    let claimed = ThreatIndicator {
        score: info.score,
        first_height: info.first_height,
        last_height: info.last_height,
        offences: info.offences,
    };
    let encoded: [u8; INDICATOR_BYTES] = claimed.encode();
    let indicator = ThreatIndicator::decode(&encoded)
        .map_err(|e| FirewallError::Rpc(format!("indicator for {}: {e}", info.author)))?;
    Ok((author, indicator))
}

/// The author and address a peer entry names, or `None` for a peer whose
/// identity is not ed25519 and so can never carry an indicator.
///
/// # Errors
///
/// [`FirewallError::Rpc`] for a malformed author or address.
pub fn address_from_info(info: &PeerAddressInfo) -> Result<Option<(Author, IpAddr)>> {
    let Some(author) = info.author.as_deref() else {
        return Ok(None);
    };
    let ip = info.ip.parse().map_err(|e| {
        FirewallError::Rpc(format!("peer {} address {:?}: {e}", info.peer_id, info.ip))
    })?;
    Ok(Some((author_from_hex(author)?, ip)))
}

fn author_from_hex(text: &str) -> Result<Author> {
    let bytes =
        hex::decode(text).map_err(|e| FirewallError::Rpc(format!("author {text:?}: {e}")))?;
    Author::try_from(bytes.as_slice())
        .map_err(|_| FirewallError::Rpc(format!("author {text:?} is not 32 bytes")))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use maya_threat_intel::OffenceKind;

    use super::*;

    #[test]
    fn an_indicator_survives_the_rpc_round_trip() {
        let author = [0xAA; 32];
        let indicator = ThreatIndicator::observe(None, OffenceKind::InvalidSignature, 12);
        let info = ThreatIndicatorInfo::new(&author, &indicator, 12);
        assert_eq!(
            indicator_from_info(&info).expect("canonical"),
            (author, indicator)
        );

        let forged = ThreatIndicatorInfo {
            offences: 0,
            ..info
        };
        assert!(indicator_from_info(&forged).is_err());
    }

    #[test]
    fn a_peer_without_an_ed25519_author_is_skipped_and_a_bad_address_refused() {
        let skipped = PeerAddressInfo {
            peer_id: "p".to_owned(),
            author: None,
            ip: "not an ip".to_owned(),
        };
        assert_eq!(address_from_info(&skipped).expect("skipped"), None);

        let parsed = PeerAddressInfo {
            author: Some(hex::encode([3u8; 32])),
            ip: "2001:db8::1".to_owned(),
            ..skipped.clone()
        };
        let (author, ip) = address_from_info(&parsed).expect("valid").expect("some");
        assert_eq!(author, [3; 32]);
        assert!(ip.is_ipv6());

        let bad = PeerAddressInfo {
            ip: "999.1.1.1".to_owned(),
            ..parsed
        };
        assert!(address_from_info(&bad).is_err());
    }

    /// A node holding `total` authors in key order, paged as the RPC pages.
    fn paging_fake(total: usize) -> Vec<ThreatIndicatorInfo> {
        let indicator = ThreatIndicator::observe(None, OffenceKind::InvalidSignature, 12);
        (0..total)
            .map(|n| {
                let mut author = [0u8; 32];
                author[..2].copy_from_slice(&u16::try_from(n).unwrap().to_be_bytes());
                ThreatIndicatorInfo::new(&author, &indicator, 12)
            })
            .collect()
    }

    fn page_after(all: &[ThreatIndicatorInfo], after: Option<&String>) -> Vec<ThreatIndicatorInfo> {
        all.iter()
            .filter(|i| after.is_none_or(|a| i.author > *a))
            .take(INDICATOR_PAGE)
            .cloned()
            .collect()
    }

    #[tokio::test]
    async fn every_page_is_fetched_until_a_short_one() {
        // Why: a loop that stopped after the first page dropped the rules
        // for every author past 256, silently (review of #655).
        let held = paging_fake(2 * INDICATOR_PAGE + 3);
        let mut calls = 0;
        let got = page_through(|after| {
            calls += 1;
            let page = page_after(&held, after.as_ref());
            async move { Ok(page) }
        })
        .await
        .unwrap();
        assert_eq!(got, held, "every author exactly once, in order");
        assert_eq!(calls, 3);
    }

    #[tokio::test]
    async fn a_node_that_ignores_paging_ends_after_one_repeat() {
        // A node from before paging returns the whole set for any `after`.
        let held = paging_fake(INDICATOR_PAGE + 5);
        let mut calls = 0;
        let got = page_through(|_| {
            calls += 1;
            let page = held.clone();
            async move { Ok(page) }
        })
        .await
        .unwrap();
        assert_eq!(got, held);
        assert_eq!(calls, 2);
    }
}
