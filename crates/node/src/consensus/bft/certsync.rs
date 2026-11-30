//! Catch-up by certificate replay (ADR-052).
//!
//! A node that was down fetches its epoch's certificates from a peer, a page
//! at a time, verifies each page before asking for the next, and writes what
//! is new into its own log. Then the ordinary restart replays that log through
//! the engine, which re-derives the blocks it is missing and checks their
//! state roots.
//!
//! The peer is trusted for nothing:
//! - a certificate counts only with a quorum of valid signatures from the
//!   epoch's committee (`verify_certificate`);
//! - a peer's `done` does not end an epoch. Completeness is anchored to the
//!   epoch's final checkpoint, which a quorum signed (ADR-038): after the replay
//!   the node's own history must contain that block at that height, so a
//!   truncated or gapped log is refused, never accepted as a shorter history.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use maya_dag_bft::{Authenticator, Certificate, Committee};

use super::attest::Checkpoint;
use super::auth::MlDsaAuthenticator;
use super::builder::unseal;
use super::store::{CertPage, SafetyStore, encoded_len, for_each_certificate};
use super::wire::{decode_certificate, encode_certificate};
use super::{BftDriver, BftSetup};
use crate::consensus::chain::Chain;
use crate::core::ChainTag;
use crate::crypto::validator_keys::VerifyingKey;
use crate::error::{NodeError, Result};

/// Most certificates in one page.
pub const PAGE_CERTS: usize = 256;
/// Most JSON bytes in one page, hex and framing included. Half the 10 MiB
/// default response limit of jsonrpsee, so a full page never reaches it.
pub const PAGE_ENCODED_BYTES: usize = 4 * 1024 * 1024;
/// Hard ceilings on one epoch's fetch, against a peer that never ends a
/// history. A mainnet epoch of 3,600 blocks holds about 30,000 certificates at
/// n = 4 and 50,000 at n = 7 (ADR-052 measurements): the records cap is 80 times
/// that. The bytes bound is [`max_epoch_bytes`], derived from the epoch length.
pub const MAX_EPOCH_PAGES: u64 = 1 << 16;
/// See [`MAX_EPOCH_PAGES`].
pub const MAX_EPOCH_RECORDS: u64 = 1 << 22;
/// DAG rounds one block can take: anchors sit on even rounds, so two, and
/// twice that again for an anchor that times out and the one after it.
const ROUNDS_PER_BLOCK: u64 = 4;

/// Most log bytes one round's certificates can take: one certificate per
/// member, each at most the largest record the log holds, with its 8-byte
/// length prefix. Not the block's decode budget: every vertex may carry its own
/// batch, or one lone payload of up to 4 MiB, whatever the block cap, so a
/// round of n members certifies up to n of them (PR #702 review). A loose
/// bound, deliberately: an honest follower must never refuse an honest epoch.
const ROUND_BYTES: u64 =
    (super::store::MAX_COMMITTEE as u64) * (8 + super::store::MAX_RECORD_BYTES as u64);

// A record holds the largest lone payload a vertex may carry, so the per-record
// term above covers the engine's receive bound.
const _: () = assert!(super::store::MAX_RECORD_BYTES >= maya_dag_bft::LONE_PAYLOAD_BYTES);

/// Most bytes one epoch of `epoch_blocks` blocks can log, at the compiled
/// ceilings (ADR-155). Derived, not fixed: a 4 GiB constant was refuted by
/// the 5 MiB block cap alone (3,600 x 5 MiB = 17.58 GiB per mainnet epoch),
/// and any later raise of the cap would have refuted it again. Every record is
/// still a certificate with a verified quorum for a slot not yet held, so the
/// bound limits what a Byzantine quorum could make a node store, not what an
/// honest peer can serve.
#[must_use]
pub const fn max_epoch_bytes(epoch_blocks: u64) -> u64 {
    epoch_blocks
        .saturating_mul(ROUNDS_PER_BLOCK)
        .saturating_mul(ROUND_BYTES)
}

/// [`max_epoch_bytes`] for `chain`'s epoch length. A chain without staking
/// has one epoch for its whole life, so only the record count bounds it.
///
/// # Errors
///
/// A damaged staking record.
pub fn epoch_byte_bound(chain: &Chain) -> Result<u64> {
    Ok(chain
        .state()
        .committed_staking()?
        .map_or(u64::MAX, |r| max_epoch_bytes(r.epoch_blocks)))
}

/// How big one page may be: a record count and a JSON byte budget. The
/// production values are [`PAGE`]; tests pass tiny ones so paging runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageLimits {
    /// Most records in a page.
    pub records: usize,
    /// Most JSON bytes in a page, as [`encoded_len`] counts them.
    pub encoded_bytes: usize,
}

/// The production page limits.
pub const PAGE: PageLimits = PageLimits {
    records: PAGE_CERTS,
    encoded_bytes: PAGE_ENCODED_BYTES,
};

/// Where a catching-up node gets certificates: a peer's log, over RPC or in
/// process (tests).
pub trait CertSource {
    /// The epoch the peer is running.
    ///
    /// # Errors
    ///
    /// Whatever the transport reports.
    fn current_epoch(&self) -> Result<u64>;

    /// Up to `max_records` certificate records of `epoch` from byte `offset`.
    ///
    /// # Errors
    ///
    /// Whatever the transport reports, including a peer that no longer keeps
    /// the epoch's log.
    fn page(&self, epoch: u64, offset: u64, max_records: usize) -> Result<CertPage>;

    /// The newest checkpoint the peer holds for `epoch`: for a finished epoch,
    /// its final one.
    ///
    /// # Errors
    ///
    /// Whatever the transport reports.
    fn checkpoint_of(&self, epoch: u64) -> Result<Option<Checkpoint>>;
}

fn refuse(what: &str) -> NodeError {
    NodeError::Decode(format!("certificate refused: {what}"))
}

/// Checks one certificate against the committee of `epoch`: its epoch, a
/// quorum of its votes by the engine's own rule, and one valid signature per
/// vote over its digest.
///
/// # Errors
///
/// [`NodeError::Decode`] for a certificate of another epoch, insufficient
/// evidence, a vote count that does not match its signatures, or any bad
/// signature.
pub fn verify_certificate(
    c: &Certificate,
    epoch: u64,
    keys: &Arc<[VerifyingKey]>,
    weights: Option<&[u64]>,
    tag: ChainTag,
) -> Result<()> {
    if c.vertex.epoch != epoch {
        return Err(refuse("another epoch"));
    }
    if c.votes.len() != c.signatures.len() {
        return Err(refuse("votes and signatures differ in number"));
    }
    let committee = match weights {
        Some(w) => Committee::weighted(w.to_vec()),
        None => u16::try_from(keys.len()).ok().map(Committee::new),
    }
    .ok_or_else(|| refuse("committee size"))?;
    if !c.is_well_formed(&committee) {
        return Err(refuse("insufficient evidence"));
    }
    let auth = MlDsaAuthenticator::observer(Arc::clone(keys), tag);
    let digest = c.digest();
    for (voter, signature) in c.votes.iter().zip(&c.signatures) {
        if !auth.verify(*voter, &digest, signature) {
            return Err(refuse("bad signature"));
        }
    }
    Ok(())
}

/// What one epoch's fetch did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Fetched {
    /// Certificates newly written to the local log.
    pub written: usize,
    /// Undecodable records skipped in the local log while reading it.
    pub skipped: u64,
    /// Valid certificates for a logged slot with different bytes: equivocation
    /// evidence. Counted, not logged, not used.
    pub equivocations: usize,
}

/// The end of one page: the offset after its last record, by the same count
/// the server uses.
fn page_end(offset: u64, records: &[Vec<u8>]) -> u64 {
    records.iter().fold(offset, |at, r| {
        at + 8 + u64::try_from(r.len()).unwrap_or(u64::MAX)
    })
}

/// Fetches the certificates of `epoch` that `dir` lacks, verifying each page
/// before the next is requested. A page must end where its records end, and
/// any page that is not the last must carry records: a peer cannot stall the
/// fetch, and cannot grow it past the ceilings. Already-logged certificates are
/// skipped before their signatures are checked.
///
/// `done` is taken as the peer's word here only in the sense that the fetch
/// stops; completeness is checked after the replay, in [`sync`].
///
/// # Errors
///
/// [`NodeError::Decode`] for a refused certificate, a page that does not add
/// up, a peer that makes no progress, or a ceiling exceeded; and
/// [`NodeError::Storage`] for local I/O.
// Each argument is an independent input of the one fetch; a struct would only rename them.
#[allow(clippy::too_many_arguments)]
pub fn fetch_epoch(
    source: &impl CertSource,
    epoch: u64,
    keys: &Arc<[VerifyingKey]>,
    weights: Option<&[u64]>,
    dir: &Path,
    limits: PageLimits,
    max_bytes: u64,
    tag: ChainTag,
) -> Result<Fetched> {
    // Each logged slot with the digest of its encoded bytes: a peer's copy of
    // a logged slot is skipped only if it is byte-identical, and otherwise
    // refused, so a forged copy is not silently passed over.
    let mut have = BTreeMap::new();
    let skipped = for_each_certificate(dir, epoch, |c| {
        have.insert(
            (c.vertex.round, c.vertex.author),
            blake3::hash(&encode_certificate(&c)),
        );
        Ok(())
    })?;
    let (mut store, _) = SafetyStore::open(dir, epoch)?;
    let mut fetched = Fetched {
        written: 0,
        skipped,
        equivocations: 0,
    };
    let (mut offset, mut pages, mut records, mut bytes) = (0_u64, 0_u64, 0_u64, 0_u64);
    loop {
        pages += 1;
        if pages > MAX_EPOCH_PAGES {
            return Err(refuse("the epoch takes more pages than allowed"));
        }
        let page = source.page(epoch, offset, limits.records)?;
        if page.records.len() > limits.records {
            return Err(refuse("page larger than asked"));
        }
        // Pre-audit S-010: the protocol's page budget is checked here too, not
        // left to the transport limit. A server pages by its own budget, never
        // above this one; as there, a lone record may exceed it.
        let encoded: usize = page.records.iter().map(|r| encoded_len(r.len())).sum();
        if page.records.len() > 1 && encoded > PAGE_ENCODED_BYTES {
            return Err(refuse("page over its byte budget"));
        }
        let end = page_end(offset, &page.records);
        if page.next != end {
            return Err(refuse("page end does not match its records"));
        }
        if !page.done && page.records.is_empty() {
            return Err(refuse("peer made no progress"));
        }
        records += u64::try_from(page.records.len()).unwrap_or(u64::MAX);
        bytes += end - offset;
        if records > MAX_EPOCH_RECORDS || bytes > max_bytes {
            return Err(refuse("the epoch is larger than allowed"));
        }
        for record in &page.records {
            let c = decode_certificate(record).map_err(|_| refuse("undecodable"))?;
            let slot = (c.vertex.round, c.vertex.author);
            let digest = blake3::hash(&encode_certificate(&c));
            match have.get(&slot) {
                Some(logged) if *logged == digest => continue,
                Some(_) => {
                    // A different copy of a logged slot must still be valid to
                    // count. Two valid certificates for one slot are two quorums
                    // signing two vertices: evidence of equivocation. It is kept
                    // out of the log and the first copy stays. Forged copies are
                    // refused, so a peer cannot stall catch-up with one.
                    verify_certificate(&c, epoch, keys, weights, tag)?;
                    fetched.equivocations += 1;
                    continue;
                }
                None => {}
            }
            verify_certificate(&c, epoch, keys, weights, tag)?;
            store.record_certificate(&c)?;
            have.insert(slot, digest);
            fetched.written += 1;
        }
        offset = page.next;
        if page.done {
            return Ok(fetched);
        }
    }
}

/// An epoch's committee keys and, on a stake-weighted chain, its weights.
pub type EpochKeys = (Arc<[VerifyingKey]>, Option<Arc<[u64]>>);

/// The epoch the chain's state is in, and its committee.
fn current(chain: &Chain, setup: &BftSetup) -> Result<(u64, EpochKeys)> {
    let epoch = chain
        .state()
        .committed_staking()?
        .map_or(setup.epoch, |record| record.staking.epoch);
    let (keys, weights) =
        BftDriver::staked_committee(chain)?.unwrap_or_else(|| (Arc::clone(&setup.committee), None));
    Ok((epoch, (keys, weights)))
}

/// The epoch the chain's state is in and its committee: what a head-epoch
/// rescue fetches against before it locks the chain for [`head_replay`].
///
/// # Errors
///
/// Storage or decode failures reading the staking record.
pub fn head_epoch(chain: &Chain, setup: &BftSetup) -> Result<(u64, EpochKeys)> {
    current(chain, setup)
}

/// Replays the logs [`fetch_epoch`] wrote for `epoch`, for a follower that no
/// checkpoint can move (the node binary's `bft::Rescue`). The fetch runs
/// first, without the chain locked; this is the part that needs the lock.
///
/// Refused before anything is replayed unless the chain is still in `epoch`
/// and `epoch` is still the peer's head: a finished epoch needs its attested
/// end, so a rescue that raced a boundary stays a no-op rather than a partial
/// replay.
///
/// # Errors
///
/// [`NodeError::Decode`] for the refusals above or an attested checkpoint the
/// replay does not reproduce, and whatever opening the engine reports.
pub fn head_replay(
    chain: &mut Chain,
    source: &impl CertSource,
    setup: &BftSetup,
    dir: &Path,
    now_ms: u64,
    epoch: u64,
) -> Result<(BftDriver, crate::consensus::bft::Step)> {
    let (now, (keys, weights)) = current(chain, setup)?;
    if now != epoch {
        return Err(refuse("the chain left the epoch whose logs were fetched"));
    }
    let head = source.current_epoch()?;
    if head != epoch {
        return Err(refuse(
            "the peer left the head epoch; a finished epoch needs its attested end",
        ));
    }
    let (driver, step) = BftDriver::open(setup, dir, chain, now_ms)?;
    attested_end(chain, source, epoch, head, &keys, weights.as_deref())?;
    Ok((driver, step))
}

/// Completeness of a replayed epoch (ADR-038, ADR-052). The epoch's checkpoint
/// is a block a quorum signed; the replayed history must contain that block at
/// that height. A finished epoch with no checkpoint on offer is refused, since
/// nothing then says where it ends. The head epoch may have none yet.
fn attested_end(
    chain: &Chain,
    source: &impl CertSource,
    epoch: u64,
    head: u64,
    keys: &Arc<[VerifyingKey]>,
    weights: Option<&[u64]>,
) -> Result<()> {
    let Some(checkpoint) = source.checkpoint_of(epoch)? else {
        return if epoch < head {
            Err(refuse("no attested end for a finished epoch"))
        } else {
            Ok(())
        };
    };
    if checkpoint.epoch != epoch {
        return Err(refuse("checkpoint of another epoch"));
    }
    let tag = ChainTag::from_genesis(chain.genesis());
    checkpoint.verify(&tag, keys, weights)?;
    if checkpoint.height > chain.height() {
        // Newer than the replayed history: nothing to check it against yet. A
        // finished epoch must reach its own end, so a short replay is refused.
        return if epoch < head {
            Err(refuse(
                "the replayed history stops short of the attested end",
            ))
        } else {
            Ok(())
        };
    }
    let ids = chain.active_chain()?;
    if ids.get(usize::try_from(checkpoint.height).unwrap_or(usize::MAX)) != Some(&checkpoint.block)
    {
        return Err(refuse(
            "the replayed history does not reproduce the attested checkpoint",
        ));
    }
    if epoch < head && last_height_of(chain, &ids, epoch) != Some(checkpoint.height) {
        // An older checkpoint of a finished epoch proves nothing about its end,
        // and a peer can serve one (the book keeps the newest it has seen).
        return Err(refuse(
            "the attested checkpoint is not the last block of a finished epoch",
        ));
    }
    Ok(())
}

/// The height of the last block whose seal names `epoch`: the epoch's final
/// block, which is where a finished epoch's checkpoint must sit.
fn last_height_of(chain: &Chain, ids: &[[u8; 32]], epoch: u64) -> Option<u64> {
    (0..ids.len()).rev().find_map(|h| {
        let block = chain.get(&ids[h])?;
        (unseal(block.header.nonce).0 == epoch).then_some(u64::try_from(h).ok()?)
    })
}

/// Pre-audit S-009: before any epoch is crossed, a peer whose head is behind
/// this node cannot catch it up. Returning Ok would pass as "caught up"; the
/// error makes the caller try another source.
fn peer_not_behind(crossed: u64, epoch: u64, head: u64) -> Result<()> {
    if crossed == 0 && head < epoch {
        return Err(refuse("the peer is behind this node"));
    }
    Ok(())
}

/// What [`sync`] leaves behind: the epoch boundaries crossed, and the driver
/// its last replay opened, with the frames that open produced.
pub struct Synced {
    /// Epoch boundaries crossed.
    pub crossed: u64,
    /// Undecodable records skipped while reading the local logs.
    pub skipped: u64,
    /// Valid equivocating copies of logged slots seen while fetching.
    pub equivocations: usize,
    /// The engine, replayed to the end of the fetched logs.
    pub driver: BftDriver,
    /// What opening the engine produced: frames to send, notices.
    pub step: super::Step,
}

/// Catches `chain` up to the peer's epoch, one epoch at a time: fetch the
/// epoch's certificates, replay them (which builds blocks through any
/// boundary and moves the state on), check the replayed history against the
/// epoch's attested end, then the next epoch. The last replay's driver is
/// returned, so a caller does not replay the same logs twice.
///
/// # Errors
///
/// As [`fetch_epoch`], and [`NodeError::Storage`] or [`NodeError::Decode`]
/// from the replay or the attested-end check. On error the chain may hold the
/// blocks replayed so far, all of them derived from verified certificates; the
/// caller falls back and does not treat the node as caught up.
pub fn sync(
    chain: &mut Chain,
    source: &impl CertSource,
    setup: &BftSetup,
    dir: &Path,
    now_ms: u64,
    limits: PageLimits,
) -> Result<Synced> {
    let (mut crossed, mut skipped, mut equivocations) = (0, 0, 0);
    loop {
        let (epoch, (keys, weights)) = current(chain, setup)?;
        let head = source.current_epoch()?;
        peer_not_behind(crossed, epoch, head)?;
        let behind = epoch <= head;
        if behind {
            let fetched = fetch_epoch(
                source,
                epoch,
                &keys,
                weights.as_deref(),
                dir,
                limits,
                epoch_byte_bound(chain)?,
                ChainTag::from_genesis(chain.genesis()),
            )?;
            skipped += fetched.skipped;
            equivocations += fetched.equivocations;
        }
        let (driver, step) = BftDriver::open(setup, dir, chain, now_ms)?;
        if behind {
            attested_end(chain, source, epoch, head, &keys, weights.as_deref())?;
        }
        let (after, _) = current(chain, setup)?;
        // The peer has finished this epoch, so its replay must reach the
        // boundary. Stopping short is a truncated log, however it was served.
        if behind && after == epoch && epoch < head {
            return Err(refuse(
                "the peer has finished this epoch, but the replay stops before its boundary",
            ));
        }
        if !behind || after == epoch || after > head {
            return Ok(Synced {
                crossed,
                skipped,
                equivocations,
                driver,
                step,
            });
        }
        crossed += 1;
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// Serves one page of two records that together exceed the page budget.
    struct TwoRecords;

    impl CertSource for TwoRecords {
        fn current_epoch(&self) -> Result<u64> {
            Ok(0)
        }
        fn page(&self, _: u64, offset: u64, _: usize) -> Result<CertPage> {
            let records = vec![vec![0; PAGE_ENCODED_BYTES / 3]; 2];
            let next = page_end(offset, &records);
            Ok(CertPage {
                records,
                next,
                done: true,
            })
        }
        fn checkpoint_of(&self, _: u64) -> Result<Option<Checkpoint>> {
            Ok(None)
        }
    }

    #[test]
    fn a_page_over_its_byte_budget_is_refused_by_the_client() {
        let dir = tempfile::tempdir().unwrap();
        let keys: Arc<[VerifyingKey]> = Vec::new().into();
        let err = fetch_epoch(
            &TwoRecords,
            0,
            &keys,
            None,
            dir.path(),
            PAGE,
            max_epoch_bytes(3_600),
            ChainTag([0; 32]),
        )
        .err()
        .unwrap();
        assert!(err.to_string().contains("byte budget"), "{err}");
    }

    #[test]
    fn an_epoch_at_the_ceilings_fits_the_derived_bound() {
        // Before ADR-155 the bound was a fixed 4 GiB; a mainnet epoch at the
        // starting 5 MiB cap alone is 17.58 GiB.
        let epoch = 3_600;
        assert!(max_epoch_bytes(epoch) >= epoch * crate::state::fees::BLOCK_BYTES_CEILING);
        assert_eq!(max_epoch_bytes(0), 0);
        assert_eq!(
            max_epoch_bytes(u64::MAX),
            u64::MAX,
            "saturates, never wraps"
        );
    }

    /// Serves one page of one 100-byte record.
    struct OneRecord;

    impl CertSource for OneRecord {
        fn current_epoch(&self) -> Result<u64> {
            Ok(0)
        }
        fn page(&self, _: u64, offset: u64, _: usize) -> Result<CertPage> {
            let records = vec![vec![0; 100]];
            let next = page_end(offset, &records);
            Ok(CertPage {
                records,
                next,
                done: true,
            })
        }
        fn checkpoint_of(&self, _: u64) -> Result<Option<Checkpoint>> {
            Ok(None)
        }
    }

    #[test]
    fn an_epoch_past_the_byte_bound_is_refused_and_one_at_it_is_not() {
        let fetch = |max_bytes: u64| {
            let dir = tempfile::tempdir().unwrap();
            let keys: Arc<[VerifyingKey]> = Vec::new().into();
            fetch_epoch(
                &OneRecord,
                0,
                &keys,
                None,
                dir.path(),
                PAGE,
                max_bytes,
                ChainTag([0; 32]),
            )
            .err()
            .unwrap()
            .to_string()
        };
        // The record and its prefix: 108 log bytes.
        assert!(fetch(107).contains("larger than allowed"));
        let at = fetch(108);
        assert!(!at.contains("larger than allowed"), "{at}");
    }

    #[test]
    fn a_round_of_full_lone_payloads_fits_the_epoch_bound() {
        // Every member of the largest committee certifying a lone 4 MiB
        // payload in every round of a mainnet epoch: an honest epoch, larger
        // than the block cap's decode budget (PR #702 review).
        let per_round = super::super::store::MAX_COMMITTEE as u64
            * (8 + maya_dag_bft::LONE_PAYLOAD_BYTES as u64);
        assert!(max_epoch_bytes(3_600) >= 3_600 * ROUNDS_PER_BLOCK * per_round);
    }

    #[test]
    fn a_peer_behind_this_node_does_not_end_catch_up_as_success() {
        assert!(peer_not_behind(0, 5, 4).is_err());
        assert!(peer_not_behind(0, 5, 5).is_ok());
        assert!(
            peer_not_behind(1, 5, 4).is_ok(),
            "after a crossing the peer was ahead"
        );
    }
}
