//! What a validator must remember across a restart to stay honest.
//!
//! Three logs per epoch, under `<data-dir>/bft/epoch-<n>/`:
//!
//! - `safety.log` — every proposal this validator signed and every vote it
//!   cast, **fsync'd before the message leaves the node**. A validator that
//!   restarts without them would propose round 1 again and vote again for
//!   slots it already voted in, and a second signature for one slot is an
//!   equivocation: slashable, and the one thing certification exists to
//!   prevent. This is the same rule as the remote signer's slashing
//!   protection (Master Prompt 16), for the same reason.
//! - `certs.log` — certificates seen, flushed but not fsync'd. Losing its tail
//!   costs a re-fetch from peers, never safety.
//! - `attest.log` — the heights and blocks this validator attested (ADR-038),
//!   **fsync'd before the attestation is signed**. The chain store may lose
//!   its newest block in a crash; a restart would then build another block at
//!   a height already attested, and a second attestation there is a double
//!   sign that fools a catching-up node. Fixed 40-byte records,
//!   `height:u64le ‖ block:[u8; 32]`. An append that fails while the node
//!   runs is cut back to the last whole record before the error returns, so
//!   torn bytes only ever sit at the end of the file.
//!
//! The epoch directory and its parent are fsync'd at open on POSIX systems,
//! so a log created there survives a crash along with the records in it.
//!
//! Records of the first two are `len:u64 frame`, where the frame is a
//! [`super::wire`] encoding.
//! A torn final record — the process died mid-write — is dropped on replay;
//! for `safety.log` that record was never sent, because sending waits for the
//! fsync.

use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use maya_dag_bft::{Certificate, Message};

use super::wire::{Envelope, decode_certificate, encode_certificate};
use crate::error::{NodeError, Result};

/// File name of an epoch's own-message log, the double-sign guard's evidence.
pub const SAFETY_LOG: &str = "safety.log";
const CERTS_LOG: &str = "certs.log";
/// File name of an epoch's own-attestation log.
pub const ATTEST_LOG: &str = "attest.log";
/// One `attest.log` record: height, then block id.
const ATTEST_RECORD: usize = 8 + 32;

/// The highest height attested and its block, as `attest.log` holds it.
pub type Attested = Option<(u64, [u8; 32])>;

/// The on-disk logs for one epoch.
#[derive(Debug)]
pub struct SafetyStore {
    dir: PathBuf,
    safety: File,
    certs: BufWriter<File>,
    attest: File,
    /// Bytes of whole records in `attest.log`: where a failed append is cut
    /// back to, so a later record never lands out of step with the 40-byte
    /// grid.
    attest_len: u64,
    /// A failed append left bytes that could not be cut. Every later
    /// attestation is refused until a restart, whose open cuts them.
    attest_broken: bool,
}

/// What a restart reads back.
#[derive(Debug, Default)]
pub struct Recovered {
    /// Own proposals and votes, oldest first, as the frames that carried them.
    /// Only the newest proposal is kept whole: each older one is replaced by
    /// a vote envelope for its own slot (`to` = its author, its digest, no
    /// signature), which is all a restart needs from it. The newest sets the
    /// round, the engine never proposes below its round, and a log of full
    /// vertices would otherwise be held in memory whole at every start. Votes
    /// come back without their signatures for the same reason.
    pub safety: Vec<Envelope>,
    /// The highest height this validator attested in the epoch, and the
    /// block: nothing at or below it may be attested again but that block.
    pub attested: Attested,
    /// Bytes cut from the end of the logs at open, as a torn write left
    /// them. Zero after a clean shutdown.
    pub torn_bytes: u64,
}

/// Most payload bytes in one vertex's batch. Honest validators refuse a
/// proposal above `dag-bft` `Params::max_batch_bytes` (4 MiB by default), so
/// this is the bound a certified vertex can reach.
pub const MAX_BATCH_BYTES: usize = 4 * 1024 * 1024;

// A transaction the codec accepts must fit in a batch, or a legal transaction
// could never be ordered.
const _: () = assert!(crate::core::MAX_TX_BYTES <= MAX_BATCH_BYTES);

/// Most items in one vertex's batch. Honest validators refuse a proposal with
/// more than `Params::batch_size` items, so genesis must not set `batch_size`
/// above this (checked in genesis validation).
pub const MAX_BATCH_ITEMS: usize = 4096;

/// Most validators in a committee. Genesis must not set `max_validators` above
/// this (checked in genesis validation).
pub const MAX_COMMITTEE: usize = 100;

/// Header, length prefixes and framing beyond the parts above.
const RECORD_SLACK: usize = 64 * 1024;

/// Bytes of one vote's entry in a certificate: voter id, signature length
/// prefix, and the signature.
const VOTE_ENTRY: usize = 2 + 8 + crate::crypto::validator_keys::SIGNATURE_LENGTH;

/// Largest record a log or a peer may carry, in raw bytes: the largest
/// certificate or proposal the protocol can produce. It is derived from the
/// constants above, so a legal record always fits (a record longer than this is
/// refused at write time and is never truncated on reopen). Each batch item
/// carries an 8-byte length prefix, each parent a 32-byte digest, and each vote
/// one `VOTE_ENTRY`.
pub const MAX_RECORD_BYTES: usize =
    MAX_BATCH_BYTES + MAX_BATCH_ITEMS * 8 + MAX_COMMITTEE * (32 + VOTE_ENTRY) + RECORD_SLACK;

/// The largest record, hex-encoded, must fit one RPC response with room for the
/// rest of a page (checked against the response limit in `rpc::server`).
pub const MAX_ENCODED_RECORD: usize = encoded_len(MAX_RECORD_BYTES);

/// One page of raw certificate records from a certificate log (ADR-052).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CertPage {
    /// Records as stored: each decodes with `decode_certificate`.
    pub records: Vec<Vec<u8>>,
    /// Byte offset of the first record not in this page.
    pub next: u64,
    /// No record follows `next`.
    pub done: bool,
}

fn io_err(what: &str, path: &Path, e: &std::io::Error) -> NodeError {
    NodeError::Storage(format!("{what} {}: {e}", path.display()))
}

fn open_append(path: &Path) -> Result<File> {
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| io_err("open", path, &e))
}

/// Streams the own-message log at `path`, one record at a time, keeping the
/// newest proposal whole and turning each older one into the vote for its own
/// slot (see [`Recovered::safety`]). Stops at a torn tail.
fn read_own_messages(path: &Path) -> Result<Vec<Envelope>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io_err("open", path, &e)),
    };
    let mut reader = BufReader::new(file);
    let mut out: Vec<Envelope> = Vec::new();
    // Index in `out` of the newest proposal kept whole.
    let mut newest: Option<usize> = None;
    while let Some(record) = next_record(&mut reader)? {
        let envelope = Envelope::decode(&record)?;
        let Message::Propose { vertex, .. } = &envelope.message else {
            out.push(without_signature(envelope));
            continue;
        };
        let round = vertex.round;
        match newest {
            Some(i) if proposal_round(&out[i]) > round => out.push(own_slot(&envelope)),
            Some(i) => {
                out[i] = own_slot(&out[i]);
                newest = Some(out.len());
                out.push(envelope);
            }
            None => {
                newest = Some(out.len());
                out.push(envelope);
            }
        }
    }
    Ok(out)
}

/// A vote as a restart needs it: its slot and digest. The ML-DSA-87
/// signature (about 4.6 KB) is never read back, and an epoch's own votes run
/// to (n - 1) per round, so keeping it would make opening cost memory in
/// proportion to the epoch: hundreds of megabytes on a large committee.
fn without_signature(mut envelope: Envelope) -> Envelope {
    if let Message::Vote { signature, .. } = &mut envelope.message {
        *signature = Vec::new();
    }
    envelope
}

fn proposal_round(envelope: &Envelope) -> u64 {
    match &envelope.message {
        Message::Propose { vertex, .. } => vertex.round,
        _ => 0,
    }
}

/// The vote envelope that restores a proposal's own slot: `(round, author)`
/// voted for its digest. Never sent; it carries no signature.
fn own_slot(envelope: &Envelope) -> Envelope {
    let Message::Propose { vertex, .. } = &envelope.message else {
        return envelope.clone();
    };
    Envelope {
        epoch: envelope.epoch,
        from: vertex.author,
        to: vertex.author,
        message: Message::Vote {
            digest: vertex.digest(),
            round: vertex.round,
            voter: vertex.author,
            signature: Vec::new(),
        },
    }
}

/// Makes a newly created entry in `dir` durable. A file's fsync covers its
/// contents, not the directory entry that names it, so a new epoch log could
/// otherwise vanish on power loss after its first vote was sent. std cannot
/// open a directory for flushing on Windows; there this does nothing.
///
/// Fail-closed on purpose: a filesystem that refuses a directory fsync
/// (EINVAL on some FUSE and network mounts) cannot promise the log's name
/// survives a crash, so the store refuses to open there rather than run
/// without it (ADR-038).
fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| io_err("fsync", dir, &e))?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Reads one `len:u64 frame` record from a stream. `None` at the end, or at
/// a torn tail (a record cut short by a crash).
fn next_record(reader: &mut impl Read) -> Result<Option<Vec<u8>>> {
    let mut len = [0_u8; 8];
    if !read_full(reader, &mut len)? {
        return Ok(None);
    }
    let len = usize::try_from(u64::from_le_bytes(len))
        .ok()
        .filter(|len| *len <= MAX_RECORD_BYTES)
        .ok_or_else(|| NodeError::Storage("certificate record longer than allowed".into()))?;
    // Read through `take`: the buffer grows with bytes actually present, so a
    // length from a peer or a corrupt log cannot allocate ahead of the data.
    let mut record = Vec::new();
    let got = reader
        .take(u64::try_from(len).unwrap_or(u64::MAX))
        .read_to_end(&mut record)
        .map_err(|e| NodeError::Storage(format!("read certificate log: {e}")))?;
    Ok((got == len).then_some(record))
}

/// Bytes a record takes in a JSON page: its hex, two quotes and a comma.
#[must_use]
pub const fn encoded_len(raw: usize) -> usize {
    raw * 2 + 3
}

/// Length of the longest prefix of records in `path` that are plausible and
/// decode with `valid`, and the file's full length. A crash mid-write leaves a
/// torn tail after that prefix; so does a zero-filled block or garbage from a
/// failed write. The scan stops at the first record that fails any of these, so
/// nothing after a bad record is trusted.
fn complete_prefix(path: &Path, valid: fn(&[u8]) -> bool) -> Result<(u64, u64)> {
    let file = match File::open(path) {
        Ok(file) => file,
        // A log not written yet is empty, not an error: the first open creates it.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0)),
        Err(e) => return Err(io_err("open", path, &e)),
    };
    let total = file.metadata().map_err(|e| io_err("stat", path, &e))?.len();
    let mut reader = BufReader::new(file);
    let mut complete = 0_u64;
    while let Some(record) = plausible_record(&mut reader)? {
        if !valid(&record) {
            break;
        }
        complete += 8 + u64::try_from(record.len()).unwrap_or(u64::MAX);
    }
    Ok((complete, total))
}

/// Whether any valid record starts in `from..total`. After damage the framing of
/// the rest is unknown, so every byte offset is tried: a candidate is a
/// plausible length whose body lies within the file and decodes with `valid`.
/// Read in windows, so memory is one window however large the log.
fn any_valid_record_after(
    path: &Path,
    from: u64,
    total: u64,
    valid: fn(&[u8]) -> bool,
) -> Result<bool> {
    const WINDOW: usize = 1 << 20;
    let io = |what: &str, e: std::io::Error| io_err(what, path, &e);
    if from.saturating_add(8) > total {
        return Ok(false);
    }
    let mut file = File::open(path).map_err(|e| io("open", e))?;
    let mut window = vec![0_u8; WINDOW + 8];
    let mut base = from;
    while base + 8 <= total {
        let want = usize::try_from((total - base).min(window.len() as u64)).unwrap_or(window.len());
        file.seek(SeekFrom::Start(base))
            .map_err(|e| io("seek", e))?;
        let got = read_up_to(&mut file, &mut window[..want]).map_err(|e| io("read", e))?;
        // Positions with a whole length prefix in this window.
        for i in 0..got.saturating_sub(7) {
            let Ok(prefix) = <[u8; 8]>::try_from(&window[i..i + 8]) else {
                continue;
            };
            let Ok(len) = usize::try_from(u64::from_le_bytes(prefix)) else {
                continue;
            };
            if len == 0 || len > MAX_RECORD_BYTES {
                continue;
            }
            let body_at = base + i as u64 + 8;
            if body_at + len as u64 > total {
                continue; // a partial record is not a valid one
            }
            let mut body = vec![0_u8; len];
            file.seek(SeekFrom::Start(body_at))
                .map_err(|e| io("seek", e))?;
            file.read_exact(&mut body).map_err(|e| io("read", e))?;
            if valid(&body) {
                return Ok(true);
            }
        }
        if base + got as u64 >= total {
            break;
        }
        // Keep the last seven bytes: a length prefix may straddle two windows.
        base += got.saturating_sub(7).max(1) as u64;
    }
    Ok(false)
}

/// Reads into `buf` until it is full or the file ends, returning the count.
fn read_up_to(file: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut got = 0;
    while got < buf.len() {
        match file.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(got)
}

/// The next record of a log for the tail scan. `None` at the end, at a short
/// record, and at a zero or over-long length: none of those is a record a
/// writer produced, so the scan stops there rather than failing the open.
fn plausible_record(reader: &mut impl Read) -> Result<Option<Vec<u8>>> {
    let mut len = [0_u8; 8];
    if !read_full(reader, &mut len)? {
        return Ok(None);
    }
    let len = match usize::try_from(u64::from_le_bytes(len)) {
        Ok(len) if len > 0 && len <= MAX_RECORD_BYTES => len,
        _ => return Ok(None),
    };
    let mut record = Vec::new();
    let got = reader
        .take(u64::try_from(len).unwrap_or(u64::MAX))
        .read_to_end(&mut record)
        .map_err(|e| NodeError::Storage(format!("read log: {e}")))?;
    Ok((got == len).then_some(record))
}

/// Cuts a torn tail off `path` and makes the cut durable, so the next append
/// starts on a record boundary. Without this a record written after a crash
/// is read back as the tail of the torn one and lost (and for `safety.log`, a
/// vote that was sent can be forgotten). Returns the bytes removed.
///
/// # Errors
///
/// [`NodeError::Storage`] for I/O, and, when `refuse_later`, for damage in the
/// middle of the log: a bad record with a valid one after it. A torn tail
/// (nothing valid after the first bad record) is cut, so a node restarts after
/// a crash.
///
/// `refuse_later` is for `safety.log` only. It is written with `sync_data`, so
/// damage in the middle of it is not a crash artefact, and cutting it would
/// forget votes. `certs.log` is only flushed: after power loss its filesystem
/// can leave a zero hole with valid records after it. Those certificates are
/// re-fetchable from peers, so that log is cut at the first bad record.
fn repair_torn_tail(path: &Path, valid: fn(&[u8]) -> bool, refuse_later: bool) -> Result<u64> {
    let (complete, total) = complete_prefix(path, valid)?;
    if complete == total {
        return Ok(0);
    }
    // The first bad record is at `complete`. A torn write leaves nothing valid
    // after it. If anything valid follows in `safety.log`, the damage is in the
    // middle of the log, and cutting here would delete those votes. Refuse, and
    // leave the decision to an operator.
    if refuse_later && any_valid_record_after(path, complete + 1, total, valid)? {
        return Err(NodeError::Storage(format!(
            "{} is corrupt at byte {complete}, with valid records after it: refusing to open \
             so they are not deleted. Inspect the file and restore it, or move it aside after \
             checking that no vote in it is lost.",
            path.display()
        )));
    }
    let file = OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|e| io_err("open", path, &e))?;
    file.set_len(complete)
        .map_err(|e| io_err("truncate", path, &e))?;
    file.sync_all().map_err(|e| io_err("fsync", path, &e))?;
    Ok(total - complete)
}

/// Fills `buf`. `false` on a clean or torn end of stream; other failures are
/// errors.
fn read_full(reader: &mut impl Read, buf: &mut [u8]) -> Result<bool> {
    match reader.read_exact(buf) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(NodeError::Storage(format!("read certificate log: {e}"))),
    }
}

/// The certificate log of `root/epoch-<epoch>`, from byte `offset`, in pages
/// bounded by `max_records` and by `max_encoded_bytes` of JSON (see
/// [`encoded_len`]). A page's first record is always included, so a
/// certificate larger than the budget still makes progress. A peer serves this
/// to a node catching up (ADR-052); nothing is held beyond one page.
///
/// `offset` must be the start of a record. A value that is not, or lies past
/// the end, reads garbage or nothing: garbage fails to decode at the client,
/// and nothing is returned as `done`. The reader allocates only what the file
/// holds.
///
/// # Errors
///
/// [`NodeError::Storage`] if the log cannot be read.
pub fn read_certificate_page(
    root: &Path,
    epoch: u64,
    offset: u64,
    max_records: usize,
    max_encoded_bytes: usize,
) -> Result<CertPage> {
    let path = root.join(format!("epoch-{epoch}")).join(CERTS_LOG);
    let mut file = match File::open(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(CertPage {
                records: Vec::new(),
                next: offset,
                done: true,
            });
        }
        Err(e) => return Err(io_err("open", &path, &e)),
    };
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| io_err("seek", &path, &e))?;
    let mut reader = BufReader::new(file);
    let mut page = CertPage {
        records: Vec::new(),
        next: offset,
        done: false,
    };
    let mut bytes = 0_usize;
    while page.records.len() < max_records {
        let Some(record) = next_record(&mut reader)? else {
            page.done = true;
            break;
        };
        let size = encoded_len(record.len());
        if !page.records.is_empty() && bytes + size > max_encoded_bytes {
            break; // not consumed: the next page starts at `next`
        }
        bytes += size;
        page.next += 8 + u64::try_from(record.len()).unwrap_or(u64::MAX);
        page.records.push(record);
    }
    Ok(page)
}

/// Visits every certificate of `root/epoch-<epoch>` oldest first, one at a
/// time, and returns how many undecodable records it skipped. A skipped record
/// costs a re-fetch, and every certificate is re-verified before it counts.
///
/// # Errors
///
/// [`NodeError::Storage`] if the log cannot be read, or from `visit`.
pub fn for_each_certificate(
    root: &Path,
    epoch: u64,
    mut visit: impl FnMut(Certificate) -> Result<()>,
) -> Result<u64> {
    let path = root.join(format!("epoch-{epoch}")).join(CERTS_LOG);
    let file = match File::open(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(io_err("open", &path, &e)),
    };
    let mut reader = BufReader::new(file);
    let mut skipped = 0;
    while let Some(record) = next_record(&mut reader)? {
        match decode_certificate(&record) {
            Ok(c) => visit(c)?,
            Err(_) => skipped += 1,
        }
    }
    Ok(skipped)
}

fn frame(record: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + record.len());
    out.extend_from_slice(&(record.len() as u64).to_le_bytes());
    out.extend_from_slice(record);
    out
}

/// Cuts `path` back to `len` bytes and waits for the disk.
fn cut_to(path: &Path, len: u64) -> Result<()> {
    let file = OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|e| io_err("open", path, &e))?;
    file.set_len(len)
        .and_then(|()| file.sync_all())
        .map_err(|e| io_err("truncate", path, &e))
}

/// What [`read_attested`] found: the highest own attestation, the bytes of
/// whole records left, and the bytes cut.
struct AttestLog {
    highest: Attested,
    len: u64,
    torn: u64,
}

/// The highest own attestation in `attest.log` (the later record wins a tie),
/// after cutting a torn final record. A torn record was never signed: signing
/// waits for the fsync, and a failed append is cut back in-process
/// ([`SafetyStore::record_attestation`]), so torn bytes only ever sit at the
/// end.
fn read_attested(path: &Path) -> Result<AttestLog> {
    let mut bytes = Vec::new();
    match File::open(path) {
        Ok(mut f) => f
            .read_to_end(&mut bytes)
            .map_err(|e| io_err("read", path, &e))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(AttestLog {
                highest: None,
                len: 0,
                torn: 0,
            });
        }
        Err(e) => return Err(io_err("open", path, &e)),
    };
    let (records, tail) = bytes.as_chunks::<ATTEST_RECORD>();
    let len = (records.len() * ATTEST_RECORD) as u64;
    if !tail.is_empty() {
        cut_to(path, len)?;
    }
    let mut highest: Attested = None;
    for record in records {
        let (height, block) = record.split_at(8);
        let height = u64::from_le_bytes(height.try_into().map_err(|_| {
            NodeError::Storage(format!("bad attestation record in {}", path.display()))
        })?);
        let block: [u8; 32] = block.try_into().map_err(|_| {
            NodeError::Storage(format!("bad attestation record in {}", path.display()))
        })?;
        if highest.is_none_or(|(h, _)| height >= h) {
            highest = Some((height, block));
        }
    }
    Ok(AttestLog {
        highest,
        len,
        torn: tail.len() as u64,
    })
}

/// Past epochs whose logs are kept beside the current one. One: a peer
/// still finishing the previous epoch may fetch its certificates. Older
/// logs serve nothing — an engine never signs for an epoch it has left, so
/// their votes cannot be repeated — and left alone they grow without bound
/// (maya-testnet-1: 3.1 GB of logs against 162 MB of state in 4.5 days).
/// The current epoch's log is never dropped: a follower that no checkpoint can
/// move replays it from a peer (`bft::Rescue` in the node binary).
pub const RETAINED_PAST_EPOCHS: u64 = 1;

/// Removes `root/epoch-<n>` for every `n < first_kept`, returning the epochs
/// removed. Anything in `root` that is not an epoch directory is left alone.
///
/// # Errors
///
/// [`NodeError::Storage`] naming the first directory that could not be read
/// or removed; directories removed before it stay removed.
pub fn prune_epochs_before(root: &Path, first_kept: u64) -> Result<Vec<u64>> {
    let entries = match std::fs::read_dir(root) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io_err("read", root, &e)),
    };
    let mut removed = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| io_err("read", root, &e))?;
        let name = entry.file_name();
        let Some(epoch) = name
            .to_str()
            .and_then(|n| n.strip_prefix("epoch-"))
            .and_then(|n| n.parse::<u64>().ok())
        else {
            continue;
        };
        if epoch < first_kept && entry.path().is_dir() {
            std::fs::remove_dir_all(entry.path())
                .map_err(|e| io_err("remove", &entry.path(), &e))?;
            removed.push(epoch);
        }
    }
    removed.sort_unstable();
    Ok(removed)
}

/// This validator's own proposals and votes recorded for `epoch` under
/// `root`, oldest first, without opening the logs for writing. Empty when the
/// epoch has no log. What the doppelganger listen compares the network's
/// frames with (ADR-182).
///
/// # Errors
///
/// [`NodeError::Storage`] if the log cannot be read or a record does not
/// decode, as [`SafetyStore::open`].
pub fn read_own(root: &Path, epoch: u64) -> Result<Vec<Envelope>> {
    read_own_messages(&root.join(format!("epoch-{epoch}")).join(SAFETY_LOG))
}

impl SafetyStore {
    /// Opens (creating if needed) `root/epoch-<epoch>` and reads back what an
    /// earlier run left there.
    ///
    /// # Errors
    ///
    /// [`NodeError::Storage`] if the directory or logs cannot be created or
    /// read. A record that does not decode is an error too: `safety.log` is
    /// only ever written by this code, so a bad record means the file is not
    /// what it claims to be, and guessing past it could forget a vote.
    pub fn open(root: &Path, epoch: u64) -> Result<(Self, Recovered)> {
        let dir = root.join(format!("epoch-{epoch}"));
        std::fs::create_dir_all(&dir).map_err(|e| io_err("create", &dir, &e))?;
        let safety_path = dir.join(SAFETY_LOG);
        let certs_path = dir.join(CERTS_LOG);
        // Before anything reads or appends: a torn tail left by a crash must
        // not sit in front of the next record (see `repair_torn_tail`).
        let attest_path = dir.join(ATTEST_LOG);
        let attest_log = read_attested(&attest_path)?;
        let torn_bytes = repair_torn_tail(&safety_path, |r| Envelope::decode(r).is_ok(), true)?
            + repair_torn_tail(&certs_path, |r| decode_certificate(r).is_ok(), false)?
            + attest_log.torn;
        let safety = read_own_messages(&safety_path)?;
        // Certificates are not loaded here: a restart streams them with
        // `for_each_certificate`, so an epoch's worth never sits in memory.
        let store = Self {
            safety: open_append(&safety_path)?,
            certs: BufWriter::new(open_append(&certs_path)?),
            attest: open_append(&attest_path)?,
            attest_len: attest_log.len,
            attest_broken: false,
            dir,
        };
        // The logs may have just been created, and the epoch directory with
        // them: their names must be on disk before a record in them counts.
        sync_dir(&store.dir)?;
        sync_dir(root)?;
        // `root` (`<data-dir>/bft`) may be new too: on a validator's first
        // start, the genesis launch, where the safety guard never refuses,
        // losing the whole directory would let the node sign round 1 again.
        // Synced on every open, not only when `root` looks new here, because
        // the instance lock creates `bft/` before this store is opened.
        if let Some(parent) = root.parent().filter(|p| !p.as_os_str().is_empty()) {
            sync_dir(parent)?;
        }
        Ok((
            store,
            Recovered {
                safety,
                attested: attest_log.highest,
                torn_bytes,
            },
        ))
    }

    /// Appends that this validator attests `block` at `height` and waits for
    /// the disk. Call before the attestation is signed.
    ///
    /// A failed append is cut back to the last whole record before the error
    /// returns: bytes a short write left mid-file would put every later record
    /// out of step, and a restart would then misread the newest one, the very
    /// record the double-sign guard needs. If the cut fails too, every later
    /// call is refused until a restart cuts the tail at open.
    ///
    /// # Errors
    ///
    /// [`NodeError::Storage`] if the write or the fsync fails, or an earlier
    /// failure could not be cut back. The caller must then not sign: a missing
    /// attestation costs a checkpoint, never safety.
    pub fn record_attestation(&mut self, height: u64, block: &[u8; 32]) -> Result<()> {
        let path = self.dir.join(ATTEST_LOG);
        if self.attest_broken {
            return Err(NodeError::Storage(format!(
                "{} holds bytes of a failed append that could not be cut; \
                 no attestation is recorded until a restart cuts them",
                path.display()
            )));
        }
        let mut record = [0_u8; ATTEST_RECORD];
        record[..8].copy_from_slice(&height.to_le_bytes());
        record[8..].copy_from_slice(block);
        if let Err(e) = self
            .attest
            .write_all(&record)
            .and_then(|()| self.attest.sync_data())
        {
            if cut_to(&path, self.attest_len).is_err() {
                self.attest_broken = true;
            }
            return Err(io_err("append", &path, &e));
        }
        self.attest_len += ATTEST_RECORD as u64;
        Ok(())
    }

    /// Appends one of this validator's own proposals or votes and waits for
    /// the disk. Call before the frame is sent.
    ///
    /// # Errors
    ///
    /// [`NodeError::Storage`] if the write or the fsync fails. The caller must
    /// then not send the frame.
    pub fn record_own(&mut self, envelope: &Envelope) -> Result<()> {
        let path = self.dir.join(SAFETY_LOG);
        let bytes = envelope.encode();
        check_record_size(&bytes, "own message")?;
        self.safety
            .write_all(&frame(&bytes))
            .and_then(|()| self.safety.sync_data())
            .map_err(|e| io_err("append", &path, &e))
    }

    /// Appends a certificate. Buffered; see the module note.
    ///
    /// # Errors
    ///
    /// [`NodeError::Storage`] if the write fails.
    pub fn record_certificate(&mut self, c: &Certificate) -> Result<()> {
        let path = self.dir.join(CERTS_LOG);
        let bytes = encode_certificate(c);
        check_record_size(&bytes, "certificate")?;
        self.certs
            .write_all(&frame(&bytes))
            .and_then(|()| self.certs.flush())
            .map_err(|e| io_err("append", &path, &e))
    }

    /// Swaps `attest.log` for a read-only handle, so the next
    /// [`SafetyStore::record_attestation`] fails as a failing disk would.
    #[cfg(test)]
    #[allow(clippy::expect_used)]
    pub(crate) fn fail_attestation_writes(&mut self) {
        self.attest = File::open(self.dir.join(ATTEST_LOG)).expect("reopen attest.log read-only");
    }

    /// Undoes [`SafetyStore::fail_attestation_writes`]: the disk recovered.
    #[cfg(test)]
    #[allow(clippy::expect_used)]
    pub(crate) fn restore_attestation_writes(&mut self) {
        self.attest = open_append(&self.dir.join(ATTEST_LOG)).expect("reopen attest.log");
    }
}

/// Refuses a record no reader will accept, before anything is written. A record
/// the log later refuses would be cut on reopen with everything after it.
fn check_record_size(bytes: &[u8], what: &str) -> Result<()> {
    if bytes.len() > MAX_RECORD_BYTES {
        return Err(NodeError::Storage(format!(
            "{what} is {} bytes, above the {MAX_RECORD_BYTES} the log accepts",
            bytes.len()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use maya_dag_bft::{Message, Vertex};

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("maya-bft-store-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn vote(round: u64) -> Envelope {
        Envelope {
            epoch: 0,
            from: 1,
            to: 0,
            message: Message::Vote {
                digest: [round.to_le_bytes()[0]; 32],
                round,
                voter: 1,
                signature: vec![1, 2, 3],
            },
        }
    }

    /// `vote` as a reopen returns it: restore reads no vote signature.
    fn unsigned(mut envelope: Envelope) -> Envelope {
        if let Message::Vote { signature, .. } = &mut envelope.message {
            signature.clear();
        }
        envelope
    }

    #[test]
    fn a_reopen_holds_no_vote_signature() {
        // Audit follow-up on #650: every own vote of an epoch used to come
        // back with its full signature, so opening late in a long epoch on a
        // large committee allocated gigabytes before the node could sign.
        let root = dir("unsigned");
        {
            let (mut store, _) = SafetyStore::open(&root, 0).unwrap();
            for round in 1..=64 {
                let mut v = vote(round);
                if let Message::Vote { signature, .. } = &mut v.message {
                    *signature = vec![0x5a; crate::crypto::validator_keys::SIGNATURE_LENGTH];
                }
                store.record_own(&v).unwrap();
            }
        }
        let (_, recovered) = SafetyStore::open(&root, 0).unwrap();
        assert_eq!(recovered.safety.len(), 64);
        for (envelope, round) in recovered.safety.iter().zip(1_u64..) {
            let Message::Vote {
                round: r,
                signature,
                digest,
                ..
            } = &envelope.message
            else {
                panic!("a vote came back as {envelope:?}");
            };
            assert_eq!((*r, envelope.to), (round, 0));
            assert_eq!(*digest, [round.to_le_bytes()[0]; 32]);
            assert!(signature.is_empty(), "vote {round} kept its signature");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn nothing_at_stake_own_attestations_survive_a_reopen_and_a_torn_one_is_cut() {
        let root = dir("attested");
        {
            let (mut store, recovered) = SafetyStore::open(&root, 0).unwrap();
            assert_eq!(recovered.attested, None);
            store.record_attestation(7, &[1; 32]).unwrap();
            store.record_attestation(9, &[2; 32]).unwrap();
            store.record_attestation(8, &[3; 32]).unwrap();
        }
        // A crash mid-write: part of a fourth record.
        let path = root.join("epoch-0").join(ATTEST_LOG);
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(&[5_u8; 11]).unwrap();
        drop(file);
        let (mut store, recovered) = SafetyStore::open(&root, 0).unwrap();
        assert_eq!(
            recovered.attested,
            Some((9, [2; 32])),
            "the highest, not the last"
        );
        assert_eq!(recovered.torn_bytes, 11);
        // Appended after the cut, so it reads back whole.
        store.record_attestation(10, &[4; 32]).unwrap();
        drop(store);
        let (_, recovered) = SafetyStore::open(&root, 0).unwrap();
        assert_eq!(recovered.attested, Some((10, [4; 32])));
        assert_eq!(recovered.torn_bytes, 0);
        // Another epoch's log is its own.
        let (_, other) = SafetyStore::open(&root, 1).unwrap();
        assert_eq!(other.attested, None);
    }

    #[test]
    fn nothing_at_stake_a_failed_append_is_cut_so_the_next_record_reads_back() {
        // A short write leaves part of a record mid-file while the node runs
        // on. Left there, every later record sits out of step, and a restart
        // misreads the newest one: the guard at that height is gone.
        let root = dir("attest-short-write");
        let path = root.join("epoch-0").join(ATTEST_LOG);
        let (mut store, _) = SafetyStore::open(&root, 0).unwrap();
        store.record_attestation(11, &[1; 32]).unwrap();
        store.fail_attestation_writes();
        // What the short write got onto the disk before it failed.
        let mut file = OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(&[5_u8; 11]).unwrap();
        drop(file);
        assert!(store.record_attestation(12, &[2; 32]).is_err());
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            ATTEST_RECORD as u64,
            "cut back to the last whole record"
        );
        store.restore_attestation_writes();
        store.record_attestation(12, &[3; 32]).unwrap();
        drop(store);
        let (_, recovered) = SafetyStore::open(&root, 0).unwrap();
        assert_eq!(recovered.attested, Some((12, [3; 32])));
        assert_eq!(recovered.torn_bytes, 0);
    }

    #[test]
    fn nothing_at_stake_a_failed_append_that_cannot_be_cut_refuses_every_later_one() {
        let root = dir("attest-uncuttable");
        let (mut store, _) = SafetyStore::open(&root, 0).unwrap();
        store.record_attestation(11, &[1; 32]).unwrap();
        store.fail_attestation_writes();
        // The cut needs to open the file for writing; gone, it cannot.
        std::fs::remove_file(root.join("epoch-0").join(ATTEST_LOG)).unwrap();
        assert!(store.record_attestation(12, &[2; 32]).is_err());
        let second = store.record_attestation(13, &[3; 32]).unwrap_err();
        assert!(
            second.to_string().contains("until a restart"),
            "refused by the store, not by the disk again: {second}"
        );
    }

    #[test]
    fn only_epochs_before_the_kept_one_are_pruned() {
        let root = dir("prune");
        for epoch in 0..5 {
            let (mut store, _) = SafetyStore::open(&root, epoch).unwrap();
            store.record_own(&vote(1)).unwrap();
        }
        std::fs::write(root.join("notes.txt"), b"not an epoch").unwrap();
        std::fs::create_dir_all(root.join("epoch-x")).unwrap();

        assert_eq!(prune_epochs_before(&root, 3).unwrap(), vec![0, 1, 2]);
        for epoch in 0..3 {
            assert!(!root.join(format!("epoch-{epoch}")).exists());
        }
        // The kept epochs still hold their votes; other entries are untouched.
        let (_, recovered) = SafetyStore::open(&root, 3).unwrap();
        assert_eq!(recovered.safety.len(), 1);
        assert!(root.join("epoch-4").exists());
        assert!(root.join("notes.txt").exists() && root.join("epoch-x").exists());
        assert!(prune_epochs_before(&root, 3).unwrap().is_empty());
        assert!(
            prune_epochs_before(&root.join("absent"), 9)
                .unwrap()
                .is_empty()
        );
    }

    fn propose(round: u64) -> Envelope {
        Envelope {
            epoch: 0,
            from: 2,
            to: super::super::wire::BROADCAST,
            message: Message::Propose {
                vertex: Vertex {
                    epoch: 0,
                    round,
                    author: 2,
                    timestamp_ms: round,
                    parents: Vec::new(),
                    batch: vec![vec![7; 1024]],
                },
                signature: vec![round.to_le_bytes()[0]; 8],
            },
        }
    }

    #[test]
    fn a_restart_keeps_the_newest_proposal_whole_and_older_ones_as_their_slots() {
        let root = dir("compact");
        {
            let (mut store, _) = SafetyStore::open(&root, 0).unwrap();
            for message in [propose(1), propose(2), vote(2), propose(3)] {
                store.record_own(&message).unwrap();
            }
        }
        let (_, recovered) = SafetyStore::open(&root, 0).unwrap();
        let slot = |e: &Envelope| match &e.message {
            Message::Propose { vertex, .. } => (vertex.round, e.to, vertex.digest()),
            Message::Vote { round, digest, .. } => (*round, e.to, *digest),
            other => panic!("unexpected {other:?}"),
        };
        assert_eq!(recovered.safety.len(), 4);
        assert_eq!(recovered.safety[3], propose(3), "the newest stays whole");
        assert_eq!(recovered.safety[2], unsigned(vote(2)));
        for (i, round) in [(0, 1), (1, 2)] {
            let Message::Propose { vertex, .. } = propose(round).message else {
                unreachable!()
            };
            assert!(
                matches!(recovered.safety[i].message, Message::Vote { .. }),
                "proposal {round} is kept as its slot"
            );
            assert_eq!(slot(&recovered.safety[i]), (round, 2, vertex.digest()));
        }
    }

    #[test]
    fn a_torn_tail_is_cut_so_the_next_record_is_read_back() {
        let root = dir("cut-and-read-back");
        {
            let (mut store, _) = SafetyStore::open(&root, 0).unwrap();
            store.record_own(&vote(1)).unwrap();
        }
        // A crash mid-write in each log: a length prefix and part of a record.
        for name in [SAFETY_LOG, CERTS_LOG] {
            let path = root.join("epoch-0").join(name);
            let mut file = OpenOptions::new().append(true).open(&path).unwrap();
            file.write_all(&100_u64.to_le_bytes()).unwrap();
            file.write_all(&[7_u8; 10]).unwrap();
        }
        let (mut store, recovered) = SafetyStore::open(&root, 0).unwrap();
        assert_eq!(recovered.safety, vec![unsigned(vote(1))]);
        assert_eq!(recovered.torn_bytes, 2 * 18, "both torn tails are cut");
        // Without the cut, these appends would read back as the tail of the
        // torn records and be lost: the vote the node sent after a crash.
        store.record_own(&vote(2)).unwrap();
        let cert = Certificate {
            vertex: Vertex::genesis_in(0, 2),
            votes: vec![0],
            signatures: vec![vec![9]],
        };
        store.record_certificate(&cert).unwrap();
        drop(store);
        let (_, recovered) = SafetyStore::open(&root, 0).unwrap();
        assert_eq!(recovered.safety, vec![unsigned(vote(1)), unsigned(vote(2))]);
        assert_eq!(recovered.torn_bytes, 0);
        let mut seen = Vec::new();
        for_each_certificate(&root, 0, |c| {
            seen.push(c);
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, vec![cert]);
    }

    #[test]
    fn damage_between_valid_records_refuses_to_open_so_nothing_is_deleted() {
        let root = dir("middle");
        {
            let (mut store, _) = SafetyStore::open(&root, 0).unwrap();
            store.record_own(&vote(1)).unwrap();
        }
        let path = root.join("epoch-0").join(SAFETY_LOG);
        let before = std::fs::metadata(&path).unwrap().len();
        let later = frame(&vote(2).encode());
        {
            let mut file = OpenOptions::new().append(true).open(&path).unwrap();
            file.write_all(&[0xAB_u8; 40]).unwrap();
            file.write_all(&later).unwrap();
        }
        let Err(err) = SafetyStore::open(&root, 0) else {
            panic!("damage with a valid record after it must refuse to open");
        };
        assert!(err.to_string().contains("refusing to open"), "{err}");
        // Nothing was cut: the vote after the damage is still in the file.
        assert_eq!(
            std::fs::metadata(&path).unwrap().len(),
            before + 40 + u64::try_from(later.len()).unwrap()
        );
    }

    #[test]
    fn a_zero_hole_with_valid_records_after_it_is_cut_in_certs_log_and_refused_in_safety_log() {
        // Power loss can leave a zero hole with valid records after it. Certs are
        // re-fetchable, so certs.log is cut and the node opens. Votes are not, so
        // safety.log refuses.
        let cert = |author: u16| Certificate {
            vertex: {
                let mut v = Vertex::genesis_in(0, 2);
                v.author = author;
                v
            },
            votes: vec![0],
            signatures: vec![vec![9]],
        };
        let hole = [0_u8; 64];

        let certs = dir("zero-hole-certs");
        {
            let (mut store, _) = SafetyStore::open(&certs, 0).unwrap();
            store.record_certificate(&cert(0)).unwrap();
        }
        let path = certs.join("epoch-0").join(CERTS_LOG);
        let later = frame(&encode_certificate(&cert(1)));
        {
            let mut file = OpenOptions::new().append(true).open(&path).unwrap();
            file.write_all(&hole).unwrap();
            file.write_all(&later).unwrap();
        }
        let (_, recovered) =
            SafetyStore::open(&certs, 0).expect("a zero hole in certs.log must not stop the node");
        assert_eq!(
            recovered.torn_bytes,
            u64::try_from(hole.len() + later.len()).unwrap(),
            "the hole and what follows it are cut"
        );
        let mut seen = Vec::new();
        for_each_certificate(&certs, 0, |c| {
            seen.push(c);
            Ok(())
        })
        .unwrap();
        assert_eq!(
            seen,
            vec![cert(0)],
            "only the record before the hole is kept"
        );

        let safety = dir("zero-hole-safety");
        {
            let (mut store, _) = SafetyStore::open(&safety, 0).unwrap();
            store.record_own(&vote(1)).unwrap();
        }
        let path = safety.join("epoch-0").join(SAFETY_LOG);
        {
            let mut file = OpenOptions::new().append(true).open(&path).unwrap();
            file.write_all(&hole).unwrap();
            file.write_all(&frame(&vote(2).encode())).unwrap();
        }
        let Err(err) = SafetyStore::open(&safety, 0) else {
            panic!("a zero hole with a vote after it must refuse to open");
        };
        assert!(err.to_string().contains("refusing to open"), "{err}");
    }

    #[test]
    fn a_record_above_the_log_bound_is_refused_at_write_time() {
        let root = dir("oversize");
        let (mut store, _) = SafetyStore::open(&root, 0).unwrap();
        let mut too_big = Vertex::genesis_in(0, 2);
        too_big.batch = vec![vec![1_u8; MAX_RECORD_BYTES]];
        let cert = Certificate {
            vertex: too_big,
            votes: vec![0],
            signatures: vec![vec![9]],
        };
        assert!(
            store.record_certificate(&cert).is_err(),
            "written past the bound"
        );
        drop(store);
        assert_eq!(
            std::fs::metadata(root.join("epoch-0").join(CERTS_LOG))
                .unwrap()
                .len(),
            0,
            "a refused record left bytes behind"
        );
    }

    #[test]
    fn a_zero_filled_or_garbage_tail_is_cut_and_the_node_still_opens() {
        let garbage = {
            let mut bytes = u64::MAX.to_le_bytes().to_vec();
            bytes.extend([0xAB_u8; 40]);
            bytes
        };
        for (name, tail) in [("zeros", vec![0_u8; 64]), ("garbage", garbage)] {
            let root = dir(&format!("tail-{name}"));
            {
                let (mut store, _) = SafetyStore::open(&root, 0).unwrap();
                store.record_own(&vote(1)).unwrap();
            }
            for log in [SAFETY_LOG, CERTS_LOG] {
                let path = root.join("epoch-0").join(log);
                let mut file = OpenOptions::new().append(true).open(&path).unwrap();
                file.write_all(&tail).unwrap();
            }
            let (mut store, recovered) = SafetyStore::open(&root, 0)
                .unwrap_or_else(|e| panic!("{name} tail stopped the node opening: {e}"));
            assert_eq!(recovered.safety, vec![unsigned(vote(1))], "{name}");
            assert_eq!(
                recovered.torn_bytes,
                2 * u64::try_from(tail.len()).unwrap(),
                "{name}: both tails are cut"
            );
            store.record_own(&vote(2)).unwrap();
            drop(store);
            let (_, recovered) = SafetyStore::open(&root, 0).unwrap();
            assert_eq!(
                recovered.safety,
                vec![unsigned(vote(1)), unsigned(vote(2))],
                "{name}"
            );
        }
    }

    #[test]
    fn own_votes_and_certificates_survive_a_reopen() {
        let root = dir("reopen");
        let cert = Certificate {
            vertex: Vertex::genesis_in(0, 2),
            votes: vec![0],
            signatures: vec![vec![9]],
        };
        {
            let (mut store, recovered) = SafetyStore::open(&root, 0).unwrap();
            assert!(recovered.safety.is_empty());
            store.record_own(&vote(1)).unwrap();
            store.record_own(&vote(2)).unwrap();
            store.record_certificate(&cert).unwrap();
        }
        let (_, recovered) = SafetyStore::open(&root, 0).unwrap();
        assert_eq!(recovered.safety, vec![unsigned(vote(1)), unsigned(vote(2))]);
        let mut seen = Vec::new();
        for_each_certificate(&root, 0, |c| {
            seen.push(c);
            Ok(())
        })
        .unwrap();
        assert_eq!(seen, vec![cert.clone()]);
        let page = read_certificate_page(&root, 0, 0, 8, usize::MAX).unwrap();
        assert!(page.done);
        assert_eq!(page.records, vec![encode_certificate(&cert)]);
        // Another epoch is another directory.
        let (_, other) = SafetyStore::open(&root, 1).unwrap();
        assert!(other.safety.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_torn_tail_is_dropped_and_what_precedes_it_kept() {
        let root = dir("torn");
        {
            let (mut store, _) = SafetyStore::open(&root, 0).unwrap();
            store.record_own(&vote(1)).unwrap();
        }
        let path = root.join("epoch-0").join(SAFETY_LOG);
        let mut f = OpenOptions::new().append(true).open(&path).unwrap();
        // A length promising 100 bytes, then only 3: the process died here.
        f.write_all(&100u64.to_le_bytes()).unwrap();
        f.write_all(&[1, 2, 3]).unwrap();
        drop(f);
        let (_, recovered) = SafetyStore::open(&root, 0).unwrap();
        assert_eq!(recovered.safety, vec![unsigned(vote(1))]);
        let _ = std::fs::remove_dir_all(&root);
    }
}
