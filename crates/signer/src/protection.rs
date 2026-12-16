//! Slashing protection (Master Prompt 16 §2).
//!
//! The signer, not the node, decides whether a consensus message may be
//! signed. Every way a validator ends up slashable in practice is
//! operational: a node restored from an old backup, two nodes started with
//! the same key, a crash between signing and remembering. So the rule lives
//! beside the key.
//!
//! # The rule (ADR-033)
//!
//! The slashable act in DAG-BFT is signing two different digests for one
//! `(epoch, round, author)` slot: equivocating as an author, or voting for
//! two conflicting vertices of one author in one round. A proposal and its
//! author's own vote are the same signature, so they share the slot. The
//! epoch is part of the slot, and of the signed bytes, because DAG rounds
//! restart at 0 in every staking epoch (review of #693, decided 2026-11-30):
//! keyed by `(round, author)` alone, the first round of a new epoch fell under
//! the previous epoch's floor and every remote-signer validator stopped
//! signing at the first epoch switch. A request is approved when:
//!
//! - its slot holds exactly this digest already: re-signing it is harmless
//!   and makes a retried request idempotent; or
//! - its slot is empty, **and**, for a proposal only, the round is above
//!   every round this key has proposed in *in that epoch*.
//!
//! Anything else is refused: a different digest for a filled slot
//! ([`Refusal::Conflict`]), or a proposal at or below its epoch's proposal
//! watermark ([`Refusal::BelowWatermark`]). Votes have no watermark: a
//! validator votes for every author's vertex in a round, and a slow author's
//! vertex can be voted on after later rounds. A one-per-round rule for votes,
//! which the first version had, would have refused honest votes and stalled
//! consensus. A node restored from a backup is still stopped, because the
//! slot records live here, not on the node.
//!
//! # Epochs
//!
//! The highest epoch signed in (or opened by the operator, below) is the
//! signer's *current* epoch. It keeps the records of the current epoch and
//! [`KEEP_PAST_EPOCHS`] before it, and refuses every request for an older
//! epoch ([`Refusal::EpochRetired`]): forgotten records must never be
//! re-signable. It refuses an epoch more than [`MAX_EPOCHS_AHEAD`] past the
//! current one ([`Refusal::EpochAhead`]), so one request from a compromised
//! node cannot move the signer to an epoch far ahead in one step. An honest
//! node moves one epoch at a time, and the bound also lets through a
//! validator that sat out one epoch.
//!
//! **Catch-up after a longer absence** is an operator step, not something a
//! node can ask for: with the signer stopped, `maya2c-signer open-epoch
//! --epoch E` ([`SlashingDb::open_epoch`]) records `E` as the current epoch.
//! It only ever moves forward, so it can never make a filled slot signable
//! again: the epochs it retires are refused from then on. A validator absent
//! that long has been jailed at an epoch boundary (ADR-040) and needs its
//! operator to rejoin anyway.
//!
//! Nothing here stops a compromised node from walking the epoch forward one
//! bound at a time. What that buys it is locking the validator out of the
//! real epoch until the chain catches up or the operator acts: liveness,
//! never a double signature, because every slot of a retained epoch stays
//! recorded and every older epoch is refused.
//!
//! # Bounded history
//!
//! Within an epoch, records below a floor of [`RETAIN_ROUNDS`] under that
//! epoch's highest round are dropped, and every request below the floor is
//! refused ([`Refusal::BelowFloor`]). Forgetting them is safe for that
//! reason: the engine never signs further back than `GC_DEPTH` (50 rounds)
//! behind its last commit, and the floor is twenty times that. Requests more
//! than [`MAX_AHEAD`] rounds past the epoch's highest round, or for an author
//! id at or above [`MAX_AUTHORS`], are refused too, so an authenticated but
//! misbehaving node cannot grow the history without bound. A new epoch's first
//! request may name any round, as a fresh database's may: a node that comes
//! back in the middle of an epoch resumes there. At most `KEEP_PAST_EPOCHS +
//! 1` epochs are held. The file is compacted when it holds more than twice
//! the live records.
//!
//! # Attestations
//!
//! A block attestation's slot is its height alone, across epochs (see
//! [`Kind::Attestation`]). Heights never restart, so attestations keep one
//! history with a height floor and no epoch window; the epoch is signed and
//! recorded but does not name the slot.
//!
//! # Durability
//!
//! [`SlashingDb::approve`] appends the record and calls `fsync` before it
//! returns `Ok`. The caller signs only after that. A crash between the write
//! and the signature leaves a record for a signature that was never released,
//! which can only refuse more, never less.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// What is being signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// A DAG vertex proposal.
    Vertex,
    /// A vote (certificate share) on another validator's vertex.
    Vote,
    /// A block attestation (ADR-038): `round` is the block's height and
    /// `author` the attesting validator's committee index. One digest per
    /// height, no watermark: the slot is the height alone, because the index
    /// changes between epochs, so a `(height, index)` or `(epoch, height)`
    /// slot would let two epochs' requests attest two blocks at one height.
    /// Kept in a database of its own: heights run well below rounds, and
    /// heights never restart, so they need no epoch window.
    Attestation,
}

/// Rounds kept below the highest round signed in an epoch.
pub const RETAIN_ROUNDS: u64 = 1_000;
/// Furthest a request may reach past the highest round signed in its epoch.
pub const MAX_AHEAD: u64 = 1_000;
/// Author ids at or above this are refused; far beyond any committee.
pub const MAX_AUTHORS: u16 = 1_024;
/// Epochs kept below the current one: the previous epoch, whose last votes
/// can still be in flight when the next epoch's engine starts.
pub const KEEP_PAST_EPOCHS: u64 = 1;
/// Furthest a request may reach past the current epoch. Two lets a validator
/// that sat out one epoch rejoin without its operator; a longer absence uses
/// [`SlashingDb::open_epoch`].
pub const MAX_EPOCHS_AHEAD: u64 = 2;
/// Lines the file may hold beyond twice the live records before compaction.
const COMPACT_SLACK: usize = 1_024;

/// Why a request was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// A different digest was already signed for this slot.
    #[error("epoch {epoch}, round {round}, author {author} already signed with a different digest")]
    Conflict {
        /// The epoch.
        epoch: u64,
        /// The round.
        round: u64,
        /// The vertex's author.
        author: u16,
    },
    /// A proposal not above the highest round this key has proposed in, in
    /// that epoch.
    #[error("proposal round {round} of epoch {epoch} is at or below the watermark {watermark}")]
    BelowWatermark {
        /// The epoch.
        epoch: u64,
        /// The round asked for.
        round: u64,
        /// The highest round proposed in that epoch.
        watermark: u64,
    },
    /// Below the floor of retained history in the epoch (see the module docs).
    #[error("round {round} of epoch {epoch} is below the retained floor {floor}")]
    BelowFloor {
        /// The epoch.
        epoch: u64,
        /// The round asked for.
        round: u64,
        /// The floor.
        floor: u64,
    },
    /// Too far past the epoch's highest round, or an author id out of range.
    #[error("epoch {epoch}, round {round}, author {author} is out of range")]
    OutOfRange {
        /// The epoch.
        epoch: u64,
        /// The round asked for.
        round: u64,
        /// The author asked for.
        author: u16,
    },
    /// More than [`MAX_EPOCHS_AHEAD`] past the current epoch.
    #[error(
        "epoch {epoch} is more than {MAX_EPOCHS_AHEAD} past the current epoch {current}; after a longer absence the operator opens it (maya2c-signer open-epoch)"
    )]
    EpochAhead {
        /// The epoch asked for.
        epoch: u64,
        /// The current epoch.
        current: u64,
    },
    /// An epoch whose records have been forgotten, which is never signed in
    /// again.
    #[error("epoch {epoch} is retired; the oldest epoch still signed in is {oldest}")]
    EpochRetired {
        /// The epoch asked for.
        epoch: u64,
        /// The oldest epoch kept.
        oldest: u64,
    },
}

/// Failures other than a refusal.
#[derive(Debug, thiserror::Error)]
pub enum DbError {
    /// The database file could not be read or written.
    #[error("slashing-protection storage: {0}")]
    Io(#[from] std::io::Error),
    /// A line in the database or an interchange file is malformed.
    #[error("slashing-protection record: {0}")]
    Format(String),
    /// The request was refused by the rule.
    #[error(transparent)]
    Refused(#[from] Refusal),
}

/// Where a record's slot lives: a DAG epoch, or the one history of heights
/// that attestations share across epochs. Ordered so each space is a
/// contiguous range of the record set, DAG epochs first and in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Space {
    Dag(u64),
    Heights,
}

fn space(kind: Kind, epoch: u64) -> Space {
    match kind {
        Kind::Attestation => Space::Heights,
        Kind::Vertex | Kind::Vote => Space::Dag(epoch),
    }
}

/// The slot a request fills: `(epoch, round, author)`, except an
/// attestation's, which is its height alone (see [`Kind::Attestation`]).
type Slot = (Space, u64, u16);

fn slot(kind: Kind, epoch: u64, round: u64, author: u16) -> Slot {
    match kind {
        Kind::Attestation => (Space::Heights, round, 0),
        Kind::Vertex | Kind::Vote => (Space::Dag(epoch), round, author),
    }
}

/// A live record, space and round first so retired epochs and the history
/// below a floor are ranges; the record's own epoch last.
type Entry = (Space, u64, u16, Kind, [u8; 32], u64);

fn entry(r: &Record) -> Entry {
    (
        space(r.kind, r.epoch),
        r.round,
        r.author,
        r.kind,
        r.root,
        r.epoch,
    )
}

fn first_of(space: Space, round: u64) -> Entry {
    (space, round, 0, Kind::Vertex, [0; 32], 0)
}

fn last_of(space: Space) -> Entry {
    (
        space,
        u64::MAX,
        u16::MAX,
        Kind::Attestation,
        [u8::MAX; 32],
        u64::MAX,
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    kind: Kind,
    epoch: u64,
    round: u64,
    author: u16,
    #[serde(with = "hex32")]
    root: [u8; 32],
}

/// One line of the database file: a signed slot, or an epoch the operator
/// opened. A line without an epoch (a file from before 2026-11-30) matches
/// neither and the file is refused: its records cannot be placed in an
/// epoch, and guessing could forget a filled slot.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(untagged)]
enum Line {
    Signed(Record),
    Opened { opened_epoch: u64 },
}

/// The persisted records for one validator key.
#[derive(Debug)]
pub struct SlashingDb {
    path: PathBuf,
    file: File,
    /// Digests approved per slot. More than one can only come from an
    /// import, and then the slot refuses everything.
    slots: BTreeMap<Slot, Vec<[u8; 32]>>,
    /// Every live record.
    records: BTreeSet<Entry>,
    /// The highest epoch the operator opened with [`SlashingDb::open_epoch`].
    opened: Option<u64>,
    /// Lines in the file, for deciding when to compact.
    lines: usize,
}

impl SlashingDb {
    /// Opens or creates the database at `path`, replaying every record.
    ///
    /// # Errors
    ///
    /// [`DbError::Io`] or [`DbError::Format`] for an unreadable file,
    /// including one written before records carried their epoch.
    pub fn open(path: &Path) -> Result<Self, DbError> {
        let file_exists = path.exists();
        let mut db = Self {
            path: path.to_path_buf(),
            file: OpenOptions::new().create(true).append(true).open(path)?,
            slots: BTreeMap::new(),
            records: BTreeSet::new(),
            opened: None,
            lines: 0,
        };
        if file_exists {
            for (n, line) in BufReader::new(File::open(path)?).lines().enumerate() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                let parsed: Line = serde_json::from_str(&line).map_err(|e| {
                    DbError::Format(format!(
                        "line {}: {e} (every record names its epoch since 2026-11-30)",
                        n + 1
                    ))
                })?;
                match parsed {
                    Line::Signed(r) => {
                        db.remember(r);
                    }
                    Line::Opened { opened_epoch } => {
                        db.opened = db.opened.max(Some(opened_epoch));
                    }
                }
                db.lines += 1;
            }
        }
        db.prune();
        db.compact_if_needed()?;
        Ok(db)
    }

    /// Adds a record to memory; `true` if it was new.
    fn remember(&mut self, r: Record) -> bool {
        let roots = self
            .slots
            .entry(slot(r.kind, r.epoch, r.round, r.author))
            .or_default();
        if !roots.contains(&r.root) {
            roots.push(r.root);
        }
        self.records.insert(entry(&r))
    }

    /// The current epoch: the highest epoch signed in, or opened by the
    /// operator if that is higher. `None` for a database that has done
    /// neither, which accepts any epoch first.
    #[must_use]
    pub fn current_epoch(&self) -> Option<u64> {
        let signed = self
            .records
            .range(..first_of(Space::Heights, 0))
            .next_back()
            .map(|(space, ..)| match space {
                Space::Dag(epoch) => *epoch,
                Space::Heights => 0,
            });
        signed.max(self.opened)
    }

    /// The highest round signed in `space`.
    fn top(&self, space: Space) -> Option<u64> {
        self.records
            .range(first_of(space, 0)..=last_of(space))
            .next_back()
            .map(|(_, round, ..)| *round)
    }

    /// The lowest round still decided here for `kind` in `epoch` (the
    /// height, for an attestation, whose history spans epochs).
    #[must_use]
    pub fn floor(&self, kind: Kind, epoch: u64) -> u64 {
        self.top(space(kind, epoch))
            .map_or(0, |top| top.saturating_sub(RETAIN_ROUNDS))
    }

    /// Drops retired epochs and the history below each floor from memory.
    fn prune(&mut self) {
        let mut live = vec![Space::Heights];
        if let Some(current) = self.current_epoch() {
            let oldest = current.saturating_sub(KEEP_PAST_EPOCHS);
            self.records = self.records.split_off(&first_of(Space::Dag(oldest), 0));
            self.slots = self.slots.split_off(&(Space::Dag(oldest), 0, 0));
            live.extend((oldest..=current).map(Space::Dag));
        }
        for space in live {
            let Some(top) = self.top(space) else {
                continue;
            };
            let floor = top.saturating_sub(RETAIN_ROUNDS);
            let below: Vec<Entry> = self
                .records
                .range(first_of(space, 0)..first_of(space, floor))
                .copied()
                .collect();
            for e in &below {
                self.records.remove(e);
            }
            let below: Vec<Slot> = self
                .slots
                .range((space, 0, 0)..(space, floor, 0))
                .map(|(slot, _)| *slot)
                .collect();
            for s in &below {
                self.slots.remove(s);
            }
        }
    }

    /// Lines a compacted file holds.
    fn live_lines(&self) -> usize {
        self.records.len() + usize::from(self.opened.is_some())
    }

    /// Rewrites the file with the live records once it holds more than
    /// twice as many lines: written to a temporary file, synced, then renamed
    /// over the old one, so a crash leaves one complete file or the other.
    fn compact_if_needed(&mut self) -> Result<(), DbError> {
        if self.lines <= 2 * self.live_lines() + COMPACT_SLACK {
            return Ok(());
        }
        let tmp = self.path.with_extension("compacting");
        let mut out = File::create(&tmp)?;
        let opened = self
            .opened
            .map(|opened_epoch| Line::Opened { opened_epoch });
        let signed = self
            .records
            .iter()
            .map(|&(_, round, author, kind, root, epoch)| {
                Line::Signed(Record {
                    kind,
                    epoch,
                    round,
                    author,
                    root,
                })
            });
        for line in opened.into_iter().chain(signed) {
            let mut text =
                serde_json::to_string(&line).map_err(|e| DbError::Format(e.to_string()))?;
            text.push('\n');
            out.write_all(text.as_bytes())?;
        }
        out.sync_all()?;
        drop(out);
        // Opened before the rename, so a failed open leaves `self.file` on the
        // still-linked old file. Reopening after the rename could fail and leave
        // appends going to the replaced, unlinked file.
        let appender = OpenOptions::new().append(true).open(&tmp)?;
        std::fs::rename(&tmp, &self.path)?;
        self.file = appender;
        self.lines = self.live_lines();
        Ok(())
    }

    /// The highest round this key has proposed in during `epoch`, for
    /// [`Kind::Vertex`]. Votes have no watermark (see the module docs), so
    /// for [`Kind::Vote`] and [`Kind::Attestation`] this is always `None`.
    #[must_use]
    pub fn watermark(&self, kind: Kind, epoch: u64) -> Option<u64> {
        match kind {
            Kind::Vote | Kind::Attestation => None,
            Kind::Vertex => {
                let space = Space::Dag(epoch);
                self.records
                    .range(first_of(space, 0)..=last_of(space))
                    .filter(|(.., k, _, _)| *k == Kind::Vertex)
                    .map(|(_, round, ..)| *round)
                    .max()
            }
        }
    }

    /// Refuses an epoch outside the window around the current one. Only DAG
    /// slots have epochs; an attestation's history spans them.
    fn check_epoch(&self, kind: Kind, epoch: u64) -> Result<(), Refusal> {
        if kind == Kind::Attestation {
            return Ok(());
        }
        let Some(current) = self.current_epoch() else {
            return Ok(());
        };
        if epoch > current.saturating_add(MAX_EPOCHS_AHEAD) {
            return Err(Refusal::EpochAhead { epoch, current });
        }
        let oldest = current.saturating_sub(KEEP_PAST_EPOCHS);
        if epoch < oldest {
            return Err(Refusal::EpochRetired { epoch, oldest });
        }
        Ok(())
    }

    /// Decides a request for the `(epoch, round, author)` slot and, if
    /// approved, makes the approval durable before returning.
    ///
    /// # Errors
    ///
    /// [`DbError::Refused`] when the rule refuses; [`DbError::Io`] when the
    /// record cannot be persisted, in which case nothing may be signed.
    pub fn approve(
        &mut self,
        kind: Kind,
        epoch: u64,
        round: u64,
        author: u16,
        root: [u8; 32],
    ) -> Result<(), DbError> {
        let out_of_range = Refusal::OutOfRange {
            epoch,
            round,
            author,
        };
        if author >= MAX_AUTHORS {
            return Err(out_of_range.into());
        }
        self.check_epoch(kind, epoch)?;
        let space = space(kind, epoch);
        let floor = self.floor(kind, epoch);
        if round < floor {
            return Err(Refusal::BelowFloor {
                epoch,
                round,
                floor,
            }
            .into());
        }
        if self
            .top(space)
            .is_some_and(|top| round > top.saturating_add(MAX_AHEAD))
        {
            return Err(out_of_range.into());
        }
        if let Some(roots) = self.slots.get(&slot(kind, epoch, round, author)) {
            // A single identical digest: an idempotent retry, or a proposal's
            // own vote. Two digests can only come from an import.
            return if roots.as_slice() == [root] {
                Ok(())
            } else {
                Err(Refusal::Conflict {
                    epoch,
                    round,
                    author,
                }
                .into())
            };
        }
        if let Some(watermark) = self.watermark(kind, epoch)
            && round <= watermark
        {
            return Err(Refusal::BelowWatermark {
                epoch,
                round,
                watermark,
            }
            .into());
        }
        let record = Record {
            kind,
            epoch,
            round,
            author,
            root,
        };
        self.persist(&Line::Signed(record))?;
        self.remember(record);
        self.prune();
        self.compact_quietly();
        Ok(())
    }

    /// Operator catch-up after an absence longer than [`MAX_EPOCHS_AHEAD`]
    /// epochs: makes `epoch` the current epoch, durably, retiring every epoch
    /// more than [`KEEP_PAST_EPOCHS`] below it. Run with the signer stopped,
    /// like `import`. Returns `false`, and changes nothing, unless `epoch` is
    /// past the current epoch: it only moves forward, so it can never make a
    /// filled slot signable again.
    ///
    /// # Errors
    ///
    /// [`DbError::Io`] when the marker cannot be persisted.
    pub fn open_epoch(&mut self, epoch: u64) -> Result<bool, DbError> {
        if self.current_epoch().is_some_and(|current| epoch <= current) {
            return Ok(false);
        }
        self.persist(&Line::Opened {
            opened_epoch: epoch,
        })?;
        self.opened = Some(epoch);
        self.prune();
        self.compact_quietly();
        Ok(true)
    }

    /// Compaction failing leaves the appended file intact and correct; it
    /// only costs disk, so it must not stop a signature.
    fn compact_quietly(&mut self) {
        if let Err(e) = self.compact_if_needed() {
            eprintln!("slashing protection: compaction failed, will retry: {e}");
        }
    }

    fn persist(&mut self, line: &Line) -> Result<(), DbError> {
        let mut text = serde_json::to_string(line).map_err(|e| DbError::Format(e.to_string()))?;
        text.push('\n');
        self.file.write_all(text.as_bytes())?;
        self.file.sync_all()?; // before any signature is released
        self.lines += 1;
        Ok(())
    }

    /// Exports every record in the interchange format.
    #[must_use]
    pub fn export(&self, pubkey: &[u8]) -> Interchange {
        let entries = |kind: Kind| {
            self.records
                .iter()
                .filter(|(.., k, _, _)| *k == kind)
                .map(|(_, round, author, _, root, epoch)| Signed {
                    epoch: epoch.to_string(),
                    round: round.to_string(),
                    author: author.to_string(),
                    signing_root: to_hex(root),
                })
                .collect()
        };
        Interchange {
            metadata: Metadata {
                interchange_format_version: FORMAT.to_string(),
            },
            data: vec![ValidatorData {
                pubkey: to_hex(pubkey),
                signed_vertices: entries(Kind::Vertex),
                signed_votes: entries(Kind::Vote),
            }],
        }
    }

    /// Imports records for `pubkey` from another machine, keeping everything:
    /// the union of both histories refuses at least what either did.
    ///
    /// # Errors
    ///
    /// [`DbError::Format`] for a foreign format version or malformed entry, and
    /// [`Refusal::OutOfRange`] for an author outside the committee bound. Every
    /// entry is checked before any is written, so a refused file imports
    /// nothing: a partial import would leave later history missing on a
    /// machine that may then start signing.
    pub fn import(&mut self, file: &Interchange, pubkey: &[u8]) -> Result<usize, DbError> {
        if file.metadata.interchange_format_version != FORMAT {
            return Err(DbError::Format(format!(
                "unsupported interchange version {}",
                file.metadata.interchange_format_version
            )));
        }
        let mut parsed = Vec::new();
        for v in file.data.iter().filter(|v| v.pubkey == to_hex(pubkey)) {
            for (kind, list) in [
                (Kind::Vertex, &v.signed_vertices),
                (Kind::Vote, &v.signed_votes),
            ] {
                for s in list {
                    let epoch = s
                        .epoch
                        .parse()
                        .map_err(|_| DbError::Format(format!("epoch {}", s.epoch)))?;
                    let round = s
                        .round
                        .parse()
                        .map_err(|_| DbError::Format(format!("round {}", s.round)))?;
                    let author: u16 = s
                        .author
                        .parse()
                        .map_err(|_| DbError::Format(format!("author {}", s.author)))?;
                    // Same bound as approve: an out-of-committee author is never signed for.
                    if author >= MAX_AUTHORS {
                        return Err(Refusal::OutOfRange {
                            epoch,
                            round,
                            author,
                        }
                        .into());
                    }
                    parsed.push(Record {
                        kind,
                        epoch,
                        round,
                        author,
                        root: from_hex(&s.signing_root)?,
                    });
                }
            }
        }
        let mut added = 0;
        for record in parsed {
            if !self.records.contains(&entry(&record)) {
                self.persist(&Line::Signed(record))?;
                self.remember(record);
                added += 1;
            }
        }
        Ok(added)
    }

    /// Where the records live.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Interchange format version, modeled on EIP-3076 (`"5"`) with `Maya2C`'s
/// vertex/vote kinds in place of Ethereum's blocks/attestations. The `-2`
/// added each slot's author (ADR-033); the `-3` adds its epoch (2026-11-30),
/// so a `-2` file, whose records cannot be placed in an epoch, is refused.
pub const FORMAT: &str = "5-maya2c-3";

/// An interchange file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interchange {
    /// Format metadata.
    pub metadata: Metadata,
    /// One entry per validator key.
    pub data: Vec<ValidatorData>,
}

/// Interchange metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Metadata {
    /// Always [`FORMAT`].
    pub interchange_format_version: String,
}

/// One validator's history.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatorData {
    /// Hex public key.
    pub pubkey: String,
    /// Signed vertex proposals.
    pub signed_vertices: Vec<Signed>,
    /// Signed votes.
    pub signed_votes: Vec<Signed>,
}

/// One signed message. Numbers are decimal strings, as in EIP-3076.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signed {
    /// Committee epoch, decimal.
    pub epoch: String,
    /// Round within the epoch, decimal.
    pub round: String,
    /// The vertex's author, decimal.
    pub author: String,
    /// The vertex digest signed, hex.
    pub signing_root: String,
}

fn to_hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    b.iter()
        .flat_map(|x| {
            [
                char::from(D[usize::from(x >> 4)]),
                char::from(D[usize::from(x & 15)]),
            ]
        })
        .collect()
}

fn from_hex(s: &str) -> Result<[u8; 32], DbError> {
    if s.len() != 64 {
        return Err(DbError::Format(format!("signing root {s}")));
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)
            .map_err(|_| DbError::Format(format!("signing root {s}")))?;
    }
    Ok(out)
}

mod hex32 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::to_hex(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        let s = String::deserialize(d)?;
        super::from_hex(&s).map_err(serde::de::Error::custom)
    }
}
