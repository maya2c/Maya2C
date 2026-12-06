//! The node-local halt flag (ADR-184).
//!
//! A file in a node's consensus directory that says "this node stops taking
//! part in finality": it proposes, votes, attests and builds nothing, imports
//! no attested block, and keeps serving reads. It is node policy, not a
//! consensus rule: nothing on chain records it, and two honest nodes may hold
//! different flags without computing different state.
//!
//! Three properties are the reason it is a file rather than a field:
//!
//! 1. **It survives a restart.** A halt that a restart clears is a halt any
//!    crash-loop, operator reflex or supervisor undoes, which is exactly the
//!    moment it matters (the evidence is still out there; the node would sign
//!    on the wrong side again).
//! 2. **The first reason wins.** A second trip never overwrites the first
//!    record, so the evidence an operator reads is the evidence that stopped
//!    the node.
//! 3. **Only an operator clears it** ([`clear`], the node's `--clear-halt`).
//!    Nothing a peer sends can, and nothing in the node calls [`clear`].
//!
//! The record names its reason, so a later halt (an emergency halt is one
//! candidate, ADR-184 Consequences; not built) sets the same flag with a
//! reason of its own; every consumer of the flag reads
//! only whether it is present.
//!
//! An unreadable or corrupt flag still halts: a damaged file must never be the
//! way a halted node starts signing again.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{NodeError, Result};

/// The flag's file name in the directory the caller names (the node uses its
/// DAG-BFT directory, `<data-dir>/bft`).
pub const FLAG_FILE: &str = "halt.json";

/// The record format this binary writes.
pub const FORMAT_VERSION: u8 = 1;

/// Why a node halted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum HaltReason {
    /// Two quorums of one committee signed different content for one slot
    /// (ADR-184). Never set because this node's own history differs from a
    /// quorum's: that is a resync.
    ConflictingQuorum,
    /// The flag file exists but could not be parsed. Treated as halted.
    Unreadable,
}

impl core::fmt::Display for HaltReason {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::ConflictingQuorum => "conflicting quorum",
            Self::Unreadable => "unreadable halt record",
        })
    }
}

/// What the flag file holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HaltRecord {
    /// [`FORMAT_VERSION`] when written.
    pub version: u8,
    /// Why the node halted.
    pub reason: HaltReason,
    /// One line for the operator: what was seen, where.
    pub detail: String,
    /// The evidence file beside the flag, by name, if one was written.
    pub evidence: Option<String>,
}

impl HaltRecord {
    /// A record of `reason`, with `detail` and an optional evidence file name.
    #[must_use]
    pub fn new(reason: HaltReason, detail: String, evidence: Option<String>) -> Self {
        Self {
            version: FORMAT_VERSION,
            reason,
            detail,
            evidence,
        }
    }
}

fn io_err(what: &str, path: &Path, e: &std::io::Error) -> NodeError {
    NodeError::Storage(format!("{what} {}: {e}", path.display()))
}

/// The flag's path under `dir`.
#[must_use]
pub fn flag_path(dir: &Path) -> PathBuf {
    dir.join(FLAG_FILE)
}

/// The halt record under `dir`, or `None` when the node is not halted. A flag
/// that exists but does not parse is returned as [`HaltReason::Unreadable`]:
/// it still halts.
///
/// # Errors
///
/// [`NodeError::Storage`] if the file exists and cannot be read at all.
pub fn read(dir: &Path) -> Result<Option<HaltRecord>> {
    let path = flag_path(dir);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_err("read", &path, &e)),
    };
    Ok(Some(serde_json::from_slice(&bytes).unwrap_or_else(|e| {
        HaltRecord::new(
            HaltReason::Unreadable,
            format!("{} does not parse ({e}); still halted", path.display()),
            None,
        )
    })))
}

/// Writes `bytes` to `dir/name` durably: a temporary file, fsync'd, renamed
/// over the target, so a crash leaves the old file or the new one, never half
/// of either.
///
/// # Errors
///
/// [`NodeError::Storage`] for any I/O failure.
pub fn write_durably(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    std::fs::create_dir_all(dir).map_err(|e| io_err("create", dir, &e))?;
    let path = dir.join(name);
    let tmp = dir.join(format!("{name}.tmp"));
    {
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp)
            .map_err(|e| io_err("create", &tmp, &e))?;
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(|e| io_err("write", &tmp, &e))?;
    }
    std::fs::rename(&tmp, &path).map_err(|e| io_err("rename", &path, &e))?;
    // The rename is durable once the directory is. Windows cannot open a
    // directory as a file; NTFS journals the rename itself.
    #[cfg(unix)]
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| io_err("fsync", dir, &e))?;
    Ok(())
}

/// Sets the flag under `dir` to `record`, unless a flag is already there.
/// Returns whether this call set it; an existing flag, readable or not, is
/// left exactly as it was (the first reason wins).
///
/// # Errors
///
/// [`NodeError::Storage`] if the flag cannot be read or made durable. The
/// caller halts in memory regardless: a disk that refuses the flag is no
/// reason to keep signing.
pub fn set(dir: &Path, record: &HaltRecord) -> Result<bool> {
    if read(dir)?.is_some() {
        return Ok(false);
    }
    let bytes = serde_json::to_vec_pretty(record)
        .map_err(|e| NodeError::Storage(format!("encode halt record: {e}")))?;
    write_durably(dir, FLAG_FILE, &bytes)?;
    Ok(true)
}

/// Removes the flag under `dir`: the operator's decision, after reviewing the
/// evidence, that this node may take part in finality again. Evidence files
/// are kept. Returns the record that was cleared, if any.
///
/// # Errors
///
/// [`NodeError::Storage`] if the flag exists and cannot be removed.
pub fn clear(dir: &Path) -> Result<Option<HaltRecord>> {
    let record = read(dir)?;
    if record.is_some() {
        let path = flag_path(dir);
        std::fs::remove_file(&path).map_err(|e| io_err("remove", &path, &e))?;
    }
    Ok(record)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn record(detail: &str) -> HaltRecord {
        HaltRecord::new(HaltReason::ConflictingQuorum, detail.to_string(), None)
    }

    #[test]
    fn no_flag_is_not_halted() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(read(dir.path()).unwrap(), None);
    }

    #[test]
    fn the_first_reason_wins_and_only_clear_removes_it() {
        let dir = tempfile::tempdir().unwrap();
        assert!(set(dir.path(), &record("first")).unwrap());
        assert!(!set(dir.path(), &record("second")).unwrap());
        assert_eq!(read(dir.path()).unwrap(), Some(record("first")));
        assert_eq!(clear(dir.path()).unwrap(), Some(record("first")));
        assert_eq!(read(dir.path()).unwrap(), None);
        assert_eq!(clear(dir.path()).unwrap(), None);
    }

    #[test]
    fn a_corrupt_flag_still_halts_and_is_not_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(flag_path(dir.path()), b"{not json").unwrap();
        let read_back = read(dir.path()).unwrap().unwrap();
        assert_eq!(read_back.reason, HaltReason::Unreadable);
        assert!(!set(dir.path(), &record("later")).unwrap());
        assert_eq!(
            std::fs::read(flag_path(dir.path())).unwrap(),
            b"{not json".to_vec()
        );
    }
}
