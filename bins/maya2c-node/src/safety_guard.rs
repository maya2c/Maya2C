//! Refuses to start a validator that has lost its BFT safety log (audit L-2).
//!
//! The engine fsyncs each of its own proposals and votes to
//! `<data-dir>/bft/epoch-N/safety.log` before sending it, and replays the log
//! on start so it never signs a round twice. A validator restarted onto a
//! fresh or restored data directory has no log: it could sign again a round it
//! already signed, which is equivocation, and equivocation is slashed.
//!
//! A remote signer (`--remote-signer`) is not checked: `maya2c-signer` keeps
//! its own fsynced slashing-protection database on the signer host (one record
//! per `(round, author)` slot, and a proposal watermark; `crates/signer`
//! `protection.rs`), so a lost node data directory does not lose it.
//!
//! A long halt is not an exemption. A chain whose tip is older than the
//! unbonding window looks like a validator that was away while the network
//! moved on, but it is also what every seat sees after the host was lost and
//! the network stopped with it: then the rounds this key signed are the
//! rounds the network resumes at, and signing them again from an empty log is
//! equivocation. So the log is required there too, or the operator states per
//! key (`--sole-instance <key id>`, beside `--i-know-this-validator-never-signed`)
//! what a blanket flag in a start script for every seat would not.
//!
//! No-second-restore rule (ADR-182): a node starting after a long halt, or
//! from a backup old enough to look like one, may be a copy of an instance
//! that still runs. It does not sign until it proves it is the only instance:
//! its listen ends only on new certified rounds in which this key signed
//! nothing ([`Listen::proving_sole`]), never on the window. Where nothing can
//! be certified without this seat, the operator names the key with
//! `--sole-instance`, and the ordinary listen runs.
//!
//! shortcut: a chain at height 0 is never refused, because a genesis launch
//! looks the same as a wiped validator before it catches up. A wiped validator
//! that restarts at genesis and catches up is not caught here; upgrade by
//! asking the committee's certificates whether this key signed in the epoch.
//!
//! [`Listen::proving_sole`]: custom_l1_node::consensus::bft::doppelganger::Listen::proving_sole

use std::error::Error;
use std::path::Path;
use std::sync::Mutex;

use custom_l1_node::consensus::Chain;
use custom_l1_node::consensus::bft::remote::ValidatorKey;
use custom_l1_node::consensus::bft::store::SAFETY_LOG;
use custom_l1_node::consensus::bft::{BftDriver, BftSetup};
use custom_l1_node::crypto::validator_keys::VerifyingKey;

use super::bft::BFT_DIR;
use super::{lock_chain, rejoin};

/// Bytes of the public key shown as its id: a prefix, the same one the key's
/// `Debug` shows. The leading bytes of an ML-DSA public key are its random
/// seed, so eight of them tell the seats of one committee apart.
const KEY_ID_BYTES: usize = 8;

/// The id `--sole-instance` names a validator key by: hex of its first
/// [`KEY_ID_BYTES`] bytes.
pub(super) fn key_id(key: &VerifyingKey) -> String {
    hex::encode(&key.to_bytes()[..KEY_ID_BYTES])
}

/// What this validator must show before it signs that no other instance of
/// its key is signing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Proof {
    /// The ordinary listen (ADR-182): rounds, or the window.
    Listen,
    /// The no-second-restore rule: new certified rounds only.
    Rounds,
}

/// Whether `bft_dir` holds the safety log of `epoch`, the epoch the driver
/// will run.
///
/// Another epoch's log says nothing about this one's rounds: the engine signs
/// each epoch's rounds afresh and replays only that epoch's log, and the
/// previous epoch's directory is kept after a new one starts, so it outlives
/// the loss of the current one. A bare directory does not count either: a
/// deleted log leaves an empty or certs-only directory behind.
fn holds_safety_log(bft_dir: &Path, epoch: u64) -> std::io::Result<bool> {
    let path = bft_dir.join(format!("epoch-{epoch}")).join(SAFETY_LOG);
    match std::fs::metadata(path) {
        Ok(meta) => Ok(meta.is_file()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// What the decision needs, read from the node.
// A decision table: each bool is one independent fact, not a state.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy, Debug)]
struct Facts {
    /// A local key (not a remote signer) in the current epoch's committee.
    local_member: bool,
    holds_log: bool,
    height: u64,
    /// The tip is within the unbonding window, or the chain has no staking.
    recent: bool,
    never_signed: bool,
    /// `--sole-instance` named this key.
    sole: bool,
}

/// The refusal, or how the node must prove it is the only instance before
/// it signs.
fn decide(f: Facts, bft_dir: &Path, id: &str) -> Result<Proof, String> {
    let long_halt = f.height > 0 && !f.recent;
    let missing = f.local_member && !f.holds_log && f.height > 0;
    if missing && f.recent && !f.never_signed {
        return Err(format!(
            "refusing to start this validator: its BFT safety log ({}) is missing, and its chain \
             (height {}) is recent. The log is how a restarted validator knows which rounds it \
             already signed. Without it this node can sign a round a second time: that is \
             equivocation, the network records it as evidence, and the stake is slashed. \
             Restore the old <data-dir>/bft directory if you have it (never delete bft/). If this \
             key has signed nothing in the current epoch (a new validator, one down since an \
             earlier epoch, or one stopped at an epoch boundary before it signed in the new \
             epoch), start again with --i-know-this-validator-never-signed",
            bft_dir.display(),
            f.height
        ));
    }
    if missing && long_halt && !(f.never_signed && f.sole) {
        return Err(format!(
            "refusing to start this validator: its BFT safety log ({}) is missing, and its chain \
             (height {}) stopped longer ago than the unbonding window. That is a validator away \
             while the network moved on, or a network that halted with it (a lost host). After \
             a halt the network resumes at the rounds this key already signed, and signing them \
             again from an empty log is equivocation, slashed. Restore the old <data-dir>/bft \
             directory if you have it (never delete bft/). Only once two live peers you do not \
             control report an epoch at least 2 above this chain's, and no other copy of this \
             key runs anywhere, start again with --i-know-this-validator-never-signed \
             --sole-instance {id}",
            bft_dir.display(),
            f.height
        ));
    }
    Ok(if long_halt && !f.sole {
        Proof::Rounds
    } else {
        Proof::Listen
    })
}

/// Refuses a committee validator whose safety log is missing on a chain past
/// genesis, unless the operator passed `--i-know-this-validator-never-signed`
/// (and, after a long halt, `--sole-instance` naming this key). Otherwise
/// returns the proof the validator owes before it signs.
///
/// # Errors
///
/// The refusals above; `--sole-instance` naming another key; or a failure
/// reading the chain or `bft/`.
pub(super) fn check(
    setup: &BftSetup,
    data_dir: &Path,
    chain: &Mutex<Chain>,
    never_signed: bool,
    sole_instance: Option<&str>,
) -> Result<Proof, Box<dyn Error>> {
    let Some(signer) = &setup.signer else {
        return Ok(Proof::Listen);
    };
    let me = signer.verifying_key();
    let id = key_id(&me);
    let sole = match sole_instance {
        None => false,
        Some(named) if named.trim().eq_ignore_ascii_case(&id) => true,
        Some(named) => {
            return Err(format!(
                "--sole-instance {named} names another key: this validator's key id is {id}. \
                 The flag is per key so that a start script copied between seats cannot \
                 vouch for all of them at once"
            )
            .into());
        }
    };
    let bft_dir = data_dir.join(BFT_DIR);
    let (local_member, height, recent, epoch) = {
        let c = lock_chain(chain);
        // The epoch the engine will run, chosen as `BftDriver::open` does.
        let epoch = c
            .state()
            .committed_staking()?
            .map_or(setup.epoch, |record| record.staking.epoch);
        let committee = BftDriver::staked_committee(&c)?
            .map_or_else(|| std::sync::Arc::clone(&setup.committee), |(keys, _)| keys);
        let recent = match rejoin::local_state(&c)? {
            Some(local) => !rejoin::time_old(local, rejoin::clock_now()),
            None => true,
        };
        (committee.contains(&me), c.height(), recent, epoch)
    };
    let facts = Facts {
        // A remote signer keeps its own slashing-protection database, so only
        // a local key needs this directory's log. The proof applies to both.
        local_member: local_member && matches!(signer, ValidatorKey::Local(_)),
        holds_log: holds_safety_log(&bft_dir, epoch)?,
        height,
        recent,
        never_signed,
        sole,
    };
    decide(facts, &bft_dir, &id).map_err(Into::into)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const WIPED: Facts = Facts {
        local_member: true,
        holds_log: false,
        height: 500,
        recent: true,
        never_signed: false,
        sole: false,
    };

    const ID: &str = "00112233aabbccdd";

    fn decided(f: Facts) -> Result<Proof, String> {
        decide(f, Path::new("bft"), ID)
    }

    #[test]
    fn a_recent_validator_without_its_safety_log_is_refused() {
        let err = decided(WIPED).unwrap_err();
        assert!(err.contains("equivocation"), "{err}");
        assert!(
            err.contains("--i-know-this-validator-never-signed"),
            "{err}"
        );
    }

    #[test]
    fn the_refusal_has_exactly_the_stated_exceptions() {
        let ok = |f: Facts| decided(f).is_ok();
        assert!(ok(Facts {
            never_signed: true,
            ..WIPED
        }));
        assert!(ok(Facts {
            holds_log: true,
            ..WIPED
        }));
        assert!(ok(Facts {
            local_member: false,
            ..WIPED
        }));
        assert!(ok(Facts { height: 0, ..WIPED }));
    }

    /// Register `duplicate-instance-equivocation-self-slash`: the guard used
    /// to fall silent after any halt longer than the unbonding window, which
    /// is exactly the restart after a lost host. Now the log is required
    /// there too, and the blanket flag alone does not replace it.
    #[test]
    fn duplicate_instance_equivocation_self_slash_a_long_halt_requires_the_log_or_a_per_key_statement()
     {
        let halted = Facts {
            recent: false,
            ..WIPED
        };
        let err = decided(halted).unwrap_err();
        assert!(err.contains("unbonding window"), "{err}");
        assert!(err.contains(&format!("--sole-instance {ID}")), "{err}");
        let blanket = Facts {
            never_signed: true,
            ..halted
        };
        assert!(decided(blanket).is_err(), "the blanket flag alone passed");
        assert!(
            decided(Facts {
                sole: true,
                ..halted
            })
            .is_err(),
            "--sole-instance alone says nothing about what this key signed"
        );
        assert_eq!(
            decided(Facts {
                sole: true,
                ..blanket
            }),
            Ok(Proof::Listen)
        );
        // With its log it starts, but owes the stronger proof.
        assert_eq!(
            decided(Facts {
                holds_log: true,
                ..halted
            }),
            Ok(Proof::Rounds)
        );
    }

    /// No-second-restore rule: after a long halt (or from a backup old
    /// enough to look like one) the listen ends only on certified rounds,
    /// unless the operator named this key with `--sole-instance`. A recent
    /// restart and a genesis launch keep the ordinary listen.
    #[test]
    fn duplicate_instance_equivocation_self_slash_a_restored_copy_owes_certified_rounds() {
        let restored = Facts {
            holds_log: true,
            recent: false,
            ..WIPED
        };
        assert_eq!(decided(restored), Ok(Proof::Rounds));
        // A remote signer or a key outside the committee owes it too.
        assert_eq!(
            decided(Facts {
                local_member: false,
                ..restored
            }),
            Ok(Proof::Rounds)
        );
        assert_eq!(
            decided(Facts {
                sole: true,
                ..restored
            }),
            Ok(Proof::Listen)
        );
        assert_eq!(
            decided(Facts {
                recent: true,
                ..restored
            }),
            Ok(Proof::Listen)
        );
        assert_eq!(
            decided(Facts {
                height: 0,
                ..restored
            }),
            Ok(Proof::Listen)
        );
    }

    #[test]
    fn a_key_id_is_the_hex_of_the_keys_leading_bytes() {
        let key = custom_l1_node::crypto::validator_keys::signing_key_from_seed(&[7; 32])
            .unwrap()
            .verifying_key();
        let id = key_id(&key);
        assert_eq!(id.len(), 2 * KEY_ID_BYTES);
        assert_eq!(id, hex::encode(&key.to_bytes()[..KEY_ID_BYTES]));
        let other = custom_l1_node::crypto::validator_keys::signing_key_from_seed(&[8; 32])
            .unwrap()
            .verifying_key();
        assert_ne!(id, key_id(&other));
    }

    #[test]
    fn only_the_current_epochs_safety_log_counts() {
        let root = tempfile::TempDir::new().unwrap();
        let bft = root.path().join(BFT_DIR);
        assert!(!holds_safety_log(&bft, 3).unwrap(), "missing");
        std::fs::create_dir_all(&bft).unwrap();
        std::fs::write(bft.join("notes.txt"), b"x").unwrap();
        assert!(!holds_safety_log(&bft, 3).unwrap(), "no epoch directory");
        // The previous epoch's log is kept after the current one starts, so it
        // survives the current one's loss and must not count for it.
        std::fs::create_dir_all(bft.join("epoch-2")).unwrap();
        std::fs::write(bft.join("epoch-2").join(SAFETY_LOG), b"x").unwrap();
        assert!(!holds_safety_log(&bft, 3).unwrap(), "only an older epoch");
        std::fs::create_dir_all(bft.join("epoch-3")).unwrap();
        assert!(!holds_safety_log(&bft, 3).unwrap(), "empty epoch directory");
        std::fs::write(bft.join("epoch-3").join("certs.log"), b"x").unwrap();
        assert!(
            !holds_safety_log(&bft, 3).unwrap(),
            "certs log is not a safety log"
        );
        std::fs::write(bft.join("epoch-3").join(SAFETY_LOG), b"x").unwrap();
        assert!(holds_safety_log(&bft, 3).unwrap());
        assert!(holds_safety_log(&bft, 2).unwrap(), "each epoch's own log");
    }
}
