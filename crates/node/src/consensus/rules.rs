//! The rules digest a validator signs into every attestation (hook X12,
//! CON-23, ADR-160).
//!
//! A checkpoint already names the block and, through the block id, the state
//! root. What it did not name is which rules produced them: a validator
//! declaring other rules signed the same statement as an honest one, and a
//! light client could not tell. Each attestation now carries the 32-byte
//! digest of the rules its signer runs at that height, inside the signed
//! bytes and in the frame, so a quorum is a quorum *under one set of rules*
//! and a mismatch reads as "validator 3 runs rules X", not as a bad
//! signature.
//!
//! **What it detects today.** The digest is a pinned label, not yet derived
//! from the constants the binary executes. A build that changes the label
//! is told apart; a build that patches a constant and keeps the label signs
//! the same digest as an honest one, and only re-execution (invariant 24)
//! catches what it then does differently. Binding the label to the executed
//! constants is the `xtask rules-digest` work (build map L1.8): a constants
//! table checked against the compiled values by a node test, and the digest
//! computed from that table and the published spec.
//!
//! The digest is a source-level value, never a hash of the binary: two honest
//! builds on different hosts must sign the same bytes, or finality stalls.
//! Until that tool lands the genesis value below is unset (all zero), and
//! `cargo xtask release-check` refuses to pass a production build that
//! carries it (fail closed: a zero genesis digest would be permanent for
//! every height before the first upgrade that names another).
//!
//! Not done yet, and tracked as the open part of this hook: `KNOWN_RULES`,
//! the digests this binary can run, and the halt at a scheduled digest it
//! does not know, which extends the upgrade schedule's support check rather
//! than adding a second mechanism. Both need upgrade entries that carry a
//! digest.
//!
//! Which digest is in force at a height is a property of the chain, not of
//! the binary that happens to run: a binary released later still signs the
//! genesis digest for every height before a scheduled upgrade changes it, so
//! a rolling upgrade never splits a quorum. Upgrade entries do not carry a
//! digest yet; until they do, every height runs [`RULES_DIGEST_GENESIS`].

/// The digest of the rules the chain starts under.
///
/// Unset (all zero) until `cargo xtask rules-digest` produces it from
/// `spec/` and the constants table; a test then pins this constant to that
/// output on every host CI runs. A zero digest is still carried and signed,
/// so everything that compares digests works today, but it names no rules,
/// and `cargo xtask release-check` refuses a production build while it is
/// zero. Keep the declaration on one line: that check reads it from source.
pub const RULES_DIGEST_GENESIS: [u8; 32] = [0; 32];

/// The rules digest in force at `height`: what this binary signs into an
/// attestation of a block at that height, and what it expects a checkpoint
/// at that height to name.
///
/// Every height runs the genesis rules until upgrade entries carry a
/// digest; that change makes this read the schedule, and a scheduled digest
/// this binary does not know halts it like an unsupported version.
#[must_use]
pub const fn rules_digest_at(_height: u64) -> [u8; 32] {
    RULES_DIGEST_GENESIS
}

/// The first eight hex digits of a digest, for log lines and errors.
#[must_use]
pub fn short(digest: &[u8; 32]) -> String {
    hex::encode(&digest[..4])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_height_runs_the_genesis_rules_until_entries_carry_a_digest() {
        for height in [0, 1, 1_000_000, u64::MAX] {
            assert_eq!(rules_digest_at(height), RULES_DIGEST_GENESIS);
        }
    }

    #[test]
    fn a_short_digest_is_its_first_four_bytes() {
        let mut d = [0u8; 32];
        d[..4].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(short(&d), "deadbeef");
    }
}
