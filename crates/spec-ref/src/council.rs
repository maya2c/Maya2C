//! `spec/03-state.md` CNL-1, CNL-4, CNL-8 and CNL-9: the security council's
//! signed bytes, its record layout, and the order in which an action is
//! refused.
//!
//! Written from the spec text, not the node. Signatures are not verified
//! here (see the crate docs): a refusal case says how many valid approvals
//! the action carries, and the node replays it with that many real ones.
//! The pending rotation inside a version 5 record is not modelled; its
//! layout is pinned by the node's own known-answer test
//! (`council::tests::known_answer_record_version_5`).

use crate::stf::{ExpiryRejection, ExpiryRule, check_expiry};

/// CNL-1: the domain of an approval. v4 since the expiry entered the
/// message; v3 is retired.
pub const COUNCIL_DOMAIN: &[u8] = b"maya2c/security-council/v4";
/// CNL-1: the derive-key context of the member-set digest.
pub const MEMBERS_CONTEXT: &str = "maya2c/security-council/members/v1";
/// CRY-7: the one council suite today, ML-DSA-65, by its registry byte.
pub const COUNCIL_SUITE: u8 = 0x10;
/// CNL-8: the furthest an action's `expires_at` may lie past the applying
/// height.
pub const MAX_COUNCIL_ACTION_TTL_BLOCKS: u64 = 86_400;
/// CNL-4: the record version with no later field set.
pub const RECORD_VERSION_BASE: u8 = 4;
/// CNL-4: the record version once a sunset, rotation or pause end is held.
pub const RECORD_VERSION_EXTENDED: u8 = 5;

/// CNL-1 / CNL-4: `n:u64 (suite:u8 key)*n`.
#[must_use]
pub fn suite_keys(members: &[Vec<u8>]) -> Vec<u8> {
    let mut out = (members.len() as u64).to_le_bytes().to_vec();
    for key in members {
        out.push(COUNCIL_SUITE);
        out.extend_from_slice(key);
    }
    out
}

/// CNL-1: the BLAKE3 derive-key digest of the member set, in member order.
#[must_use]
pub fn member_digest(members: &[Vec<u8>]) -> [u8; 32] {
    blake3::derive_key(MEMBERS_CONTEXT, &suite_keys(members))
}

/// The council action kinds whose bytes the vectors pin.
#[derive(Clone, Copy, Debug)]
pub enum Kind {
    /// Tag 0: `module:u8 blocks:u64`.
    Pause {
        /// The module's tag.
        module: u8,
        /// How long the pause lasts.
        blocks: u64,
    },
    /// Tag 1: `module:u8`.
    Resume {
        /// The module's tag.
        module: u8,
    },
}

impl Kind {
    fn bytes(self) -> Vec<u8> {
        match self {
            Self::Pause { module, blocks } => {
                let mut out = vec![0, module];
                out.extend_from_slice(&blocks.to_le_bytes());
                out
            }
            Self::Resume { module } => vec![1, module],
        }
    }
}

/// CNL-1 and CNL-8: `domain ‖ chain_tag ‖ member_digest ‖ kind ‖ nonce:u64 ‖
/// expires_at:u64`, what every approving member signs.
#[must_use]
pub fn signing_message(
    chain_tag: &[u8; 32],
    members: &[Vec<u8>],
    kind: Kind,
    nonce: u64,
    expires_at: u64,
) -> Vec<u8> {
    let mut out = COUNCIL_DOMAIN.to_vec();
    out.extend_from_slice(chain_tag);
    out.extend_from_slice(&member_digest(members));
    out.extend_from_slice(&kind.bytes());
    out.extend_from_slice(&nonce.to_le_bytes());
    out.extend_from_slice(&expires_at.to_le_bytes());
    out
}

/// A council record without a pending rotation.
#[derive(Clone, Debug)]
pub struct Record {
    /// Approvals an action needs.
    pub threshold: u8,
    /// Longest pause one action may impose.
    pub max_pause_blocks: u64,
    /// The next action's nonce.
    pub nonce: u64,
    /// The council's term: the first height it can no longer act (CNL-9).
    pub expires_at_height: u64,
    /// Member keys, in order.
    pub members: Vec<Vec<u8>>,
    /// The last sunset's height, if any.
    pub last_sunset_at: Option<u64>,
    /// `(module tag, end)` of each module's last council pause, ascending.
    pub last_pause_end: Vec<(u8, u64)>,
}

/// CNL-4: version 4 `threshold max_pause:u64 nonce:u64
/// expires_at_height:u64 n:u64 (suite key)*n` while nothing later is set;
/// version 5 adds `has_sunset:u8 sunset:u64 has_rotation:u8 m:u64
/// (tag:u8 end:u64)*m`. An absent sunset writes height 0.
#[must_use]
pub fn record_bytes(r: &Record) -> Vec<u8> {
    let extended = r.last_sunset_at.is_some() || !r.last_pause_end.is_empty();
    let version = if extended {
        RECORD_VERSION_EXTENDED
    } else {
        RECORD_VERSION_BASE
    };
    let mut out = vec![version, r.threshold];
    out.extend_from_slice(&r.max_pause_blocks.to_le_bytes());
    out.extend_from_slice(&r.nonce.to_le_bytes());
    out.extend_from_slice(&r.expires_at_height.to_le_bytes());
    out.extend_from_slice(&suite_keys(&r.members));
    if extended {
        out.push(u8::from(r.last_sunset_at.is_some()));
        out.extend_from_slice(&r.last_sunset_at.unwrap_or(0).to_le_bytes());
        out.push(0); // no pending rotation
        out.extend_from_slice(&(r.last_pause_end.len() as u64).to_le_bytes());
        for (tag, end) in &r.last_pause_end {
            out.push(*tag);
            out.extend_from_slice(&end.to_le_bytes());
        }
    }
    out
}

/// Why a council action is refused, in the order the checks run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// CNL-9: the height is at or past the council's term.
    TermEnded,
    /// CNL-8 / STF-9 (1).
    ExpiryMissing,
    /// CNL-8 / STF-9 (2).
    Expired,
    /// CNL-8 / STF-9 (3).
    ExpiryTooFar,
    /// CNL-1: the action's nonce is not the record's.
    StaleNonce,
    /// CNL-1: fewer valid distinct approvals than the threshold.
    TooFewApprovals,
}

impl Refusal {
    /// The name the vectors use.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::TermEnded => "TermEnded",
            Self::ExpiryMissing => "ExpiryMissing",
            Self::Expired => "Expired",
            Self::ExpiryTooFar => "ExpiryTooFar",
            Self::StaleNonce => "StaleNonce",
            Self::TooFewApprovals => "TooFewApprovals",
        }
    }
}

/// What a refusal case holds.
#[derive(Clone, Copy, Debug)]
pub struct Admission {
    /// The applying height.
    pub height: u64,
    /// The council's `expires_at_height`.
    pub term_end: u64,
    /// The action's `expires_at`.
    pub expires_at: u64,
    /// The record's nonce.
    pub record_nonce: u64,
    /// The action's nonce.
    pub action_nonce: u64,
    /// How many distinct members' approvals verify.
    pub valid_approvals: u8,
    /// The record's threshold.
    pub threshold: u8,
}

/// CNL-9, then CNL-8, then CNL-1's nonce, then CNL-1's approvals: the
/// first that fails names the refusal. CNL-9 says the term is checked
/// "before its expiry, nonce or approvals are read".
///
/// # Errors
///
/// The first refusal.
pub fn admit(a: Admission) -> Result<(), Refusal> {
    if a.height >= a.term_end {
        return Err(Refusal::TermEnded);
    }
    check_expiry(
        a.expires_at,
        a.height,
        ExpiryRule::Required {
            max_ahead: MAX_COUNCIL_ACTION_TTL_BLOCKS,
        },
    )
    .map_err(|e| match e {
        ExpiryRejection::ExpiryMissing => Refusal::ExpiryMissing,
        ExpiryRejection::Expired => Refusal::Expired,
        ExpiryRejection::ExpiryTooFar => Refusal::ExpiryTooFar,
    })?;
    if a.action_nonce != a.record_nonce {
        return Err(Refusal::StaleNonce);
    }
    if a.valid_approvals < a.threshold {
        return Err(Refusal::TooFewApprovals);
    }
    Ok(())
}
