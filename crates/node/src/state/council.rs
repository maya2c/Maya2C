//! The security council's record and its powers: a bounded pause, a suite
//! sunset under a compiled lead (ADR-082), and the rotation of its own keys.
//!
//! A council pause is a breaker record (`invariant_guard::breaker`) written by
//! a quorum of named keys instead of by an invariant check. That choice bounds
//! what the council can do to exactly what the automatic breaker can:
//!
//! - it halts one **module** — never plain transfers, staking, Governance, or
//!   the council itself — so the chain keeps finalizing, value keeps moving,
//!   and the vote that would answer the council stays open (founder audit Q7);
//! - it expires on its own after at most `max_pause_blocks`, and the council
//!   cannot renew it until `COUNCIL_RENEWAL_COOLDOWN_BLOCKS` after it ends.
//!   The end is kept in the council record (`last_pause_end`), not read back
//!   from the breaker record, because an automatic trip overwrites that one;
//!   every action advances the nonce, and so does a rotation's handover;
//! - it never lifts or shortens an automatic trip still in force: a resume is
//!   refused inside the trip's own window (`tripped_at + BREAKER_BLOCKS`),
//!   and a pause over a trip keeps the later end under the trip's name; once
//!   that window has passed, a resume may end what remains, which is the
//!   council's own pause (owner decisions 2026-11-30 #19 and #20);
//! - it acts only before its term ends (`expires_at_height`, hook X16), and
//!   only on approvals that name a near expiry height (owner decision
//!   2026-11-30 #7): a quorum cannot sign once and hold the action, and no
//!   council outlives its term unless a governance vote renews it (ADR-197);
//! - it is recorded under the governance prefix, so it is in the state root
//!   and every node enforces it identically.
//!
//! A rotation (founder audit Q8) needs a quorum of the council in force and an
//! acceptance signed by every new member. It waits in the record, public, for
//! at least `COUNCIL_ROTATION_LEAD_BLOCKS`; [`CouncilRecord::at`] makes it the
//! council from its activation height (ADR-082 amendment, 2026-11-14). It
//! cannot recover a council that has lost its quorum: that still takes a
//! re-genesis.
//!
//! Present only when genesis names a council; otherwise council actions are
//! refused and no record exists.

use std::collections::BTreeMap;

use crate::core::ChainTag;
use crate::core::codec::ByteReader;
use crate::core::council_payload::{
    CouncilAction, CouncilKind, MAX_COUNCIL_MEMBERS, Rotation, encode_suite_keys, read_suite_keys,
};
use crate::core::governance_payload::read_flag;
use crate::crypto::keys::VerifyingKey;
use crate::crypto::{PUBLIC_KEY_LEN, SIGNATURE_LENGTH};
use crate::error::{NodeError, Result};
use crate::state::context::BlockContext;
use crate::state::db::{Overlay, StateDB};
use crate::state::invariant_guard::Module;
use crate::state::invariant_guard::breaker::{BreakerRecord, Invariant, guard_key};
use crate::state::invariant_guard::limits::BREAKER_BLOCKS;
use crate::state::upgrades::{
    COUNCIL_SUNSET_LEAD_BLOCKS, EffectiveSchedule, ScheduleRequest, SunsetSpec,
};
use crate::upgrade::FeatureSet;
use maya_governance::limits::{
    COUNCIL_RENEWAL_COOLDOWN_BLOCKS, COUNCIL_ROTATION_LEAD_BLOCKS, MAX_COUNCIL_ACTION_TTL_BLOCKS,
    MAX_COUNCIL_TERM_BLOCKS, MAX_SCHEDULE_HORIZON_BLOCKS, MIN_COUNCIL_TERM_BLOCKS,
};

/// The council record, under the governance prefix.
pub const COUNCIL_KEY: &[u8] = b"g:council";

/// The council as the state holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CouncilRecord {
    /// Approvals an action needs.
    pub threshold: u8,
    /// Longest pause one action may impose.
    pub max_pause_blocks: u64,
    /// The next action's nonce.
    pub nonce: u64,
    /// First height at which the council can no longer act: its term
    /// (hook X16, ADR-197). Set at genesis, carried over by a rotation, and
    /// moved only by a governance renewal; no council action changes it.
    pub expires_at_height: u64,
    /// Members' ML-DSA-65 keys, by index. Each is stored with its suite byte
    /// (record v2, NEW-2): [`COUNCIL_SUITES`] names the ones accepted.
    pub members: Vec<[u8; PUBLIC_KEY_LEN]>,
    /// A rotation the council scheduled and that has not yet taken over.
    pub pending: Option<Rotation>,
    /// Height of the council's last suite sunset, for the renewal cooldown.
    pub last_sunset_at: Option<u64>,
    /// End of the council's last pause of each module (by module tag), for
    /// the renewal cooldown; a resume sets it to the resume's height.
    pub last_pause_end: BTreeMap<u8, u64>,
}

/// The suites a council key may use (NEW-2, ADR-153): ML-DSA-65 today. The
/// record and every approval carry the byte, so the wire format has a place
/// for another family; the types do not yet (see the assertion below).
pub const COUNCIL_SUITES: [maya_crypto_pq::suite::SuiteId; 1] =
    [maya_crypto_pq::suite::SuiteId::MlDsa65];

// One council suite until the types can hold more. Decoding checks each
// suite byte and then drops it, keys are `[u8; PUBLIC_KEY_LEN]` (the
// ML-DSA-65 length), and encoding writes `COUNCIL_SUITES[0]` for every key
// and signature. With a second entry, a record or action naming it would
// re-encode with the wrong byte: a second form of one value, and a member
// digest and acceptance message other than the ones signed. Before adding a
// suite, carry a `SuiteId` and a key of that suite's length in the member
// list, the rotation and the approvals.
const _: () = assert!(COUNCIL_SUITES.len() == 1);

/// The council suite a record or approval byte names.
///
/// # Errors
///
/// [`NodeError::Decode`] for any byte outside [`COUNCIL_SUITES`].
pub fn council_suite(byte: u8) -> Result<maya_crypto_pq::suite::SuiteId> {
    COUNCIL_SUITES
        .into_iter()
        .find(|s| s.to_byte() == byte)
        .ok_or_else(|| NodeError::Decode(format!("suite 0x{byte:02x} is not a council suite")))
}

/// Record format version of a council that has never scheduled, paused or
/// rotated: 4 since the term (`expires_at_height`, ADR-197) joined the base
/// after the nonce. Version 2 (NEW-2, a suite byte per member) is that base
/// without the term, and is retired: it no longer decodes.
const RECORD_VERSION: u8 = 4;

/// Record format version once any of the later fields is set: the version 4
/// base, then the last sunset, the pending rotation and the pause ends
/// (founder audit Q7/Q8). One version per layout, so byte 0 alone names it;
/// version 3 was the same tail on the version 2 base, and is retired too.
const RECORD_VERSION_EXTENDED: u8 = 5;

impl CouncilRecord {
    /// Encodes the record.
    ///
    /// Version 4 when none of the later fields is set, so a council that
    /// never acted keeps the bytes (and the genesis root) its genesis gave it;
    /// version 5 otherwise. One form per value: a version 5 record with every
    /// later field empty does not decode.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let extended = self.pending.is_some()
            || self.last_sunset_at.is_some()
            || !self.last_pause_end.is_empty();
        let version = if extended {
            RECORD_VERSION_EXTENDED
        } else {
            RECORD_VERSION
        };
        let mut out = vec![version, self.threshold];
        out.extend_from_slice(&self.max_pause_blocks.to_le_bytes());
        out.extend_from_slice(&self.nonce.to_le_bytes());
        out.extend_from_slice(&self.expires_at_height.to_le_bytes());
        encode_suite_keys(&mut out, &self.members);
        if extended {
            out.push(u8::from(self.last_sunset_at.is_some()));
            out.extend_from_slice(&self.last_sunset_at.unwrap_or(0).to_le_bytes());
            out.push(u8::from(self.pending.is_some()));
            if let Some(rotation) = &self.pending {
                rotation.encode_into(&mut out);
            }
            out.extend_from_slice(&(self.last_pause_end.len() as u64).to_le_bytes());
            for (tag, end) in &self.last_pause_end {
                out.push(*tag);
                out.extend_from_slice(&end.to_le_bytes());
            }
        }
        out
    }

    /// Decodes a record.
    ///
    /// # Errors
    ///
    /// [`NodeError::Decode`] on a wrong version or malformed bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = ByteReader::new(bytes);
        let version = r.read_u8()?;
        if version != RECORD_VERSION && version != RECORD_VERSION_EXTENDED {
            return Err(NodeError::Decode("council record version".to_string()));
        }
        let threshold = r.read_u8()?;
        let max_pause_blocks = r.read_u64()?;
        let nonce = r.read_u64()?;
        let expires_at_height = r.read_u64()?;
        let members = read_suite_keys(&mut r)?;
        let (mut last_sunset_at, mut pending) = (None, None);
        let mut last_pause_end = BTreeMap::new();
        if version == RECORD_VERSION_EXTENDED {
            let has_sunset = read_flag(&mut r)?;
            let height = r.read_u64()?;
            if has_sunset {
                last_sunset_at = Some(height);
            } else if height != 0 {
                return Err(NodeError::Decode(
                    "council record: stray sunset height".into(),
                ));
            }
            if read_flag(&mut r)? {
                pending = Some(Rotation::decode(&mut r)?);
            }
            for _ in 0..r.read_collection_len(1 + 8)? {
                let tag = r.read_u8()?;
                // Ascending and known: one form per record.
                if Module::from_tag(tag).is_none()
                    || last_pause_end
                        .last_key_value()
                        .is_some_and(|(t, _)| *t >= tag)
                {
                    return Err(NodeError::Decode(format!(
                        "council record: pause end for module {tag} out of order or unknown"
                    )));
                }
                last_pause_end.insert(tag, r.read_u64()?);
            }
            if last_sunset_at.is_none() && pending.is_none() && last_pause_end.is_empty() {
                return Err(NodeError::Decode("council record: empty version 5".into()));
            }
        }
        r.finish()?;
        Ok(Self {
            threshold,
            max_pause_blocks,
            nonce,
            expires_at_height,
            members,
            pending,
            last_sunset_at,
            last_pause_end,
        })
    }

    /// The council in force at `height`: a pending rotation whose activation
    /// has come replaces the members and threshold. A pure function of the
    /// record and the height, so the handover needs no per-block hook and
    /// every node agrees on who the council is at every height.
    ///
    /// Two things keep an approval from crossing the handover. Every approval
    /// signs the digest of the member set it was given under
    /// ([`crate::core::council_payload::council_digest`]), so after a
    /// rotation that changes the members none from before counts, whatever
    /// nonce it names (review of PR #544, 2026-11-30). And the handover
    /// advances the nonce, so a rotation that keeps the members and changes
    /// only the threshold still voids the approvals at the nonce in force
    /// before it (2026-11-21).
    #[must_use]
    pub fn at(mut self, height: u64) -> Self {
        if let Some(rotation) = self.pending.take_if(|r| r.activation <= height) {
            self.threshold = rotation.threshold;
            self.members = rotation.members;
            self.nonce = self.nonce.saturating_add(1);
        }
        self
    }
}

/// Whether `members` under `threshold` is a set genesis or a rotation may
/// name: 1 to [`MAX_COUNCIL_MEMBERS`] distinct valid keys and a strict
/// majority (a minority could otherwise act over the majority's head).
///
/// # Errors
///
/// Why the set is refused.
pub fn check_member_set(
    threshold: u8,
    members: &[[u8; PUBLIC_KEY_LEN]],
) -> std::result::Result<(), String> {
    let n = members.len();
    if n == 0
        || n > MAX_COUNCIL_MEMBERS
        || usize::from(threshold) * 2 <= n
        || usize::from(threshold) > n
    {
        return Err(format!(
            "threshold {threshold} of {n} is not a strict majority of 1 to {MAX_COUNCIL_MEMBERS} members"
        ));
    }
    for (i, key) in members.iter().enumerate() {
        VerifyingKey::from_bytes(key).map_err(|e| format!("members[{i}]: {e}"))?;
        if members[..i].contains(key) {
            return Err(format!("members[{i}] repeats"));
        }
    }
    Ok(())
}

/// Whether `expires_at_height` is a council term that may be set at height
/// `from`: a genesis (`from` = 0) or a governance renewal executing at
/// `from`. At least [`MIN_COUNCIL_TERM_BLOCKS`] and at most
/// [`MAX_COUNCIL_TERM_BLOCKS`] past `from` (hook X16, CNL-9, ADR-197).
///
/// # Errors
///
/// Why the term is refused.
pub fn check_term(from: u64, expires_at_height: u64) -> std::result::Result<(), String> {
    let earliest = from.saturating_add(MIN_COUNCIL_TERM_BLOCKS);
    let latest = from.saturating_add(MAX_COUNCIL_TERM_BLOCKS);
    if expires_at_height < earliest || expires_at_height > latest {
        return Err(format!(
            "a council term ending at {expires_at_height} is not from {earliest} to {latest}: \
             {MIN_COUNCIL_TERM_BLOCKS} to {MAX_COUNCIL_TERM_BLOCKS} blocks after height {from}"
        ));
    }
    Ok(())
}

impl StateDB {
    /// The council record with its term moved to `expires_at_height` by a
    /// governance vote executing at `from` (CNL-9). A renewal never shortens
    /// a term: the council's end is the governance answer to the council, and
    /// a vote that could cut it short would make the council's emergency
    /// powers a governance lever, which ADR-082 keeps apart. Only the term
    /// moves; the nonce, the members and any pending rotation are untouched.
    ///
    /// The outer `Result` and the inner one mean different things, and the
    /// difference is consensus-critical. The inner `Err` is a governance
    /// refusal: every honest node computes it identically from state, so the
    /// executing proposal expires. The outer `Err` is a storage read or decode
    /// failure local to one node: it must fail the block apply (and be
    /// retried), never be recorded as an expiry, or that node's state diverges
    /// from every node that read the record successfully.
    ///
    /// # Errors
    ///
    /// Outer: storage failure or a damaged council record. Inner: no council
    /// on this chain, a term [`check_term`] refuses, or one before the term in
    /// force, as the refusal text.
    pub(crate) fn renewed_council(
        &self,
        overlay: &Overlay,
        from: u64,
        expires_at_height: u64,
    ) -> Result<std::result::Result<CouncilRecord, String>> {
        let refuse = |why: String| Ok(Err(format!("council renewal refused: {why}")));
        let Some(bytes) = self.record(overlay, COUNCIL_KEY)? else {
            return refuse("this chain has no security council".into());
        };
        let mut council = CouncilRecord::decode(&bytes)?;
        if let Err(why) = check_term(from, expires_at_height) {
            return refuse(why);
        }
        if expires_at_height < council.expires_at_height {
            return refuse(format!(
                "{expires_at_height} would shorten the term in force, which ends at {}",
                council.expires_at_height
            ));
        }
        council.expires_at_height = expires_at_height;
        Ok(Ok(council))
    }

    /// The committed council as it is in force at `height`, for operator
    /// tooling and tests (no RPC method exposes it yet): a rotation whose activation has come is applied, although
    /// the stored record holds it as pending until the council's next action
    /// writes the record back.
    ///
    /// # Errors
    ///
    /// Storage failure or a damaged record.
    pub fn committed_council(&self, height: u64) -> Result<Option<CouncilRecord>> {
        self.raw_get(COUNCIL_KEY)?
            .map(|b| CouncilRecord::decode(&b).map(|c| c.at(height)))
            .transpose()
    }

    /// Executes a council action.
    ///
    /// # Errors
    ///
    /// No council, a council past its term, an expiry that is missing,
    /// passed or too far ahead, a stale nonce, too few valid distinct
    /// approvals, an unknown module, or a pause longer than the council may
    /// impose.
    pub(crate) fn apply_council(
        &self,
        overlay: &mut Overlay,
        action: &CouncilAction,
        context: BlockContext,
    ) -> Result<()> {
        let refuse =
            |why: String| Err(NodeError::Network(format!("council action refused: {why}")));
        let Some(bytes) = self.record(overlay, COUNCIL_KEY)? else {
            return refuse("this chain has no security council".into());
        };
        let mut council = CouncilRecord::decode(&bytes)?.at(context.height);
        // X16: the council's powers end at its term. Checked first, so a
        // lapsed council's actions all fail the same way, whatever they hold.
        if context.height >= council.expires_at_height {
            return refuse(format!(
                "the council's term ended at height {}; only a governance vote renews it",
                council.expires_at_height
            ));
        }
        // Decision 7: every approval names the last height the action may
        // land at, and that height is near (STF-9, CNL-8).
        if let Err(e) = crate::core::expiry::check(
            action.expires_at,
            context.height,
            crate::core::expiry::Require::NonZero {
                max_ahead: MAX_COUNCIL_ACTION_TTL_BLOCKS,
            },
        ) {
            return refuse(format!("{}: {e}", e.name()));
        }
        if action.nonce != council.nonce {
            return refuse(format!("nonce {} is not {}", action.nonce, council.nonce));
        }
        let chain = self.get_chain_tag()?;
        let message = action.signing_message(chain, &council.members);
        let mut approved = std::collections::BTreeSet::new();
        for (member, sig) in &action.approvals {
            let Some(key) = council.members.get(usize::from(*member)) else {
                continue;
            };
            if VerifyingKey::from_bytes(key)?.verify(&message, sig).is_ok() {
                approved.insert(*member);
            }
        }
        if approved.len() < usize::from(council.threshold) {
            return refuse(format!(
                "{} valid approvals, {} needed",
                approved.len(),
                council.threshold
            ));
        }
        let module_tag = match &action.kind {
            CouncilKind::Pause { module, .. } | CouncilKind::Resume { module } => *module,
            CouncilKind::SunsetSuites {
                announced_at,
                sunsets,
            } => {
                return self.stage_council_sunset(
                    overlay,
                    &mut council,
                    *announced_at,
                    sunsets,
                    context,
                );
            }
            CouncilKind::Rotate {
                rotation,
                acceptances,
            } => {
                return Self::schedule_rotation(
                    overlay,
                    council,
                    rotation,
                    acceptances,
                    chain,
                    context,
                );
            }
        };
        let module = Module::from_tag(module_tag)
            .ok_or_else(|| NodeError::Decode(format!("unknown module {module_tag}")))?;
        // Q7 A: Governance holds the vote that answers the council.
        if module == Module::Governance {
            return refuse("the council cannot pause or resume governance".into());
        }
        let record = match action.kind {
            // Returned above; refused here rather than trusted to stay that way.
            CouncilKind::SunsetSuites { .. } | CouncilKind::Rotate { .. } => {
                return refuse("a sunset is not a pause".into());
            }
            CouncilKind::Pause { blocks, .. } => {
                if blocks == 0 || blocks > council.max_pause_blocks {
                    return refuse(format!(
                        "a pause of {blocks} blocks; at most {}",
                        council.max_pause_blocks
                    ));
                }
                // Read from the council record: an automatic trip overwrites
                // the breaker record and must not reset the council's clock.
                if let Some(end) = council.last_pause_end.get(&module_tag) {
                    let open_at = end.saturating_add(COUNCIL_RENEWAL_COOLDOWN_BLOCKS);
                    if context.height < open_at {
                        return refuse(format!(
                            "{} is in its renewal cooldown until height {open_at}",
                            module.label()
                        ));
                    }
                }
                BreakerRecord {
                    module,
                    invariant: Invariant::CouncilPause,
                    tripped_at: context.height,
                    until: context.height.saturating_add(blocks),
                }
            }
            // Ending a pause writes one that has already expired, so the
            // record still says who last acted and when.
            CouncilKind::Resume { .. } => {
                // Only a halt in force can be ended. A refused action stays
                // pooled until its `expires_at` (CNL-8), and that window can
                // outlast a trip, so without this a resume refused during a
                // trip lands by itself when the trip ends: it ends nothing,
                // spends the nonce and starts the cooldown (review of PR
                // #627, 2026-11-30).
                let in_force = self
                    .breaker(overlay, module)?
                    .is_some_and(|b| b.holds_at(context.height));
                if !in_force {
                    return refuse(format!("{} has no pause in force to end", module.label()));
                }
                BreakerRecord {
                    module,
                    invariant: Invariant::CouncilPause,
                    tripped_at: context.height,
                    until: context.height,
                }
            }
        };
        // The council's own end, before any trip raises the written one.
        council.last_pause_end.insert(module_tag, record.until);
        let record = self.over_trip(overlay, record, context.height)?;
        StateDB::put_record(overlay, guard_key(module), record.encode().to_vec());
        council.nonce = council.nonce.saturating_add(1);
        StateDB::put_record(overlay, COUNCIL_KEY.to_vec(), council.encode());
        Ok(())
    }

    /// What a council pause or resume (`record`) writes over the module's
    /// breaker. An automatic trip still in force is the invariant guard's
    /// halt: a pause keeps the later end under the trip's name, so it never
    /// shortens the trip (review of PR #544, 2026-11-17); a resume is refused
    /// while the height is inside the trip's own window, `tripped_at +
    /// BREAKER_BLOCKS`, and after it ends what remains. What remains then is
    /// a council pause the trip absorbed (CNL-6, CNL-7), never the guard's
    /// halt, so ending it lifts nothing the guard imposed (owner decisions
    /// 2026-11-30 #19 option B and #20).
    fn over_trip(
        &self,
        overlay: &Overlay,
        record: BreakerRecord,
        height: u64,
    ) -> Result<BreakerRecord> {
        let Some(trip) = self
            .breaker(overlay, record.module)?
            .filter(|b| b.invariant != Invariant::CouncilPause && b.holds_at(height))
        else {
            return Ok(record);
        };
        if !record.holds_at(height) {
            let guard_end = trip.tripped_at.saturating_add(BREAKER_BLOCKS);
            if height < guard_end {
                return Err(NodeError::Network(format!(
                    "council action refused: {} is halted by the invariant guard ({}) until height {guard_end}",
                    record.module.label(),
                    trip.invariant.label(),
                )));
            }
            return Ok(record);
        }
        Ok(BreakerRecord {
            until: trip.until.max(record.until),
            ..trip
        })
    }

    /// Schedules a suite sunset the council proposed (ADR-082). Only a sunset:
    /// the request carries no version and no feature, and it must be announced
    /// at least the council's compiled lead after this action executes.
    fn stage_council_sunset(
        &self,
        overlay: &mut Overlay,
        council: &mut CouncilRecord,
        announced_at: u64,
        sunsets: &[SunsetSpec],
        context: BlockContext,
    ) -> Result<()> {
        let request = ScheduleRequest {
            activation: announced_at,
            version: None,
            features: FeatureSet::default(),
            sunsets: sunsets.to_vec(),
        };
        // No emergency window on this path (H3): the migration window is the
        // only exit clock, and it is the one the derived lead already covers.
        if sunsets.iter().any(|s| s.emergency) {
            return Err(NodeError::Network(
                "council action refused: a council sunset has no emergency window".into(),
            ));
        }
        if let Some(open_at) = council
            .last_sunset_at
            .map(|last| last.saturating_add(COUNCIL_RENEWAL_COOLDOWN_BLOCKS))
            .filter(|open_at| context.height < *open_at)
        {
            return Err(NodeError::Network(format!(
                "council action refused: a council sunset is in its renewal cooldown until height {open_at}"
            )));
        }
        let default = self.default_after(overlay, &[])?;
        let admitted = self.effective_schedule_through(overlay)?.admit(
            &request,
            context.height,
            COUNCIL_SUNSET_LEAD_BLOCKS,
            default,
        );
        if let Err(error) = admitted {
            return Err(NodeError::Network(format!(
                "council action refused: {error}"
            )));
        }
        let (entry, records) = EffectiveSchedule::entry_for(&request);
        StateDB::stage_schedule(overlay, entry, &records);
        council.last_sunset_at = Some(context.height);
        council.nonce = council.nonce.saturating_add(1);
        StateDB::put_record(overlay, COUNCIL_KEY.to_vec(), council.encode());
        Ok(())
    }

    /// Records a rotation the council in force approved (founder audit Q8).
    /// Every new member must have signed its acceptance. It replaces any
    /// pending one, and must clear the lead from this block.
    fn schedule_rotation(
        overlay: &mut Overlay,
        mut council: CouncilRecord,
        rotation: &Rotation,
        acceptances: &[Box<[u8; SIGNATURE_LENGTH]>],
        chain: &ChainTag,
        context: BlockContext,
    ) -> Result<()> {
        let refuse = |why: String| {
            Err(NodeError::Network(format!(
                "council action refused: rotation: {why}"
            )))
        };
        if let Err(why) = check_member_set(rotation.threshold, &rotation.members) {
            return refuse(why);
        }
        if acceptances.len() != rotation.members.len() {
            return refuse(format!(
                "{} acceptances for {} members",
                acceptances.len(),
                rotation.members.len()
            ));
        }
        let accepted = rotation.acceptance_message(chain);
        for (i, (key, sig)) in rotation.members.iter().zip(acceptances).enumerate() {
            if VerifyingKey::from_bytes(key)?
                .verify(&accepted, sig)
                .is_err()
            {
                return refuse(format!(
                    "members[{i}] did not sign its acceptance: nobody is shown to hold that key"
                ));
            }
        }
        let earliest = context.height.saturating_add(COUNCIL_ROTATION_LEAD_BLOCKS);
        let latest = context.height.saturating_add(MAX_SCHEDULE_HORIZON_BLOCKS);
        if rotation.activation < earliest || rotation.activation > latest {
            return refuse(format!(
                "activation {} is not from {earliest} to {latest}: the {COUNCIL_ROTATION_LEAD_BLOCKS}-block lead and the horizon",
                rotation.activation
            ));
        }
        council.pending = Some(rotation.clone());
        council.nonce = council.nonce.saturating_add(1);
        StateDB::put_record(overlay, COUNCIL_KEY.to_vec(), council.encode());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// A term well past every height these tests reach.
    const TERM: u64 = MIN_COUNCIL_TERM_BLOCKS;

    #[test]
    fn the_record_round_trips() {
        let r = CouncilRecord {
            threshold: 2,
            max_pause_blocks: 600,
            nonce: 3,
            expires_at_height: TERM,
            members: vec![
                [1; PUBLIC_KEY_LEN],
                [2; PUBLIC_KEY_LEN],
                [3; PUBLIC_KEY_LEN],
            ],
            pending: None,
            last_sunset_at: None,
            last_pause_end: BTreeMap::new(),
        };
        assert_eq!(CouncilRecord::decode(&r.encode()).unwrap(), r);
        assert_eq!(
            r.encode()[0],
            4,
            "no rotation, no sunset: the version 4 base"
        );
        let extended = CouncilRecord {
            pending: Some(Rotation {
                activation: 99,
                threshold: 1,
                members: vec![[4; PUBLIC_KEY_LEN]],
            }),
            last_sunset_at: Some(7),
            last_pause_end: BTreeMap::from([(Module::Dex.tag(), 40), (Module::Vm.tag(), 41)]),
            ..r.clone()
        };
        assert_eq!(CouncilRecord::decode(&extended.encode()).unwrap(), extended);
        assert_eq!(extended.encode()[0], 5, "extended: version 5");
        // Version 5 with every later field empty would be a second form of a
        // version 4 record, and is refused; so is the base with a tail.
        let mut empty_v5 = r.encode();
        empty_v5[0] = 5;
        empty_v5.extend_from_slice(&[0; 1 + 8 + 1 + 8]);
        let err = CouncilRecord::decode(&empty_v5).unwrap_err();
        assert!(err.to_string().contains("empty version 5"), "{err}");
        let mut base_with_tail = extended.encode();
        base_with_tail[0] = 4;
        assert!(CouncilRecord::decode(&base_with_tail).is_err());
        // The retired layouts, 2 and 3 (no term), no longer decode.
        for retired in [2, 3] {
            let mut old = extended.encode();
            old[0] = retired;
            assert!(CouncilRecord::decode(&old).is_err(), "version {retired}");
        }
        // Flag 0 with a non-zero height would be a second form too.
        let only_pause = CouncilRecord {
            last_pause_end: BTreeMap::from([(Module::Dex.tag(), 40)]),
            ..r.clone()
        };
        let mut stray = only_pause.encode();
        assert_eq!(stray[0], 5);
        let flag = r.encode().len();
        assert_eq!(stray[flag], 0, "no sunset");
        stray[flag + 1] = 5;
        let err = CouncilRecord::decode(&stray).unwrap_err();
        assert!(err.to_string().contains("stray"), "{err}");
        // Pause ends out of order, repeated, or for an unknown module.
        let pause_at = stray.len() - 9;
        for tag in [u8::MAX, Module::Dex.tag()] {
            let mut bad = only_pause.encode();
            bad.splice(pause_at - 8..pause_at, 2u64.to_le_bytes());
            bad.push(tag);
            bad.extend_from_slice(&41u64.to_le_bytes());
            assert!(CouncilRecord::decode(&bad).is_err(), "tag {tag}");
        }
    }

    // Known answers for the council record (CNL-4, CNL-9), computed by a
    // separate model written from spec/03, not by `encode`; see the matching
    // block in `core::council_payload::tests`. A change here is a consensus
    // change. Versions 4 and 5 replaced 2 and 3 on 2026-12-06 (the term,
    // ADR-197); the model first reproduced the retired answers.

    fn kat_record() -> CouncilRecord {
        CouncilRecord {
            threshold: 2,
            max_pause_blocks: 600,
            nonce: 3,
            // A literal, not the constant: the layout is pinned, whatever
            // the floor becomes.
            expires_at_height: 5_184_000,
            members: vec![
                [0x11; PUBLIC_KEY_LEN],
                [0x22; PUBLIC_KEY_LEN],
                [0x33; PUBLIC_KEY_LEN],
            ],
            pending: None,
            last_sunset_at: None,
            last_pause_end: BTreeMap::new(),
        }
    }

    #[test]
    fn known_answer_record_version_4() {
        let bytes = kat_record().encode();
        assert_eq!(bytes.len(), 5893);
        // version 4, threshold 2, max_pause 600, nonce 3, term 5,184,000,
        // n = 3, first suite.
        assert_eq!(
            hex::encode(&bytes[..1 + 1 + 8 + 8 + 8 + 8 + 1]),
            concat!(
                "04",
                "02",
                "5802000000000000",
                "0300000000000000",
                "001a4f0000000000",
                "0300000000000000",
                "10",
            )
        );
        assert_eq!(
            blake3::hash(&bytes).to_hex().as_str(),
            "b4ad69d606ef4c3e1ff18156773eb63517339cb9fff46e71a576550de5357b48"
        );
        assert_eq!(CouncilRecord::decode(&bytes).unwrap(), kat_record());
    }

    #[test]
    fn known_answer_record_version_5() {
        let record = CouncilRecord {
            pending: Some(Rotation {
                activation: 9,
                threshold: 1,
                members: vec![[0x44; PUBLIC_KEY_LEN]],
            }),
            last_sunset_at: Some(7),
            last_pause_end: BTreeMap::from([(Module::Dex.tag(), 40), (Module::Vm.tag(), 41)]),
            ..kat_record()
        };
        let bytes = record.encode();
        assert_eq!(bytes.len(), 7899);
        assert_eq!(bytes[0], 5);
        let base = kat_record().encode().len();
        // Sunset flag 1, height 7, pending flag 1, then the rotation up to
        // its key: activation 9, threshold 1, n = 1, suite 0x10.
        assert_eq!(
            hex::encode(&bytes[base..base + 1 + 8 + 1 + 8 + 1 + 8 + 1]),
            "01070000000000000001090000000000000001010000000000000010"
        );
        // After the key: two pause ends, ascending by module tag
        // (Dex 1 at 40, Vm 5 at 41).
        assert_eq!(
            hex::encode(&bytes[bytes.len() - (8 + 9 + 9)..]),
            "0200000000000000012800000000000000052900000000000000"
        );
        assert_eq!(
            blake3::hash(&bytes).to_hex().as_str(),
            "f3fa222bb36053f0156733b4a7250d2796e7c510d6acda8babf0fbc790164311"
        );
        assert_eq!(CouncilRecord::decode(&bytes).unwrap(), record);
    }

    #[test]
    fn a_pending_rotation_takes_over_at_its_activation_and_not_before() {
        let r = CouncilRecord {
            threshold: 2,
            max_pause_blocks: 600,
            nonce: 3,
            expires_at_height: TERM,
            members: vec![
                [1; PUBLIC_KEY_LEN],
                [2; PUBLIC_KEY_LEN],
                [3; PUBLIC_KEY_LEN],
            ],
            pending: Some(Rotation {
                activation: 50,
                threshold: 1,
                members: vec![[9; PUBLIC_KEY_LEN]],
            }),
            last_sunset_at: None,
            last_pause_end: BTreeMap::new(),
        };
        assert_eq!(r.clone().at(49), r);
        let rotated = r.at(50);
        assert_eq!(rotated.threshold, 1);
        assert_eq!(rotated.members, vec![[9; PUBLIC_KEY_LEN]]);
        assert_eq!((rotated.pending, rotated.nonce), (None, 4));
    }

    /// A council over a fresh state, and a builder for actions its first two
    /// members approve: `act(kind, nonce, height)` expires at `height`, the
    /// height the test applies it at.
    fn rig(
        max_pause_blocks: u64,
    ) -> (
        tempfile::TempDir,
        StateDB,
        Overlay,
        impl Fn(CouncilKind, u64, u64) -> CouncilAction,
    ) {
        let dir = tempfile::TempDir::new().unwrap();
        let db = StateDB::open(dir.path()).unwrap();
        let chain = ChainTag::from_genesis([7; 32]);
        db.bind_chain(chain).unwrap();
        let keys: Vec<_> = (0..3u8)
            .map(|i| crate::crypto::keys::signing_key_from_seed(&[0x40 + i; 32]).unwrap())
            .collect();
        let mut overlay = Overlay::default();
        let council = CouncilRecord {
            threshold: 2,
            max_pause_blocks,
            nonce: 0,
            expires_at_height: TERM,
            members: keys.iter().map(|k| k.verifying_key().to_bytes()).collect(),
            pending: None,
            last_sunset_at: None,
            last_pause_end: BTreeMap::new(),
        };
        StateDB::put_record(&mut overlay, COUNCIL_KEY.to_vec(), council.encode());
        let act = move |kind: CouncilKind, nonce: u64, height: u64| {
            let mut action = CouncilAction {
                kind,
                nonce,
                expires_at: height,
                approvals: vec![],
            };
            let message = action.signing_message(&chain, &council.members);
            action.approvals = (0..2u8)
                .map(|i| (i, Box::new(keys[usize::from(i)].sign(&message).unwrap())))
                .collect();
            action
        };
        (dir, db, overlay, act)
    }

    const fn dex_pause(blocks: u64) -> CouncilKind {
        CouncilKind::Pause {
            module: Module::Dex.tag(),
            blocks,
        }
    }

    const fn dex_resume() -> CouncilKind {
        CouncilKind::Resume {
            module: Module::Dex.tag(),
        }
    }

    /// The council's power is the breaker's; before 2026-11-17 a council
    /// resume wrote an expired record over a trip still in force.
    #[test]
    fn a_council_resume_does_not_lift_an_automatic_trip_in_force() {
        let (_dir, db, mut overlay, act) = rig(10);
        let trip =
            StateDB::trip_breaker(&mut overlay, Module::Dex, Invariant::PoolValuePerShare, 5);
        let err = db
            .apply_council(
                &mut overlay,
                &act(dex_resume(), 0, 6),
                BlockContext::at_height(6),
            )
            .unwrap_err();
        assert!(err.to_string().contains("invariant guard"), "{err}");
        assert!(db.require_module(&overlay, Module::Dex, 6).is_err());
        assert_eq!(db.breaker(&overlay, Module::Dex).unwrap(), Some(trip));
        // The refused action stays pooled and is proposed again. Once the trip
        // has run out there is nothing to end, so it is still refused, and it
        // neither spends the nonce nor starts the cooldown (review of PR #627).
        let late = db
            .apply_council(
                &mut overlay,
                &act(dex_resume(), 0, trip.until),
                BlockContext::at_height(trip.until),
            )
            .unwrap_err();
        assert!(late.to_string().contains("no pause in force"), "{late}");
        let stored = stored_council(&db, &overlay);
        assert_eq!(stored.nonce, 0);
        assert_eq!(stored.last_pause_end.get(&Module::Dex.tag()), None);
        db.apply_council(
            &mut overlay,
            &act(dex_pause(10), 0, trip.until),
            BlockContext::at_height(trip.until),
        )
        .unwrap();
    }

    #[test]
    fn a_council_pause_neither_shortens_nor_relabels_an_automatic_trip() {
        // Shorter than the trip: the trip stands as it was.
        let (_dir, db, mut overlay, act) = rig(10);
        let trip =
            StateDB::trip_breaker(&mut overlay, Module::Dex, Invariant::PoolValuePerShare, 5);
        db.apply_council(
            &mut overlay,
            &act(dex_pause(10), 0, 6),
            BlockContext::at_height(6),
        )
        .unwrap();
        assert_eq!(db.breaker(&overlay, Module::Dex).unwrap(), Some(trip));
        assert!(
            db.require_module(&overlay, Module::Dex, trip.until - 1)
                .is_err()
        );
        // CNL-6: the council record keeps the pause's own end
        // (16), not the trip's (5 + BREAKER_BLOCKS), and the cooldown runs
        // from it.
        let dex = Module::Dex.tag();
        assert_eq!(
            stored_council(&db, &overlay).last_pause_end.get(&dex),
            Some(&16)
        );
        let open_at = 16 + COUNCIL_RENEWAL_COOLDOWN_BLOCKS;
        let err = db
            .apply_council(
                &mut overlay,
                &act(dex_pause(10), 1, open_at - 1),
                BlockContext::at_height(open_at - 1),
            )
            .unwrap_err();
        assert!(err.to_string().contains("cooldown"), "{err}");
        db.apply_council(
            &mut overlay,
            &act(dex_pause(10), 1, open_at),
            BlockContext::at_height(open_at),
        )
        .unwrap();

        // Longer: the later end, under the guard's name, so a council resume
        // cannot lift it before then. Sized from BREAKER_BLOCKS, which moved
        // with the block time (#743), so the pause outlasts the trip.
        let (_dir, db, mut overlay, act) = rig(LONG_PAUSE);
        let trip =
            StateDB::trip_breaker(&mut overlay, Module::Dex, Invariant::PoolValuePerShare, 5);
        db.apply_council(
            &mut overlay,
            &act(dex_pause(LONG_PAUSE), 0, 6),
            BlockContext::at_height(6),
        )
        .unwrap();
        let held = db.breaker(&overlay, Module::Dex).unwrap().unwrap();
        let pause_end = 6 + LONG_PAUSE;
        assert!(pause_end > trip.until);
        assert_eq!((held.invariant, held.until), (trip.invariant, pause_end));
        let err = db
            .apply_council(
                &mut overlay,
                &act(dex_resume(), 1, 7),
                BlockContext::at_height(7),
            )
            .unwrap_err();
        assert!(err.to_string().contains("invariant guard"), "{err}");
        assert!(
            db.require_module(&overlay, Module::Dex, pause_end - 1)
                .is_err()
        );
        assert!(db.require_module(&overlay, Module::Dex, pause_end).is_ok());
    }

    /// A council pause longer than an automatic trip, whatever
    /// `BREAKER_BLOCKS` is.
    const LONG_PAUSE: u64 = BREAKER_BLOCKS + 200;

    /// Owner decision 2026-11-30 #19 (option B) and #20, CNL-6: a resume is
    /// refused while the trip's own window runs, and once it has run the
    /// council may end what is left, which is its own pause the trip absorbed.
    #[test]
    fn a_council_resume_ends_its_absorbed_pause_only_after_the_trip_window() {
        let (_dir, db, mut overlay, act) = rig(LONG_PAUSE);
        let trip =
            StateDB::trip_breaker(&mut overlay, Module::Dex, Invariant::PoolValuePerShare, 5);
        let guard_end = trip.tripped_at + BREAKER_BLOCKS;
        db.apply_council(
            &mut overlay,
            &act(dex_pause(LONG_PAUSE), 0, 6),
            BlockContext::at_height(6),
        )
        .unwrap();
        // One block before the guard's window ends: refused, nonce unspent.
        let err = db
            .apply_council(
                &mut overlay,
                &act(dex_resume(), 1, guard_end - 1),
                BlockContext::at_height(guard_end - 1),
            )
            .unwrap_err();
        assert!(err.to_string().contains("invariant guard"), "{err}");
        assert!(err.to_string().contains(&guard_end.to_string()), "{err}");
        assert_eq!(stored_council(&db, &overlay).nonce, 1);
        assert!(
            db.require_module(&overlay, Module::Dex, guard_end - 1)
                .is_err()
        );
        // At the window's end the guard's halt is over; the council's pause
        // still holds (to 6 + LONG_PAUSE), and the council may end it.
        assert!(db.require_module(&overlay, Module::Dex, guard_end).is_err());
        db.apply_council(
            &mut overlay,
            &act(dex_resume(), 1, guard_end),
            BlockContext::at_height(guard_end),
        )
        .unwrap();
        assert!(db.require_module(&overlay, Module::Dex, guard_end).is_ok());
        assert_eq!(
            stored_council(&db, &overlay)
                .last_pause_end
                .get(&Module::Dex.tag()),
            Some(&guard_end)
        );
    }

    /// An automatic trip rewrites the module's breaker record. Before
    /// 2026-11-14's review the cooldown was read from that record, so a trip
    /// during the cooldown let the council pause again at once.
    #[test]
    fn an_automatic_trip_does_not_reset_the_council_renewal_cooldown() {
        let (_dir, db, mut overlay, act) = rig(10);
        let pause = |nonce: u64, height: u64| act(dex_pause(10), nonce, height);
        db.apply_council(&mut overlay, &pause(0, 1), BlockContext::at_height(1))
            .unwrap();
        // The council pause ends at 11; an automatic trip lands at 20.
        StateDB::trip_breaker(&mut overlay, Module::Dex, Invariant::PoolValuePerShare, 20);
        let open_at = 11 + COUNCIL_RENEWAL_COOLDOWN_BLOCKS;
        let err = db
            .apply_council(
                &mut overlay,
                &pause(1, open_at - 1),
                BlockContext::at_height(open_at - 1),
            )
            .unwrap_err();
        assert!(err.to_string().contains("cooldown"), "{err}");
        db.apply_council(
            &mut overlay,
            &pause(1, open_at),
            BlockContext::at_height(open_at),
        )
        .unwrap();
    }

    /// The council record as staged.
    fn stored_council(db: &StateDB, overlay: &Overlay) -> CouncilRecord {
        CouncilRecord::decode(&db.record(overlay, COUNCIL_KEY).unwrap().unwrap()).unwrap()
    }

    /// CNL-3 with nothing in force: a resume of a module that is not halted
    /// is refused, so it cannot start the council's cooldown on that module.
    #[test]
    fn a_council_resume_with_nothing_in_force_is_refused_and_starts_no_cooldown() {
        let (_dir, db, mut overlay, act) = rig(10);
        let err = db
            .apply_council(
                &mut overlay,
                &act(dex_resume(), 0, 8),
                BlockContext::at_height(8),
            )
            .unwrap_err();
        assert!(err.to_string().contains("no pause in force"), "{err}");
        let stored = stored_council(&db, &overlay);
        assert_eq!(
            (stored.nonce, stored.last_pause_end.get(&Module::Dex.tag())),
            (0, None)
        );
        // A pause in force can still be ended early, and the cooldown runs
        // from the resume.
        db.apply_council(
            &mut overlay,
            &act(dex_pause(10), 0, 8),
            BlockContext::at_height(8),
        )
        .unwrap();
        db.apply_council(
            &mut overlay,
            &act(dex_resume(), 1, 9),
            BlockContext::at_height(9),
        )
        .unwrap();
        assert!(db.require_module(&overlay, Module::Dex, 9).is_ok());
        assert_eq!(
            stored_council(&db, &overlay)
                .last_pause_end
                .get(&Module::Dex.tag()),
            Some(&9)
        );
    }

    #[test]
    fn every_member_key_carries_a_council_suite() {
        // NEW-2: record v2 is `.. n (suite key)*`; the suite after the count.
        let r = CouncilRecord {
            threshold: 1,
            max_pause_blocks: 1,
            nonce: 0,
            expires_at_height: TERM,
            members: vec![[7; PUBLIC_KEY_LEN]],
            pending: None,
            last_sunset_at: None,
            last_pause_end: BTreeMap::new(),
        };
        let bytes = r.encode();
        let suite_at = 1 + 1 + 8 + 8 + 8 + 8;
        assert_eq!(bytes[0], 4, "record version");
        assert_eq!(bytes[suite_at], 0x10, "ML-DSA-65");
        let mut forged = bytes.clone();
        forged[suite_at] = 0x11;
        assert!(CouncilRecord::decode(&forged).is_err());
        let mut v1 = bytes;
        v1[0] = 1;
        assert!(
            CouncilRecord::decode(&v1).is_err(),
            "the suite-less v1 layout"
        );
    }

    #[test]
    fn an_approval_names_a_council_suite_or_does_not_decode() {
        use crate::core::council_payload::{CouncilAction, CouncilKind};
        let action = CouncilAction {
            kind: CouncilKind::Resume { module: 1 },
            nonce: 4,
            expires_at: 100,
            approvals: vec![(0, Box::new([9; crate::crypto::SIGNATURE_LENGTH]))],
        };
        let mut buf = Vec::new();
        action.encode_into(&mut buf);
        // kind(1) module(1) nonce(8) expires_at(8) n(8) member(1), then the
        // suite.
        let suite_at = 1 + 1 + 8 + 8 + 8 + 1;
        assert_eq!(buf[suite_at], 0x10);
        let decode = |b: &[u8]| CouncilAction::decode(&mut crate::core::codec::ByteReader::new(b));
        assert_eq!(decode(&buf).unwrap(), action);
        buf[suite_at] = 0x21;
        assert!(decode(&buf).is_err());
    }
}
