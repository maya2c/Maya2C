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
//! - a council resume starts the council's cooldown on the module. Today a
//!   council pause or resume also overwrites an automatic trip of the module;
//!   owner decision 2026-11-30 #19/#20 (no council action lifts a trip in
//!   force) replaces that with PR #627 (L6.4), so it is a known gap, not a
//!   design;
//! - it is recorded under the governance prefix, so it is in the state root
//!   and every node enforces it identically.
//!
//! A rotation (founder audit Q8) needs a quorum of the council in force and an
//! acceptance signed by every new member. It waits in the record, public, for
//! at least `COUNCIL_ROTATION_LEAD_BLOCKS`; [`CouncilRecord::at`] makes it the
//! council from its activation height (ADR-082 amendment, 2026-11-14). It
//! cannot recover a council that has lost its quorum: that still takes a
//! re-genesis. It cannot weaken the council past a compiled floor (owner
//! decision 2026-11-30 #18, CNL-5): at least three members, a threshold no
//! lower than the smaller of the one in force and the genesis one, and at
//! most one lower per rotation. The genesis threshold is kept beside the
//! record ([`COUNCIL_GENESIS_THRESHOLD_KEY`]) for that check.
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
use crate::state::upgrades::{
    COUNCIL_SUNSET_LEAD_BLOCKS, EffectiveSchedule, ScheduleRequest, SunsetSpec,
};
use crate::upgrade::FeatureSet;
use maya_governance::limits::{
    COUNCIL_RENEWAL_COOLDOWN_BLOCKS, COUNCIL_ROTATION_LEAD_BLOCKS, MAX_SCHEDULE_HORIZON_BLOCKS,
};

/// The council record, under the governance prefix.
pub const COUNCIL_KEY: &[u8] = b"g:council";

/// The genesis council's threshold, written once at genesis and never again:
/// the rotation floor (CNL-5) is measured against it. A record of its own
/// rather than a council record field, so the record layouts (versions 2 and
/// 3, pinned by known answers) stay as they are.
pub const COUNCIL_GENESIS_THRESHOLD_KEY: &[u8] = b"g:council-genesis";

/// Layout version of the genesis threshold record: `1 threshold`.
const GENESIS_THRESHOLD_VERSION: u8 = 1;

/// Encodes the genesis threshold record.
#[must_use]
pub fn encode_genesis_threshold(threshold: u8) -> Vec<u8> {
    vec![GENESIS_THRESHOLD_VERSION, threshold]
}

/// Decodes the genesis threshold record.
///
/// # Errors
///
/// [`NodeError::Decode`] for any other length or version.
pub fn decode_genesis_threshold(bytes: &[u8]) -> Result<u8> {
    match bytes {
        [GENESIS_THRESHOLD_VERSION, threshold] => Ok(*threshold),
        _ => Err(NodeError::Decode(
            "council genesis threshold record".to_string(),
        )),
    }
}

/// The council as the state holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CouncilRecord {
    /// Approvals an action needs.
    pub threshold: u8,
    /// Longest pause one action may impose.
    pub max_pause_blocks: u64,
    /// The next action's nonce.
    pub nonce: u64,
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
/// rotated: 2 since NEW-2 added a suite byte per member.
const RECORD_VERSION: u8 = 2;

/// Record format version once any of the later fields is set: the version 2
/// base, then the last sunset, the pending rotation and the pause ends
/// (founder audit Q7/Q8). One version per layout, so byte 0 alone names it.
const RECORD_VERSION_EXTENDED: u8 = 3;

impl CouncilRecord {
    /// Encodes the record.
    ///
    /// Version 2 when none of the later fields is set, so a council that
    /// never acted keeps the bytes (and the genesis root) NEW-2 gave it;
    /// version 3 otherwise. One form per value: a version 3 record with every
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
                return Err(NodeError::Decode("council record: empty version 3".into()));
            }
        }
        r.finish()?;
        Ok(Self {
            threshold,
            max_pause_blocks,
            nonce,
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

impl StateDB {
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
    /// No council, a stale nonce, too few valid distinct approvals, an
    /// unknown module, or a pause longer than the council may impose.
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
                let genesis_threshold = self
                    .record(overlay, COUNCIL_GENESIS_THRESHOLD_KEY)?
                    .map(|bytes| decode_genesis_threshold(&bytes))
                    .transpose()?;
                return Self::schedule_rotation(
                    overlay,
                    council,
                    genesis_threshold,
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
            CouncilKind::Resume { .. } => BreakerRecord {
                module,
                invariant: Invariant::CouncilPause,
                tripped_at: context.height,
                until: context.height,
            },
        };
        StateDB::put_record(overlay, guard_key(module), record.encode().to_vec());
        council.last_pause_end.insert(module_tag, record.until);
        council.nonce = council.nonce.saturating_add(1);
        StateDB::put_record(overlay, COUNCIL_KEY.to_vec(), council.encode());
        Ok(())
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
    /// pending one, must clear the lead from this block, and must keep the
    /// compiled floor against the threshold in force and the genesis one
    /// (owner decision 2026-11-30 #18, CNL-5).
    fn schedule_rotation(
        overlay: &mut Overlay,
        mut council: CouncilRecord,
        genesis_threshold: Option<u8>,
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
        // A quorum approves its own successor, so without a floor a 2-of-3
        // council could hand itself to one key. `council` is the council in
        // force at this height, so a pending rotation that has not taken over
        // does not count as the current threshold. Fail closed: a council
        // with no genesis threshold on record cannot rotate at all.
        let Some(genesis_threshold) = genesis_threshold else {
            return refuse(
                "no genesis threshold is on record, so the floor cannot be checked".into(),
            );
        };
        if let Err(why) = maya_governance::council_floor::check_rotation_floor(
            genesis_threshold,
            council.threshold,
            rotation.threshold,
            rotation.members.len(),
        ) {
            return refuse(why.to_string());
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

    #[test]
    fn the_record_round_trips() {
        let r = CouncilRecord {
            threshold: 2,
            max_pause_blocks: 600,
            nonce: 3,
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
            2,
            "no rotation, no sunset: the version 2 base"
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
        assert_eq!(extended.encode()[0], 3, "extended: version 3");
        // Version 3 with every later field empty would be a second form of a
        // version 2 record, and is refused; so is the base with a tail.
        let mut empty_v3 = r.encode();
        empty_v3[0] = 3;
        empty_v3.extend_from_slice(&[0; 1 + 8 + 1 + 8]);
        let err = CouncilRecord::decode(&empty_v3).unwrap_err();
        assert!(err.to_string().contains("empty version 3"), "{err}");
        let mut base_with_tail = extended.encode();
        base_with_tail[0] = 2;
        assert!(CouncilRecord::decode(&base_with_tail).is_err());
        // Flag 0 with a non-zero height would be a second form too.
        let only_pause = CouncilRecord {
            last_pause_end: BTreeMap::from([(Module::Dex.tag(), 40)]),
            ..r.clone()
        };
        let mut stray = only_pause.encode();
        assert_eq!(stray[0], 3);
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

    // Known answers for the council record (CNL-4), computed by a separate
    // model written from spec/03, not by `encode`; see the matching block in
    // `core::council_payload::tests`. A change here is a consensus change.

    fn kat_record() -> CouncilRecord {
        CouncilRecord {
            threshold: 2,
            max_pause_blocks: 600,
            nonce: 3,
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
    fn the_genesis_threshold_record_has_one_form() {
        // CNL-5's anchor: `1 threshold`, two bytes, nothing else decodes.
        assert_eq!(encode_genesis_threshold(2), vec![1, 2]);
        assert_eq!(decode_genesis_threshold(&[1, 2]).unwrap(), 2);
        for bad in [&[][..], &[1][..], &[2, 2][..], &[1, 2, 0][..]] {
            assert!(decode_genesis_threshold(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn known_answer_record_version_2() {
        let bytes = kat_record().encode();
        assert_eq!(bytes.len(), 5885);
        // version 2, threshold 2, max_pause 600, nonce 3, n = 3, first suite.
        assert_eq!(
            hex::encode(&bytes[..1 + 1 + 8 + 8 + 8 + 1]),
            concat!(
                "02",
                "02",
                "5802000000000000",
                "0300000000000000",
                "0300000000000000",
                "10",
            )
        );
        assert_eq!(
            blake3::hash(&bytes).to_hex().as_str(),
            "7077e1bdebbc69f04b855a4a0806f76c8ccc7fee51abd6ff7d64b86aa605b990"
        );
        assert_eq!(CouncilRecord::decode(&bytes).unwrap(), kat_record());
    }

    #[test]
    fn known_answer_record_version_3() {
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
        assert_eq!(bytes.len(), 7891);
        assert_eq!(bytes[0], 3);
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
            "e5a0dbaf88ff17796eff9fd390c9fa9ec83c8d1d69cf4886edfa5f39bfde2311"
        );
        assert_eq!(CouncilRecord::decode(&bytes).unwrap(), record);
    }

    #[test]
    fn a_pending_rotation_takes_over_at_its_activation_and_not_before() {
        let r = CouncilRecord {
            threshold: 2,
            max_pause_blocks: 600,
            nonce: 3,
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

    /// An automatic trip rewrites the module's breaker record. Before
    /// 2026-11-14's review the cooldown was read from that record, so a trip
    /// during the cooldown let the council pause again at once.
    #[test]
    fn an_automatic_trip_does_not_reset_the_council_renewal_cooldown() {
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
            max_pause_blocks: 10,
            nonce: 0,
            members: keys.iter().map(|k| k.verifying_key().to_bytes()).collect(),
            pending: None,
            last_sunset_at: None,
            last_pause_end: BTreeMap::new(),
        };
        StateDB::put_record(&mut overlay, COUNCIL_KEY.to_vec(), council.encode());
        let pause = |nonce: u64| {
            let mut action = CouncilAction {
                kind: CouncilKind::Pause {
                    module: Module::Dex.tag(),
                    blocks: 10,
                },
                nonce,
                approvals: vec![],
            };
            let message = action.signing_message(&chain, &council.members);
            action.approvals = (0..2u8)
                .map(|i| (i, Box::new(keys[usize::from(i)].sign(&message).unwrap())))
                .collect();
            action
        };
        db.apply_council(&mut overlay, &pause(0), BlockContext::at_height(1))
            .unwrap();
        // The council pause ends at 11; an automatic trip lands at 20.
        StateDB::trip_breaker(&mut overlay, Module::Dex, Invariant::PoolValuePerShare, 20);
        let open_at = 11 + COUNCIL_RENEWAL_COOLDOWN_BLOCKS;
        let err = db
            .apply_council(
                &mut overlay,
                &pause(1),
                BlockContext::at_height(open_at - 1),
            )
            .unwrap_err();
        assert!(err.to_string().contains("cooldown"), "{err}");
        db.apply_council(&mut overlay, &pause(1), BlockContext::at_height(open_at))
            .unwrap();
    }

    /// CNL-3: a council resume sets the module's cooldown from its own height,
    /// whatever the breaker record held (review of PR #544, 2026-11-30: this
    /// half of the rule had no test). That the resume also lifts the
    /// automatic trip is the behaviour before PR #627 (L6.4), which refuses
    /// it under owner decision 2026-11-30 #19/#20 and changes this test.
    #[test]
    fn a_council_resume_of_an_automatic_trip_starts_the_council_cooldown() {
        let dir = tempfile::TempDir::new().unwrap();
        let db = StateDB::open(dir.path()).unwrap();
        let chain = ChainTag::from_genesis([8; 32]);
        db.bind_chain(chain).unwrap();
        let keys: Vec<_> = (0..3u8)
            .map(|i| crate::crypto::keys::signing_key_from_seed(&[0x50 + i; 32]).unwrap())
            .collect();
        let mut overlay = Overlay::default();
        let council = CouncilRecord {
            threshold: 2,
            max_pause_blocks: 10,
            nonce: 0,
            members: keys.iter().map(|k| k.verifying_key().to_bytes()).collect(),
            pending: None,
            last_sunset_at: None,
            last_pause_end: BTreeMap::new(),
        };
        StateDB::put_record(&mut overlay, COUNCIL_KEY.to_vec(), council.encode());
        let act = |kind: CouncilKind, nonce: u64| {
            let mut action = CouncilAction {
                kind,
                nonce,
                approvals: vec![],
            };
            let message = action.signing_message(&chain, &council.members);
            action.approvals = (0..2u8)
                .map(|i| (i, Box::new(keys[usize::from(i)].sign(&message).unwrap())))
                .collect();
            action
        };
        let dex = Module::Dex.tag();
        StateDB::trip_breaker(&mut overlay, Module::Dex, Invariant::PoolValuePerShare, 5);
        db.apply_council(
            &mut overlay,
            &act(CouncilKind::Resume { module: dex }, 0),
            BlockContext::at_height(8),
        )
        .unwrap();
        let stored =
            CouncilRecord::decode(&db.record(&overlay, COUNCIL_KEY).unwrap().unwrap()).unwrap();
        assert_eq!(stored.last_pause_end.get(&dex), Some(&8));
        let pause = || CouncilKind::Pause {
            module: dex,
            blocks: 10,
        };
        let open_at = 8 + COUNCIL_RENEWAL_COOLDOWN_BLOCKS;
        let err = db
            .apply_council(
                &mut overlay,
                &act(pause(), 1),
                BlockContext::at_height(open_at - 1),
            )
            .unwrap_err();
        assert!(err.to_string().contains("cooldown"), "{err}");
        db.apply_council(
            &mut overlay,
            &act(pause(), 1),
            BlockContext::at_height(open_at),
        )
        .unwrap();
    }

    #[test]
    fn every_member_key_carries_a_council_suite() {
        // NEW-2: record v2 is `.. n (suite key)*`; the suite after the count.
        let r = CouncilRecord {
            threshold: 1,
            max_pause_blocks: 1,
            nonce: 0,
            members: vec![[7; PUBLIC_KEY_LEN]],
            pending: None,
            last_sunset_at: None,
            last_pause_end: BTreeMap::new(),
        };
        let bytes = r.encode();
        let suite_at = 1 + 1 + 8 + 8 + 8;
        assert_eq!(bytes[0], 2, "record version");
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
            approvals: vec![(0, Box::new([9; crate::crypto::SIGNATURE_LENGTH]))],
        };
        let mut buf = Vec::new();
        action.encode_into(&mut buf);
        // kind(1) module(1) nonce(8) n(8) member(1), then the suite.
        let suite_at = 1 + 1 + 8 + 8 + 1;
        assert_eq!(buf[suite_at], 0x10);
        let decode = |b: &[u8]| CouncilAction::decode(&mut crate::core::codec::ByteReader::new(b));
        assert_eq!(decode(&buf).unwrap(), action);
        buf[suite_at] = 0x21;
        assert!(decode(&buf).is_err());
    }
}
