//! Beacon frame version 1 — `spec/07-networking.md` §"Beacon frame", BCN-1 ..
//! BCN-8 (hooks X8 and X21, ADR-173).
//!
//! A host verifier for the hash-only checkpoint beacon. It depends on nothing
//! but `blake3`, so a receiver that cannot run ML-DSA can still follow
//! finality: every check here is a BLAKE3 derive-key call over fixed-length
//! inputs. Written from the spec text; the node does not emit beacon frames
//! yet, so nothing here is compared with node code.
//!
//! Time (BCN-6) enters only as numbers the caller passes in: the receiver's
//! clock reading when it recorded a frame, its reading now, and its bound on
//! its own clock error. The committed schedule (BCN-2) turns those into the
//! one question that makes a tag mean anything — did the frame arrive before
//! the key under it could be public? A recorded frame replayed later is not a
//! proof to anyone.
//!
//! Receiver work is bounded: a chain holds at most [`MAX_LENGTH`] keys, a key
//! is checked from the receiver's nearest verified [`Anchor`], a key the
//! schedule says cannot be public yet is ignored without hashing, and each
//! distinct disclosure is hashed at most once per entry.

use std::collections::BTreeSet;

/// BCN-1: the only frame version this module decodes.
pub const FRAME_VERSION: u8 = 1;
/// BCN-2: the longest chain an opening may commit to, 2^22 slots. It bounds
/// the one walk a receiver with no cached anchor makes from the tip; at a
/// 10-second interval the chain lasts 485 days.
pub const MAX_LENGTH: u32 = 1 << 22;
/// BCN-1: `version ‖ epoch ‖ height ‖ block_id ‖ rules_digest ‖ slot ‖ lag ‖ count`.
pub const HEADER_LEN: usize = 1 + 8 + 8 + 32 + 32 + 4 + 1 + 1;
/// BCN-1: the header bytes a tag commits to — everything before the count.
const STATEMENT_HEADER_LEN: usize = HEADER_LEN - 1;
/// BCN-4: tag length in bytes.
pub const TAG_LEN: usize = 16;
/// BCN-1: `validator (u32 LE) ‖ tag[16] ‖ disclosed_key[32]`.
pub const ENTRY_LEN: usize = 4 + TAG_LEN + 32;

/// spec/11 R11: the one domain every beacon hash is derived under. A role
/// byte, first in every input, keeps the four uses apart.
pub const DOMAIN: &str = "maya2c.beacon-checkpoint.v1";
const ROLE_STEP: u8 = 0x01;
const ROLE_TAG: u8 = 0x02;
const ROLE_STATEMENT: u8 = 0x03;
const ROLE_COMMIT: u8 = 0x04;

/// A decoding refusal, named by the rule it breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// BCN-1: fewer bytes than the header and its entries need.
    Truncated,
    /// BCN-1: bytes after the last entry.
    Trailing,
    /// BCN-1: a version other than 1.
    Version(u8),
    /// BCN-1: slot 0 is the committed tip, never a tagged slot.
    ZeroSlot,
    /// BCN-1: a lag of 0 would disclose a key in the frame it tags.
    ZeroLag,
    /// BCN-1: a frame with no entries.
    Empty,
    /// BCN-1: entries not in strictly ascending validator order.
    Order,
}

/// One validator's line in a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Committee index, four bytes as in CON-21.
    pub validator: u32,
    /// BCN-4: this slot's tag under the validator's slot key.
    pub tag: [u8; TAG_LEN],
    /// BCN-5: the validator's key for slot `disclosed_slot()`.
    pub disclosed_key: [u8; 32],
}

/// A beacon frame, version 1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// Staking epoch of the committee.
    pub epoch: u64,
    /// Checkpoint height.
    pub height: u64,
    /// Block id at that height (CON-2).
    pub block_id: [u8; 32],
    /// The rules digest the checkpoint names (hook X12).
    pub rules_digest: [u8; 32],
    /// Hash-chain position of the keys that made the tags; at least 1.
    pub slot: u32,
    /// How many slots later each key is disclosed; at least 1.
    pub lag: u8,
    /// Strictly ascending by validator; at most 255.
    pub entries: Vec<Entry>,
}

impl Frame {
    /// BCN-5: the slot whose keys this frame discloses, `slot − lag`, or 0 (the
    /// committed tip) while `slot ≤ lag`.
    #[must_use]
    pub fn disclosed_slot(&self) -> u32 {
        self.slot.saturating_sub(u32::from(self.lag))
    }

    /// BCN-1: the header without its count byte.
    fn statement_header(&self) -> [u8; STATEMENT_HEADER_LEN] {
        let mut out = [0u8; STATEMENT_HEADER_LEN];
        out[0] = FRAME_VERSION;
        out[1..9].copy_from_slice(&self.epoch.to_le_bytes());
        out[9..17].copy_from_slice(&self.height.to_le_bytes());
        out[17..49].copy_from_slice(&self.block_id);
        out[49..81].copy_from_slice(&self.rules_digest);
        out[81..85].copy_from_slice(&self.slot.to_le_bytes());
        out[85] = self.lag;
        out
    }

    /// BCN-1: the frame's bytes. `None` if it has no entries, more than 255,
    /// or entries out of order — the frames `decode` refuses are never written.
    #[must_use]
    pub fn encode(&self) -> Option<Vec<u8>> {
        let count = u8::try_from(self.entries.len()).ok()?;
        if count == 0 || self.slot == 0 || self.lag == 0 || !ascending(&self.entries) {
            return None;
        }
        let mut out = Vec::with_capacity(HEADER_LEN + ENTRY_LEN * self.entries.len());
        out.extend_from_slice(&self.statement_header());
        out.push(count);
        for e in &self.entries {
            out.extend_from_slice(&e.validator.to_le_bytes());
            out.extend_from_slice(&e.tag);
            out.extend_from_slice(&e.disclosed_key);
        }
        Some(out)
    }

    /// BCN-1: strict decode — one encoding per frame.
    ///
    /// # Errors
    /// The [`DecodeError`] naming the first rule the bytes break.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() < HEADER_LEN {
            return Err(DecodeError::Truncated);
        }
        if bytes[0] != FRAME_VERSION {
            return Err(DecodeError::Version(bytes[0]));
        }
        let slot = u32::from_le_bytes(take(bytes, 81));
        let lag = bytes[85];
        let count = usize::from(bytes[86]);
        if slot == 0 {
            return Err(DecodeError::ZeroSlot);
        }
        if lag == 0 {
            return Err(DecodeError::ZeroLag);
        }
        if count == 0 {
            return Err(DecodeError::Empty);
        }
        let want = HEADER_LEN + ENTRY_LEN * count;
        if bytes.len() < want {
            return Err(DecodeError::Truncated);
        }
        if bytes.len() > want {
            return Err(DecodeError::Trailing);
        }
        // The length check above leaves no remainder.
        let (chunks, _) = bytes[HEADER_LEN..].as_chunks::<ENTRY_LEN>();
        let entries: Vec<Entry> = chunks
            .iter()
            .map(|c| Entry {
                validator: u32::from_le_bytes(take(c, 0)),
                tag: take(c, 4),
                disclosed_key: take(c, 4 + TAG_LEN),
            })
            .collect();
        if !ascending(&entries) {
            return Err(DecodeError::Order);
        }
        Ok(Self {
            epoch: u64::from_le_bytes(take(bytes, 1)),
            height: u64::from_le_bytes(take(bytes, 9)),
            block_id: take(bytes, 17),
            rules_digest: take(bytes, 49),
            slot,
            lag,
            entries,
        })
    }

    /// BCN-4: `derive(DOMAIN, 0x03 ‖ chain_tag ‖ header without count)`. The
    /// chain tag is bound here, not carried: a receiver knows its chain.
    #[must_use]
    pub fn statement(&self, chain_tag: &[u8; 32]) -> [u8; 32] {
        derive(&[&[ROLE_STATEMENT], chain_tag, &self.statement_header()])
    }
}

fn take<const N: usize>(bytes: &[u8], at: usize) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes[at..at + N]);
    out
}

fn ascending(entries: &[Entry]) -> bool {
    entries.windows(2).all(|w| w[0].validator < w[1].validator)
}

fn derive(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key(DOMAIN);
    for p in parts {
        h.update(p);
    }
    *h.finalize().as_bytes()
}

/// BCN-3: one step down the chain, `k[s−1] = derive(DOMAIN, 0x01 ‖ chain_tag ‖ k[s])`.
/// The chain tag is in every step, so one secret used on two networks gives
/// two unrelated chains, and a key disclosed on a testnet says nothing about
/// mainnet keys.
#[must_use]
pub fn step(chain_tag: &[u8; 32], key: &[u8; 32]) -> [u8; 32] {
    derive(&[&[ROLE_STEP], chain_tag, key])
}

/// `steps` applications of [`step`] to `key`.
fn walk(chain_tag: &[u8; 32], key: &[u8; 32], steps: u32) -> [u8; 32] {
    let mut k = *key;
    for _ in 0..steps {
        k = step(chain_tag, &k);
    }
    k
}

/// BCN-3: a point of a member's chain the receiver has already verified —
/// the tip at slot 0, or a later key it admitted. Checks start here, so the
/// steps hashed are the distance from the anchor, not from the tip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Anchor {
    /// Slot of the anchored key.
    pub slot: u32,
    /// The key.
    pub key: [u8; 32],
}

/// BCN-3: `key` is the chain's key for `slot`, judged from `anchor`: above
/// it, `slot − anchor.slot` steps from `key` reach the anchor; below it,
/// `anchor.slot − slot` steps from the anchor reach `key`.
#[must_use]
pub fn key_reaches(chain_tag: &[u8; 32], anchor: &Anchor, slot: u32, key: &[u8; 32]) -> bool {
    match slot.checked_sub(anchor.slot) {
        Some(up) => walk(chain_tag, key, up) == anchor.key,
        None => walk(chain_tag, &anchor.key, anchor.slot - slot) == *key,
    }
}

/// BCN-4: `derive(DOMAIN, 0x02 ‖ k[slot] ‖ statement ‖ validator (u32 LE))`,
/// first 16 bytes.
#[must_use]
pub fn tag(slot_key: &[u8; 32], statement: &[u8; 32], validator: u32) -> [u8; TAG_LEN] {
    let full = derive(&[&[ROLE_TAG], slot_key, statement, &validator.to_le_bytes()]);
    take(&full, 0)
}

/// BCN-2: what a validator's `beacon_commit` opens to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Opening {
    /// Last usable slot, `1 ..= MAX_LENGTH`; the chain holds `length + 1` keys.
    pub length: u32,
    /// The lag every frame of this chain uses; at least 1.
    pub lag: u8,
    /// Unix time, in seconds, at which the window of slot 0 opens.
    pub start: u64,
    /// Seconds per slot; at least 1. Slot `s`'s window is
    /// `[start + s·interval, start + (s+1)·interval)`.
    pub interval: u32,
    /// `k[0]`.
    pub tip: [u8; 32],
    /// Root of the few-time key tree for the transferable certificate, a later
    /// frame version; zero until that version is written.
    pub few_time_root: [u8; 32],
}

/// BCN-2: an opening a receiver refuses before using it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpeningError {
    /// `length` is 0 or above [`MAX_LENGTH`].
    Length,
    /// `lag` is 0.
    ZeroLag,
    /// `interval` is 0.
    ZeroInterval,
}

impl Opening {
    /// BCN-2: `derive(DOMAIN, 0x04 ‖ chain_tag ‖ length (u32) ‖ lag ‖ start (u64)
    /// ‖ interval (u32) ‖ tip ‖ few_time_root)`. The validator index is not
    /// committed: it changes with the committee, the commitment does not.
    #[must_use]
    pub fn commit(&self, chain_tag: &[u8; 32]) -> [u8; 32] {
        derive(&[
            &[ROLE_COMMIT],
            chain_tag,
            &self.length.to_le_bytes(),
            &[self.lag],
            &self.start.to_le_bytes(),
            &self.interval.to_le_bytes(),
            &self.tip,
            &self.few_time_root,
        ])
    }

    /// BCN-2: the bounds a receiver checks before using the opening.
    ///
    /// # Errors
    /// The first bound the opening breaks.
    pub fn check(&self) -> Result<(), OpeningError> {
        if self.length == 0 || self.length > MAX_LENGTH {
            return Err(OpeningError::Length);
        }
        if self.lag == 0 {
            return Err(OpeningError::ZeroLag);
        }
        if self.interval == 0 {
            return Err(OpeningError::ZeroInterval);
        }
        Ok(())
    }

    /// BCN-5, BCN-6: the first second at which `k[slot]` may be public — the
    /// opening of slot `slot + lag`'s window. In `u128`, so no committed
    /// schedule overflows.
    #[must_use]
    pub fn disclosure_time(&self, slot: u32) -> u128 {
        let slots = u128::from(slot) + u128::from(self.lag);
        u128::from(self.start) + slots * u128::from(self.interval)
    }
}

/// A committee member as a receiver knows it: index, stake, the opening it
/// checked against the member's `beacon_commit`, and its verified anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Member {
    /// Committee index.
    pub validator: u32,
    /// Stake weight.
    pub weight: u64,
    /// Checked opening of the member's commitment.
    pub opening: Opening,
    /// BCN-3: the receiver's nearest verified key of this chain.
    pub anchor: Anchor,
}

impl Member {
    /// A member anchored at its tip, as a receiver first knows it.
    #[must_use]
    pub fn new(validator: u32, weight: u64, opening: Opening) -> Self {
        Self {
            validator,
            weight,
            opening,
            anchor: Anchor {
                slot: 0,
                key: opening.tip,
            },
        }
    }
}

/// A key a receiver learned after it recorded the frame being judged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Disclosed {
    /// Committee index.
    pub validator: u32,
    /// Slot the key is for.
    pub slot: u32,
    /// The key.
    pub key: [u8; 32],
}

/// A frame and the receiver's clock reading, Unix seconds, when it arrived.
#[derive(Clone, Copy, Debug)]
pub struct Recorded<'a> {
    /// The frame.
    pub frame: &'a Frame,
    /// Clock reading on arrival.
    pub at: u64,
}

/// How one entry fared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryStatus {
    /// BCN-4 holds: the tag is the slot key's.
    Verified,
    /// No committee member has this index.
    UnknownValidator,
    /// BCN-2: the member's opening breaks a bound.
    BadOpening,
    /// BCN-2: the frame's lag is not the one the member committed to.
    LagMismatch,
    /// BCN-3: the slot is past the member's chain.
    BeyondChain,
    /// BCN-6: the frame arrived when, by the receiver's clock and its error
    /// bound, the key under the tag could already be public.
    Late,
    /// No usable disclosed key at or above the slot yet; judge again later.
    Pending,
    /// Every key offered for this member fails BCN-3.
    BadKey,
    /// BCN-4 fails: the key is good and the tag is not its.
    BadTag,
    /// BCN-8: the tag verifies, and so does this member's tag in another frame
    /// for the same slot stating something else.
    Equivocated,
}

/// What [`Receiver::finality`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    /// One status per entry, in frame order.
    pub entries: Vec<EntryStatus>,
    /// Stake of the verified entries.
    pub weight: u128,
    /// BCN-7: `weight ≥ W − f`, `f = (W − 1) / 3` — the DAG-BFT quorum.
    pub is_final: bool,
}

/// A receiver's view: its chain, the epoch's whole committee (so `W` is its
/// total stake), the keys it learned after recording the frames it judges,
/// and its clock. `disclosed` may come from later frames or any other carrier.
#[derive(Clone, Copy, Debug)]
pub struct Receiver<'a> {
    /// The receiver's chain tag (BCN-4).
    pub chain_tag: [u8; 32],
    /// The epoch's committee.
    pub members: &'a [Member],
    /// Keys learned after the judged frames were recorded (BCN-6).
    pub disclosed: &'a [Disclosed],
    /// Clock reading now, Unix seconds.
    pub now: u64,
    /// The receiver's bound on its clock error, seconds.
    pub clock_error: u64,
}

impl Receiver<'_> {
    fn member(&self, validator: u32) -> Option<&Member> {
        self.members.iter().find(|m| m.validator == validator)
    }

    /// BCN-2 .. BCN-6 for one entry.
    fn judge(&self, rec: &Recorded<'_>, statement: &[u8; 32], entry: &Entry) -> EntryStatus {
        let frame = rec.frame;
        let Some(member) = self.member(entry.validator) else {
            return EntryStatus::UnknownValidator;
        };
        let opening = &member.opening;
        if opening.check().is_err() {
            return EntryStatus::BadOpening;
        }
        if frame.lag != opening.lag {
            return EntryStatus::LagMismatch;
        }
        if frame.slot > opening.length {
            return EntryStatus::BeyondChain;
        }
        let error = u128::from(self.clock_error);
        if u128::from(rec.at) + error >= opening.disclosure_time(frame.slot) {
            return EntryStatus::Late;
        }
        let latest = u128::from(self.now) + error;
        let mut tried: BTreeSet<(u32, [u8; 32])> = BTreeSet::new();
        let mut offered = false;
        for d in self
            .disclosed
            .iter()
            .filter(|d| d.validator == entry.validator && d.slot >= frame.slot)
        {
            let beyond = d.slot > opening.length;
            // BCN-6: a key the schedule says nobody can have yet is ignored
            // unhashed, so a forged far-future slot costs nothing.
            if !beyond && opening.disclosure_time(d.slot) > latest {
                continue;
            }
            offered = true;
            // BCN-3: past the chain is no key of it; a repeat is hashed once.
            if beyond || !tried.insert((d.slot, d.key)) {
                continue;
            }
            if !key_reaches(&self.chain_tag, &member.anchor, d.slot, &d.key) {
                continue;
            }
            let k = walk(&self.chain_tag, &d.key, d.slot - frame.slot);
            return if tag(&k, statement, entry.validator) == entry.tag {
                EntryStatus::Verified
            } else {
                EntryStatus::BadTag
            };
        }
        if offered {
            EntryStatus::BadKey
        } else {
            EntryStatus::Pending
        }
    }

    /// BCN-2 .. BCN-6: one status per entry, before any BCN-8 exclusion.
    #[must_use]
    pub fn statuses(&self, rec: &Recorded<'_>) -> Vec<EntryStatus> {
        let statement = rec.frame.statement(&self.chain_tag);
        rec.frame
            .entries
            .iter()
            .map(|e| self.judge(rec, &statement, e))
            .collect()
    }

    /// BCN-8: the validators whose tags verify in both frames when the frames
    /// share a slot and state different checkpoints. A frame copied with its
    /// header changed names nobody: its tags fail. So does one made after the
    /// key was out: it arrives [`EntryStatus::Late`].
    #[must_use]
    pub fn equivocators(&self, a: &Recorded<'_>, b: &Recorded<'_>) -> Vec<u32> {
        if !conflicting(a.frame, b.frame, &self.chain_tag) {
            return Vec::new();
        }
        let verified = |rec: &Recorded<'_>| -> BTreeSet<u32> {
            rec.frame
                .entries
                .iter()
                .zip(self.statuses(rec))
                .filter(|(_, s)| *s == EntryStatus::Verified)
                .map(|(e, _)| e.validator)
                .collect()
        };
        verified(a).intersection(&verified(b)).copied().collect()
    }

    /// BCN-7 with BCN-8: judge `rec`, excluding every validator that
    /// equivocated between it and any frame in `others`.
    #[must_use]
    pub fn finality(&self, rec: &Recorded<'_>, others: &[Recorded<'_>]) -> Verdict {
        let excluded: BTreeSet<u32> = others
            .iter()
            .flat_map(|o| self.equivocators(rec, o))
            .collect();
        let mut weight: u128 = 0;
        let entries = rec
            .frame
            .entries
            .iter()
            .zip(self.statuses(rec))
            .map(|(e, status)| {
                if status != EntryStatus::Verified {
                    return status;
                }
                if excluded.contains(&e.validator) {
                    return EntryStatus::Equivocated;
                }
                weight += u128::from(self.member(e.validator).map_or(0, |m| m.weight));
                status
            })
            .collect();
        let total: u128 = self.members.iter().map(|m| u128::from(m.weight)).sum();
        let faults = total.saturating_sub(1) / 3;
        Verdict {
            entries,
            weight,
            is_final: total > 0 && weight >= total - faults,
        }
    }
}

/// BCN-5: the keys a frame discloses, one per entry, for `disclosed_slot()`.
/// Each still has to pass BCN-3 against its member's opening before use.
#[must_use]
pub fn disclosures(frame: &Frame) -> Vec<Disclosed> {
    frame
        .entries
        .iter()
        .map(|e| Disclosed {
            validator: e.validator,
            slot: frame.disclosed_slot(),
            key: e.disclosed_key,
        })
        .collect()
}

/// BCN-8, frame level only: two frames for one slot that state different
/// checkpoints. True says nothing about any validator; a copy of a real frame
/// with its block id changed is conflicting and names nobody. Which
/// validators equivocated is [`Receiver::equivocators`].
#[must_use]
pub fn conflicting(a: &Frame, b: &Frame, chain_tag: &[u8; 32]) -> bool {
    a.slot == b.slot && a.statement(chain_tag) != b.statement(chain_tag)
}

#[cfg(test)]
mod tests;
