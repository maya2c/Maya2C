//! Beacon frame version 1 — `spec/07-networking.md` §"Beacon frame", BCN-1 ..
//! BCN-8 (hooks X8 and X21, ADR-173).
//!
//! A host verifier for the hash-only checkpoint beacon. It depends on nothing
//! but `blake3`, so a receiver that cannot run ML-DSA can still follow
//! finality: every check here is a BLAKE3 derive-key call over fixed-length
//! inputs. Written from the spec text; the node does not emit beacon frames
//! yet, so nothing here is compared with node code.
//!
//! What this verifier cannot check is time (BCN-6): a tag proves anything only
//! if the receiver held the frame before the key under it was disclosed. The
//! caller asserts that by what it passes to [`finality`]; a recorded frame
//! replayed later is not a proof to anyone.

/// BCN-1: the only frame version this module decodes.
pub const FRAME_VERSION: u8 = 1;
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

/// BCN-3: one step down the chain, `k[s−1] = derive(DOMAIN, 0x01 ‖ k[s])`.
#[must_use]
pub fn step(key: &[u8; 32]) -> [u8; 32] {
    derive(&[&[ROLE_STEP], key])
}

/// BCN-3: `key` sits `slot − anchor_slot` steps above `anchor_key`. The tip
/// is the anchor at slot 0; a receiver that cached a verified key anchors
/// there instead and hashes fewer steps.
#[must_use]
pub fn key_reaches(anchor_slot: u32, anchor_key: &[u8; 32], slot: u32, key: &[u8; 32]) -> bool {
    let Some(steps) = slot.checked_sub(anchor_slot) else {
        return false;
    };
    let mut k = *key;
    for _ in 0..steps {
        k = step(&k);
    }
    k == *anchor_key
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
    /// Last usable slot; the chain holds `length + 1` keys.
    pub length: u32,
    /// The lag every frame of this chain uses.
    pub lag: u8,
    /// `k[0]`.
    pub tip: [u8; 32],
    /// Root of the few-time key tree for the transferable certificate, a later
    /// frame version; zero until that version is written.
    pub few_time_root: [u8; 32],
}

impl Opening {
    /// BCN-2: `derive(DOMAIN, 0x04 ‖ length (u32 LE) ‖ lag ‖ tip ‖ few_time_root)`.
    #[must_use]
    pub fn commit(&self) -> [u8; 32] {
        derive(&[
            &[ROLE_COMMIT],
            &self.length.to_le_bytes(),
            &[self.lag],
            &self.tip,
            &self.few_time_root,
        ])
    }

    /// BCN-3: `key` is this chain's key for `slot`.
    #[must_use]
    pub fn admits(&self, slot: u32, key: &[u8; 32]) -> bool {
        slot <= self.length && key_reaches(0, &self.tip, slot, key)
    }
}

/// A committee member as a receiver knows it: index, stake, and the opening
/// it checked against the member's `beacon_commit`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Member {
    /// Committee index.
    pub validator: u32,
    /// Stake weight.
    pub weight: u64,
    /// Checked opening of the member's commitment.
    pub opening: Opening,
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

/// How one entry fared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryStatus {
    /// BCN-4 holds: the tag is the slot key's.
    Verified,
    /// No committee member has this index.
    UnknownValidator,
    /// BCN-2: the frame's lag is not the one the member committed to.
    LagMismatch,
    /// BCN-3: the slot is past the member's chain.
    BeyondChain,
    /// No disclosed key at or above the slot yet; judge again later.
    Pending,
    /// Every key offered for this member fails BCN-3.
    BadKey,
    /// BCN-4 fails: the key is good and the tag is not its.
    BadTag,
}

/// What [`finality`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    /// One status per entry, in frame order.
    pub entries: Vec<EntryStatus>,
    /// Stake of the verified entries.
    pub weight: u128,
    /// BCN-7: `weight ≥ W − f`, `f = (W − 1) / 3` — the DAG-BFT quorum.
    pub is_final: bool,
}

/// BCN-7: judge a frame the caller recorded before any key in `disclosed`
/// was public (BCN-6 — the one condition this function cannot see).
///
/// `members` must be the epoch's whole committee, so `W` is its total stake;
/// `disclosed` may come from later frames or any other carrier. A key for a
/// later slot also proves the earlier ones (BCN-3), so any disclosure at or
/// above the frame's slot settles an entry.
#[must_use]
pub fn finality(
    frame: &Frame,
    chain_tag: &[u8; 32],
    members: &[Member],
    disclosed: &[Disclosed],
) -> Verdict {
    let statement = frame.statement(chain_tag);
    let mut weight: u128 = 0;
    let entries = frame
        .entries
        .iter()
        .map(|e| {
            let status = judge(frame, &statement, e, members, disclosed);
            if status == EntryStatus::Verified {
                let member_weight = members
                    .iter()
                    .find(|m| m.validator == e.validator)
                    .map_or(0, |m| m.weight);
                weight += u128::from(member_weight);
            }
            status
        })
        .collect();
    let total: u128 = members.iter().map(|m| u128::from(m.weight)).sum();
    let faults = total.saturating_sub(1) / 3;
    Verdict {
        entries,
        weight,
        is_final: total > 0 && weight >= total - faults,
    }
}

fn judge(
    frame: &Frame,
    statement: &[u8; 32],
    entry: &Entry,
    members: &[Member],
    disclosed: &[Disclosed],
) -> EntryStatus {
    let Some(member) = members.iter().find(|m| m.validator == entry.validator) else {
        return EntryStatus::UnknownValidator;
    };
    let opening = &member.opening;
    if frame.lag != opening.lag {
        return EntryStatus::LagMismatch;
    }
    if frame.slot > opening.length {
        return EntryStatus::BeyondChain;
    }
    let mut offered = false;
    for d in disclosed
        .iter()
        .filter(|d| d.validator == entry.validator && d.slot >= frame.slot)
    {
        offered = true;
        if !opening.admits(d.slot, &d.key) {
            continue;
        }
        let mut k = d.key;
        for _ in frame.slot..d.slot {
            k = step(&k);
        }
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

/// BCN-8: two frames for one slot that state different checkpoints. A
/// validator whose tags verify in both has used one key twice; a receiver
/// holding both counts that validator for neither.
#[must_use]
pub fn conflicting(a: &Frame, b: &Frame, chain_tag: &[u8; 32]) -> bool {
    a.slot == b.slot && a.statement(chain_tag) != b.statement(chain_tag)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    const CHAIN: [u8; 32] = [0x11; 32];

    /// `k[0..=length]` from a public test seed at `k[length]`. Test-only: a
    /// real chain's top key is a secret and belongs in the signer.
    fn chain(seed: u8, length: u32) -> Vec<[u8; 32]> {
        let mut keys = vec![[seed; 32]];
        for _ in 0..length {
            keys.push(step(keys.last().unwrap()));
        }
        keys.reverse();
        keys
    }

    fn opening(keys: &[[u8; 32]], lag: u8) -> Opening {
        Opening {
            length: u32::try_from(keys.len() - 1).unwrap(),
            lag,
            tip: keys[0],
            few_time_root: [0; 32],
        }
    }

    /// Seven equal members, chains of 8, lag 2; frame at `slot` signed by
    /// `signers`, which tag with `k[slot]` and disclose `k[slot − 2]`.
    fn setup(slot: u32, signers: &[u32]) -> (Frame, Vec<Member>, Vec<Vec<[u8; 32]>>) {
        let chains: Vec<_> = (0..7u8).map(|i| chain(0xA0 + i, 8)).collect();
        let members = chains
            .iter()
            .enumerate()
            .map(|(i, c)| Member {
                validator: u32::try_from(i).unwrap(),
                weight: 10,
                opening: opening(c, 2),
            })
            .collect();
        let mut frame = Frame {
            epoch: 3,
            height: 1_000,
            block_id: [0x22; 32],
            rules_digest: [0x33; 32],
            slot,
            lag: 2,
            entries: Vec::new(),
        };
        let statement = frame.statement(&CHAIN);
        let s = usize::try_from(slot).unwrap();
        let d = usize::try_from(frame.disclosed_slot()).unwrap();
        frame.entries = signers
            .iter()
            .map(|&v| {
                let c = &chains[usize::try_from(v).unwrap()];
                Entry {
                    validator: v,
                    tag: tag(&c[s], &statement, v),
                    disclosed_key: c[d],
                }
            })
            .collect();
        (frame, members, chains)
    }

    fn later(chains: &[Vec<[u8; 32]>], slot: u32) -> Vec<Disclosed> {
        let s = usize::try_from(slot).unwrap();
        chains
            .iter()
            .enumerate()
            .map(|(i, c)| Disclosed {
                validator: u32::try_from(i).unwrap(),
                slot,
                key: c[s],
            })
            .collect()
    }

    #[test]
    fn header_and_entry_sizes_are_the_spec_arithmetic() {
        assert_eq!(HEADER_LEN, 87);
        assert_eq!(ENTRY_LEN, 52);
        let (frame, _, _) = setup(3, &[0, 1, 2, 3, 4, 5, 6]);
        assert_eq!(frame.encode().unwrap().len(), 87 + 7 * 52);
    }

    #[test]
    fn codec_round_trips() {
        let (frame, _, _) = setup(3, &[0, 2, 4, 5, 6]);
        let bytes = frame.encode().unwrap();
        assert_eq!(Frame::decode(&bytes), Ok(frame));
    }

    #[test]
    fn decode_refuses_every_malformed_frame() {
        let (frame, _, _) = setup(3, &[0, 1]);
        let good = frame.encode().unwrap();
        let mutate = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut b = good.clone();
            f(&mut b);
            Frame::decode(&b)
        };
        assert_eq!(mutate(&|b| b[0] = 2), Err(DecodeError::Version(2)));
        assert_eq!(mutate(&|b| b[81..85].fill(0)), Err(DecodeError::ZeroSlot));
        assert_eq!(mutate(&|b| b[85] = 0), Err(DecodeError::ZeroLag));
        assert_eq!(mutate(&|b| b[86] = 0), Err(DecodeError::Empty));
        assert_eq!(mutate(&|b| b[86] = 3), Err(DecodeError::Truncated));
        assert_eq!(mutate(&|b| b.push(0)), Err(DecodeError::Trailing));
        assert_eq!(
            mutate(&|b| b.truncate(HEADER_LEN - 1)),
            Err(DecodeError::Truncated)
        );
        // Second entry's validator equal to the first's.
        assert_eq!(
            mutate(&|b| b[HEADER_LEN + ENTRY_LEN..HEADER_LEN + ENTRY_LEN + 4].fill(0)),
            Err(DecodeError::Order)
        );
    }

    #[test]
    fn encode_refuses_what_decode_refuses() {
        let (mut frame, _, _) = setup(3, &[1, 0]);
        assert_eq!(frame.encode(), None, "out of order");
        frame.entries.clear();
        assert_eq!(frame.encode(), None, "empty");
    }

    #[test]
    fn five_of_seven_is_final_four_is_not() {
        let (frame, members, chains) = setup(3, &[0, 1, 2, 3, 4]);
        let v = finality(&frame, &CHAIN, &members, &later(&chains, 5));
        assert_eq!(v.weight, 50);
        assert!(v.is_final, "W = 70, f = 23, quorum 47");
        let (frame, members, chains) = setup(3, &[0, 1, 2, 3]);
        let v = finality(&frame, &CHAIN, &members, &later(&chains, 5));
        assert!(!v.is_final, "40 < 47");
    }

    #[test]
    fn a_later_key_settles_an_earlier_slot() {
        let (frame, members, chains) = setup(3, &[0, 1, 2, 3, 4]);
        assert!(finality(&frame, &CHAIN, &members, &later(&chains, 8)).is_final);
    }

    #[test]
    fn nothing_counts_before_disclosure() {
        let (frame, members, _) = setup(3, &[0, 1, 2, 3, 4, 5, 6]);
        let v = finality(&frame, &CHAIN, &members, &disclosures(&frame));
        assert!(v.entries.iter().all(|s| *s == EntryStatus::Pending));
        assert!(!v.is_final);
    }

    #[test]
    fn another_chain_tag_or_rules_digest_fails_the_tag() {
        let (frame, members, chains) = setup(3, &[0, 1, 2, 3, 4]);
        let v = finality(&frame, &[0x12; 32], &members, &later(&chains, 5));
        assert!(v.entries.iter().all(|s| *s == EntryStatus::BadTag));
        let mut other_rules = frame;
        other_rules.rules_digest[0] ^= 1;
        let v = finality(&other_rules, &CHAIN, &members, &later(&chains, 5));
        assert!(!v.is_final);
    }

    #[test]
    fn a_forged_key_or_lag_does_not_count() {
        let (mut frame, members, chains) = setup(3, &[0, 1, 2, 3, 4]);
        let mut keys = later(&chains, 5);
        keys[0].key[0] ^= 1;
        let v = finality(&frame, &CHAIN, &members, &keys);
        assert_eq!(v.entries[0], EntryStatus::BadKey);
        frame.lag = 3;
        let v = finality(&frame, &CHAIN, &members, &later(&chains, 5));
        assert!(v.entries.iter().all(|s| *s == EntryStatus::LagMismatch));
    }

    #[test]
    fn slot_past_the_chain_and_unknown_validators_do_not_count() {
        let (mut frame, members, chains) = setup(3, &[0, 1, 2, 3, 4]);
        frame.entries[4].validator = 99;
        let v = finality(&frame, &CHAIN, &members, &later(&chains, 5));
        assert_eq!(v.entries[4], EntryStatus::UnknownValidator);
        frame.slot = 9;
        let v = finality(&frame, &CHAIN, &members, &later(&chains, 8));
        assert!(
            v.entries[..4]
                .iter()
                .all(|s| *s == EntryStatus::BeyondChain)
        );
    }

    #[test]
    fn disclosed_keys_check_against_the_opening() {
        let (frame, members, _) = setup(5, &[0, 1, 2]);
        for d in disclosures(&frame) {
            assert_eq!(d.slot, 3);
            let m = &members[usize::try_from(d.validator).unwrap()];
            assert!(m.opening.admits(d.slot, &d.key));
            assert!(!m.opening.admits(d.slot + 1, &d.key));
        }
        let (early, members, _) = setup(1, &[0]);
        assert_eq!(early.disclosed_slot(), 0, "slot <= lag discloses the tip");
        assert_eq!(early.entries[0].disclosed_key, members[0].opening.tip);
    }

    #[test]
    fn commit_binds_every_field() {
        let keys = chain(0xA0, 8);
        let base = opening(&keys, 2);
        let mut variants = vec![base];
        variants.push(Opening { length: 9, ..base });
        variants.push(Opening { lag: 3, ..base });
        variants.push(Opening {
            tip: [0; 32],
            ..base
        });
        variants.push(Opening {
            few_time_root: [1; 32],
            ..base
        });
        let commits: std::collections::BTreeSet<_> = variants.iter().map(Opening::commit).collect();
        assert_eq!(commits.len(), variants.len());
    }

    #[test]
    fn same_slot_different_checkpoint_is_a_conflict() {
        let (a, _, _) = setup(3, &[0]);
        let mut b = a.clone();
        assert!(!conflicting(&a, &b, &CHAIN));
        b.block_id[0] ^= 1;
        assert!(conflicting(&a, &b, &CHAIN));
        b.slot = 4;
        assert!(!conflicting(&a, &b, &CHAIN));
    }

    #[test]
    fn key_reaches_refuses_a_lower_slot() {
        let keys = chain(0xA0, 4);
        assert!(key_reaches(1, &keys[1], 4, &keys[4]));
        assert!(!key_reaches(4, &keys[4], 1, &keys[1]));
    }
}
