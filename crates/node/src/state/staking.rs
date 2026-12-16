//! Staking records under `k:` (ADR-028), committed as their own state layer.
//!
//! | key | value |
//! |---|---|
//! | `k:state` | [`StakingRecord`]: the `maya-staking` state plus the node's slot counts |
//! | `k:key:<id>` | the validator's 2,592-byte ML-DSA-87 verifying key |
//! | `k:cmt:<epoch be>` | that epoch's committee, ids in committee order |
//!
//! One record for the whole staking state is a deliberate v1 choice: every
//! change rewrites it, which is linear in validators and delegations. It keeps
//! the codec to one function pair and the undo journal to one entry per block.
//! A thousand validators is well under a megabyte; revisit before it is not.
//!
//! **Presence is activation.** A chain whose genesis configures no staking has
//! no `k:state`, the layer is absent from its root, and a staking transaction
//! is refused as inactive — the same "never present before activation, so it
//! moves no existing root" rule the `IoT` and threat-intel layers follow.

use std::collections::{BTreeMap, BTreeSet};

use maya_staking::{Amount, Entry, Leave, Params, Staking, Status, Unbonding, ValidatorRecord};

/// Staking record format. 2 since ADR-046 widened every amount to 256 bits; 3
/// adds the stake added this epoch (earns from the next). A version-1 or -2
/// record is refused, not reinterpreted.
const RECORD_VERSION: u8 = 3;

/// Version 3 plus the exits waiting at the committee floor (CON-07). Written
/// only while one waits, so a record with none keeps its version-3 bytes and
/// every state root that never held a waiting exit is unchanged.
const RECORD_VERSION_EXITS: u8 = 4;

/// Version 4's layout, its exits possibly empty, plus the churn section
/// (ADR-185): the activation delay, stake waiting to enter, withdrawals
/// waiting to leave, and what left this epoch. Written only while any of
/// them differs from zero or empty, so a record without churn state keeps
/// its version-3 or -4 bytes.
const RECORD_VERSION_CHURN: u8 = 5;

use crate::core::codec::ByteReader;
use crate::error::{NodeError, Result};

/// Every staking record lives under this prefix.
pub const STAKING_PREFIX: &[u8] = b"k:";

/// The single state record.
pub const STATE_KEY: &[u8] = b"k:state";

const KEY_PREFIX: &[u8] = b"k:key:";
const COMMITTEE_PREFIX: &[u8] = b"k:cmt:";
/// Stake-weighted committees (ADR-040 part 2): each member's stake, frozen
/// at the epoch boundary. Present only on a chain whose genesis asked for
/// it, so a chain without it keeps the state root it always had.
const WEIGHTS_PREFIX: &[u8] = b"k:cmw:";

/// The staking state plus what the node counts between epoch boundaries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StakingRecord {
    /// The rules' state.
    pub staking: Staking,
    /// Blocks per epoch. From genesis.
    pub epoch_blocks: u64,
    /// Round of the last committed anchor in the current epoch (0 before any).
    pub last_round: u64,
    /// Anchor slots each committee member led this epoch.
    pub expected: BTreeMap<[u8; 32], u64>,
    /// Of those, slots whose anchor committed.
    pub authored: BTreeMap<[u8; 32], u64>,
}

/// A validator's id: a domain-separated hash of its verifying key.
#[must_use]
pub fn validator_id(key: &[u8]) -> [u8; 32] {
    blake3::derive_key("maya2c validator id v1", key)
}

/// `k:key:<id>`.
#[must_use]
pub fn key_record(id: &[u8; 32]) -> Vec<u8> {
    [KEY_PREFIX, id.as_slice()].concat()
}

/// The value stored under [`key_record`]: `suite ‖ key` (NEW-2, ADR-153). The
/// validator id stays [`validator_id`] of the key bytes alone.
#[must_use]
pub fn encode_key_value(key: &[u8; crate::crypto::validator_keys::PUBLIC_KEY_LEN]) -> Vec<u8> {
    let suite = crate::crypto::validator_keys::DEFAULT_VALIDATOR_SUITE.to_byte();
    [&[suite], key.as_slice()].concat()
}

/// The key bytes of a [`key_record`] value, after checking its suite byte.
///
/// # Errors
///
/// [`NodeError::Decode`] for a value without a validator suite or of the
/// wrong length for it.
pub fn decode_key_value(
    value: &[u8],
) -> Result<[u8; crate::crypto::validator_keys::PUBLIC_KEY_LEN]> {
    let (&suite, key) = value
        .split_first()
        .ok_or_else(|| NodeError::Decode("empty validator key record".to_string()))?;
    crate::crypto::validator_keys::validator_suite(suite)?;
    key.try_into()
        .map_err(|_| NodeError::Decode("validator key length".to_string()))
}

/// `k:cmt:<epoch>`, big-endian so epochs sort.
#[must_use]
pub fn committee_record(epoch: u64) -> Vec<u8> {
    [COMMITTEE_PREFIX, &epoch.to_be_bytes()].concat()
}

/// `k:cmw:<epoch>`: the committee's voting weights, in committee order.
#[must_use]
pub fn committee_weights_record(epoch: u64) -> Vec<u8> {
    [WEIGHTS_PREFIX, &epoch.to_be_bytes()].concat()
}

/// Encodes voting weights (one `u64` per member, committee order).
#[must_use]
pub fn encode_weights(weights: &[u64]) -> Vec<u8> {
    let mut out = (weights.len() as u64).to_le_bytes().to_vec();
    for w in weights {
        out.extend_from_slice(&w.to_le_bytes());
    }
    out
}

/// Decodes voting weights.
///
/// # Errors
///
/// [`NodeError::Decode`] on malformed bytes.
pub fn decode_weights(bytes: &[u8]) -> Result<Vec<u64>> {
    let mut r = ByteReader::new(bytes);
    let n = r.read_collection_len(8)?;
    let weights = (0..n).map(|_| r.read_u64()).collect::<Result<Vec<_>>>()?;
    r.finish()?;
    Ok(weights)
}

/// Each member's voting stake (self bond plus delegations, less what has not
/// entered under the churn cap, ADR-185), committee order: the weights an
/// epoch votes with.
///
/// The DAG-BFT engine weighs votes in `u64` (summed in `u128`). Stakes are
/// 256-bit (ADR-046), so when the largest stake does not fit a `u64`, every
/// weight is shifted right by the same number of bits, which keeps each
/// member's share to within 2^-63 of the largest stake. While every stake fits
/// a `u64` the shift is zero and the weights are the stakes, exactly as before.
/// A member with any stake keeps a weight of at least one.
///
/// CON-06 (Eric 2026-11-24): no operator holds more than
/// [`MAX_OPERATOR_WEIGHT_BPS`](crate::state::weight_cap::MAX_OPERATOR_WEIGHT_BPS)
/// of the committee's weight, whatever stake it gathers
/// ([`cap_operator_weights`](crate::state::weight_cap::cap_operator_weights)). Stake above the cap still earns: rewards
/// are paid on stake (`maya-staking`), never on these weights.
///
/// Then the same cap per seat (ADR-185 amendment 2026-12-16). The operator
/// cap groups seats by payout address, which costs nothing to multiply, and
/// returns the weights uncapped below five operators. The seat cap cannot be
/// evaded that way: each seat is capped whatever address it pays, and a seat
/// is a bonded validator that entered under the churn cap. Where the
/// operator cap holds, every seat is already within it (a seat is part of an
/// operator), so this pass moves a weight by at most the operator cap's
/// rounding unit; it binds where the operator cap cannot, with five or more
/// seats under fewer than five operators.
#[must_use]
pub fn stake_weights(staking: &maya_staking::Staking, active: &[[u8; 32]]) -> Vec<u64> {
    let operators: Vec<[u8; 32]> = active
        .iter()
        .map(|id| staking.validators.get(id).map_or(*id, |v| v.operator))
        .collect();
    let by_operator = crate::state::weight_cap::cap_operator_weights(
        &uncapped_weights(staking, active),
        &operators,
    );
    crate::state::weight_cap::cap_operator_weights(&by_operator, active)
}

fn uncapped_weights(staking: &maya_staking::Staking, active: &[[u8; 32]]) -> Vec<u64> {
    // Voting stake, not total: stake still waiting to enter (ADR-185) is
    // bonded but must not vote.
    let stakes: Vec<maya_staking::Amount> =
        active.iter().map(|id| staking.voting_stake(id)).collect();
    let largest = stakes
        .iter()
        .copied()
        .max()
        .unwrap_or(maya_staking::Amount::ZERO);
    let shift = largest.bits().saturating_sub(u64::BITS);
    stakes
        .iter()
        .map(|stake| {
            if stake.is_zero() {
                0
            } else {
                // Below 2^64 after the shift, by the choice of `shift`.
                stake.shr(shift).saturating_to_u64().max(1)
            }
        })
        .collect()
}

/// Encodes a committee (ids in order).
#[must_use]
pub fn encode_committee(ids: &[[u8; 32]]) -> Vec<u8> {
    let mut out = (ids.len() as u64).to_le_bytes().to_vec();
    for id in ids {
        out.extend_from_slice(id);
    }
    out
}

/// Decodes a committee.
///
/// # Errors
///
/// [`NodeError::Decode`] on malformed bytes.
pub fn decode_committee(bytes: &[u8]) -> Result<Vec<[u8; 32]>> {
    let mut r = ByteReader::new(bytes);
    let n = r.read_collection_len(32)?;
    let ids = (0..n).map(|_| r.read_array()).collect::<Result<Vec<_>>>()?;
    r.finish()?;
    Ok(ids)
}

fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// A 256-bit amount, 32 bytes little-endian (ADR-046).
fn put_amount(out: &mut Vec<u8>, v: Amount) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn read_amount(r: &mut ByteReader<'_>) -> Result<Amount> {
    Ok(Amount::from_le_bytes(r.read_array()?))
}

fn put_params(out: &mut Vec<u8>, p: &Params) {
    put_amount(out, p.min_self_bond);
    put_amount(out, p.min_delegation);
    put_u16(out, p.max_validators);
    put_u64(out, p.unbonding_epochs);
    put_u16(out, p.double_sign_slash_bps);
    put_u16(out, p.downtime_slash_bps);
    put_u16(out, p.downtime_threshold_bps);
    put_u64(out, p.jail_epochs);
    put_u16(out, p.max_commission_bps);
}

fn read_u16(r: &mut ByteReader<'_>) -> Result<u16> {
    Ok(u16::from_le_bytes(r.read_array()?))
}

fn read_params(r: &mut ByteReader<'_>) -> Result<Params> {
    Ok(Params {
        min_self_bond: read_amount(r)?,
        min_delegation: read_amount(r)?,
        max_validators: read_u16(r)?,
        unbonding_epochs: r.read_u64()?,
        double_sign_slash_bps: read_u16(r)?,
        downtime_slash_bps: read_u16(r)?,
        downtime_threshold_bps: read_u16(r)?,
        jail_epochs: r.read_u64()?,
        max_commission_bps: read_u16(r)?,
        // Not in the parameter block, so records without churn state keep
        // their bytes: a version-5 record's churn section sets them (ADR-185).
        min_stake_age_secs: 0,
        opening_time: 0,
    })
}

fn put_status(out: &mut Vec<u8>, s: Status) {
    match s {
        Status::Bonded => out.push(0),
        Status::Jailed { until } => {
            out.push(1);
            put_u64(out, until);
        }
        Status::Tombstoned => out.push(2),
    }
}

fn read_status(r: &mut ByteReader<'_>) -> Result<Status> {
    match r.read_u8()? {
        0 => Ok(Status::Bonded),
        1 => Ok(Status::Jailed {
            until: r.read_u64()?,
        }),
        2 => Ok(Status::Tombstoned),
        t => Err(NodeError::Decode(format!("staking status tag {t}"))),
    }
}

fn put_counts(out: &mut Vec<u8>, m: &BTreeMap<[u8; 32], u64>) {
    put_u64(out, m.len() as u64);
    for (id, n) in m {
        out.extend_from_slice(id);
        put_u64(out, *n);
    }
}

fn read_counts(r: &mut ByteReader<'_>) -> Result<BTreeMap<[u8; 32], u64>> {
    let n = r.read_record_len(40)?;
    (0..n)
        .map(|_| Ok((r.read_array()?, r.read_u64()?)))
        .collect()
}

/// Reads the pending sections. Keys must be strictly ascending (one canonical
/// encoding per map), entries non-zero, and each entry no larger than the
/// stake it belongs to, so a corrupt record cannot make stake look larger.
fn decode_pending(r: &mut ByteReader<'_>, staking: &mut Staking) -> Result<()> {
    let refused = || NodeError::Decode("staking pending stake out of order or range".into());
    let n = r.read_record_len(32 + 32)?;
    let mut prev: Option<[u8; 32]> = None;
    for _ in 0..n {
        let id: [u8; 32] = r.read_array()?;
        if prev.is_some_and(|p| p >= id) {
            return Err(refused());
        }
        prev = Some(id);
        let amount = read_amount(r)?;
        let bond = staking.validators.get(&id).map(|v| v.self_bond);
        if amount.is_zero() || bond.is_none_or(|b| amount > b) {
            return Err(refused());
        }
        staking.pending_self.insert(id, amount);
    }
    let n = r.read_record_len(32 + 32 + 32)?;
    let mut prev: Option<([u8; 32], [u8; 32])> = None;
    for _ in 0..n {
        let key: ([u8; 32], [u8; 32]) = (r.read_array()?, r.read_array()?);
        if prev.is_some_and(|p| p >= key) {
            return Err(refused());
        }
        prev = Some(key);
        let amount = read_amount(r)?;
        let held = staking.delegations.get(&key).copied();
        if amount.is_zero() || held.is_none_or(|h| amount > h) {
            return Err(refused());
        }
        staking.pending_delegations.insert(key, amount);
    }
    Ok(())
}

/// The waiting exits of a version-4 record: at least one (an empty set is
/// written as version 3), ids ascending, each a bonded, untombstoned
/// validator, so one state has one encoding.
fn decode_exits(r: &mut ByteReader<'_>, staking: &mut Staking, may_be_empty: bool) -> Result<()> {
    let refused = || NodeError::Decode("staking exits empty, out of order or unknown".into());
    let n = r.read_record_len(32)?;
    if n == 0 && !may_be_empty {
        return Err(refused());
    }
    let mut prev: Option<[u8; 32]> = None;
    for _ in 0..n {
        let id: [u8; 32] = r.read_array()?;
        let known = staking
            .validators
            .get(&id)
            .is_some_and(|v| v.status != Status::Tombstoned && !v.self_bond.is_zero());
        if prev.is_some_and(|p| p >= id) || !known {
            return Err(refused());
        }
        prev = Some(id);
        staking.exits.insert(id);
    }
    Ok(())
}

/// Whether `s` holds any churn state (ADR-185), and so needs version 5.
fn has_churn(s: &Staking) -> bool {
    s.params.min_stake_age_secs != 0
        || s.params.opening_time != 0
        || s.clock != 0
        || s.epoch_start != 0
        || !s.entering.is_empty()
        || !s.leaving.is_empty()
        || !s.left.is_zero()
}

fn put_churn(out: &mut Vec<u8>, s: &Staking) {
    put_u64(out, s.params.min_stake_age_secs);
    put_u64(out, s.params.opening_time);
    put_u64(out, s.clock);
    put_u64(out, s.epoch_start);
    put_u64(out, s.entering.len() as u64);
    for e in &s.entering {
        out.extend_from_slice(&e.owner);
        out.extend_from_slice(&e.validator);
        put_amount(out, e.amount);
        put_u64(out, e.ready_time);
        out.push(u8::from(e.delegation));
    }
    put_u64(out, s.leaving.len() as u64);
    for l in &s.leaving {
        out.extend_from_slice(&l.owner);
        out.extend_from_slice(&l.validator);
        put_amount(out, l.amount);
        out.push(u8::from(l.delegation));
    }
    put_amount(out, s.left);
}

fn read_kind(r: &mut ByteReader<'_>) -> Result<bool> {
    match r.read_u8()? {
        0 => Ok(false),
        1 => Ok(true),
        t => Err(NodeError::Decode(format!("staking churn kind {t}"))),
    }
}

/// The churn section of a version-5 record. Every entry non-zero and bonded
/// to a known validator, ready times never falling along the queue (the
/// order `activate` relies on), and the section not all default, so one
/// state has one encoding.
fn decode_churn(r: &mut ByteReader<'_>, staking: &mut Staking) -> Result<()> {
    let refused = || NodeError::Decode("staking churn section out of order or range".into());
    staking.params.min_stake_age_secs = r.read_u64()?;
    staking.params.opening_time = r.read_u64()?;
    staking.clock = r.read_u64()?;
    staking.epoch_start = r.read_u64()?;
    // The span start is a boundary the clock has already passed.
    if !staking.params.is_valid() || staking.epoch_start > staking.clock {
        return Err(refused());
    }
    let n = r.read_record_len(32 + 32 + 32 + 8 + 1)?;
    for _ in 0..n {
        let e = Entry {
            owner: r.read_array()?,
            validator: r.read_array()?,
            amount: read_amount(r)?,
            ready_time: r.read_u64()?,
            delegation: read_kind(r)?,
        };
        let falls = staking
            .entering
            .last()
            .is_some_and(|prev| prev.ready_time > e.ready_time);
        if e.amount.is_zero() || falls || !staking.validators.contains_key(&e.validator) {
            return Err(refused());
        }
        staking.entering.push(e);
    }
    let n = r.read_record_len(32 + 32 + 32 + 1)?;
    for _ in 0..n {
        let l = Leave {
            owner: r.read_array()?,
            validator: r.read_array()?,
            amount: read_amount(r)?,
            delegation: read_kind(r)?,
        };
        if l.amount.is_zero() || !staking.validators.contains_key(&l.validator) {
            return Err(refused());
        }
        staking.leaving.push(l);
    }
    staking.left = read_amount(r)?;
    if !has_churn(staking) {
        return Err(refused());
    }
    Ok(())
}

impl StakingRecord {
    /// Encodes the record. Canonical: every map is written in key order.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let s = &self.staking;
        // Record version 2: every amount is 256-bit (ADR-046).
        let churn = has_churn(s);
        let version = if churn {
            RECORD_VERSION_CHURN
        } else if s.exits.is_empty() {
            RECORD_VERSION
        } else {
            RECORD_VERSION_EXITS
        };
        let mut out = vec![version];
        put_params(&mut out, &s.params);
        put_u64(&mut out, s.epoch);
        put_u64(&mut out, s.validators.len() as u64);
        for (id, v) in &s.validators {
            out.extend_from_slice(id);
            out.extend_from_slice(&v.operator);
            put_amount(&mut out, v.self_bond);
            put_amount(&mut out, v.delegated);
            put_u16(&mut out, v.commission_bps);
            put_status(&mut out, v.status);
        }
        put_u64(&mut out, s.delegations.len() as u64);
        for ((d, v), amount) in &s.delegations {
            out.extend_from_slice(d);
            out.extend_from_slice(v);
            put_amount(&mut out, *amount);
        }
        put_u64(&mut out, s.unbonding.len() as u64);
        for u in &s.unbonding {
            out.extend_from_slice(&u.owner);
            out.extend_from_slice(&u.validator);
            put_amount(&mut out, u.amount);
            put_u64(&mut out, u.release_epoch);
        }
        out.extend_from_slice(&encode_committee(&s.active));
        put_u64(&mut out, s.retired.len() as u64);
        for id in &s.retired {
            out.extend_from_slice(id);
        }
        put_u64(&mut out, s.pending_self.len() as u64);
        for (id, amount) in &s.pending_self {
            out.extend_from_slice(id);
            put_amount(&mut out, *amount);
        }
        put_u64(&mut out, s.pending_delegations.len() as u64);
        for ((d, v), amount) in &s.pending_delegations {
            out.extend_from_slice(d);
            out.extend_from_slice(v);
            put_amount(&mut out, *amount);
        }
        if churn || !s.exits.is_empty() {
            put_u64(&mut out, s.exits.len() as u64);
            for id in &s.exits {
                out.extend_from_slice(id);
            }
        }
        if churn {
            put_churn(&mut out, s);
        }
        put_u64(&mut out, self.epoch_blocks);
        put_u64(&mut out, self.last_round);
        put_counts(&mut out, &self.expected);
        put_counts(&mut out, &self.authored);
        out
    }

    /// Decodes a record.
    ///
    /// # Errors
    ///
    /// [`NodeError::Decode`] on a wrong version, malformed bytes, or
    /// parameters `maya-staking` refuses.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = ByteReader::new(bytes);
        let version = r.read_u8()?;
        if ![RECORD_VERSION, RECORD_VERSION_EXITS, RECORD_VERSION_CHURN].contains(&version) {
            return Err(NodeError::Decode("staking record version".to_string()));
        }
        let params = read_params(&mut r)?;
        let mut staking = Staking::new(params)
            .map_err(|e| NodeError::Decode(format!("staking params: {e:?}")))?;
        staking.epoch = r.read_u64()?;
        // Id, operator, two amounts, commission, status tag.
        let n = r.read_record_len(32 + 32 + 32 + 32 + 2 + 1)?;
        for _ in 0..n {
            let id: [u8; 32] = r.read_array()?;
            let record = ValidatorRecord {
                operator: r.read_array()?,
                self_bond: read_amount(&mut r)?,
                delegated: read_amount(&mut r)?,
                commission_bps: read_u16(&mut r)?,
                status: read_status(&mut r)?,
            };
            staking.validators.insert(id, record);
        }
        let n = r.read_record_len(32 + 32 + 32)?;
        for _ in 0..n {
            let key = (r.read_array()?, r.read_array()?);
            staking.delegations.insert(key, read_amount(&mut r)?);
        }
        let n = r.read_record_len(32 + 32 + 32 + 8)?;
        for _ in 0..n {
            staking.unbonding.push(Unbonding {
                owner: r.read_array()?,
                validator: r.read_array()?,
                amount: read_amount(&mut r)?,
                release_epoch: r.read_u64()?,
            });
        }
        let n = r.read_record_len(32)?;
        staking.active = (0..n).map(|_| r.read_array()).collect::<Result<_>>()?;
        let n = r.read_record_len(32)?;
        staking.retired = (0..n)
            .map(|_| r.read_array())
            .collect::<Result<BTreeSet<_>>>()?;
        decode_pending(&mut r, &mut staking)?;
        if version == RECORD_VERSION_EXITS {
            decode_exits(&mut r, &mut staking, false)?;
        }
        if version == RECORD_VERSION_CHURN {
            // Version 5 writes the exits section even when it is empty.
            decode_exits(&mut r, &mut staking, true)?;
            decode_churn(&mut r, &mut staking)?;
        }
        let record = Self {
            staking,
            epoch_blocks: r.read_u64()?,
            last_round: r.read_u64()?,
            expected: read_counts(&mut r)?,
            authored: read_counts(&mut r)?,
        };
        r.finish()?;
        if record.epoch_blocks == 0 {
            return Err(NodeError::Decode(
                "staking epoch_blocks is zero".to_string(),
            ));
        }
        Ok(record)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn a_populated_record_round_trips_byte_for_byte() {
        let mut staking = Staking::new(Params::DEVNET).unwrap();
        staking
            .register(
                [1; 32],
                [9; 32],
                maya_ledger_math::Amount::from_u64(5_000),
                100,
            )
            .unwrap();
        staking
            .register(
                [2; 32],
                [8; 32],
                maya_ledger_math::Amount::from_u64(7_000),
                0,
            )
            .unwrap();
        staking
            .delegate([3; 32], [9; 32], maya_ledger_math::Amount::from_u64(400))
            .unwrap();
        staking
            .undelegate([3; 32], [9; 32], maya_ledger_math::Amount::from_u64(100))
            .unwrap();
        staking.slash_double_sign([8; 32]).unwrap();
        staking.active = vec![[9; 32]];
        let record = StakingRecord {
            staking,
            epoch_blocks: 600,
            last_round: 44,
            expected: BTreeMap::from([([9; 32], 11)]),
            authored: BTreeMap::from([([9; 32], 10)]),
        };
        let bytes = record.encode();
        let back = StakingRecord::decode(&bytes).unwrap();
        assert_eq!(back, record);
        assert!(!back.staking.pending_delegations.is_empty());
        assert_eq!(back.encode(), bytes);
        assert!(StakingRecord::decode(&bytes[..bytes.len() - 1]).is_err());
    }

    /// CON-07: a waiting exit is state. It round-trips in a version-4
    /// record; without one the record keeps its version-3 bytes.
    #[test]
    fn a_waiting_exit_round_trips_and_only_its_presence_changes_the_version() {
        let mut staking = Staking::new(Params::DEVNET).unwrap();
        for n in 1..=4u8 {
            staking
                .register([n; 32], [n; 32], Amount::from_u64(5_000), 0)
                .unwrap();
        }
        // Settled into the committee, as genesis leaves its bonds, so the
        // record has no churn section (ADR-185) and the floor counts all four.
        staking.entering.clear();
        let record = |staking: Staking| StakingRecord {
            staking,
            epoch_blocks: 600,
            last_round: 0,
            expected: BTreeMap::new(),
            authored: BTreeMap::new(),
        };
        assert_eq!(record(staking.clone()).encode()[0], RECORD_VERSION);
        // Four eligible: the whole-bond exit waits at the floor.
        staking
            .unbond([4; 32], [4; 32], Amount::from_u64(5_000))
            .unwrap();
        assert!(staking.exits.contains(&[4; 32]));
        let waiting = record(staking);
        let bytes = waiting.encode();
        assert_eq!(bytes[0], RECORD_VERSION_EXITS);
        let back = StakingRecord::decode(&bytes).unwrap();
        assert_eq!(back, waiting);
        assert_eq!(back.encode(), bytes);
        // A version-4 record must carry at least one exit: an empty section
        // (count 0 before the 32-byte trailer of epoch length, round and two
        // empty count maps) would be a second encoding of a version-3 state.
        let mut empty = record(Staking::new(Params::DEVNET).unwrap()).encode();
        empty[0] = RECORD_VERSION_EXITS;
        let at = empty.len() - 32;
        empty.splice(at..at, 0u64.to_le_bytes());
        assert!(StakingRecord::decode(&empty).is_err());
        empty[0] = RECORD_VERSION;
        assert!(
            StakingRecord::decode(&empty).is_err(),
            "and v3 has no section"
        );
    }

    /// ADR-185: waiting stake, waiting withdrawals, the minimum stake age, the
    /// opening time and the certified clock are state. They round-trip in a
    /// version-5 record, an all-default section is refused as a second
    /// encoding, and a queue whose ready times fall is refused.
    #[test]
    fn cheap_stake_takeover_churn_state_round_trips_in_a_version_5_record() {
        let params = Params {
            min_stake_age_secs: 7_200,
            opening_time: 1_000,
            ..Params::DEVNET
        };
        let mut staking = Staking::new(params).unwrap();
        staking.observe_time(1_000);
        for n in 1..=8u8 {
            staking
                .register([n; 32], [n; 32], Amount::from_u64(1_000), 0)
                .unwrap();
        }
        staking.entering.clear();
        staking.active = (1..=8u8).map(|n| [n; 32]).collect();
        staking
            .register([9; 32], [9; 32], Amount::from_u64(1_000), 0)
            .unwrap();
        staking
            .delegate([10; 32], [1; 32], Amount::from_u64(50))
            .unwrap();
        // The first whole exit of an epoch always starts; the second is over
        // the cap and waits.
        staking
            .unbond([1; 32], [1; 32], Amount::from_u64(1_000))
            .unwrap();
        staking
            .unbond([2; 32], [2; 32], Amount::from_u64(1_000))
            .unwrap();
        assert_eq!(staking.leaving.len(), 1);
        let record = |staking: Staking| StakingRecord {
            staking,
            epoch_blocks: 600,
            last_round: 0,
            expected: BTreeMap::new(),
            authored: BTreeMap::new(),
        };
        let churned = record(staking.clone());
        let bytes = churned.encode();
        assert_eq!(bytes[0], RECORD_VERSION_CHURN);
        let back = StakingRecord::decode(&bytes).unwrap();
        assert_eq!(back, churned);
        assert_eq!(back.encode(), bytes);

        // The minimum age alone is churn state.
        let quiet = record(Staking::new(params).unwrap());
        assert_eq!(quiet.encode()[0], RECORD_VERSION_CHURN);
        assert_eq!(StakingRecord::decode(&quiet.encode()).unwrap(), quiet);
        // An all-default section is a second encoding of a version-3 state.
        let mut plain = record(Staking::new(Params::DEVNET).unwrap()).encode();
        assert_eq!(plain[0], RECORD_VERSION);
        plain[0] = RECORD_VERSION_CHURN;
        let at = plain.len() - 32;
        let mut section = 0u64.to_le_bytes().to_vec(); // exits
        for _ in 0..4 {
            section.extend_from_slice(&0u64.to_le_bytes()); // age, opening, clock, span start
        }
        section.extend_from_slice(&0u64.to_le_bytes()); // entering
        section.extend_from_slice(&0u64.to_le_bytes()); // leaving
        section.extend_from_slice(&[0; 32]); // left
        plain.splice(at..at, section);
        assert!(StakingRecord::decode(&plain).is_err());

        // Ready times never fall along the queue.
        let mut falling = staking;
        falling.entering.push(maya_staking::Entry {
            owner: [3; 32],
            validator: [3; 32],
            amount: Amount::from_u64(1),
            ready_time: 0,
            delegation: false,
        });
        assert!(StakingRecord::decode(&record(falling).encode()).is_err());
    }

    /// ADR-185 amendment 2026-12-16: one operator running six seats is below
    /// the five operators the operator cap needs, so that cap leaves the
    /// weights alone; the seat cap still holds the heavy seat to a fifth.
    #[test]
    fn cheap_stake_takeover_one_seat_is_capped_at_a_fifth_even_under_one_operator() {
        let mut staking = Staking::new(Params::DEVNET).unwrap();
        for n in 1..=6u8 {
            let bond = if n == 1 { 10_000 } else { 1_000 };
            staking
                .register([0xEE; 32], [n; 32], Amount::from_u64(bond), 0)
                .unwrap();
        }
        staking.entering.clear();
        let active: Vec<[u8; 32]> = (1..=6u8).map(|n| [n; 32]).collect();
        let operators = vec![[0xEE; 32]; 6];
        let uncapped = uncapped_weights(&staking, &active);
        assert_eq!(
            crate::state::weight_cap::cap_operator_weights(&uncapped, &operators),
            uncapped,
            "one operator: the operator cap cannot bind"
        );
        // Water-filling: c = 2,000 × 5,000 ÷ 8,000 = 1,250, a fifth of 6,250.
        assert_eq!(
            stake_weights(&staking, &active),
            vec![1_250, 1_000, 1_000, 1_000, 1_000, 1_000]
        );
    }

    #[test]
    fn a_validator_id_is_the_hash_of_its_key_not_the_key() {
        assert_ne!(validator_id(&[1; 1952]), validator_id(&[2; 1952]));
        assert_eq!(validator_id(&[1; 1952]).len(), 32);
    }
}

#[cfg(test)]
mod pending_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// A valid record with no pending stake, cut before its trailing
    /// sections, so each test can append its own pending sections.
    fn prefix() -> Vec<u8> {
        let mut staking = Staking::new(Params::DEVNET).unwrap();
        staking
            .register([1; 32], [8; 32], Amount::from_u64(5_000), 0)
            .unwrap();
        staking
            .register([2; 32], [9; 32], Amount::from_u64(5_000), 0)
            .unwrap();
        staking
            .delegate([3; 32], [9; 32], Amount::from_u64(400))
            .unwrap();
        staking.pending_self.clear();
        staking.pending_delegations.clear();
        // Settled, as genesis leaves its bonds: no churn section (ADR-185).
        staking.entering.clear();
        let record = StakingRecord {
            staking,
            epoch_blocks: 600,
            last_round: 0,
            expected: BTreeMap::new(),
            authored: BTreeMap::new(),
        };
        let bytes = record.encode();
        // Pending counts (16), epoch_blocks, last_round, two empty count maps.
        bytes[..bytes.len() - 48].to_vec()
    }

    /// `((delegator, validator), amount)`.
    type PendingDelegation = (([u8; 32], [u8; 32]), u64);

    fn with_pending(
        prefix: &[u8],
        self_pending: &[([u8; 32], u64)],
        delegated_pending: &[PendingDelegation],
    ) -> Vec<u8> {
        let mut out = prefix.to_vec();
        put_u64(&mut out, self_pending.len() as u64);
        for (id, amount) in self_pending {
            out.extend_from_slice(id);
            put_amount(&mut out, Amount::from_u64(*amount));
        }
        put_u64(&mut out, delegated_pending.len() as u64);
        for ((d, v), amount) in delegated_pending {
            out.extend_from_slice(d);
            out.extend_from_slice(v);
            put_amount(&mut out, Amount::from_u64(*amount));
        }
        put_u64(&mut out, 600);
        put_u64(&mut out, 0);
        put_u64(&mut out, 0);
        put_u64(&mut out, 0);
        out
    }

    #[test]
    fn a_pending_self_section_decodes_and_round_trips() {
        let bytes = with_pending(&prefix(), &[([9; 32], 300)], &[]);
        let record = StakingRecord::decode(&bytes).unwrap();
        assert_eq!(
            record.staking.pending_self.get(&[9; 32]),
            Some(&Amount::from_u64(300))
        );
        assert_eq!(record.encode(), bytes);
    }

    #[test]
    fn a_pending_delegation_section_decodes_and_round_trips() {
        let bytes = with_pending(&prefix(), &[], &[(([3; 32], [9; 32]), 150)]);
        let record = StakingRecord::decode(&bytes).unwrap();
        assert_eq!(record.encode(), bytes);
    }

    #[test]
    fn out_of_order_pending_keys_are_refused() {
        let bytes = with_pending(&prefix(), &[([9; 32], 300), ([8; 32], 300)], &[]);
        assert!(StakingRecord::decode(&bytes).is_err());
    }

    #[test]
    fn duplicate_pending_keys_are_refused() {
        let bytes = with_pending(&prefix(), &[([8; 32], 300), ([8; 32], 300)], &[]);
        assert!(StakingRecord::decode(&bytes).is_err());
    }

    #[test]
    fn pending_above_the_bond_is_refused() {
        let bytes = with_pending(&prefix(), &[([8; 32], 5_001)], &[]);
        assert!(StakingRecord::decode(&bytes).is_err());
        let at_bond = with_pending(&prefix(), &[([8; 32], 5_000)], &[]);
        assert!(StakingRecord::decode(&at_bond).is_ok());
    }

    #[test]
    fn pending_above_the_delegation_is_refused() {
        let bytes = with_pending(&prefix(), &[], &[(([3; 32], [9; 32]), 401)]);
        assert!(StakingRecord::decode(&bytes).is_err());
    }

    #[test]
    fn pending_for_an_unknown_validator_or_delegation_is_refused() {
        let unknown_validator = with_pending(&prefix(), &[([7; 32], 1)], &[]);
        assert!(StakingRecord::decode(&unknown_validator).is_err());
        let unknown_delegation = with_pending(&prefix(), &[], &[(([4; 32], [9; 32]), 1)]);
        assert!(StakingRecord::decode(&unknown_delegation).is_err());
    }

    #[test]
    fn zero_pending_entries_are_refused() {
        let bytes = with_pending(&prefix(), &[([8; 32], 0)], &[]);
        assert!(StakingRecord::decode(&bytes).is_err());
    }
}

#[cfg(test)]
mod record_size_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn a_record_above_the_wire_count_cap_still_decodes() {
        // Pre-audit CRITICAL-1 (self-run): the record decoder used the wire's
        // 65,536-element cap while the encoder had none, so the 65,537th
        // unbonding entry made every block fail to apply on every node.
        let mut staking = Staking::new(Params::DEVNET).unwrap();
        let entries = usize::try_from(crate::core::codec::MAX_COLLECTION_LEN).unwrap() + 1;
        staking.unbonding = (0..entries)
            .map(|i| maya_staking::Unbonding {
                owner: [1; 32],
                validator: [2; 32],
                amount: maya_ledger_math::Amount::from_u64(1),
                release_epoch: i as u64,
            })
            .collect();
        let record = StakingRecord {
            staking,
            epoch_blocks: 600,
            last_round: 0,
            expected: BTreeMap::new(),
            authored: BTreeMap::new(),
        };
        let bytes = record.encode();
        assert_eq!(StakingRecord::decode(&bytes).unwrap(), record);
    }
}
