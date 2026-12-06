//! Executing staking transactions and the per-block staking pass (ADR-028).
//!
//! Transactions go through `maya-staking`'s operations; its [`Effect`]s are
//! applied here to accounts. Every block then runs [`StateDB::settle_staking`]:
//! it reads the header's seal to count the anchor slot it filled and the slots
//! skipped since the last one, and at an epoch boundary ends the epoch —
//! downtime judged from those counts, rewards paid, unbonded funds released,
//! the next committee chosen.

use maya_stateless_core::amount::{to_amount, to_u256};
use std::collections::BTreeSet;
use std::sync::Arc;

use maya_dag_bft::Equivocation;
use maya_staking::{Effect, Participation};

use crate::consensus::bft::attest::{ATTEST_FRAME, Attestation};
use crate::consensus::bft::auth::MlDsaAuthenticator;
use crate::consensus::bft::unseal;
use crate::consensus::bft::wire::decode_signed_header;
use crate::core::block::BlockHeader;
use crate::core::codec::MAX_RECORD_BYTES;
use crate::core::staking_payload::StakingAction;
use crate::crypto::validator_keys::VerifyingKey;
use crate::error::{NodeError, Result};
use crate::state::account::Address;
use crate::state::committee_votes::CommitteeVotes;
use crate::state::context::BlockContext;
use crate::state::db::{Overlay, StateDB};
use crate::state::shielded::FEE_SINK;
use crate::state::staking::{
    STATE_KEY, StakingRecord, committee_record, committee_weights_record, decode_committee,
    encode_committee, key_record, validator_id,
};

/// Most anchor slots one block may account for. A gap this long means the
/// chain made no progress for hours; the cap only bounds a loop.
const MAX_SLOTS_PER_BLOCK: u64 = 1_000_000;

/// Largest staking record a transaction may leave behind. Every block rewrites
/// the record and journals the old one, and the journal refuses a previous
/// value above [`MAX_RECORD_BYTES`]; half of that leaves the per-block counts
/// room to grow. Above it the transaction is refused, never the block.
const MAX_STAKING_RECORD_BYTES: usize = MAX_RECORD_BYTES / 2;

fn stake_err(e: maya_staking::StakeError) -> NodeError {
    NodeError::Network(format!("staking refused: {e:?}"))
}

/// STK-21 on the epoch the evidence frames name, refused as
/// `report_double_sign` refuses it.
fn admissible(staking: &maya_staking::Staking, offence_epoch: u64) -> Result<()> {
    if staking.evidence_admissible(offence_epoch) {
        Ok(())
    } else {
        Err(stake_err(maya_staking::StakeError::EvidenceOutsideWindow))
    }
}

impl StateDB {
    /// The staking record through `overlay`, or `None` where staking is not
    /// configured.
    ///
    /// # Errors
    ///
    /// Storage failure or a damaged record.
    pub(crate) fn staking_record(&self, overlay: &Overlay) -> Result<Option<StakingRecord>> {
        self.record(overlay, STATE_KEY)?
            .map(|bytes| StakingRecord::decode(&bytes))
            .transpose()
    }

    /// The committed staking record, for the consensus driver and RPC.
    ///
    /// # Errors
    ///
    /// As [`StateDB::staking_record`].
    pub fn committed_staking(&self) -> Result<Option<StakingRecord>> {
        self.raw_get(STATE_KEY)?
            .map(|bytes| StakingRecord::decode(&bytes))
            .transpose()
    }

    /// The votes of `epoch`'s committee, each member's weight and seat in
    /// committee order, or `None` on a chain without stake weighting
    /// (ADR-040 part 2), where every member has weight 1 and a seat.
    ///
    /// # Errors
    ///
    /// A storage failure, or a votes record that does not decode.
    pub fn committee_votes(&self, epoch: u64) -> Result<Option<CommitteeVotes>> {
        self.raw_get(&committee_weights_record(epoch))?
            .map(|bytes| CommitteeVotes::decode(&bytes))
            .transpose()
    }

    /// The ids of `epoch`'s committee as frozen at its boundary, committee
    /// order, or `None` where no record was written. This, not `active`, is
    /// what the engine runs: a mid-epoch tombstone shrinks `active` but not
    /// the epoch's committee or its weights.
    ///
    /// # Errors
    ///
    /// A storage failure, or a committee record that does not decode.
    pub fn committee_ids(&self, epoch: u64) -> Result<Option<Vec<[u8; 32]>>> {
        self.raw_get(&committee_record(epoch))?
            .map(|bytes| decode_committee(&bytes))
            .transpose()
    }

    /// The committed verifying keys of `ids`, in order.
    ///
    /// # Errors
    ///
    /// A missing or malformed key record: every registered id has one.
    pub fn validator_keys(&self, ids: &[[u8; 32]]) -> Result<Vec<VerifyingKey>> {
        ids.iter()
            .map(|id| {
                let bytes = self.raw_get(&key_record(id))?.ok_or_else(|| {
                    NodeError::Storage(format!("no key for validator {}", hex::encode(id)))
                })?;
                VerifyingKey::from_bytes(&crate::state::staking::decode_key_value(&bytes)?)
            })
            .collect()
    }

    /// Applies `effects`. A debit may only name the transaction's sender.
    fn apply_effects(
        &self,
        overlay: &mut Overlay,
        sender: Option<&Address>,
        effects: &[Effect],
    ) -> Result<()> {
        for effect in effects {
            // `(address, amount, is_debit)`: staking effects are Amounts and
            // copy into U256 here (ADR-048). A debit that exceeds the balance
            // and a credit that would overflow both report `InsufficientBalance`.
            let (address, amount, is_debit) = match effect {
                Effect::Debit(address, amount) => {
                    if Some(address) != sender {
                        return Err(NodeError::Network(
                            "staking tried to debit someone other than the sender".to_string(),
                        ));
                    }
                    (*address, *amount, true)
                }
                Effect::Credit(address, amount) => (*address, *amount, false),
                // A burn is value moved to the unspendable sink: supply is
                // conserved, circulation falls (the fee-market convention).
                Effect::Burn(amount) => (FEE_SINK, *amount, false),
            };
            let mut account = self.load(overlay, &address)?;
            let required = to_u256(amount);
            let available = account.balance;
            let insufficient = || NodeError::InsufficientBalance {
                address: hex::encode(address),
                required,
                available,
            };
            account.balance = if is_debit {
                available.checked_sub(required).ok_or_else(insufficient)?
            } else {
                available.checked_add(required).ok_or_else(insufficient)?
            };
            overlay.accounts.insert(address, account);
        }
        Ok(())
    }

    /// Executes one staking action from `sender`.
    ///
    /// # Errors
    ///
    /// Staking not configured, a refused operation, a bad proof of
    /// possession, bad evidence, or an unfunded debit. Nothing is staged on
    /// error.
    pub(crate) fn apply_staking(
        &self,
        overlay: &mut Overlay,
        sender: &Address,
        action: &StakingAction,
    ) -> Result<()> {
        let stored = self
            .record(overlay, STATE_KEY)?
            .ok_or_else(|| NodeError::Network("staking is not active on this chain".to_string()))?;
        let previous_len = stored.len();
        let mut record = StakingRecord::decode(&stored)?;
        let s = &mut record.staking;
        // The key record is written last, with the staking record, so a
        // Register refused by the bond debit leaves nothing behind (S-026).
        let mut registered = None;
        let effects = match action {
            StakingAction::Register {
                key,
                bond,
                commission_bps,
                possession,
            } => {
                let verifying = VerifyingKey::from_bytes(key)?;
                verifying.verify(&StakingAction::possession_message(sender), possession)?;
                let id = validator_id(key.as_slice());
                registered = Some((
                    key_record(&id),
                    crate::state::staking::encode_key_value(key),
                ));
                s.register(*sender, id, to_amount(*bond), *commission_bps)
                    .map_err(stake_err)?
            }
            StakingAction::BondMore { validator, amount } => s
                .bond_more(*sender, *validator, to_amount(*amount))
                .map_err(stake_err)?,
            StakingAction::Unbond { validator, amount } => s
                .unbond(*sender, *validator, to_amount(*amount))
                .map_err(stake_err)?,
            StakingAction::Delegate { validator, amount } => s
                .delegate(*sender, *validator, to_amount(*amount))
                .map_err(stake_err)?,
            StakingAction::Undelegate { validator, amount } => s
                .undelegate(*sender, *validator, to_amount(*amount))
                .map_err(stake_err)?,
            StakingAction::ReportEquivocation { first, second } => {
                let (id, epoch) = self.verify_equivocation(overlay, s, first, second)?;
                s.report_double_sign(id, epoch).map_err(stake_err)?
            }
        };
        let encoded = record.encode();
        // Only growth past the cap is refused, and never a slash: otherwise a
        // record filled to the cap would block the unbonds and evidence that
        // shrink it. A slash adds one tombstone at most, well inside the margin.
        let is_slash = matches!(action, StakingAction::ReportEquivocation { .. });
        if !is_slash && encoded.len() > MAX_STAKING_RECORD_BYTES && encoded.len() > previous_len {
            return Err(NodeError::Network(format!(
                "staking refused: the record would be {} bytes, above {MAX_STAKING_RECORD_BYTES}",
                encoded.len()
            )));
        }
        self.apply_effects(overlay, Some(sender), &effects)?;
        if let Some((key, value)) = registered {
            overlay.records.insert(key, Some(value));
        }
        overlay.records.insert(STATE_KEY.to_vec(), Some(encoded));
        Ok(())
    }

    /// Checks two signed vertex headers (CON-18), or two attestation frames
    /// (CON-05), are a real equivocation by a member of the committee of the
    /// epoch they name, and returns its id and that epoch.
    ///
    /// The evidence window (STK-21) is checked on the decoded frames' epoch
    /// before any committee is read or signature verified: two ML-DSA-87
    /// verifications are the expensive part, and evidence outside the window
    /// is refused whatever its signatures say.
    fn verify_equivocation(
        &self,
        overlay: &Overlay,
        staking: &maya_staking::Staking,
        first: &[u8],
        second: &[u8],
    ) -> Result<([u8; 32], u64)> {
        // An attestation frame's first byte (`attest::ATTEST_FRAME`) is never
        // a signed header's version byte (`wire::HEADER_VERSION`), so the
        // evidence names its own kind and no pair can be read as the other.
        if first.first() == Some(&ATTEST_FRAME) || second.first() == Some(&ATTEST_FRAME) {
            return self.verify_attestation_equivocation(overlay, staking, first, second);
        }
        // Signed headers (NEW-1): the signature covers the header's digest,
        // so the batch is never needed to prove the offence.
        let (a, sa) = decode_signed_header(first)?;
        let (b, sb) = decode_signed_header(second)?;
        admissible(staking, a.epoch)?;
        let committee = self.evidence_committee(overlay, a.epoch)?;
        let keys: Arc<[VerifyingKey]> = self.validator_keys(&committee)?.into();
        let evidence = Equivocation {
            first: a,
            first_signature: sa,
            second: b,
            second_signature: sb,
        };
        if !evidence.is_valid(&MlDsaAuthenticator::observer(keys, *self.get_chain_tag()?)) {
            return Err(NodeError::SignatureVerification);
        }
        committee
            .get(usize::from(evidence.first.author))
            .map(|id| (*id, evidence.first.epoch))
            .ok_or_else(|| NodeError::Decode("evidence author outside the committee".to_string()))
    }

    /// CON-05 (Eric 2026-11-24): two attestations by one committee member to
    /// different blocks at one height of one epoch. Slashed and tombstoned
    /// like a proposal double-sign, at the same `double_sign_slash_bps`: two
    /// such signatures are what two conflicting checkpoints are made of.
    fn verify_attestation_equivocation(
        &self,
        overlay: &Overlay,
        staking: &maya_staking::Staking,
        first: &[u8],
        second: &[u8],
    ) -> Result<([u8; 32], u64)> {
        let a = Attestation::decode(first)?;
        let b = Attestation::decode(second)?;
        if a.epoch != b.epoch || a.height != b.height || a.validator != b.validator {
            return Err(NodeError::Decode(
                "attestations name different slots or signers".to_string(),
            ));
        }
        if a.block == b.block {
            return Err(NodeError::Decode(
                "attestations agree on the block".to_string(),
            ));
        }
        admissible(staking, a.epoch)?;
        let committee = self.evidence_committee(overlay, a.epoch)?;
        let keys = self.validator_keys(&committee)?;
        let chain = self.get_chain_tag()?;
        a.verify(chain, &keys)?;
        b.verify(chain, &keys)?;
        committee
            .get(usize::from(a.validator))
            .map(|id| (*id, a.epoch))
            .ok_or_else(|| NodeError::Decode("evidence author outside the committee".to_string()))
    }

    /// The committee frozen for `epoch`. Kept one epoch longer than evidence
    /// against it is admissible (`end_epoch`, STK-21), so pruning can never
    /// refuse evidence the unbonding period still admits.
    fn evidence_committee(&self, overlay: &Overlay, epoch: u64) -> Result<Vec<[u8; 32]>> {
        self.record(overlay, &committee_record(epoch))?
            .map(|bytes| decode_committee(&bytes))
            .transpose()?
            .ok_or_else(|| NodeError::Network(format!("no committee on record for epoch {epoch}")))
    }

    /// The per-block staking pass. A no-op where staking is not configured.
    ///
    /// # Errors
    ///
    /// A damaged record or overflow.
    pub(crate) fn settle_staking(
        &self,
        overlay: &mut Overlay,
        header: &BlockHeader,
        context: BlockContext,
    ) -> Result<()> {
        let Some(mut record) = self.staking_record(overlay)? else {
            return Ok(());
        };
        // The epoch's committee as the engine ran it, not `active`: a
        // mid-epoch tombstone leaves `active` but not the leader schedule.
        // Where no record was written the engine runs `active` as committed
        // before this block (`EpochCommittee::of_epoch`), so slots are counted
        // against that set: not this block's overlay copy, which a tombstone
        // earlier in the block may already have changed, and never an empty
        // set that credits nobody (pre-audit S-021, review 2026-10-30).
        let committee = match self
            .record(overlay, &committee_record(record.staking.epoch))?
            .map(|bytes| decode_committee(&bytes))
            .transpose()?
        {
            Some(ids) => ids,
            None => self
                .committed_staking()?
                .map_or_else(|| record.staking.active.clone(), |r| r.staking.active),
        };
        count_slots(&mut record, &committee, header.nonce);
        if context.height.is_multiple_of(record.epoch_blocks) {
            self.end_epoch(overlay, &mut record)?;
        }
        overlay
            .records
            .insert(STATE_KEY.to_vec(), Some(record.encode()));
        Ok(())
    }

    fn end_epoch(&self, overlay: &mut Overlay, record: &mut StakingRecord) -> Result<()> {
        let previous = record.staking.active.clone();
        let participation = Participation {
            rounds: 0,
            expected: std::mem::take(&mut record.expected),
            authored: std::mem::take(&mut record.authored),
            // Owner decision 2026-11-30 #22, strict (STK-23): refill slots
            // go only to newcomers with proven liveness, meaning they attested
            // through the last epoch. Only members of the ending committee
            // sign checkpoints, and a member is never a newcomer, so no
            // newcomer can meet that and the set is empty: newcomers take
            // growth slots only. A liveness source for validators outside
            // the committee (a probation seat, or a signed liveness action)
            // would fill this set; that relaxes the rule and is an owner
            // decision with its own activation height.
            proven_live: Some(BTreeSet::new()),
        };
        // The epoch's tips (ADR-029); zero where fees are off. Taken out of
        // the collector here and fully paid out or burned by `end_epoch`.
        let pool = self.take_fee_pool(overlay)?;
        let outcome = record
            .staking
            .end_epoch(&participation, to_amount(pool))
            .map_err(stake_err)?;
        self.apply_effects(overlay, None, &outcome.effects)?;
        // An empty committee would halt the chain for good. Keep the old one
        // and say so in ADR-028; governance, not arithmetic, fixes that state.
        if record.staking.active.is_empty() {
            record.staking.active = previous;
        }
        record.last_round = 0;
        let epoch = record.staking.epoch;
        overlay.records.insert(
            committee_record(epoch),
            Some(encode_committee(&record.staking.active)),
        );
        // Stake-weighted chains (ADR-040 part 2) freeze the new committee's
        // weights and seats here, once, so every node votes with the same
        // weights and counts the same seats (STK-24) for the whole epoch
        // whatever bonds change inside it. A chain whose genesis did not ask
        // for weights never has the record and never gains it.
        let weighted = match epoch.checked_sub(1) {
            Some(prev) => self
                .record(overlay, &committee_weights_record(prev))?
                .is_some(),
            None => false,
        };
        if weighted {
            overlay.records.insert(
                committee_weights_record(epoch),
                Some(
                    CommitteeVotes::of_committee(&record.staking, &record.staking.active).encode(),
                ),
            );
        }
        // Evidence is admissible for the unbonding period (STK-21: epochs
        // e ..= e + unbonding_epochs - 1, `Staking::report_double_sign`).
        // Committees are kept one epoch past that, then dropped; keys
        // (`k:key:`) are never dropped, and block pruning (invariant 27)
        // touches neither, so nothing evidence needs goes before it expires.
        let keep = record.staking.params.unbonding_epochs.saturating_add(1);
        if let Some(stale) = epoch.checked_sub(keep) {
            overlay.records.insert(committee_record(stale), None);
            if weighted {
                overlay
                    .records
                    .insert(committee_weights_record(stale), None);
            }
        }
        Ok(())
    }
}

/// Counts the anchor slot `nonce` seals and every slot skipped since the last.
fn count_slots(record: &mut StakingRecord, active: &[[u8; 32]], nonce: u64) {
    let (epoch, round) = unseal(nonce);
    if epoch != record.staking.epoch
        || active.is_empty()
        || round <= record.last_round
        || round % 2 != 0
    {
        return;
    }
    let n = active.len() as u64;
    let leader = |r: u64| active[usize::try_from((r / 2) % n).unwrap_or(0)];
    let first = (record.last_round + 2).max(2);
    let slots = ((round - first) / 2 + 1).min(MAX_SLOTS_PER_BLOCK);
    for k in 0..slots {
        *record.expected.entry(leader(first + 2 * k)).or_insert(0) += 1;
    }
    *record.authored.entry(leader(round)).or_insert(0) += 1;
    record.last_round = round;
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use maya_staking::{Params, Staking};
    use std::collections::BTreeMap;

    fn committee(n: u8) -> Vec<[u8; 32]> {
        (0..n).map(|i| [i; 32]).collect()
    }

    fn record(active: usize) -> StakingRecord {
        let mut staking = Staking::new(Params::DEVNET).unwrap();
        staking.active = (0..active)
            .map(|i| [u8::try_from(i).unwrap(); 32])
            .collect();
        StakingRecord {
            staking,
            epoch_blocks: 10,
            last_round: 0,
            expected: BTreeMap::default(),
            authored: BTreeMap::default(),
        }
    }

    #[test]
    fn a_skipped_anchor_counts_against_its_leader_only() {
        let mut r = record(3);
        count_slots(&mut r, &committee(3), crate::consensus::bft::seal(0, 2)); // leader 1
        count_slots(&mut r, &committee(3), crate::consensus::bft::seal(0, 6)); // 4 skipped (leader 2), 6 leader 0
        assert_eq!(r.expected[&[1; 32]], 1);
        assert_eq!(r.expected[&[2; 32]], 1);
        assert_eq!(r.expected[&[0; 32]], 1);
        assert!(!r.authored.contains_key(&[2; 32]));
        assert_eq!(r.authored[&[0; 32]], 1);
    }

    #[test]
    fn a_seal_from_another_epoch_or_an_old_round_counts_nothing() {
        let mut r = record(3);
        count_slots(&mut r, &committee(3), crate::consensus::bft::seal(0, 4));
        let before = r.clone();
        count_slots(&mut r, &committee(3), crate::consensus::bft::seal(1, 8));
        count_slots(&mut r, &committee(3), crate::consensus::bft::seal(0, 2));
        assert_eq!(r, before);
    }
}
