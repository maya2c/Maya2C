//! Executing mining shares and closing mining epochs (ADR-044).
//!
//! A batch of shares is checked in this order: mining enabled, right epoch, a
//! budget to share, block cap, no nonce already credited, then each proof of
//! work in order. The cheap refusals come first so the 2 ms DAG check only
//! runs for work that could earn. A batch is credited up to its first nonce
//! that misses the target and fails only when that is its first nonce, so a
//! miss costs one hash beyond the work credited. Accepted work is credited,
//! not paid: the epoch's budget is split pro rata when it closes and pulled by
//! each miner later (MINE-01). A batch with no nonces is that pull, a claim,
//! and it takes one block slot like a share.

use maya_ledger_math::Amount;
use maya_stateless_core::amount::{to_amount, to_u256};
use std::sync::Arc;

use crate::core::block::BlockHeader;
use crate::core::mining_payload::{MiningShare, WorkKind};
use crate::crypto::dag::cache::Cache;
use crate::crypto::dag::hashimoto::hashimoto_light;
use crate::crypto::dag::registry::{CacheRegistry, DagConfig};
use crate::crypto::pow::meets_target;
use crate::error::{NodeError, Result};
use crate::state::account::Address;
use crate::state::context::BlockContext;
use crate::state::db::{Overlay, StateDB};
use crate::state::fees::FEE_COLLECTOR;
use crate::state::mining::{
    DagProfile, EpochPot, MINING_KEY, MINING_RESERVE, MinerCredit, MiningRecord, credit_key,
    epoch_anchor, pot_key, seen_epoch_prefix, seen_key, share_header, share_payout,
};

/// Marks a spent share. The key carries the meaning; the value is a byte.
const SEEN: &[u8] = &[1];

/// The DAG epoch a mining epoch hashes against: the one holding its first block.
fn dag_epoch(record: &MiningRecord) -> Result<u64> {
    let start = record
        .epoch
        .checked_mul(record.epoch_blocks)
        .ok_or_else(|| NodeError::Mining("epoch start overflow".into()))?;
    Ok(start / record.dag.params().epoch_length.max(1))
}

/// What a batch that passed every state rule needs for its proofs of work
/// and its credit: the record, the header hashed, and each nonce's spent key.
struct Payable {
    record: MiningRecord,
    header: [u8; 32],
    keys: Vec<Vec<u8>>,
}

fn refuse(reason: &str) -> NodeError {
    NodeError::Mining(reason.to_string())
}

impl StateDB {
    /// The mining record as of `overlay`, if this chain mines.
    ///
    /// # Errors
    ///
    /// A damaged record.
    pub(crate) fn mining_record(&self, overlay: &Overlay) -> Result<Option<MiningRecord>> {
        self.record(overlay, MINING_KEY)?
            .map(|bytes| MiningRecord::decode(&bytes))
            .transpose()
    }

    /// The committed mining record, for RPC and miners.
    ///
    /// # Errors
    ///
    /// A damaged record.
    pub fn committed_mining(&self) -> Result<Option<MiningRecord>> {
        self.raw_get(MINING_KEY)?
            .map(|bytes| MiningRecord::decode(&bytes))
            .transpose()
    }

    /// The committed share header `miner` must hash, and the DAG epoch whose
    /// cache it hashes against. A miner needs nothing else: the chain tag,
    /// anchor and payee are already folded into the header (ADR-044).
    ///
    /// # Errors
    ///
    /// A damaged record, or an epoch start that overflows.
    pub fn committed_share_work(
        &self,
        record: &MiningRecord,
        miner: &Address,
    ) -> Result<([u8; 32], u64)> {
        let header = share_header(
            &self.get_chain_tag()?.0,
            record.epoch,
            &record.anchor,
            miner,
        );
        Ok((header, dag_epoch(record)?))
    }

    /// How many shares of `epoch` the committed spent set holds. Zero for
    /// every closed epoch once its boundary block commits; RPC and the pruning
    /// test read it.
    ///
    /// # Errors
    ///
    /// Storage failure.
    pub fn committed_seen_shares(&self, epoch: u64) -> Result<usize> {
        Ok(self.scan_prefix(&seen_epoch_prefix(epoch))?.len())
    }

    /// The DAG cache shares of `record`'s epoch are verified against.
    fn share_cache(&self, record: &MiningRecord) -> Result<Arc<Cache>> {
        let registry = self
            .mining_dag
            .get_or_init(|| Arc::new(CacheRegistry::new(dag_config(record.dag))));
        registry.cache_for_epoch(dag_epoch(record)?)
    }

    /// `miner`'s credit as of `overlay`, if it has one.
    fn miner_credit(&self, overlay: &Overlay, miner: &Address) -> Result<Option<MinerCredit>> {
        self.record(overlay, &credit_key(miner))?
            .map(|bytes| MinerCredit::decode(&bytes))
            .transpose()
    }

    /// `miner`'s committed credit: the shares it has not been paid for yet,
    /// for RPC, wallets and tests.
    ///
    /// # Errors
    ///
    /// Storage failure or a damaged record.
    pub fn committed_credit(&self, miner: &Address) -> Result<Option<MinerCredit>> {
        self.miner_credit(&Overlay::default(), miner)
    }

    /// The committed pot of closed `epoch`, until its last credit is
    /// collected.
    ///
    /// # Errors
    ///
    /// Storage failure or a damaged record.
    pub fn committed_pot(&self, epoch: u64) -> Result<Option<EpochPot>> {
        self.raw_get(&pot_key(epoch))?
            .map(|bytes| EpochPot::decode(&bytes))
            .transpose()
    }

    /// Every share rule that reads state, in execution order, short of the
    /// proof of work: mining enabled, right epoch, a budget to share, block
    /// cap, no nonce already credited. For a claim (no nonces): a slot under
    /// the block cap and a credit for that closed epoch. What the proofs of
    /// work and the credit then need.
    fn share_payable(
        &self,
        overlay: &Overlay,
        miner: &Address,
        share: &MiningShare,
    ) -> Result<Payable> {
        // A new kind must add its feature-bit gate and its own header domain
        // and seen-key prefix here before this compiles (ADR-044, MINE-11).
        // Here rather than in `apply_mining_share`, so the mempool's
        // `check_mining_share_state` stops at the same place.
        let WorkKind::DagPow = share.kind;
        let Some(record) = self.mining_record(overlay)? else {
            return Err(refuse("this chain does not mine"));
        };
        if share.nonces.is_empty() {
            // A claim is fee-free like a share (`charge_fee`), and that
            // exemption is bounded only by the block cap: a claim takes one
            // slot, or a stockpile of credits could fill blocks for free.
            if overlay.mining_shares >= record.max_shares_per_block {
                return Err(refuse("block share cap reached"));
            }
            let claimable = self
                .miner_credit(overlay, miner)?
                .is_some_and(|c| c.epoch == share.epoch && c.epoch < record.epoch);
            if !claimable {
                return Err(refuse("no credit of a closed epoch to claim"));
            }
            return Ok(Payable {
                record,
                header: [0; 32],
                keys: Vec::new(),
            });
        }
        // Epoch 0's anchor is fixed before launch, so its work could be done
        // in advance and land first. Mining opens at the first boundary, whose
        // anchor is a block nobody could predict (security review, ADR-044).
        if record.epoch == 0 {
            return Err(refuse("mining opens at the first epoch boundary"));
        }
        if share.epoch != record.epoch {
            return Err(refuse("wrong epoch"));
        }
        // A share that can earn nothing would still take a block slot
        // fee-free and spend the miner's nonce (found on the local devnet).
        if record.miner_budget(record.epoch).is_zero() {
            return Err(refuse("this epoch pays miners nothing"));
        }
        let count = u64::try_from(share.nonces.len()).unwrap_or(u64::MAX);
        if overlay.mining_shares.saturating_add(count) > record.max_shares_per_block {
            return Err(refuse("block share cap reached"));
        }
        let header = share_header(
            &self.get_chain_tag()?.0,
            record.epoch,
            &record.anchor,
            miner,
        );
        // Decode keeps nonces strictly ascending, but a transaction built in
        // memory never went through decode: a repeat here would pass both
        // seen-key lookups (none is written until the credit) and earn twice.
        if share.nonces.windows(2).any(|w| w[0] >= w[1]) {
            return Err(refuse("nonces are not strictly ascending"));
        }
        let mut keys = Vec::with_capacity(share.nonces.len());
        for &nonce in &share.nonces {
            let key = seen_key(record.epoch, &header, nonce);
            if self.record(overlay, &key)?.is_some() {
                return Err(refuse("already credited"));
            }
            keys.push(key);
        }
        Ok(Payable {
            record,
            header,
            keys,
        })
    }

    /// Credits a batch of shares to the sender, or, with no nonces, pays its
    /// credit of a closed epoch. A batch is credited up to its first nonce
    /// whose work misses the target; the nonces from there on are not, and
    /// stay unspent. A refusal writes nothing.
    ///
    /// # Errors
    ///
    /// Mining off, a wrong epoch, a full block, a nonce already credited,
    /// a first nonce whose work misses the target, or a claim with nothing to
    /// claim.
    pub(crate) fn apply_mining_share(
        &self,
        overlay: &mut Overlay,
        miner: &Address,
        share: &MiningShare,
    ) -> Result<()> {
        let Payable {
            mut record,
            header,
            keys,
        } = self.share_payable(overlay, miner, share)?;
        if share.nonces.is_empty() {
            self.collect_credit(overlay, miner)?;
            overlay.mining_shares = overlay.mining_shares.saturating_add(1);
            return Ok(());
        }
        // Failing the whole batch on a later miss would let a batch of `k`
        // good nonces and one bad cost `k + 1` hashes and credit nothing, so
        // the same good nonces could be replayed in every block of the epoch
        // (independent review of #695). Crediting the prefix spends them.
        let met = self.leading_proofs(&record, &header, &share.nonces)?;
        if met == 0 {
            return Err(refuse("work does not meet the share target"));
        }
        let mut keys = keys;
        keys.truncate(met);

        let count = u64::try_from(keys.len()).unwrap_or(u64::MAX);
        let shares = match self.miner_credit(overlay, miner)? {
            Some(credit) if credit.epoch == record.epoch => credit.shares.saturating_add(count),
            older => {
                // One credit per miner: an earlier epoch's is paid out first.
                if older.is_some() {
                    self.collect_credit(overlay, miner)?;
                }
                record.miners = record.miners.saturating_add(1);
                count
            }
        };
        overlay.records.insert(
            credit_key(miner),
            Some(
                MinerCredit {
                    epoch: record.epoch,
                    shares,
                }
                .encode(),
            ),
        );
        record.shares = record.shares.saturating_add(count);
        overlay.mining_shares = overlay.mining_shares.saturating_add(count);
        for key in keys {
            overlay.records.insert(key, Some(SEEN.to_vec()));
        }
        overlay
            .records
            .insert(MINING_KEY.to_vec(), Some(record.encode()));
        Ok(())
    }

    /// How many of `nonces`, from the first, meet `record`'s target against
    /// `header`. Stops at the first miss, so it hashes at most one nonce that
    /// is not counted.
    fn leading_proofs(
        &self,
        record: &MiningRecord,
        header: &[u8; 32],
        nonces: &[u64],
    ) -> Result<usize> {
        if nonces.is_empty() {
            return Ok(0);
        }
        let cache = self.share_cache(record)?;
        Ok(nonces
            .iter()
            .take_while(|&&nonce| {
                self.share_proofs
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                meets_target(&hashimoto_light(&cache, header, nonce).result, &record.target)
            })
            .count())
    }

    /// Pays `miner`'s credit from its epoch's pot, `⌊budget × mine / total⌋`
    /// (MINE-4), and deletes the credit; the pot goes with its last credit.
    /// Callers only reach it for a credit of a closed epoch. Returns what was
    /// paid, which the reserve may cut short once it is empty.
    fn collect_credit(&self, overlay: &mut Overlay, miner: &Address) -> Result<Amount> {
        let Some(credit) = self.miner_credit(overlay, miner)? else {
            return Ok(Amount::ZERO);
        };
        let key = pot_key(credit.epoch);
        let mut pot = self
            .record(overlay, &key)?
            .map(|bytes| EpochPot::decode(&bytes))
            .transpose()?
            .ok_or_else(|| NodeError::Mining("a credit without its epoch's pot".into()))?;
        let paid = self.pay_from_reserve(
            overlay,
            miner,
            share_payout(pot.budget, credit.shares, pot.shares),
        )?;
        pot.miners = pot.miners.saturating_sub(1);
        overlay
            .records
            .insert(key, (pot.miners > 0).then(|| pot.encode()));
        overlay.records.insert(credit_key(miner), None);
        Ok(paid)
    }

    /// End of block. On an epoch boundary: the committee's part goes to the
    /// fee collector, where staking pays it out with the tips; the miners'
    /// budget is set aside as the epoch's pot, one record whatever the number
    /// of miners; then the target retargets and the next epoch is anchored to
    /// this block's parent. Runs before `settle_staking`, which empties the
    /// collector.
    ///
    /// # Errors
    ///
    /// A damaged record or overflow.
    pub(crate) fn settle_mining(
        &self,
        overlay: &mut Overlay,
        header: &BlockHeader,
        context: BlockContext,
    ) -> Result<()> {
        let Some(record) = self.mining_record(overlay)? else {
            return Ok(());
        };
        if context.height == 0 || !context.height.is_multiple_of(record.epoch_blocks) {
            return Ok(());
        }
        self.pay_from_reserve(
            overlay,
            &FEE_COLLECTOR,
            record.validator_reward(record.epoch),
        )?;
        // No shares, no pot: the budget stays in the reserve, unpaid.
        if record.shares > 0 {
            let pot = EpochPot {
                budget: record.miner_budget(record.epoch),
                shares: record.shares,
                miners: record.miners,
            };
            overlay
                .records
                .insert(pot_key(record.epoch), Some(pot.encode()));
        }
        self.prune_seen(overlay, record.epoch)?;
        let next = MiningRecord {
            epoch: record
                .epoch
                .checked_add(1)
                .ok_or_else(|| NodeError::Mining("epoch counter overflow".into()))?,
            // The parent's id, never this header's (#642, MINE-12).
            anchor: epoch_anchor(header),
            target: record.retarget(),
            shares: 0,
            miners: 0,
            ..record
        };
        overlay
            .records
            .insert(MINING_KEY.to_vec(), Some(next.encode()));
        Ok(())
    }

    /// Mempool admission's proof-of-work check: every one of `nonces` (a
    /// part of `share`'s batch) meets the epoch's target, against committed
    /// state. Stricter than execution, which credits a prefix: an honest
    /// miner never sends a miss, and the pool takes a batch whole. The
    /// mempool hashes the first nonce before the signature and the rest after
    /// it, so a forged signature costs one hash.
    ///
    /// # Errors
    ///
    /// As [`Self::apply_mining_share`], or any of `nonces` missing the target.
    pub(crate) fn check_share_proofs(
        &self,
        miner: &Address,
        share: &MiningShare,
        nonces: &[u64],
    ) -> Result<()> {
        let Payable { record, header, .. } =
            self.share_payable(&Overlay::default(), miner, share)?;
        if self.leading_proofs(&record, &header, nonces)? < nonces.len() {
            return Err(refuse("work does not meet the share target"));
        }
        Ok(())
    }

    /// Every share rule short of the proof of work, against committed state:
    /// for admission before any hashing, and for a share whose work was
    /// already checked at admission. The header it hashes and the target it
    /// must meet change only with the epoch, which this still checks, so a
    /// share that passed once can only go stale here.
    ///
    /// # Errors
    ///
    /// As [`Self::apply_mining_share`], except a miss on the target.
    pub(crate) fn check_mining_share_state(
        &self,
        miner: &Address,
        share: &MiningShare,
    ) -> Result<()> {
        self.share_payable(&Overlay::default(), miner, share)
            .map(|_| ())
    }
    /// Deletes a closed epoch's spent-share set, committed and staged. Its
    /// shares are refused by the epoch check from now on, so the set guards
    /// nothing and would otherwise grow with the chain.
    fn prune_seen(&self, overlay: &mut Overlay, epoch: u64) -> Result<()> {
        let prefix = seen_epoch_prefix(epoch);
        let staged: Vec<Vec<u8>> = overlay
            .records
            .range(prefix.clone()..)
            .take_while(|(key, _)| key.starts_with(&prefix))
            .map(|(key, _)| key.clone())
            .collect();
        let committed = self.scan_prefix(&prefix)?.into_iter().map(|(key, _)| key);
        for key in staged.into_iter().chain(committed) {
            overlay.records.insert(key, None);
        }
        Ok(())
    }

    /// Moves up to `amount` from the reserve to `to` and returns what moved.
    /// A transfer, never a mint: once the reserve is empty, emission ends.
    fn pay_from_reserve(
        &self,
        overlay: &mut Overlay,
        to: &Address,
        amount: Amount,
    ) -> Result<Amount> {
        let mut reserve = self.load(overlay, &MINING_RESERVE)?;
        // Both 256-bit (ADR-046): pays `amount`, or whatever the reserve has.
        let paid = reserve.balance.min(to_u256(amount));
        if paid.is_zero() {
            return Ok(Amount::ZERO);
        }
        // `paid` is at most the reserve; checked so a later edit fails closed.
        reserve.balance = reserve
            .balance
            .checked_sub(paid)
            .ok_or(NodeError::BalanceOverflow)?;
        overlay.accounts.insert(MINING_RESERVE, reserve);
        let mut payee = self.load(overlay, to)?;
        payee.balance = payee
            .balance
            .checked_add(paid)
            .ok_or(NodeError::BalanceOverflow)?;
        overlay.accounts.insert(*to, payee);
        Ok(to_amount(paid))
    }
}

/// Shares use the DAG from height 0; the activation fields only matter to
/// the block-PoW path, which mining never touches.
fn dag_config(profile: DagProfile) -> DagConfig {
    DagConfig {
        params: profile.params(),
        activation_height: 0,
        activation_target: [0xff; 32],
    }
}
