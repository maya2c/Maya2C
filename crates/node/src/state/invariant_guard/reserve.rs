//! The mining reserve's outflow bound (MINE-14, `spec/09-mining.md`).
//!
//! The reserve is keyless (ADR-044): no signature spends from it, and only
//! `pay_from_reserve` moves coins out, at the schedule's pace. That is a
//! property of today's code. This check makes it a property of every block:
//! after the block at height `h`, the reserve holds at least what genesis put
//! in it minus [`MiningRecord::scheduled_outflow`]`(h)`. A payout bug, or a
//! future path that reaches the reserve some other way, cannot pay out faster
//! than the schedule allows, whatever it does to the counters the payout code
//! keeps.
//!
//! The mainnet reserve holds the whole lifetime emission, about 1.23 × 10^17
//! coins (`deploy/genesis/mainnet/README.md`), far more than any one era pays.
//! Without this bound, `pay_from_reserve`'s own cap is the reserve's balance.
//!
//! The bound reads three things, and each is pinned so a block cannot widen
//! it by moving them:
//!
//! | Input | Pinned by |
//! |---|---|
//! | the genesis funding, `k:mfund` | no block may write the key |
//! | the schedule's parameters, in `k:mine` | no block may change them |
//! | the block's height | the block context, not the record's epoch counter |
//!
//! Coins sent *into* the reserve raise its balance and so leave more room
//! above the floor; they never lower it. A donation to a keyless address is
//! a burn the schedule may later pay out, and the floor still holds.
//!
//! Like conservation, a breach has no innocent reading: the block is invalid
//! (invariant 28 — committed state and the block only, no clock or
//! configuration).

use maya_stateless_core::amount::to_u256;

use crate::error::{NodeError, Result};
use crate::state::db::{Overlay, StateDB};
use crate::state::mining::{
    MINING_RESERVE, MiningRecord, RESERVE_FUNDING_KEY, decode_reserve_funding,
};

fn violation(reason: String) -> NodeError {
    NodeError::InvariantViolation(format!("mining reserve: {reason}"))
}

/// The parameters [`MiningRecord::scheduled_outflow`] reads. Fixed at
/// genesis; none of governance's parameter keys reaches them.
fn same_schedule(a: &MiningRecord, b: &MiningRecord) -> bool {
    a.initial_epoch_reward == b.initial_epoch_reward
        && a.halving_epochs == b.halving_epochs
        && a.tail_epoch_reward == b.tail_epoch_reward
        && a.miner_share_bps == b.miner_share_bps
        && a.epoch_blocks == b.epoch_blocks
}

impl StateDB {
    /// MINE-14 over a staged block at `height`.
    ///
    /// # Errors
    ///
    /// [`NodeError::InvariantViolation`] when the block writes the genesis
    /// funding, adds, removes or re-parameterises the schedule, or leaves the
    /// reserve below its floor; or when a mining chain has no funding record.
    /// A read or decode failure from committed state.
    pub(crate) fn check_reserve_floor(&self, overlay: &Overlay, height: u64) -> Result<()> {
        if overlay.records.contains_key(RESERVE_FUNDING_KEY) {
            return Err(violation("a block wrote the genesis funding".into()));
        }
        let committed = self.committed_mining()?;
        let schedule = match (committed, self.mining_record(overlay)?) {
            (None, None) => return Ok(()),
            (Some(before), Some(after)) if same_schedule(&before, &after) => before,
            _ => return Err(violation("a block changed the mining schedule".into())),
        };
        // Every mining genesis writes it (`GenesisConfig::staking_records`).
        // A mining chain without it cannot show its floor, so it is refused
        // rather than left unchecked.
        let funded = self
            .raw_get(RESERVE_FUNDING_KEY)?
            .ok_or_else(|| violation("no genesis funding record on a mining chain".into()))
            .and_then(|bytes| decode_reserve_funding(&bytes))?;
        let outflow = schedule
            .scheduled_outflow(height)
            .ok_or_else(|| violation(format!("scheduled outflow at height {height} overflows")))?;
        let floor = to_u256(funded).saturating_sub(to_u256(outflow));
        let balance = self.load(overlay, &MINING_RESERVE)?.balance;
        if balance < floor {
            return Err(violation(format!(
                "holds {balance} after height {height}, below the floor {floor} \
                 (genesis funding {funded} minus scheduled outflow {outflow})"
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use crate::state::account::Account;
    use crate::state::mining::{
        DagProfile, MINING_KEY, MiningGenesis, RESERVE_FUNDING_KEY, encode_reserve_funding,
    };
    use maya_ledger_math::Amount;
    use primitive_types::U256;
    use tempfile::TempDir;

    const EPOCH_BLOCKS: u64 = 10;
    const FUNDED: u64 = 1_000_000_000;

    fn schedule() -> MiningRecord {
        MiningGenesis {
            initial_epoch_reward: U256::from(1_000_000),
            halving_epochs: 4,
            tail_epoch_reward: U256::zero(),
            miner_share_bps: 7_000,
            target_shares: 10,
            max_shares_per_block: 2,
            initial_target: hex::encode([0x0f; 32]),
            dag: DagProfile::Testing,
        }
        .record(EPOCH_BLOCKS)
        .unwrap()
    }

    /// A mining chain at genesis: the record, the funding, a funded reserve.
    fn mining_chain() -> (StateDB, TempDir) {
        let dir = TempDir::new().unwrap();
        let db = StateDB::open(dir.path()).unwrap();
        db.raw_put_for_test(MINING_KEY, &schedule().encode())
            .unwrap();
        db.raw_put_for_test(
            RESERVE_FUNDING_KEY,
            &encode_reserve_funding(Amount::from_u64(FUNDED)),
        )
        .unwrap();
        db.put_account(&MINING_RESERVE, &reserve(FUNDED)).unwrap();
        (db, dir)
    }

    fn reserve(balance: u64) -> Account {
        Account {
            balance: U256::from(balance),
            nonce: 0,
        }
    }

    fn floor(height: u64) -> u64 {
        let outflow = schedule().scheduled_outflow(height).unwrap();
        FUNDED - outflow.to_u64().unwrap()
    }

    fn reason(db: &StateDB, overlay: &Overlay, height: u64) -> String {
        match db.check_reserve_floor(overlay, height) {
            Err(NodeError::InvariantViolation(reason)) => reason,
            other => panic!("expected a violation, got {other:?}"),
        }
    }

    #[test]
    fn a_reserve_exactly_at_its_floor_passes_and_one_unit_under_is_refused() {
        let (db, _dir) = mining_chain();
        // Mid-epoch 3, past the first halving: three whole epochs and the
        // fourth's miners' budget may have gone.
        for height in [1, EPOCH_BLOCKS, 3 * EPOCH_BLOCKS + 4, 40 * EPOCH_BLOCKS] {
            let mut overlay = Overlay::default();
            overlay
                .accounts
                .insert(MINING_RESERVE, reserve(floor(height)));
            db.check_reserve_floor(&overlay, height)
                .unwrap_or_else(|e| panic!("height {height}: {e}"));
            overlay
                .accounts
                .insert(MINING_RESERVE, reserve(floor(height) - 1));
            assert!(reason(&db, &overlay, height).contains("below the floor"));
        }
    }

    #[test]
    fn a_whole_epoch_paid_out_one_epoch_early_is_refused() {
        // Red team: the committee's part of epoch 0 paid before its boundary
        // block. The miners' part alone is allowed inside epoch 0.
        let (db, _dir) = mining_chain();
        let r = schedule();
        let early = FUNDED - r.epoch_reward(0).to_u64().unwrap();
        let mut overlay = Overlay::default();
        overlay.accounts.insert(MINING_RESERVE, reserve(early));
        assert!(reason(&db, &overlay, EPOCH_BLOCKS - 1).contains("below the floor"));
        db.check_reserve_floor(&overlay, EPOCH_BLOCKS).unwrap();
    }

    #[test]
    fn a_reserve_left_untouched_by_an_empty_block_passes() {
        let (db, _dir) = mining_chain();
        db.check_reserve_floor(&Overlay::default(), 7).unwrap();
    }

    #[test]
    fn coins_sent_into_the_reserve_never_trip_the_floor() {
        let (db, _dir) = mining_chain();
        let mut overlay = Overlay::default();
        overlay.accounts.insert(MINING_RESERVE, reserve(FUNDED + 5));
        db.check_reserve_floor(&overlay, 1).unwrap();
    }

    #[test]
    fn a_block_that_writes_the_genesis_funding_is_refused() {
        let (db, _dir) = mining_chain();
        // Raising the funding would lower nothing today, but would let a
        // later drain pass: any write is refused, up or down or deleted.
        for value in [
            Some(encode_reserve_funding(Amount::from_u64(FUNDED * 2))),
            None,
        ] {
            let mut overlay = Overlay::default();
            overlay
                .records
                .insert(RESERVE_FUNDING_KEY.to_vec(), value);
            assert!(reason(&db, &overlay, 1).contains("genesis funding"));
        }
    }

    #[test]
    fn a_block_that_changes_or_removes_the_schedule_is_refused() {
        let (db, _dir) = mining_chain();
        // A slower halving would raise the scheduled outflow.
        let mut slower = schedule();
        slower.halving_epochs = 1_000;
        for value in [Some(slower.encode()), None] {
            let mut overlay = Overlay::default();
            overlay.records.insert(MINING_KEY.to_vec(), value);
            assert!(reason(&db, &overlay, 1).contains("changed the mining schedule"));
        }
        // The per-epoch counters are not the schedule: a share moves them.
        let mut progressed = schedule();
        progressed.shares = 3;
        progressed.paid = Amount::from_u64(210_000);
        let mut overlay = Overlay::default();
        overlay
            .records
            .insert(MINING_KEY.to_vec(), Some(progressed.encode()));
        db.check_reserve_floor(&overlay, 1).unwrap();
    }

    #[test]
    fn a_mining_chain_without_its_funding_record_is_refused() {
        let dir = TempDir::new().unwrap();
        let db = StateDB::open(dir.path()).unwrap();
        db.raw_put_for_test(MINING_KEY, &schedule().encode())
            .unwrap();
        assert!(reason(&db, &Overlay::default(), 1).contains("no genesis funding"));
    }

    #[test]
    fn a_chain_that_does_not_mine_is_not_checked_and_cannot_start_mining() {
        let dir = TempDir::new().unwrap();
        let db = StateDB::open(dir.path()).unwrap();
        db.check_reserve_floor(&Overlay::default(), 1).unwrap();
        let mut overlay = Overlay::default();
        overlay
            .records
            .insert(MINING_KEY.to_vec(), Some(schedule().encode()));
        assert!(reason(&db, &overlay, 1).contains("changed the mining schedule"));
    }
}
