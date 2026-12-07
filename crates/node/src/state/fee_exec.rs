//! Charging fees per transaction and settling them per block (ADR-029).
//! The rules and the record are in [`crate::state::fees`].

use std::sync::LazyLock;

use maya_crypto_pq::multisig::{Approval, MultisigPolicy, PolicyKey};
use maya_crypto_pq::suite as pq_suite;
use primitive_types::U256;

use crate::core::mining_payload::MiningShare;
use crate::core::multisig_tx::MultisigAuth;
use crate::core::suite_tx::SuiteAuth;
use crate::core::{Transaction, TxKind};
use crate::error::{NodeError, Result};
use crate::state::db::{Overlay, StateDB};
use crate::state::fees::{FEE_COLLECTOR, FEE_KEY, FeeRecord};
use crate::state::shielded::FEE_SINK;

/// Whether `tx` is a mining share exempt from the base fee.
///
/// Inputs count too: they are carried in the encoding and cost bytes, so a
/// share that names one is not the zero-value share the exemption describes.
#[must_use]
pub fn is_free_share(tx: &Transaction) -> bool {
    matches!(tx.kind, TxKind::MiningShare(_)) && tx.outputs.is_empty() && tx.inputs.is_empty()
}

/// The base fee `tx`, `size` bytes encoded, owes at `fees` (spec FEE-8).
///
/// A mining share that moves nothing pays no base fee: a new miner holds no
/// coin, and Bitcoin's first miners paid none either. Its bytes do not count
/// toward the base-fee step (ADR-191), and the per-block share cap bounds how
/// many there can be (ADR-044).
#[must_use]
pub fn required_fee(fees: &FeeRecord, tx: &Transaction, size: usize) -> U256 {
    if is_free_share(tx) {
        U256::zero()
    } else {
        maya_stateless_core::amount::to_u256(fees.required(size))
    }
}

/// The largest encoded size the mempool admits for a fee-free share: the
/// largest single-signature frame a share can be (ADR-144 §4).
///
/// A free share pays nothing for its bytes, and its authorization is not
/// bounded by the fee: a v8 share from a 16-of-16 SLH-DSA-SHAKE-256f policy
/// carries about 800 KB of approvals. One signer's frame is what a miner needs,
/// so that is the bound.
///
/// Measured by encoding an empty share under every suite in the registry, as
/// a wire-version-7 frame (one key, one signature) and as a version-8 frame
/// from a 1-of-1 policy (one key, one approval), and taking the largest, so a
/// change to the frame layout or the registry moves the bound with it. A miner
/// whose account is a 1-of-1 policy signs with one key too, and its frame
/// carries a little policy framing the v7 frame does not; leaving it out
/// would refuse a single-signature share for its framing (#699 review). The
/// hybrid (v6) frame carries the hybrid suite's key and signature with less
/// framing than its v7 form, so it is inside the bound. A wider v8 share
/// counts by its bytes like any other: a small policy fits, a wide one does
/// not.
#[must_use]
pub fn max_free_share_bytes() -> usize {
    static BOUND: LazyLock<usize> = LazyLock::new(|| {
        pq_suite::REGISTRY
            .iter()
            .flat_map(|info| [Some(suite_share_bytes(info)), one_of_one_share_bytes(info)])
            .flatten()
            .max()
            .unwrap_or(0)
    });
    *BOUND
}

/// An empty share with no authorization, the base both frames add to.
fn empty_share() -> Transaction {
    Transaction::with_kind(TxKind::MiningShare(MiningShare { epoch: 0, nonce: 0 }), 0)
}

/// The encoded size of an empty v7 share under one `info` key.
fn suite_share_bytes(info: &pq_suite::SuiteInfo) -> usize {
    let mut tx = empty_share();
    tx.suite_auth = Some(Box::new(SuiteAuth {
        suite: info.id,
        public_key: vec![0; info.public_key_len],
        signature: Some(vec![0; info.signature_len]),
    }));
    tx.to_bytes().len()
}

/// The encoded size of an empty v8 share from a 1-of-1 `info` policy, or
/// `None` for a suite a policy may not hold (a classical one).
fn one_of_one_share_bytes(info: &pq_suite::SuiteInfo) -> Option<usize> {
    let policy = MultisigPolicy::new(
        1,
        vec![PolicyKey {
            suite: info.id,
            public_key: vec![0; info.public_key_len],
        }],
    )
    .ok()?;
    let approval = Approval {
        index: 0,
        signature: vec![0; info.signature_len],
    };
    let mut tx = empty_share();
    tx.multisig = Some(Box::new(MultisigAuth::new(policy, vec![approval]).ok()?));
    Some(tx.to_bytes().len())
}

impl StateDB {
    /// The fee record through `overlay`, or `None` where fees are off.
    ///
    /// # Errors
    ///
    /// Storage failure or a damaged record.
    pub(crate) fn fee_record(&self, overlay: &Overlay) -> Result<Option<FeeRecord>> {
        self.record(overlay, FEE_KEY)?
            .map(|bytes| FeeRecord::decode(&bytes))
            .transpose()
    }

    /// The committed fee record, for RPC, wallets and the mempool.
    ///
    /// # Errors
    ///
    /// As [`StateDB::fee_record`].
    pub fn committed_fees(&self) -> Result<Option<FeeRecord>> {
        self.raw_get(FEE_KEY)?
            .map(|bytes| FeeRecord::decode(&bytes))
            .transpose()
    }

    /// Checks `tx` pays the base fee on its size and books the burn. The
    /// payment itself moves as an ordinary output to the collector.
    ///
    /// # Errors
    ///
    /// [`NodeError::FeeTooLow`] if the collector outputs fall short.
    pub(crate) fn charge_fee(&self, overlay: &mut Overlay, tx: &Transaction) -> Result<()> {
        let Some(fees) = self.fee_record(overlay)? else {
            return Ok(());
        };
        let size = tx.to_bytes().len();
        // One predicate with the mempool (FEE-8): a share is free only with
        // no inputs and no outputs.
        let free = is_free_share(tx);
        let required = required_fee(&fees, tx, size);
        // Saturating: the outputs already passed the transaction's checked
        // output total, so a sum past 2^256 cannot reach here.
        let offered = tx
            .outputs
            .iter()
            .filter(|o| o.recipient == FEE_COLLECTOR)
            .fold(U256::zero(), |sum, o| sum.saturating_add(o.amount));
        if offered < required {
            return Err(NodeError::FeeTooLow { required, offered });
        }
        overlay.fee_burn = overlay
            .fee_burn
            .checked_add(required)
            .ok_or(NodeError::BalanceOverflow)?;
        // The step counts exactly the bytes the base fee priced (ADR-191).
        // Counting a free share's bytes let a producer fill blocks past
        // target at no cost and raise the price every paying sender owes
        // by up to one denominator's share per block.
        if !free {
            overlay.fee_bytes = overlay
                .fee_bytes
                .saturating_add(u64::try_from(size).unwrap_or(u64::MAX));
        }
        Ok(())
    }

    /// End of block: burns the base fee the block owed and steps the base fee.
    ///
    /// # Errors
    ///
    /// A damaged record, or a collector holding less than the burn — which
    /// would mean a fee was booked without being paid, and fails the block.
    pub(crate) fn settle_fees(&self, overlay: &mut Overlay) -> Result<()> {
        let Some(fees) = self.fee_record(overlay)? else {
            return Ok(());
        };
        let burn = overlay.fee_burn;
        if !burn.is_zero() {
            let mut collector = self.load(overlay, &FEE_COLLECTOR)?;
            collector.balance = collector.balance.checked_sub(burn).ok_or_else(|| {
                NodeError::InvariantViolation("fee burn exceeds what was collected".into())
            })?;
            overlay.accounts.insert(FEE_COLLECTOR, collector);
            let mut sink = self.load(overlay, &FEE_SINK)?;
            sink.balance = sink
                .balance
                .checked_add(burn)
                .ok_or(NodeError::BalanceOverflow)?;
            overlay.accounts.insert(FEE_SINK, sink);
        }
        let next = fees.next(overlay.fee_bytes);
        overlay
            .records
            .insert(FEE_KEY.to_vec(), Some(next.encode()));
        Ok(())
    }

    /// Empties the collector — the tips since the last epoch — for the
    /// staking reward pool. Zero where fees are off.
    ///
    /// # Errors
    ///
    /// Storage failure.
    pub(crate) fn take_fee_pool(&self, overlay: &mut Overlay) -> Result<U256> {
        if self.fee_record(overlay)?.is_none() {
            return Ok(U256::zero());
        }
        let mut collector = self.load(overlay, &FEE_COLLECTOR)?;
        let pool = collector.balance;
        collector.balance = U256::zero();
        overlay.accounts.insert(FEE_COLLECTOR, collector);
        // The whole collector, 256-bit (ADR-046): the staking reward pool is
        // an Amount, so nothing is truncated.
        Ok(pool)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::core::TxInput;

    fn share(inputs: Vec<TxInput>) -> Transaction {
        let mut tx = Transaction::new(inputs, vec![], 0);
        tx.kind = TxKind::MiningShare(MiningShare { epoch: 0, nonce: 0 });
        tx
    }

    #[test]
    fn an_empty_share_is_free() {
        assert!(is_free_share(&share(vec![])));
    }

    #[test]
    fn a_share_with_an_input_is_not_free() {
        let input = TxInput {
            prev_tx: [1; 32],
            index: 0,
        };
        assert!(!is_free_share(&share(vec![input])));
    }
}
