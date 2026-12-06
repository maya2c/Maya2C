//! The worker: observe both chains, decide, sign, journal.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;

use custom_l1_node::core::htlc_payload::{HtlcClaim, HtlcLock, HtlcRefund};
use custom_l1_node::core::{ChainTag, TxKind, TxOutput};
use custom_l1_node::crypto::hybrid::HybridSigningKey;
use custom_l1_node::state::htlc::derive_lock_id;
use maya_htlc_lattice::{Address, CommitmentId, Lock, SwapSecret};

use crate::chain::{LockState, LockView, SwapChain};
use crate::error::{Result, WatcherError};
use crate::journal::Journal;
use crate::policy::{Action, BlockRate, ChainPoint, Margins, Observation, check_pairing, decide};
use crate::submit::{Pending, Purpose};
use crate::swap::{ChainSide, Leg, LockId, Phase, Role, Swap};

/// A responder's answer to an initiator's lock.
#[derive(Clone, Debug)]
pub struct RespondRequest {
    /// The initiator's lock on the Maya chain, which pays this watcher.
    pub inbound_lock_id: LockId,
    /// The lock (digest or commitment), as the initiator sent it. Checked
    /// against the inbound lock on chain.
    pub lock: Lock,
    /// The least the inbound lock must escrow (256-bit, ADR-046).
    pub min_inbound_amount: primitive_types::U256,
    /// Whom this watcher's lock on the counterparty chain pays.
    pub outbound_recipient: Address,
    /// What it escrows (256-bit, ADR-046).
    pub outbound_amount: primitive_types::U256,
    /// Its expiry on the counterparty chain.
    pub outbound_expiry: u64,
    /// Upper bound on Maya blocks per counterparty block.
    pub rate: BlockRate,
}

/// The responder's lock, as an initiator learns of it.
#[derive(Clone, Copy, Debug)]
pub struct InitiatedSwap {
    /// The id of the lock the initiator locked under.
    pub commitment_id: CommitmentId,
    /// The responder's lock on the counterparty chain, which pays this watcher.
    pub inbound_lock_id: LockId,
    /// The least it must escrow (256-bit, ADR-046).
    pub min_inbound_amount: primitive_types::U256,
    /// Upper bound on Maya blocks per counterparty block.
    pub rate: BlockRate,
}

/// What one tick did.
#[derive(Debug, Default)]
pub struct StepReport {
    /// Every decision, including alerts.
    pub actions: Vec<(CommitmentId, Action)>,
    /// Decisions that could not be carried out, and why.
    pub failures: Vec<(CommitmentId, String)>,
}

/// A watcher over one Maya chain and one counterparty chain.
pub struct Worker {
    maya: Arc<dyn SwapChain>,
    counterparty: Arc<dyn SwapChain>,
    key: HybridSigningKey,
    margins: Margins,
    journal: Journal,
    secrets: BTreeMap<CommitmentId, SwapSecret>,
    pending: Pending,
}

impl Worker {
    /// A worker signing with `key`.
    #[must_use]
    pub fn new(
        maya: Arc<dyn SwapChain>,
        counterparty: Arc<dyn SwapChain>,
        key: HybridSigningKey,
        margins: Margins,
        journal: Journal,
    ) -> Self {
        Self {
            maya,
            counterparty,
            key,
            margins,
            journal,
            secrets: BTreeMap::new(),
            pending: Pending::default(),
        }
    }

    /// The address locks must pay for this watcher to claim them.
    #[must_use]
    pub fn address(&self) -> Address {
        self.key.address()
    }

    /// The journal.
    #[must_use]
    pub fn journal(&self) -> &Journal {
        &self.journal
    }

    /// Supplies an initiator's secret, as after a restart.
    ///
    /// # Errors
    ///
    /// [`WatcherError::Refused`] if the secret produces no valid lock.
    pub fn add_secret(&mut self, secret: SwapSecret) -> Result<CommitmentId> {
        let id = secret
            .lock()
            .map_err(|e| WatcherError::Refused(e.to_string()))?
            .id();
        self.secrets.insert(id, secret);
        Ok(id)
    }

    fn chain(&self, side: ChainSide) -> Arc<dyn SwapChain> {
        match side {
            ChainSide::Maya => Arc::clone(&self.maya),
            ChainSide::Counterparty => Arc::clone(&self.counterparty),
        }
    }

    /// Initiates a swap: locks on the Maya chain under the secret's lock
    /// and starts watching for the refund at once.
    ///
    /// # Errors
    ///
    /// [`WatcherError::DuplicateSwap`] for a secret already used, and any
    /// journal, signing or RPC failure.
    pub async fn initiate(
        &mut self,
        secret: SwapSecret,
        recipient: Address,
        amount: primitive_types::U256,
        expiry_height: u64,
    ) -> Result<LockId> {
        let lock = secret
            .lock()
            .map_err(|e| WatcherError::Refused(e.to_string()))?;
        let lock = HtlcLock {
            recipient,
            amount,
            expiry_height,
            lock,
        };
        let lock_id = self
            .fund(ChainSide::Maya, lock, Role::Initiator, None)
            .await?;
        self.add_secret(secret)?;
        Ok(lock_id)
    }

    /// Records and checks the responder's lock on an initiated swap.
    ///
    /// # Errors
    ///
    /// [`WatcherError::Refused`] if the lock is missing or does not pay this
    /// watcher under the swap's commitment, and [`WatcherError::Pairing`] if
    /// its expiry leaves too little margin to reveal and claim.
    pub async fn accept_response(&mut self, response: InitiatedSwap) -> Result<()> {
        let swap = self
            .journal
            .get(&response.commitment_id)
            .cloned()
            .ok_or_else(|| WatcherError::Refused("no swap under that commitment".to_owned()))?;
        let inbound = self
            .counterparty
            .lock(&response.inbound_lock_id)
            .await?
            .ok_or_else(|| {
                WatcherError::Refused("the responder's lock is not on chain".to_owned())
            })?;
        self.check_inbound(
            &inbound,
            &response.commitment_id,
            response.min_inbound_amount,
        )?;

        let long = ChainPoint {
            tip: self.maya.tip_height().await?,
            expiry_height: swap.outbound.expiry_height,
            confirmations: self.margins.maya_confirmations,
        };
        let short = ChainPoint {
            tip: self.counterparty.tip_height().await?,
            expiry_height: inbound.expiry_height,
            confirmations: self.margins.counterparty_confirmations,
        };
        check_pairing(long, short, response.rate, self.margins.submission_blocks)?;

        let leg = Leg {
            side: ChainSide::Counterparty,
            lock_id: response.inbound_lock_id,
            expiry_height: inbound.expiry_height,
        };
        self.journal.pair(&response.commitment_id, leg)
    }

    /// Answers an initiator's lock with this watcher's own, after checking the
    /// initiator's lock pays this watcher and the timelocks pair safely.
    ///
    /// # Errors
    ///
    /// As [`Worker::accept_response`], plus [`WatcherError::DuplicateSwap`].
    pub async fn respond(&mut self, request: RespondRequest) -> Result<LockId> {
        let commitment_id = request.lock.id();
        if self.journal.get(&commitment_id).is_some() {
            return Err(WatcherError::DuplicateSwap(hex::encode(commitment_id)));
        }
        let inbound = self
            .maya
            .lock(&request.inbound_lock_id)
            .await?
            .ok_or_else(|| {
                WatcherError::Refused("the initiator's lock is not on chain".to_owned())
            })?;
        self.check_inbound(&inbound, &commitment_id, request.min_inbound_amount)?;

        let long = ChainPoint {
            tip: self.maya.tip_height().await?,
            expiry_height: inbound.expiry_height,
            confirmations: self.margins.maya_confirmations,
        };
        let short = ChainPoint {
            tip: self.counterparty.tip_height().await?,
            expiry_height: request.outbound_expiry,
            confirmations: self.margins.counterparty_confirmations,
        };
        check_pairing(long, short, request.rate, self.margins.submission_blocks)?;

        let leg = Leg {
            side: ChainSide::Maya,
            lock_id: request.inbound_lock_id,
            expiry_height: inbound.expiry_height,
        };
        let lock = HtlcLock {
            recipient: request.outbound_recipient,
            amount: request.outbound_amount,
            expiry_height: request.outbound_expiry,
            lock: request.lock,
        };
        self.fund(ChainSide::Counterparty, lock, Role::Responder, Some(leg))
            .await
    }

    /// Journals a swap, then broadcasts the lock that funds it — in that order.
    async fn fund(
        &mut self,
        side: ChainSide,
        lock: HtlcLock,
        role: Role,
        inbound: Option<Leg>,
    ) -> Result<LockId> {
        let chain = self.chain(side);
        self.pending
            .refresh(side, chain.as_ref(), &self.key)
            .await?;
        let lock_id = derive_lock_id(&self.key.address(), self.pending.next_nonce(side)?);
        let commitment_id = lock.lock.id();
        self.journal.insert(Swap {
            commitment_id,
            role,
            inbound,
            outbound: Leg {
                side,
                lock_id,
                expiry_height: lock.expiry_height,
            },
            phase: Phase::Active,
        })?;
        let recipient = lock.recipient;
        let submitted = self
            .pending
            .submit(
                side,
                chain.as_ref(),
                &self.key,
                Purpose::Lock(commitment_id),
                TxKind::HtlcLock(Box::new(lock)),
            )
            .await;
        if let Err(error @ WatcherError::GenesisChanged { .. }) = submitted {
            // Signed for a genesis this chain no longer has: it can never be
            // mined, so nothing is escrowed and nothing needs refunding.
            self.journal.abandon(&commitment_id)?;
            return Err(error);
        }
        submitted?;
        self.pay_allowance(side, recipient, commitment_id).await?;
        Ok(lock_id)
    }

    /// Pays the counterparty enough to submit its claim, when its account on
    /// `side` is empty.
    ///
    /// The node refuses any transaction from an account that holds nothing and
    /// has never sent (`EmptySender`, ADR-013), and a claim's fee is an output
    /// debited before the claim releases the escrow. So a counterparty new to
    /// the chain — the usual case for a swap — could never claim. Found by the
    /// two-devnet swap test; the in-process tests bypass admission. Paying the
    /// fee here, with the lock, keeps the node's admission rule as it is.
    async fn pay_allowance(
        &mut self,
        side: ChainSide,
        recipient: Address,
        commitment_id: CommitmentId,
    ) -> Result<()> {
        let chain = self.chain(side);
        if chain.account(&recipient).await? != Some((0, 0)) {
            return Ok(());
        }
        let amount = match chain.fees().await? {
            Some(fees) => claim_fee(&self.key, fees)?,
            // No fees: one unit is enough to stop being an empty account.
            None => primitive_types::U256::one(),
        };
        self.pending
            .submit_with_outputs(
                side,
                chain.as_ref(),
                &self.key,
                Purpose::Allowance(commitment_id),
                TxKind::Transfer,
                vec![TxOutput { amount, recipient }],
            )
            .await
    }

    fn check_inbound(
        &self,
        inbound: &LockView,
        commitment_id: &CommitmentId,
        min_amount: primitive_types::U256,
    ) -> Result<()> {
        let refuse = |reason: String| Err(WatcherError::Refused(reason));
        if inbound.state != LockState::Locked {
            return refuse("the inbound lock is already settled".to_owned());
        }
        if inbound.recipient != self.address() {
            return refuse("the inbound lock does not pay this watcher".to_owned());
        }
        if inbound.commitment_id != *commitment_id {
            return refuse("the inbound lock is under a different commitment".to_owned());
        }
        if inbound.amount < min_amount {
            return refuse(format!(
                "the inbound lock escrows {}, less than {min_amount}",
                inbound.amount
            ));
        }
        Ok(())
    }

    /// One tick over every active swap.
    ///
    /// # Errors
    ///
    /// An RPC failure reading either tip or nonce. A failure on one swap is
    /// reported in the [`StepReport`] and does not stop the others.
    pub async fn step(&mut self) -> Result<StepReport> {
        let maya_tip = self.maya.tip_height().await?;
        let counterparty_tip = self.counterparty.tip_height().await?;
        for side in [ChainSide::Maya, ChainSide::Counterparty] {
            let chain = self.chain(side);
            self.pending
                .refresh(side, chain.as_ref(), &self.key)
                .await?;
        }

        let active: Vec<Swap> = self
            .journal
            .swaps()
            .iter()
            .filter(|swap| swap.phase == Phase::Active)
            .cloned()
            .collect();
        let mut report = StepReport::default();
        for swap in active {
            let observation = match self.observe(&swap, maya_tip, counterparty_tip).await {
                Ok(observation) => observation,
                Err(error) => {
                    report
                        .failures
                        .push((swap.commitment_id, error.to_string()));
                    continue;
                }
            };
            let unlock = self
                .secrets
                .get(&swap.commitment_id)
                .map(SwapSecret::unlock);
            for action in decide(&swap, &observation, unlock.as_ref(), &self.margins) {
                if let Err(error) = self.execute(&swap, &action).await {
                    report
                        .failures
                        .push((swap.commitment_id, error.to_string()));
                }
                report.actions.push((swap.commitment_id, action));
            }
        }
        Ok(report)
    }

    async fn observe(
        &self,
        swap: &Swap,
        maya_tip: u64,
        counterparty_tip: u64,
    ) -> Result<Observation> {
        let tip = |side| match side {
            ChainSide::Maya => maya_tip,
            ChainSide::Counterparty => counterparty_tip,
        };
        let inbound = match swap.inbound {
            Some(leg) => self.chain(leg.side).lock(&leg.lock_id).await?,
            None => None,
        };
        let outbound = self
            .chain(swap.outbound.side)
            .lock(&swap.outbound.lock_id)
            .await?;
        let inbound_side = swap.inbound.map_or(swap.outbound.side, |leg| leg.side);
        Ok(Observation {
            inbound_tip: tip(inbound_side),
            outbound_tip: tip(swap.outbound.side),
            inbound,
            outbound,
        })
    }

    async fn execute(&mut self, swap: &Swap, action: &Action) -> Result<()> {
        let id = swap.commitment_id;
        let (side, purpose, kind) = match action {
            Action::Claim {
                side,
                lock_id,
                unlock,
            } => (
                *side,
                Purpose::Claim(id),
                TxKind::HtlcClaim(Box::new(HtlcClaim {
                    lock_id: *lock_id,
                    unlock: unlock.clone(),
                })),
            ),
            Action::Refund { side, lock_id } => (
                *side,
                Purpose::Refund(id),
                TxKind::HtlcRefund(HtlcRefund { lock_id: *lock_id }),
            ),
            Action::Finish(outcome) => {
                self.secrets.remove(&id);
                return self.journal.finish(&id, *outcome);
            }
            Action::Alert(_) => return Ok(()),
        };
        if self.pending.in_flight(purpose) {
            return Ok(());
        }
        let chain = self.chain(side);
        // An empty account's transaction is refused outright; the
        // counterparty's fee allowance (`pay_allowance`) follows its lock by
        // one nonce and may not have landed yet. Wait a tick rather than send
        // something certain to be refused.
        if chain.account(&self.key.address()).await? == Some((0, 0)) {
            return Ok(());
        }
        self.pending
            .submit(side, chain.as_ref(), &self.key, purpose, kind)
            .await
    }

    /// Steps every `poll` until `shutdown` turns true, handing each tick's
    /// result to `on_tick`.
    ///
    /// # Errors
    ///
    /// Never from a tick — those go to `on_tick` — only if the loop itself
    /// cannot continue.
    pub async fn run(
        &mut self,
        poll: Duration,
        mut shutdown: watch::Receiver<bool>,
        mut on_tick: impl FnMut(Result<StepReport>),
    ) -> Result<()> {
        let mut interval = tokio::time::interval(poll);
        loop {
            tokio::select! {
                _ = interval.tick() => on_tick(self.step().await),
                changed = shutdown.changed() => {
                    if changed.is_err() || *shutdown.borrow() {
                        return Ok(());
                    }
                }
            }
        }
    }
}

/// What a claim will pay in fees on a chain with `fees`, at most: measured on a
/// probe claim signed with this watcher's key, the same size class as any
/// hybrid signer's, and priced with the largest fee tip a wallet adds
/// (`2^FEE_TIP_BITS - 1`, hook X6). The counterparty's claim draws its own
/// tip, so an allowance priced on a smaller one could leave it short.
fn claim_fee(key: &HybridSigningKey, fees: crate::chain::Fees) -> Result<primitive_types::U256> {
    let probe = TxKind::HtlcClaim(Box::new(HtlcClaim {
        lock_id: [0; 32],
        unlock: maya_htlc_lattice::Unlock::Preimage(maya_htlc_lattice::Preimage::new([0; 32])),
    }));
    // Any tag will do: the tag is signed, never sent, so it does not change
    // the size the fee is priced on. This probe is measured and dropped, and
    // must never be broadcast — it is valid on no chain.
    let size_probe_tag = ChainTag::from_genesis([0; 32]);
    let max_tip = (primitive_types::U256::one() << l1_wallet::guard::FEE_TIP_BITS)
        - primitive_types::U256::one();
    let tx = crate::submit::sign_with_fee_tip(
        &probe,
        Vec::new(),
        0,
        key,
        &size_probe_tag,
        Some(fees),
        max_tip,
    )?;
    Ok(tx
        .outputs
        .last()
        .map_or(primitive_types::U256::zero(), |fee| fee.amount))
}
