//! The doppelganger listen in the driver (ADR-182).
//!
//! A listening driver is an observer: its engine follows certificates and
//! builds blocks, but holds no key, so nothing it does can sign. It keeps the
//! validator's key beside it, unused, and compares every frame with what the
//! validator's own safety log says it signed (`doppelganger::Watch`). When the
//! listen ends with nothing seen, the driver boots again as the validator —
//! the same path a restart takes, safety log first, so it resumes exactly
//! where its log says it stopped. When the listen sees the key signing
//! something the log does not hold, the driver stays an observer for good.

use std::sync::Arc;

use maya_dag_bft::ValidatorId;

use super::{BftDriver, BftSetup, EpochCommittee, Step};
use crate::consensus::Chain;
use crate::consensus::bft::doppelganger::{Listen, Seen, Watch};
use crate::consensus::bft::remote::ValidatorKey;
use crate::consensus::bft::store::read_own;
use crate::error::{NodeError, Result};
use crate::network::FrameCheck;

/// A driver's listen in progress.
pub(super) struct Listening {
    /// The key the driver will sign with once the listen ends.
    signer: ValidatorKey,
    watch: Watch,
    /// The key was seen signing elsewhere: the driver never signs again in
    /// this process. Sticky for the reason `halted` is: the other instance
    /// does not go away because this one stopped looking.
    refused: bool,
}

impl BftDriver {
    /// As [`BftDriver::open`], but a validator listens before it signs:
    /// see [`BftDriver::begin_listen`]. With no signer, or `listen` off, this
    /// is `open`.
    ///
    /// # Errors
    ///
    /// As [`BftDriver::open`], and a safety log that cannot be read.
    pub fn open_listening(
        setup: &BftSetup,
        dir: &std::path::Path,
        chain: &mut Chain,
        now_ms: u64,
        listen: Listen,
    ) -> Result<(Self, Step)> {
        let Some(signer) = setup.signer.clone().filter(|_| listen.enabled()) else {
            return Self::open(setup, dir, chain, now_ms);
        };
        let observer = BftSetup {
            signer: None,
            ..setup.clone()
        };
        let (mut driver, step) = Self::open(&observer, dir, chain, now_ms)?;
        driver.begin_listen(signer, listen, chain, now_ms)?;
        Ok((driver, step))
    }

    /// Turns an observer driver into a listening validator: it watches the
    /// network for frames `signer`'s key signed that its safety log does not
    /// hold, and signs only once the listen ends with none seen.
    ///
    /// # Errors
    ///
    /// [`NodeError::Decode`] if this driver already signs (open it without a
    /// signer); [`NodeError::Storage`] if the safety log cannot be read.
    pub fn begin_listen(
        &mut self,
        signer: ValidatorKey,
        listen: Listen,
        chain: &Chain,
        now_ms: u64,
    ) -> Result<()> {
        if self.signer.is_some() {
            return Err(NodeError::Decode(
                "a driver that already signs cannot listen first".to_string(),
            ));
        }
        let me = self.index_of(&signer);
        let own = read_own(&self.dir, self.epoch)?;
        let watch = Watch::new(listen, self.epoch, me, &own, chain.height(), now_ms);
        self.listening = Some(Listening {
            signer,
            watch,
            refused: false,
        });
        Ok(())
    }

    /// Whether this driver is still listening before it signs, including one
    /// that saw another instance and refuses to sign.
    #[must_use]
    pub fn is_listening(&self) -> bool {
        self.listening.is_some()
    }

    fn index_of(&self, signer: &ValidatorKey) -> Option<ValidatorId> {
        let mine = signer.verifying_key();
        self.committee
            .iter()
            .position(|k| *k == mine)
            .and_then(|i| ValidatorId::try_from(i).ok())
    }

    /// Judges one frame while listening. Called before the frame reaches
    /// the engine, so a sighting is caught however the engine treats it.
    ///
    /// # Errors
    ///
    /// [`NodeError::DuplicateInstance`] the first time an authentic frame
    /// shows this key signing elsewhere.
    pub(super) fn listen_frame(&mut self, bytes: &[u8]) -> Result<()> {
        let seen = match &self.listening {
            Some(l) if !l.refused => l.watch.classify(bytes),
            _ => return Ok(()),
        };
        if seen == Seen::Nothing {
            return Ok(());
        }
        // Only now, and only for the few frames that matter: a forged frame
        // must neither raise the alarm nor end the listen early.
        if self.check_frame(bytes) != FrameCheck::Authentic {
            return Ok(());
        }
        let Some(listening) = self.listening.as_mut() else {
            return Ok(());
        };
        match seen {
            Seen::Nothing => Ok(()),
            Seen::Round(round) => {
                listening.watch.count_round(round);
                Ok(())
            }
            Seen::Sighting(what) => {
                listening.refused = true;
                Err(NodeError::DuplicateInstance(format!(
                    "the network carries {what}. Another process is signing with this \
                     validator's key (a restored backup or snapshot, a second start, or a \
                     failover host). This node will not sign: stop the other instance, keep \
                     the safety log of the one that signed, and restart"
                )))
            }
        }
    }

    /// Periodic work while listening: follows an epoch switch, and ends the
    /// listen when it is over. `Some` when the driver booted as the
    /// validator in this call, with what that boot produced.
    ///
    /// # Errors
    ///
    /// A storage or chain fault while booting as the validator.
    pub(super) fn listen_tick(&mut self, chain: &mut Chain, now_ms: u64) -> Result<Option<Step>> {
        let Some(listening) = &self.listening else {
            return Ok(None);
        };
        if listening.refused {
            return Ok(None);
        }
        if listening.watch.epoch() != self.epoch {
            let me = self.index_of(&listening.signer);
            let own = read_own(&self.dir, self.epoch)?;
            if let Some(l) = self.listening.as_mut() {
                l.watch.rearm(self.epoch, me, &own);
            }
            return Ok(None);
        }
        if !listening.watch.done(now_ms) {
            return Ok(None);
        }
        // Cloned, not taken: a boot that fails leaves the listen in place, so
        // the next tick tries again instead of leaving a keyless driver behind.
        let signer = listening.signer.clone();
        let mut step = Step::default();
        let committee = EpochCommittee {
            keys: Arc::clone(&self.committee),
            weights: self.weights.clone(),
        };
        let was_following = self.follower;
        let mut next = Self::boot(
            Some(signer),
            self.params,
            self.dir.clone(),
            self.epoch,
            &committee,
            chain,
            now_ms,
            &mut step,
        )?;
        next.attestations = std::mem::take(&mut self.attestations);
        next.closing = self.closing.take();
        *self = next;
        if was_following {
            self.follow_attested(chain);
        }
        step.notices.push(format!(
            "doppelganger listen over: no other instance of this validator seen; signing as \
             validator {} from round {}",
            self.id
                .map_or_else(|| "none".to_string(), |id| id.to_string()),
            self.engine.round()
        ));
        Ok(Some(step))
    }
}
