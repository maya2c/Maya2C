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
//!
//! After the listen the watch stays on, live: every proposal, vote and
//! attestation this process signs is noted before it is sent, and a frame by
//! this key that the process did not sign makes the driver boot back into an
//! observer for good. Two instances whose listens overlapped then stop at the
//! first round in which both sign, instead of equivocating for as long as
//! both run.

use std::sync::Arc;

use maya_dag_bft::ValidatorId;

use super::{BftDriver, BftSetup, EpochCommittee, Step};
use crate::consensus::Chain;
use crate::consensus::bft::attest::{ATTEST_FRAME, Attestation};
use crate::consensus::bft::doppelganger::{Listen, Seen, Start, Watch};
use crate::consensus::bft::remote::ValidatorKey;
use crate::consensus::bft::store::read_own;
use crate::consensus::bft::wire::Envelope;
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

/// A uniformly random `u64` for the listen's jitter. An OS that cannot give
/// one costs the jitter, never the start: the listen still runs.
fn random_u64() -> u64 {
    getrandom::u64().unwrap_or(0)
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
        let start = self.listen_start(&signer, listen, chain.height(), now_ms);
        let own = read_own(&self.dir, self.epoch)?;
        self.listening = Some(Listening {
            signer,
            watch: Watch::new(listen, start, &own),
            refused: false,
        });
        Ok(())
    }

    /// Where a listen for `signer` starts in this driver's epoch.
    fn listen_start(
        &self,
        signer: &ValidatorKey,
        listen: Listen,
        above_height: u64,
        now_ms: u64,
    ) -> Start {
        Start {
            epoch: self.epoch,
            me: self.index_of(signer),
            above_height,
            frontier: self.engine.dag().highest_round(),
            now_ms,
            jitter_ms: listen.jitter_from(random_u64()),
        }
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

    /// Judges one frame while listening, or while signing after a listen.
    /// Called before the frame reaches the engine, so a sighting is caught
    /// however the engine treats it.
    ///
    /// # Errors
    ///
    /// [`NodeError::DuplicateInstance`] the first time an authentic frame
    /// shows this key signing elsewhere; a storage or chain fault while a
    /// signing driver boots back into an observer.
    pub(super) fn listen_frame(
        &mut self,
        chain: &mut Chain,
        now_ms: u64,
        bytes: &[u8],
    ) -> Result<()> {
        let seen = match (&self.listening, &self.live_watch) {
            (Some(l), _) if !l.refused => l.watch.classify(bytes),
            (None, Some(w)) => w.classify(bytes),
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
        let what = match seen {
            Seen::Nothing => return Ok(()),
            Seen::Round(round) => {
                if let Some(listening) = self.listening.as_mut() {
                    listening.watch.count_round(round, now_ms);
                }
                return Ok(());
            }
            Seen::Sighting(what) => what,
        };
        if let Some(listening) = self.listening.as_mut() {
            listening.refused = true;
        } else if let (Some(signer), Some(watch)) = (self.signer.clone(), self.live_watch.take()) {
            // Signing already: stop, before this frame or the next tick can
            // reach an engine that holds the key.
            let rebooted = self.reboot(None, chain, now_ms, &mut Step::default());
            self.listening = Some(Listening {
                signer,
                watch,
                refused: true,
            });
            if let Err(e) = rebooted {
                // The engine that holds the key is still in place. Fail
                // closed: halted, the driver feeds it nothing more, so it
                // signs nothing more; and reported as listening, the binary's
                // certificate replay does not open a signing engine instead.
                self.halted = true;
                return Err(NodeError::DuplicateInstance(format!(
                    "the network carries {what}. Another process is signing with this \
                     validator's key. Restarting without the key failed ({e}), so this node has \
                     halted its DAG-BFT engine: stop the other instance, keep the safety log of \
                     the one that signed, and restart"
                )));
            }
        }
        Err(NodeError::DuplicateInstance(format!(
            "the network carries {what}. Another process is signing with this validator's key \
             (a restored backup or snapshot, a second start, or a failover host). This node will \
             not sign: stop the other instance, keep the safety log of the one that signed, and \
             restart"
        )))
    }

    /// Boots this driver again in its epoch, with `signer` or as an observer,
    /// keeping what outlives an engine: attestations, the closing epoch, and
    /// whether it follows attested blocks.
    fn reboot(
        &mut self,
        signer: Option<ValidatorKey>,
        chain: &mut Chain,
        now_ms: u64,
        step: &mut Step,
    ) -> Result<()> {
        let committee = EpochCommittee {
            keys: Arc::clone(&self.committee),
            weights: self.weights.clone(),
        };
        let was_following = self.follower;
        let mut next = Self::boot(
            signer,
            self.params,
            self.dir.clone(),
            self.epoch,
            &committee,
            chain,
            now_ms,
            step,
        )?;
        next.attestations = std::mem::take(&mut self.attestations);
        next.closing = self.closing.take();
        *self = next;
        if was_following {
            self.follow_attested(chain);
        }
        Ok(())
    }

    /// Notes a proposal or vote this process made durable, for the live
    /// watch: its echo must not read as a twin's.
    pub(super) fn note_own(&mut self, envelope: &Envelope) {
        if let Some(watch) = self.live_watch.as_mut() {
            watch.note_own(envelope);
        }
    }

    /// Notes every attestation of this epoch by this validator in `frames`
    /// (what a boot just produced) for the live watch.
    fn note_attestations(&mut self, frames: &[Vec<u8>]) {
        let (Some(watch), Some(me)) = (self.live_watch.as_mut(), self.id) else {
            return;
        };
        for frame in frames.iter().filter(|f| f.first() == Some(&ATTEST_FRAME)) {
            if let Ok(a) = Attestation::decode(frame)
                && a.validator == me
                && a.epoch == self.epoch
            {
                watch.note_attestation(a.height, a.block);
            }
        }
    }

    /// Takes over `previous`'s live watch, for a driver that replaces it
    /// while the process keeps signing: the follower's certificate replay
    /// opens a new signing driver, and without this the replacement would
    /// sign with no watch at all. The watch moves to this driver's epoch and
    /// log; `opening` is what this driver's boot produced, whose attestations
    /// are this process's own. Nothing to take when `previous` had no live
    /// watch (no listen ran) or this driver holds no key.
    pub fn adopt_live_watch(
        &mut self,
        previous: &mut Self,
        chain: &Chain,
        now_ms: u64,
        opening: &mut Step,
    ) {
        let Some(mut watch) = previous.live_watch.take() else {
            return;
        };
        let Some(signer) = self.signer.clone() else {
            return;
        };
        let start = self.listen_start(&signer, watch.listen(), chain.height(), now_ms);
        // Unreadable, the watch compares with nothing: an echo of this
        // process's own frame then stops it signing, the safe way to be wrong.
        let own = read_own(&self.dir, self.epoch).unwrap_or_else(|e| {
            opening.notices.push(format!(
                "doppelganger: could not read the safety log after the replay ({e}); any echo \
                 of this validator's own frames will be taken for another instance"
            ));
            Vec::new()
        });
        watch.rearm(start, &own);
        watch.go_live(&own);
        self.live_watch = Some(watch);
        self.note_attestations(&opening.frames);
    }

    /// Moves the live watch to the epoch this driver just switched to,
    /// comparing with that epoch's log as the boot left it. `frames` are what
    /// the switch produced, which may hold attestations of the new epoch.
    ///
    /// # Errors
    ///
    /// [`NodeError::Storage`] if the new epoch's safety log cannot be read.
    pub(super) fn rearm_live(
        &mut self,
        chain: &Chain,
        now_ms: u64,
        frames: &[Vec<u8>],
    ) -> Result<()> {
        let Some(signer) = self.signer.clone() else {
            return Ok(());
        };
        let Some(listen) = self.live_watch.as_ref().map(Watch::listen) else {
            return Ok(());
        };
        let start = self.listen_start(&signer, listen, chain.height(), now_ms);
        // Unreadable, the watch still moves to the new epoch, comparing with
        // nothing: left on the old epoch it would ignore every frame of the
        // new one and the process would sign unwatched. An echo of this
        // process's own frame then stops it signing, the safe way to be wrong.
        let own = read_own(&self.dir, self.epoch);
        if let Some(watch) = self.live_watch.as_mut() {
            let log = own.as_deref().unwrap_or(&[]);
            watch.rearm(start, log);
            watch.go_live(log);
        }
        self.note_attestations(frames);
        own.map(|_| ())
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
            let start = self.listen_start(
                &listening.signer,
                listening.watch.listen(),
                chain.height(),
                now_ms,
            );
            let own = read_own(&self.dir, self.epoch)?;
            if let Some(l) = self.listening.as_mut() {
                l.watch.rearm(start, &own);
            }
            return Ok(None);
        }
        if !listening.watch.done(now_ms) {
            return Ok(None);
        }
        // Cloned, not taken: a boot that fails leaves the listen in place, so
        // the next tick tries again instead of leaving a keyless driver behind.
        let signer = listening.signer.clone();
        let mut watch = listening.watch.clone();
        let mut step = Step::default();
        self.reboot(Some(signer), chain, now_ms, &mut step)?;
        // The log as the boot left it: everything this process has signed.
        // Unreadable now, the watch compares with nothing, so an echo of this
        // process's own frame stops it signing: the safe way to be wrong.
        let own = read_own(&self.dir, self.epoch).unwrap_or_else(|e| {
            step.notices.push(format!(
                "doppelganger: could not re-read the safety log ({e}); any echo of this \
                 validator's own frames will be taken for another instance"
            ));
            Vec::new()
        });
        watch.go_live(&own);
        self.live_watch = Some(watch);
        self.note_attestations(&step.frames);
        step.notices.push(format!(
            "doppelganger listen over: no other instance of this validator seen; signing as \
             validator {} from round {}, and still watching for one",
            self.id
                .map_or_else(|| "none".to_string(), |id| id.to_string()),
            self.engine.round()
        ));
        Ok(Some(step))
    }
}
