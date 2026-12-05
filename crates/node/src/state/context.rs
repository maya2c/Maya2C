//! Execution context for a block.

use crate::core::rwa_payload::RWA_STRICT_ISSUERS_ACTIVATION_HEIGHT;
use crate::crypto::suites::SuiteSunsets;
use crate::upgrade::FeatureActivations;

/// Chain facts a transaction may depend on while executing.
///
/// A newtype rather than a bare `u64` parameter: `apply_block(&block, 7)` next
/// to a nonce or an amount is easy to get wrong and compiles silently either
/// way. Timelocks are the reason this exists at all — an HTLC expiry or a
/// dispute deadline is meaningless without knowing which block is executing.
///
/// Height rather than timestamp: block timestamps are miner-influenced within
/// the consensus tolerance, so a timestamp-based deadline is a deadline an
/// adversary can nudge. Height cannot be forged without doing the work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockContext {
    /// Height of the block being executed.
    pub height: u64,
    /// First height at which `host_verify_zkml_proof` answers.
    ///
    /// [`ZKML_ACTIVATION_HEIGHT`] everywhere the node builds a context, which is
    /// never. Tests set it explicitly with [`Self::with_zkml_activation`].
    pub zkml_activation: u64,
    /// First height at which lattice HTLC transactions execute.
    ///
    /// [`HTLC_L_ACTIVATION_HEIGHT`] everywhere the node builds a context. Tests
    /// set it with [`Self::with_htlc_activation`].
    pub htlc_activation: u64,
    /// First height at which hash-lock HTLC transactions execute.
    ///
    /// [`HASH_LOCK_ACTIVATION_HEIGHT`] everywhere the node builds a context.
    /// Tests set it with [`Self::with_hash_lock_activation`].
    pub hash_lock_activation: u64,
    /// First height whose block commits accounts as a sparse tree.
    ///
    /// [`STATELESS_ACTIVATION_HEIGHT`] everywhere the node builds a context.
    /// Tests set it with [`Self::with_stateless_activation`].
    pub stateless_activation: u64,
    /// First height at which attack attestations execute.
    ///
    /// [`THREAT_INTEL_ACTIVATION_HEIGHT`] everywhere the node builds a context.
    /// Tests set it with [`Self::with_threat_intel_activation`].
    pub threat_intel_activation: u64,
    /// First height at which `IoT` anchor transactions execute.
    ///
    /// [`IOT_ACTIVATION_HEIGHT`] everywhere the node builds a context. Tests set
    /// it with [`Self::with_iot_activation`].
    pub iot_activation: u64,
    /// First height at which shielded join-splits execute.
    ///
    /// Unlike the constants above this one is a genesis parameter
    /// (`GenesisConfig::shielded_activation_height`, ADR-037): a testnet runs
    /// the pool from block zero, mainnet v1 launches with it off. The chain
    /// sets it from its configuration ([`crate::consensus::chain::Chain::context_at`]);
    /// [`SHIELDED_ACTIVATION_HEIGHT`] is the default for every genesis that
    /// does not name one.
    pub shielded_activation: u64,
    /// First height at which contracts deploy and run (ADR-181).
    ///
    /// A genesis parameter, as the shielded height is
    /// (`GenesisConfig::vm_activation_height`): a testnet runs the VM from
    /// block zero, mainnet launches with it off. The chain sets it from its
    /// configuration; [`VM_ACTIVATION_HEIGHT`] is the default for every
    /// genesis that does not name one.
    pub vm_activation: u64,
    /// First height at which work claims are credited.
    ///
    /// [`WORK_CLAIM_ACTIVATION_HEIGHT`] everywhere the node builds a context,
    /// which is never at launch. Tests set it with
    /// [`Self::with_work_claim_activation`].
    pub work_claim_activation: u64,
    /// First height at which RWA delivery-versus-payment swaps execute.
    ///
    /// [`DVP_ACTIVATION_HEIGHT`] everywhere the node builds a context. Tests set
    /// it with [`Self::with_dvp_activation`].
    pub dvp_activation: u64,
    /// First height at which RWA issuer lists must be strictly ascending.
    ///
    /// [`RWA_STRICT_ISSUERS_ACTIVATION_HEIGHT`] everywhere the node builds a
    /// context. Set from the upgrade schedule by [`Self::with_features`].
    pub rwa_strict_activation: u64,
    /// Suite deprecations the chain's genesis committed (ADR-082). Empty
    /// everywhere the node builds a context unless the chain names some.
    pub suite_sunsets: SuiteSunsets,
}

/// First height at which shielded join-splits execute, for a genesis that
/// names none: zero, which is what every network meant before ADR-037.
pub const SHIELDED_ACTIVATION_HEIGHT: u64 = 0;

/// The shielded activation height meaning "never": the pool stays off until a
/// later protocol upgrade schedules it (ADR-037).
pub const SHIELDED_NEVER: u64 = u64::MAX;

/// First height at which contracts deploy and run, for a genesis that names
/// none: zero, which is what every network meant before ADR-181. Absent stays
/// zero rather than "never" so a running testnet's contracts and genesis id
/// are untouched; a value-bearing genesis is held to [`VM_NEVER`] by the
/// ceremony, `cargo xtask genesis-check` and the node's start guard instead.
pub const VM_ACTIVATION_HEIGHT: u64 = 0;

/// The VM activation height meaning "never" (ADR-181). Contract code runs in
/// the validator's process, so mainnet launches with deploy and call refused
/// until a later upgrade schedules a height after an external review. Turning
/// it on later is an upgrade; turning it off once contracts hold value is not.
pub const VM_NEVER: u64 = u64::MAX;

/// First height at which RWA delivery-versus-payment swaps execute: none.
///
/// The research-branch pattern. A swap names its seller in the payload and only
/// the buyer signs, so anyone could take units from any holder at any price.
/// What has to be decided first is written in ADR-061: the swap needs the
/// seller's consent, carried as a seller-signed offer the swap consumes once.
pub const DVP_ACTIVATION_HEIGHT: u64 = u64::MAX;

/// First height at which `IoT` anchor transactions execute: none.
///
/// The research-branch pattern. What has to be decided first is written in
/// `docs/iot-anchor.md`: device keys are ML-DSA-65 alone rather than the
/// hybrid, enrollment proves key possession rather than genuine hardware, and
/// signing time on real microcontrollers is unmeasured.
pub const IOT_ACTIVATION_HEIGHT: u64 = u64::MAX;

/// First height at which attack attestations execute: none.
///
/// The research-branch pattern. What has to be decided first is written in
/// `docs/threat-intel.md`: the evidence signature is classical ed25519, so a
/// quantum adversary can frame any peer id, and evidence markers are never
/// pruned, so their growth needs a bound before any network carries them.
pub const THREAT_INTEL_ACTIVATION_HEIGHT: u64 = u64::MAX;

/// First height at which the accounts root becomes a sparse Merkle tree, so a
/// stateless node can verify transfer blocks from witnesses: none.
///
/// The research-branch pattern. Activation is a state-root format change —
/// every root from that block on is computed differently — so what has to be
/// decided first is written in `docs/stateless.md`: how witnesses travel (no
/// gossip topic carries them yet), and whether the end-of-block passes can be
/// made witness-verifiable, without which only chains that never run the
/// oracle, governance or the sealed mempool can be followed statelessly.
pub const STATELESS_ACTIVATION_HEIGHT: u64 = u64::MAX;

/// First height at which work claims are credited: none at launch.
///
/// Governance voting is stake-only at launch (Eric, 2026-11-02). A work claim
/// names a beneficiary and carries no share proof, so crediting it would sell
/// voting weight for one fee per block (audit finding, `claim_work`). It is
/// re-enabled only when the claim is bound to a verified share in that block
/// and credited to the share's miner (ADR-044, "Work credit at launch").
pub const WORK_CLAIM_ACTIVATION_HEIGHT: u64 = u64::MAX;

/// First height at which suite-tagged (wire version 7) and multisig (wire
/// version 8) transactions verify: genesis.
///
/// ADR-013 moved this from `u64::MAX`, and it moved only because the three
/// conditions ADR-007 wrote down are now met, each checkable:
///
/// - **The address commits to the suite.** `crypto::suites::suite_address` is
///   `BLAKE3-derive-key(suite ‖ pk)`, so the same key bytes read as another
///   suite name a different account, and a v7 account can never collide with a
///   hybrid one. A multisig account's address is the digest of its whole
///   policy, so the quorum and every member suite are inside it too.
/// - **The governance default is read.** `network::mempool::Mempool::validate`
///   builds its policy from `ParameterKey::DefaultSignatureSuite` through the
///   committed table.
/// - **The consensus call sites use `verify_at`.** `state::db`'s
///   `stage_transaction` (the apply path), `state::stateless` and
///   `state::threat_exec` all pass a height and a policy.
///
/// Zero rather than a later height, for the reason
/// [`HASH_LOCK_ACTIVATION_HEIGHT`] is zero: until this change every v7 and v8
/// frame was refused at every height, so no block that any chain accepted can
/// contain one and no history is reinterpreted. v5/v6 hybrid frames stay valid
/// for ever — they are `0x30` envelopes without the header — so nothing has to
/// migrate.
pub const SUITE_ENVELOPE_ACTIVATION_HEIGHT: u64 = 0;

/// First height at which lattice HTLC locks, claims and refunds execute: none.
///
/// The research-branch pattern, as for zkML. What has to be decided first is
/// written in `docs/htlc-lattice.md`: the claim's verification cost measured
/// against a full block of claims, and whether a counterparty chain running the
/// same verifier exists to swap with — without one, a lock has nothing to be
/// atomic with.
pub const HTLC_L_ACTIVATION_HEIGHT: u64 = u64::MAX;

/// First height at which hash-lock HTLCs execute: genesis.
///
/// The one HTLC family that is REAL (ADR-012). Neither of the lattice lock's
/// open questions applies: a claim costs one 256-bit hash, not a lattice
/// verification, and the counterparty need not run this chain's verifier —
/// a SHA-256 lock is matched by a Bitcoin script. Zero rather than a later
/// height because no block before this change could carry an HTLC payload at
/// all (the lattice gate refused every one), so no history is reinterpreted.
pub const HASH_LOCK_ACTIVATION_HEIGHT: u64 = 0;

/// First height at which contracts can verify zkML proofs: none.
///
/// The research-branch pattern (`crypto/dag/registry.rs`, `lattice-pow`): the
/// code ships and is tested, and no network runs it until somebody chooses a
/// height. Two things had to be true first. The SRS must be a real ceremony
/// rather than the public-seed one in `maya_zkml::srs`, which is still not
/// true. A call's `gas_limit` had to be capped so that a price in fuel bounds
/// a verification absolutely; since ADR-142 it is (`vm.max_tx_gas`,
/// `vm.max_block_gas`). See `docs/zkml.md`.
pub const ZKML_ACTIVATION_HEIGHT: u64 = u64::MAX;

impl BlockContext {
    /// Context for a block at `height`.
    #[must_use]
    pub const fn at_height(height: u64) -> Self {
        Self {
            height,
            zkml_activation: ZKML_ACTIVATION_HEIGHT,
            htlc_activation: HTLC_L_ACTIVATION_HEIGHT,
            hash_lock_activation: HASH_LOCK_ACTIVATION_HEIGHT,
            stateless_activation: STATELESS_ACTIVATION_HEIGHT,
            threat_intel_activation: THREAT_INTEL_ACTIVATION_HEIGHT,
            iot_activation: IOT_ACTIVATION_HEIGHT,
            shielded_activation: SHIELDED_ACTIVATION_HEIGHT,
            vm_activation: VM_ACTIVATION_HEIGHT,
            work_claim_activation: WORK_CLAIM_ACTIVATION_HEIGHT,
            dvp_activation: DVP_ACTIVATION_HEIGHT,
            rwa_strict_activation: RWA_STRICT_ISSUERS_ACTIVATION_HEIGHT,
            suite_sunsets: SuiteSunsets::EMPTY,
        }
    }

    /// The same context with every dark feature at the height the upgrade
    /// schedule gives it (ADR-082). The shielded and VM heights are genesis
    /// parameters, not dark features, and are left alone.
    #[must_use]
    pub const fn with_features(self, features: FeatureActivations) -> Self {
        Self {
            zkml_activation: features.zkml,
            stateless_activation: features.stateless,
            threat_intel_activation: features.threat_intel,
            iot_activation: features.iot,
            htlc_activation: features.htlc_lattice,
            work_claim_activation: features.work_claim,
            dvp_activation: features.dvp,
            rwa_strict_activation: features.rwa_strict,
            ..self
        }
    }

    /// The same context with the genesis's suite deprecations.
    #[must_use]
    pub const fn with_suite_sunsets(self, suite_sunsets: SuiteSunsets) -> Self {
        Self {
            suite_sunsets,
            ..self
        }
    }

    /// The same context with RWA swaps active from `height` on.
    #[must_use]
    pub const fn with_dvp_activation(self, height: u64) -> Self {
        Self {
            dvp_activation: height,
            ..self
        }
    }

    /// Whether RWA delivery-versus-payment swaps execute in this block.
    #[must_use]
    pub const fn dvp_active(self) -> bool {
        self.height >= self.dvp_activation
    }

    /// The same context with shielded join-splits active from `height` on.
    #[must_use]
    pub const fn with_shielded_activation(self, height: u64) -> Self {
        Self {
            shielded_activation: height,
            ..self
        }
    }

    /// Whether shielded join-splits execute in this block.
    #[must_use]
    pub const fn shielded_active(self) -> bool {
        self.height >= self.shielded_activation
    }

    /// The same context with contract deploys and calls active from `height`
    /// on.
    #[must_use]
    pub const fn with_vm_activation(self, height: u64) -> Self {
        Self {
            vm_activation: height,
            ..self
        }
    }

    /// Whether contract deploys and calls execute in this block.
    #[must_use]
    pub const fn vm_active(self) -> bool {
        self.height >= self.vm_activation
    }

    /// The same context with attack attestations active from `height` on.
    #[must_use]
    pub const fn with_threat_intel_activation(self, height: u64) -> Self {
        Self {
            threat_intel_activation: height,
            ..self
        }
    }

    /// Whether attack attestations execute in this block.
    #[must_use]
    pub const fn threat_intel_active(self) -> bool {
        self.height >= self.threat_intel_activation
    }

    /// The same context with `IoT` anchor transactions active from `height` on.
    #[must_use]
    pub const fn with_iot_activation(self, height: u64) -> Self {
        Self {
            iot_activation: height,
            ..self
        }
    }

    /// Whether `IoT` anchor transactions execute in this block.
    #[must_use]
    pub const fn iot_active(self) -> bool {
        self.height >= self.iot_activation
    }

    /// The same context with sparse accounts active from `height` on.
    #[must_use]
    pub const fn with_stateless_activation(self, height: u64) -> Self {
        Self {
            stateless_activation: height,
            ..self
        }
    }

    /// Whether this block switches, or has switched, accounts to the sparse
    /// tree.
    #[must_use]
    pub const fn stateless_active(self) -> bool {
        self.height >= self.stateless_activation
    }

    /// The same context with lattice HTLCs active from `height` on.
    #[must_use]
    pub const fn with_htlc_activation(self, height: u64) -> Self {
        Self {
            htlc_activation: height,
            ..self
        }
    }

    /// Whether lattice HTLC transactions execute in this block.
    #[must_use]
    pub const fn htlc_active(self) -> bool {
        self.height >= self.htlc_activation
    }

    /// The same context with hash-lock HTLCs active from `height` on.
    #[must_use]
    pub const fn with_hash_lock_activation(self, height: u64) -> Self {
        Self {
            hash_lock_activation: height,
            ..self
        }
    }

    /// Whether a transaction on `lock` executes in this block: the lattice
    /// gate for a lattice lock, the hash-lock gate otherwise.
    #[must_use]
    pub const fn lock_active(self, lock: &maya_htlc_lattice::Lock) -> bool {
        if lock.is_lattice() {
            self.htlc_active()
        } else {
            self.height >= self.hash_lock_activation
        }
    }

    /// The same context with work claims credited from `height` on.
    #[must_use]
    pub const fn with_work_claim_activation(self, height: u64) -> Self {
        Self {
            work_claim_activation: height,
            ..self
        }
    }

    /// Whether work claims are credited in this block.
    #[must_use]
    pub const fn work_claim_active(self) -> bool {
        self.height >= self.work_claim_activation
    }

    /// The same context with zkML verification active from `height` on.
    #[must_use]
    pub const fn with_zkml_activation(self, height: u64) -> Self {
        Self {
            zkml_activation: height,
            ..self
        }
    }

    /// Whether zkML verification answers in this block.
    #[must_use]
    pub const fn zkml_active(self) -> bool {
        self.height >= self.zkml_activation
    }

    /// Genesis-era context.
    ///
    /// Correct for plain transfers, which do not consult the height at all.
    /// Anything with a timelock must use the real height.
    pub const GENESIS: Self = Self::at_height(0);
}

impl Default for BlockContext {
    fn default() -> Self {
        Self::GENESIS
    }
}
