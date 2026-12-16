//! Genesis configuration.
//!
//! A testnet's genesis must be reproducible: every node has to derive an
//! identical genesis block and identical starting balances from the same file,
//! or they will disagree about the chain from block one and never converge.
//!
//! Reproducibility here rests on three things:
//!
//! - **Allocations are sorted by address** before hashing, so the JSON file's
//!   ordering — which a human editing it will not preserve — cannot change the
//!   state root.
//! - **The state root is computed from the config alone**, with the same Merkle
//!   construction the live chain uses. A node can therefore verify that what it
//!   wrote to disk matches what the config declared.
//! - **`chain_id` is folded into the genesis `prev_hash`**, so two networks with
//!   different ids can never share a genesis block, and a block mined for one
//!   cannot be replayed onto the other.

use maya_ledger_math::Amount;
use maya_stateless_core::amount::{to_amount, to_u256};
use primitive_types::U256;
use serde::{Deserialize, Serialize};

use crate::core::{Block, BlockHeader};
use crate::crypto::pow::target_from_leading_zero_bits;
use crate::error::{NodeError, Result};
use crate::state::merkle::{account_leaf, merkle_root};
use maya_vrf::keys::VrfPublicKey;

use crate::crypto::suites::{SuiteSunset, SuiteSunsets};
use crate::oracle::registry::{OracleAuthority, OracleRegistry};
use crate::sealed::CommitteeRecord;
use crate::state::context::SHIELDED_NEVER;
use crate::state::{Account, Address, StateDB};
use crate::upgrade::{ProtocolUpgrade, UpgradeSchedule};

pub mod launch_phase;
mod staking_rules;
pub use staking_rules::{
    MIN_CONTROL_NOTICE_SECS, MIN_VALUE_BEARING_OPERATORS, MIN_VALUE_BEARING_VALIDATORS,
    StakingRules, is_value_bearing,
};

/// A 256-bit amount as the 32 little-endian bytes the genesis id hashes.
fn amount_bytes(value: U256) -> [u8; 32] {
    let mut out = [0u8; 32];
    value.to_little_endian(&mut out);
    out
}

/// A premined balance assigned at genesis.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Allocation {
    /// Hex-encoded 32-byte account address.
    pub address: String,
    /// Balance credited at genesis, in base units: 256-bit (ADR-046), a JSON
    /// number or a decimal string.
    #[serde(with = "crate::state::amount_serde::lenient")]
    pub balance: U256,
}

/// Everything needed to construct a network's first block and starting state.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GenesisConfig {
    /// Network identifier. Distinguishes otherwise identical testnets.
    pub chain_id: String,
    /// Genesis block timestamp, Unix seconds.
    pub timestamp: u64,
    /// Initial difficulty, as required leading zero bits.
    pub difficulty_bits: u32,
    /// Easiest target the network will ever retarget to, in leading zero bits.
    ///
    /// Must be no greater than `difficulty_bits`: the floor cannot be harder
    /// than the starting difficulty, or genesis would be invalid under the
    /// network's own rules.
    pub pow_limit_bits: u32,
    /// Premined balances.
    pub allocations: Vec<Allocation>,
    /// The oracle authority set, if this network runs one.
    ///
    /// Optional, and absent by default, so that a chain configured without it
    /// has no `o:` records and therefore the state root it would have had
    /// before the oracle existed. Introducing a trusted party has to be a
    /// decision somebody wrote down, not a consequence of upgrading.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oracle: Option<OracleGenesis>,
    /// The sealed-mempool encryption committee, if this network runs one.
    ///
    /// Optional and absent by default, for the same reason the oracle is: a
    /// chain configured without it has no `m:` records and therefore the state
    /// root it would have had before the sealed mempool existed.
    ///
    /// It is also where the scheme's trusted setup lives. Whoever generated
    /// these keys held the committee secret at the moment they did. See
    /// `docs/sealed-mempool.md` and [`maya_mev::Committee::generate`] for what
    /// a compromised setup costs — which is the MEV protection, and nothing
    /// else.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed: Option<SealedGenesis>,
    /// The DAO treasury, if this network funds one at genesis.
    ///
    /// Optional and absent by default, for the same reason the oracle and the
    /// sealed committee are: a chain configured without it has no treasury
    /// account, and therefore the state root it would have had before the
    /// treasury existed. See [`TreasuryGenesis`] for why it is not simply an
    /// allocation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub treasury: Option<TreasuryGenesis>,
    /// Scheduled protocol upgrades (`crate::upgrade`). Empty by default; a
    /// non-empty schedule is folded into the genesis id, so an empty one leaves
    /// every existing id unchanged. A node reaching a scheduled version it does
    /// not implement halts with "upgrade required before height H" instead of
    /// forking. Dark features activate through it (ADR-082).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protocol_upgrades: Vec<ProtocolUpgrade>,
    /// Suite deprecations (ADR-082): a suite the chain stops accepting at a
    /// height it names. Empty at launch. Non-empty, it is folded into the
    /// genesis id, so no node can disagree about when a suite is sunset.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suite_deprecations: Vec<SuiteDeprecationGenesis>,
    /// The DAG-BFT committee, on a network ordered by DAG-BFT (ADR-015,
    /// ADR-027). Absent means proof of work, which is what every genesis file
    /// written before this field meant; present, it is committed into the
    /// genesis id (`chain_id_commitment`), so two operators who disagree about
    /// the committee disagree about block zero rather than at round one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bft: Option<BftGenesis>,
    /// The security council (Master Prompts 9, 16): who may pause one module
    /// for a bounded time. Absent: no council, and no one can.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_council: Option<CouncilGenesis>,
    /// First height at which shielded join-splits execute (ADR-037).
    ///
    /// Absent means [`SHIELDED_NEVER`]: the pool is off unless a genesis
    /// turns it on by name (Eric 2026-11-24, P4). A forgotten field therefore
    /// fails closed, never into a pool whose circuit is unaudited. Absent
    /// leaves the genesis id as it was; present, it is committed into the id
    /// (`chain_id_commitment`), so two operators who disagree about whether
    /// the pool runs disagree about block zero. A testnet that runs the pool
    /// names `0`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shielded_activation_height: Option<u64>,
    /// The format-freeze height (CON-22, owner decision 2026-11-30 #1): the
    /// end of the launch phase (`launch_phase`). Zero, the default, means no
    /// launch phase, as before the field existed. Non-zero is folded into the
    /// genesis id; a value-bearing genesis must name one, at most
    /// `launch_phase::MAX_FORMAT_FREEZE_HEIGHT`. Only genesis validation
    /// reads it today (STK-25 at height 0); no in-run rule binds at it yet.
    #[serde(default, skip_serializing_if = "launch_phase::is_unset")]
    pub format_freeze_height: u64,
}

/// One suite deprecation as a genesis file names it (ADR-082).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SuiteDeprecationGenesis {
    /// The suite's wire byte (`SuiteId`), e.g. `0x10` for ML-DSA-65.
    pub suite: u8,
    /// Height the deprecation takes effect.
    pub announced_at: u64,
    /// First height at which the suite no longer signs.
    pub sunset_height: u64,
    /// Whether the short emergency window is used.
    #[serde(default)]
    pub emergency: bool,
}

/// The genesis security council.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CouncilGenesis {
    /// Hex ML-DSA-65 verifying keys, by member index.
    pub members: Vec<String>,
    /// Approvals an action needs; more than half the members.
    pub threshold: u8,
    /// Longest pause one action may impose, in blocks.
    pub max_pause_blocks: u64,
}

impl CouncilGenesis {
    /// The initial council record.
    ///
    /// # Errors
    ///
    /// A malformed key, a duplicate member, or a threshold that is not a
    /// strict majority (a minority could pause over the majority's head).
    pub fn record(&self) -> Result<crate::state::council::CouncilRecord> {
        let n = self.members.len();
        if n == 0 || usize::from(self.threshold) * 2 <= n || usize::from(self.threshold) > n {
            return Err(NodeError::Decode(format!(
                "security_council: threshold {} of {n} is not a strict majority",
                self.threshold
            )));
        }
        let mut members = Vec::with_capacity(n);
        for (i, m) in self.members.iter().enumerate() {
            let bytes = hex::decode(m)
                .map_err(|e| NodeError::Decode(format!("security_council.members[{i}]: {e}")))?;
            let key: [u8; crate::crypto::keys::PUBLIC_KEY_LEN] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| NodeError::Decode(format!("security_council.members[{i}]: length")))?;
            crate::crypto::keys::VerifyingKey::from_bytes(&key)?;
            if members.contains(&key) {
                return Err(NodeError::Decode(format!(
                    "security_council.members[{i}] repeats"
                )));
            }
            members.push(key);
        }
        Ok(crate::state::council::CouncilRecord {
            threshold: self.threshold,
            max_pause_blocks: self.max_pause_blocks,
            nonce: 0,
            members,
        })
    }
}

/// Least `bft.anchor_timeout_ms` a genesis may set. The node re-sends and
/// re-fetches every `anchor_timeout_ms / 2`, and that interval is also the
/// window of each peer's fetch-reply budget; at 0 (a timeout of 0 or 1) all
/// three limits switch off and a lagging validator's fetches multiply until
/// they bury the honest traffic (reports/sessions/2026-11-08-behind-validator-stall.md).
/// 500 keeps the interval at 250 ms or more: above a WAN round trip, so a
/// reply has time to arrive before it is asked for again, and a multiple of
/// the node's 100 ms tick. `xtask genesis-check` holds the same number.
pub const MIN_ANCHOR_TIMEOUT_MS: u64 = 500;

/// The genesis committee of a DAG-BFT network.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BftGenesis {
    /// Hex ML-DSA-87 validator verifying keys, in committee order: index `i` here is
    /// validator id `i` in every vertex and vote. Order is consensus.
    pub validators: Vec<String>,
    /// How long a validator waits for a round's anchor before advancing
    /// without it, in milliseconds. Consensus: it shapes the DAG, so every
    /// validator must use the same value.
    #[serde(default = "BftGenesis::default_anchor_timeout_ms")]
    pub anchor_timeout_ms: u64,
    /// Most transactions per vertex.
    #[serde(default = "BftGenesis::default_batch_size")]
    pub batch_size: usize,
    /// Least milliseconds between one validator's proposals unless a full
    /// batch waits: what keeps an idle chain from minting empty blocks as
    /// fast as the network turns rounds (ADR-027).
    #[serde(default = "BftGenesis::default_round_interval_ms")]
    pub round_interval_ms: u64,
    /// Staking (ADR-028). Absent: the genesis committee orders the chain for
    /// ever and no `k:` record exists. Present: the genesis validators are
    /// bonded at genesis and later committees come from stake.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub staking: Option<StakingGenesis>,
    /// The fee market (ADR-029). Absent: transactions pay nothing, as on
    /// every chain before this field. Present: charged from block 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fees: Option<FeesGenesis>,
    /// Mining rewards (ADR-044). Absent: fees-only, as before. Present: needs
    /// `staking` (mining epochs are staking epochs) and `fees` (the
    /// committee's part is paid through the fee collector).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mining: Option<crate::state::mining::MiningGenesis>,
}

/// Genesis fee-market parameters, checked against `maya-fee-market`'s limits.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FeesGenesis {
    /// Base fee at block 1, per serialized byte: 256-bit (ADR-066), a JSON
    /// number or a decimal string.
    #[serde(with = "crate::state::amount_serde::lenient")]
    pub initial_base_fee: U256,
    /// Floor for the base fee.
    #[serde(with = "crate::state::amount_serde::lenient")]
    pub min_base_fee: U256,
    /// Block size the base fee steers toward, in bytes.
    pub target_block_bytes: u64,
    /// The base fee moves by at most `1 / change_denominator` per block.
    pub change_denominator: u64,
}

impl FeesGenesis {
    /// The initial fee record.
    ///
    /// # Errors
    ///
    /// [`NodeError::Decode`] if the parameters are outside the fee market's
    /// compiled-in bounds.
    pub fn record(&self) -> Result<crate::state::fees::FeeRecord> {
        let config = maya_fee_market::FeeConfig {
            activation_height: 1,
            target_block_bytes: self.target_block_bytes,
            min_base_fee: to_amount(self.min_base_fee),
            change_denominator: self.change_denominator,
            treasury_bps: 0,
            initial_base_fee: to_amount(self.initial_base_fee),
        };
        config
            .validate()
            .map_err(|e| NodeError::Decode(format!("bft.fees: {e:?}")))?;
        Ok(crate::state::fees::FeeRecord {
            base_fee: to_amount(self.initial_base_fee),
            min_base_fee: to_amount(self.min_base_fee),
            target_block_bytes: self.target_block_bytes,
            change_denominator: self.change_denominator,
        })
    }
}

/// Genesis staking: epoch length, parameters, and the genesis bonds.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StakingGenesis {
    /// Blocks per epoch.
    pub epoch_blocks: u64,
    /// One bond per genesis validator, in `validators` order.
    pub bonds: Vec<GenesisBond>,
    /// Least self bond. Defaults to the devnet value.
    #[serde(
        default = "StakingGenesis::default_min_self_bond",
        with = "crate::state::amount_serde::lenient"
    )]
    pub min_self_bond: U256,
    /// Largest committee. Defaults to the devnet value.
    #[serde(default = "StakingGenesis::default_max_validators")]
    pub max_validators: u16,
    /// Least amount one delegation may add. Defaults to the devnet value, and
    /// only a non-default value is written or committed into the genesis id,
    /// so every genesis written before keeps its bytes and its id.
    #[serde(
        default = "StakingGenesis::default_min_delegation",
        skip_serializing_if = "StakingGenesis::is_default_min_delegation",
        with = "crate::state::amount_serde::lenient"
    )]
    pub min_delegation: U256,
    /// Votes count by stake, not by seat (ADR-040 part 2): each epoch's
    /// weights are frozen in state at its boundary. Off unless set, and
    /// hashed into the genesis id when on, so two operators who disagree
    /// about it disagree about block zero. Mainnet sets it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stake_weighted: bool,
    /// Slashing, jail, unbonding, downtime and commission, every value
    /// written out and hashed into the genesis id. Absent, the devnet values
    /// apply and the id is the one it always was; a value-bearing chain is
    /// refused without it (`staking_rules::check_committee`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<StakingRules>,
    /// Hex address of the one operator that bonds every genesis seat, named
    /// so the file says plainly who runs the chain (owner decision 2026-11-30
    /// #3). A value-bearing genesis bonded by one operator must name it, and
    /// may do so only when its format-freeze height is above zero (STK-25,
    /// judged at genesis; nothing re-checks it at the freeze). Folded into
    /// the genesis id when named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub single_operator: Option<String>,
    /// Certified time (Unix seconds) at which registration opens (ADR-185
    /// amendment 2026-12-16). Until then the genesis committee is the
    /// bootstrap committee: `Register` is refused, and the churn cap and the
    /// minimum stake age pace its own top-ups and exits. A value-bearing
    /// genesis must name one at least 72 hours after its timestamp; absent,
    /// as on a devnet, there is no bootstrap phase and no churn cap. Folded
    /// into the genesis id when named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opening_time: Option<u64>,
}

/// One genesis validator's bond.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GenesisBond {
    /// Hex address of the operator: pays nothing at genesis, receives
    /// commission and rewards, and alone may add to or unbond the bond.
    pub operator: String,
    /// The bond. Counts toward total supply. 256-bit (ADR-046).
    #[serde(with = "crate::state::amount_serde::lenient")]
    pub bond: U256,
    /// Commission, basis points.
    #[serde(default)]
    pub commission_bps: u16,
}

impl StakingGenesis {
    /// Staking over `bonds` (one per genesis validator, in committee order)
    /// with the default minimum self bond and committee size.
    #[must_use]
    pub fn with_bonds(epoch_blocks: u64, bonds: Vec<GenesisBond>) -> Self {
        Self {
            epoch_blocks,
            bonds,
            min_self_bond: Self::default_min_self_bond(),
            max_validators: Self::default_max_validators(),
            min_delegation: Self::default_min_delegation(),
            stake_weighted: false,
            rules: None,
            single_operator: None,
            opening_time: None,
        }
    }

    fn default_min_self_bond() -> U256 {
        to_u256(maya_staking::Params::DEVNET.min_self_bond)
    }

    fn default_min_delegation() -> U256 {
        to_u256(maya_staking::Params::DEVNET.min_delegation)
    }

    fn is_default_min_delegation(value: &U256) -> bool {
        *value == Self::default_min_delegation()
    }

    const fn default_max_validators() -> u16 {
        maya_staking::Params::DEVNET.max_validators
    }

    /// Staking parameters.
    #[must_use]
    pub fn params(&self) -> maya_staking::Params {
        let params = maya_staking::Params {
            min_self_bond: to_amount(self.min_self_bond),
            min_delegation: to_amount(self.min_delegation),
            max_validators: self.max_validators,
            opening_time: self.opening_time.unwrap_or(0),
            ..maya_staking::Params::DEVNET
        };
        self.rules
            .as_ref()
            .map_or(params, |rules| rules.apply(params))
    }

    /// Sum of the genesis bonds.
    ///
    /// # Errors
    ///
    /// [`NodeError::Decode`] on overflow.
    pub fn bonded(&self) -> Result<U256> {
        self.bonds.iter().try_fold(U256::zero(), |acc, b| {
            acc.checked_add(b.bond)
                .ok_or_else(|| NodeError::Decode("genesis bonds overflow 256 bits".to_string()))
        })
    }
}

impl BftGenesis {
    /// A committee of `validators` (hex ML-DSA-87 validator keys, in committee order)
    /// with the default round timing, no staking and no fee market: what a
    /// tool that mints a genesis starts from before choosing those.
    #[must_use]
    pub fn with_validators(validators: Vec<String>) -> Self {
        Self {
            validators,
            anchor_timeout_ms: Self::default_anchor_timeout_ms(),
            batch_size: Self::default_batch_size(),
            round_interval_ms: Self::default_round_interval_ms(),
            staking: None,
            fees: None,
            mining: None,
        }
    }

    const fn default_anchor_timeout_ms() -> u64 {
        1_000
    }

    const fn default_batch_size() -> usize {
        500
    }

    const fn default_round_interval_ms() -> u64 {
        500
    }

    /// The decoded committee keys, in order.
    ///
    /// # Errors
    ///
    /// [`NodeError::Decode`] for an empty committee, a key of the wrong length
    /// (any 2,592 bytes decode under FIPS 204; one nobody holds verifies
    /// nothing, and registration needs a proof of possession), or the
    /// same key twice (one operator holding two votes).
    pub fn verifying_keys(&self) -> Result<Vec<crate::crypto::validator_keys::VerifyingKey>> {
        if self.validators.is_empty() {
            return Err(NodeError::Decode("bft.validators must not be empty".into()));
        }
        if self.validators.len() > usize::from(u16::MAX) {
            return Err(NodeError::Decode("bft.validators exceeds u16".into()));
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut keys = Vec::with_capacity(self.validators.len());
        for (i, encoded) in self.validators.iter().enumerate() {
            let bytes = hex::decode(encoded)
                .map_err(|e| NodeError::Decode(format!("bft.validators[{i}]: {e}")))?;
            let array: [u8; crate::crypto::validator_keys::PUBLIC_KEY_LEN] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| NodeError::Decode(format!("bft.validators[{i}]: wrong key length")))?;
            if !seen.insert(array) {
                return Err(NodeError::Decode(format!(
                    "bft.validators[{i}] duplicates an earlier key"
                )));
            }
            keys.push(crate::crypto::validator_keys::VerifyingKey::from_bytes(
                &array,
            )?);
        }
        Ok(keys)
    }
}

/// The DAO treasury as it is funded at genesis.
///
/// # Why this is not just another allocation
///
/// Mechanically it becomes one — the treasury is an account with a balance,
/// and [`GenesisConfig::accounts`] returns it alongside the rest. Naming it
/// separately buys three things an anonymous line in `allocations` does not:
///
/// 1. **It is visible in a diff.** An operator comparing two genesis files
///    sees `treasury` change; they do not necessarily notice that one of forty
///    hex addresses now holds a different number.
/// 2. **It cannot silently collide.** [`GenesisConfig::validate`] refuses a
///    treasury address that also appears in `allocations`, because two entries
///    for one address would make the balance depend on which was applied last.
/// 3. **It carries its share.** `share_bps` is checked against the total
///    supply, so a treasury that was meant to be 10% and is actually 100% is a
///    validation error rather than a discovery.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct TreasuryGenesis {
    /// Hex-encoded 32-byte address the treasury balance is credited to.
    pub address: String,
    /// Units credited to that address: 256-bit (ADR-046), a JSON number or a
    /// decimal string.
    #[serde(with = "crate::state::amount_serde::lenient")]
    pub balance: U256,
    /// The share of total genesis supply this is intended to be, in basis
    /// points.
    ///
    /// Declared and then checked, not derived. A number the author wrote down
    /// and a number the file actually implies are different things, and the
    /// gap between them is exactly the mistake worth catching before launch.
    pub share_bps: u16,
}

/// Basis points in a whole. 10 000 bps = 100%.
pub const BPS_DENOMINATOR: u64 = 10_000;

/// Largest share of genesis supply a treasury may hold, in basis points.
///
/// # Why there is a ceiling at all
///
/// A treasury holding most of the supply is not a treasury, it is the chain.
/// 5 000 bps — half — is well above any allocation a launch would defend and
/// far below the point where the distribution stops meaning anything, and it
/// turns "the decimal moved" into a validation error rather than a governance
/// crisis discovered after genesis is immutable.
///
/// This is a *genesis* bound, deliberately separate from the governance limits
/// in `crates/governance/src/limits.rs`: those constrain what a proposal may later do,
/// and cannot constrain what the chain started as.
pub const MAX_TREASURY_SHARE_BPS: u16 = 5_000;

/// The sealed-mempool committee as it is configured at genesis.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SealedGenesis {
    /// Decryption shares required to open an envelope.
    pub threshold: u16,
    /// Hex-encoded compressed ristretto255 aggregate encryption key.
    pub encryption_key: String,
    /// The committee members.
    pub members: Vec<GenesisCommitteeMember>,
}

/// One genesis committee member.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GenesisCommitteeMember {
    /// The member's Shamir evaluation point, in `1..=members`.
    ///
    /// Never zero: index zero is where the committee secret itself sits in the
    /// polynomial, so a member issued it would be issued the whole key.
    pub index: u16,
    /// Hex-encoded compressed ristretto255 verification key.
    pub key: String,
}

/// The oracle authority set as it is configured at genesis.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OracleGenesis {
    /// Signatures required to move a feed or rotate this set.
    pub quorum: u8,
    /// The authorities.
    pub authorities: Vec<GenesisAuthority>,
}

/// One genesis oracle authority.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GenesisAuthority {
    /// Hex-encoded 32-byte account address whose signature counts.
    pub address: String,
    /// Hex-encoded VRF public key: one scheme byte then the compressed point.
    pub vrf_key: String,
}

impl OracleGenesis {
    /// Builds the registry this configuration describes.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Decode`] for a malformed address or key, or
    /// [`NodeError::InvalidOracleRegistry`] if the set does not satisfy the
    /// registry's own rules — which are checked here rather than trusted,
    /// because a genesis file is a text file somebody edited.
    pub fn registry(&self) -> Result<OracleRegistry> {
        let authorities = self
            .authorities
            .iter()
            .map(|authority| {
                let address = decode_address(&authority.address)?;
                let raw = hex::decode(&authority.vrf_key)
                    .map_err(|e| NodeError::Decode(format!("invalid genesis VRF key hex: {e}")))?;
                let vrf_key = VrfPublicKey::decode(&raw)
                    .map_err(|e| NodeError::Decode(format!("invalid genesis VRF key: {e}")))?;
                Ok(OracleAuthority { address, vrf_key })
            })
            .collect::<Result<Vec<_>>>()?;

        OracleRegistry::new(authorities, self.quorum, 0)
    }
}

impl SealedGenesis {
    /// Builds the committee record this configuration describes.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Decode`] for malformed hex, or
    /// [`NodeError::SealedCommittee`] if the committee does not satisfy its own
    /// rules — checked here rather than trusted, because a genesis file is a
    /// text file somebody edited, and a committee whose threshold exceeds its
    /// membership would make every sealed transaction on the chain expire.
    pub fn record(&self) -> Result<CommitteeRecord> {
        let members = self
            .members
            .iter()
            .map(|member| {
                Ok((
                    member.index,
                    decode_point("committee member key", &member.key)?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;

        let record = CommitteeRecord {
            encryption_key: decode_point("committee encryption key", &self.encryption_key)?,
            threshold: self.threshold,
            members,
        };
        record.validate()?;
        Ok(record)
    }
}

/// Decodes a hex-encoded 32-byte curve point from a genesis file.
fn decode_point(what: &str, encoded: &str) -> Result<[u8; 32]> {
    let raw = hex::decode(encoded)
        .map_err(|e| NodeError::Decode(format!("invalid genesis {what} hex: {e}")))?;
    raw.as_slice()
        .try_into()
        .map_err(|_| NodeError::Decode(format!("genesis {what} is not 32 bytes")))
}

impl GenesisConfig {
    /// The validated upgrade schedule.
    ///
    /// # Errors
    ///
    /// [`NodeError::Decode`] if the upgrades are out of order.
    pub fn upgrade_schedule(&self) -> Result<UpgradeSchedule> {
        UpgradeSchedule::new(self.protocol_upgrades.clone())
    }

    /// The validated suite deprecations (ADR-082).
    ///
    /// # Errors
    ///
    /// [`NodeError::SignatureSuite`] for an unknown suite byte or an invalid
    /// deprecation; see [`SuiteSunsets::new`].
    pub fn suite_sunsets(&self) -> Result<SuiteSunsets> {
        let entries = self
            .suite_deprecations
            .iter()
            .map(|d| -> Result<SuiteSunset> {
                let suite = maya_crypto_pq::suite::SuiteId::try_from(d.suite).map_err(|e| {
                    NodeError::SignatureSuite(format!("genesis deprecates suite {}: {e}", d.suite))
                })?;
                Ok(SuiteSunset {
                    suite,
                    announced_at: d.announced_at,
                    sunset_height: d.sunset_height,
                    emergency: d.emergency,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        SuiteSunsets::new(&entries)
    }

    /// The validation rules every block of this network runs under.
    ///
    /// One place, so the node and every tool that replays its chain (the
    /// CLI's fork and replay) cannot drift: a tool that forgot the shielded
    /// activation (ADR-037) would accept blocks the network refuses, and one
    /// that forgot the fixed target (ADR-035) would recompute a different
    /// difficulty and refuse the node's own blocks. DAG-BFT verifies no work
    /// and keeps the genesis target; proof of work verifies against the
    /// genesis floor.
    ///
    /// # Errors
    ///
    /// A malformed upgrade schedule.
    pub fn chain_config(&self) -> Result<crate::consensus::chain::ChainConfig> {
        use crate::consensus::chain::ChainConfig;
        let base = if self.bft.is_some() {
            ChainConfig::dag_bft()
        } else {
            ChainConfig::with_pow_limit(self.pow_limit())
        };
        // The upgrade schedule and suite sunsets are seeded into state
        // (`seeded_records`), not carried here: every reader takes them from
        // the committed records (ADR-082).
        Ok(base
            .with_shielded_activation(self.shielded_activation())
            .with_format_freeze_height(self.format_freeze_height))
    }

    /// Validates the configuration.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Decode`] if the chain id is empty, the difficulty
    /// floor is harder than the starting difficulty, an address is malformed,
    /// an address is duplicated, or the total allocation overflows `u64`.
    pub fn validate(&self) -> Result<()> {
        if self.chain_id.is_empty() {
            return Err(NodeError::Decode("chain_id must not be empty".to_string()));
        }
        // CON-22: a value-bearing chain states where its launch phase ends,
        // and that end is within the schedule horizon.
        if is_value_bearing(&self.chain_id) {
            launch_phase::check_format_freeze_height(self.format_freeze_height)?;
        }
        // The certificate-log bound (consensus/bft/store.rs) is derived from these
        // limits. A genesis above them could produce a record the log refuses.
        if let Some(bft) = &self.bft {
            // The committee is the genesis list, with or without a staking section,
            // and a quorum certificate carries one signature per member.
            if bft.validators.len() > crate::consensus::bft::store::MAX_COMMITTEE {
                return Err(NodeError::Decode(format!(
                    "bft.validators must number at most {}",
                    crate::consensus::bft::store::MAX_COMMITTEE
                )));
            }
            if bft.batch_size == 0 || bft.batch_size > crate::consensus::bft::store::MAX_BATCH_ITEMS
            {
                return Err(NodeError::Decode(format!(
                    "bft.batch_size must be 1..={}",
                    crate::consensus::bft::store::MAX_BATCH_ITEMS
                )));
            }
            if bft.anchor_timeout_ms < MIN_ANCHOR_TIMEOUT_MS {
                return Err(NodeError::Decode(format!(
                    "bft.anchor_timeout_ms must be at least {MIN_ANCHOR_TIMEOUT_MS}"
                )));
            }
            staking_rules::check_committee(
                &self.chain_id,
                bft,
                self.format_freeze_height,
                self.timestamp,
            )?;
        }
        // Genesis writes the schedule's first entries, under the rules every
        // later write obeys (CON-28, CON-29).
        crate::state::upgrades::EffectiveSchedule::check_genesis(
            &self.upgrade_schedule()?,
            &self.suite_sunsets()?,
        )?;

        if self.pow_limit_bits > self.difficulty_bits {
            return Err(NodeError::Decode(format!(
                "pow_limit_bits ({}) is harder than difficulty_bits ({}); \
                 genesis would violate the network's own difficulty floor",
                self.pow_limit_bits, self.difficulty_bits
            )));
        }

        if self.difficulty_bits >= 256 {
            return Err(NodeError::Decode(
                "difficulty_bits must be below 256".to_string(),
            ));
        }

        // DAG-BFT verifies no work and fixes the target at genesis (CON-9), so
        // each block adds `2^difficulty_bits` of work. Anything above zero
        // only brings saturation of total work closer: at 250 bits it comes
        // within a handful of blocks and halts the chain (ADR-035). Nothing is
        // gained, so nothing but the unlimited target is accepted.
        if self.bft.is_some() && (self.difficulty_bits != 0 || self.pow_limit_bits != 0) {
            return Err(NodeError::Decode(format!(
                "a DAG-BFT genesis must set difficulty_bits and pow_limit_bits to 0                  (got {} and {}): no work is verified, and a harder target only                  brings total work closer to saturating (ADR-035)",
                self.difficulty_bits, self.pow_limit_bits
            )));
        }

        let mut seen = std::collections::BTreeSet::new();
        let mut total = U256::zero();
        for allocation in &self.allocations {
            let address = decode_address(&allocation.address)?;
            if !seen.insert(address) {
                // Two entries for one address would make the resulting balance
                // depend on iteration order.
                return Err(NodeError::Decode(format!(
                    "duplicate allocation for address {}",
                    allocation.address
                )));
            }
            total = total.checked_add(allocation.balance).ok_or_else(|| {
                NodeError::Decode("total allocation overflows 256 bits".to_string())
            })?;
        }

        if let Some(treasury) = &self.treasury {
            let address = decode_address(&treasury.address)?;

            // Checked against the same `seen` set the allocations built, so a
            // treasury that duplicates an allocation is caught here rather
            // than producing a balance that depends on application order.
            if !seen.insert(address) {
                return Err(NodeError::Decode(format!(
                    "treasury address {} is also a plain allocation; one address \
                     must appear once",
                    treasury.address
                )));
            }

            if treasury.share_bps > MAX_TREASURY_SHARE_BPS {
                return Err(NodeError::Decode(format!(
                    "treasury share of {} bps exceeds the {MAX_TREASURY_SHARE_BPS} bps ceiling",
                    treasury.share_bps
                )));
            }

            total = total.checked_add(treasury.balance).ok_or_else(|| {
                NodeError::Decode("total supply overflows 256 bits with the treasury".to_string())
            })?;

            if total.is_zero() {
                return Err(NodeError::Decode(
                    "a treasury cannot be funded on a chain with no supply".to_string(),
                ));
            }

            // The declared share checked against the implied one. Integer
            // arithmetic throughout: a floating-point comparison here would
            // make validation depend on rounding, and a genesis file that
            // validated on one machine and not another is worse than one that
            // fails everywhere.
            // Through the 512-bit product: a 256-bit balance times 10 000
            // overflows 256 bits. The quotient is at most 10 000.
            let implied_bps = to_amount(treasury.balance)
                .mul_div(Amount::from_u64(BPS_DENOMINATOR), to_amount(total))
                .map_or(u64::MAX, Amount::saturating_to_u64);
            if implied_bps != u64::from(treasury.share_bps) {
                return Err(NodeError::Decode(format!(
                    "treasury declares {} bps of supply but holds {implied_bps} bps \
                     ({} of {total} units)",
                    treasury.share_bps, treasury.balance
                )));
            }
        }

        Ok(())
    }

    /// Total units this genesis issues, treasury included.
    ///
    /// # Errors
    ///
    /// Propagates validation failures.
    pub fn total_supply(&self) -> Result<U256> {
        self.validate()?;
        let mut total = U256::zero();
        for allocation in &self.allocations {
            total = total.checked_add(allocation.balance).ok_or_else(|| {
                NodeError::Decode("total allocation overflows 256 bits".to_string())
            })?;
        }
        if let Some(treasury) = &self.treasury {
            total = total.checked_add(treasury.balance).ok_or_else(|| {
                NodeError::Decode("total supply overflows 256 bits with the treasury".to_string())
            })?;
        }
        if let Some(staking) = self.bft.as_ref().and_then(|b| b.staking.as_ref()) {
            total = total.checked_add(staking.bonded()?).ok_or_else(|| {
                NodeError::Decode("total supply overflows 256 bits with genesis bonds".to_string())
            })?;
        }
        Ok(total)
    }

    /// Allocations as decoded accounts, sorted by address.
    ///
    /// # Errors
    ///
    /// Propagates validation failures.
    pub fn accounts(&self) -> Result<Vec<(Address, Account)>> {
        self.validate()?;

        let mut accounts: Vec<(Address, Account)> = self
            .allocations
            .iter()
            .map(|allocation| {
                Ok((
                    decode_address(&allocation.address)?,
                    Account {
                        balance: allocation.balance,
                        nonce: 0,
                    },
                ))
            })
            .collect::<Result<Vec<_>>>()?;

        // The treasury is an account like any other once validation has
        // confirmed it does not collide with one. Appended before the sort, so
        // it lands in address order rather than at the end — the state root
        // must not depend on where in the file the treasury was declared.
        if let Some(treasury) = &self.treasury {
            accounts.push((
                decode_address(&treasury.address)?,
                Account {
                    balance: treasury.balance,
                    nonce: 0,
                },
            ));
        }

        // Sorting is what makes the state root independent of file ordering.
        accounts.sort_by_key(|(address, _)| *address);
        Ok(accounts)
    }

    /// The Merkle state root implied by the allocations.
    ///
    /// Computed without touching a database, using the same construction as
    /// live state, so a node can check its seeded database against the config.
    ///
    /// # Errors
    ///
    /// Propagates validation failures.
    pub fn state_root(&self) -> Result<[u8; 32]> {
        let leaves: Vec<[u8; 32]> = self
            .accounts()?
            .iter()
            .map(|(address, account)| account_leaf(address, account))
            .collect();
        let accounts = merkle_root(&leaves);
        // Record layers a genesis can seed (staking, the council), folded in
        // the layer order and by prefix exactly as `StateDB::state_layers`
        // folds them, so the seeded database reproduces this root.
        let records = self.seeded_records()?;
        let mut root = accounts;
        for layer in crate::state::proof::LAYER_ORDER {
            let Some((prefix, _)) = crate::state::commitments::RECORD_LAYERS
                .iter()
                .find(|(_, l)| l == layer)
            else {
                continue;
            };
            let leaves: Vec<[u8; 32]> = records
                .iter()
                .filter(|(k, _)| k.starts_with(prefix))
                .map(|(k, v)| crate::state::db::record_leaf((k, v)))
                .collect();
            if !leaves.is_empty() {
                root = layer.fold(&root, &merkle_root(&leaves));
            }
        }
        Ok(root)
    }

    /// Every generic record a genesis seeds, in key order.
    ///
    /// # Errors
    ///
    /// As [`GenesisConfig::staking_records`] and [`CouncilGenesis::record`].
    pub fn seeded_records(&self) -> Result<std::collections::BTreeMap<Vec<u8>, Vec<u8>>> {
        let mut records = self.staking_records()?;
        // The genesis upgrade schedule and suite sunsets are the first entries of
        // the on-chain schedule (ADR-082): seeded here, so the state root commits
        // to them and every reader takes them from one place.
        self.upgrade_schedule()?;
        let sunsets = self.suite_sunsets()?;
        for upgrade in &self.protocol_upgrades {
            records.insert(
                crate::state::upgrades::version_key(upgrade.version),
                crate::state::upgrades::encode_version(upgrade),
            );
        }
        for sunset in sunsets.entries() {
            records.insert(
                crate::state::upgrades::sunset_key(sunset.suite.to_byte()),
                crate::state::upgrades::encode_sunset(&sunset),
            );
        }
        if let Some(council) = &self.security_council {
            records.insert(
                crate::state::council::COUNCIL_KEY.to_vec(),
                council.record()?.encode(),
            );
        }
        Ok(records)
    }

    /// The `k:` records a staking genesis seeds, in key order: the staking
    /// state with every genesis validator bonded and forming the epoch-0
    /// committee in `validators` order, each key, and committee 0.
    ///
    /// # Errors
    ///
    /// A malformed key or operator, a bond count that does not match the
    /// validator count, or a bond the staking rules refuse.
    pub fn staking_records(&self) -> Result<std::collections::BTreeMap<Vec<u8>, Vec<u8>>> {
        use crate::state::staking::{
            STATE_KEY, StakingRecord, committee_record, encode_committee, key_record, validator_id,
        };
        let mut records = std::collections::BTreeMap::new();
        let Some(bft) = &self.bft else {
            return Ok(records);
        };
        if let Some(fees) = &bft.fees {
            records.insert(
                crate::state::fees::FEE_KEY.to_vec(),
                fees.record()?.encode(),
            );
        }
        let Some(staking) = &bft.staking else {
            if bft.mining.is_some() {
                return Err(NodeError::Decode("bft.mining needs bft.staking".into()));
            }
            return Ok(records);
        };
        if let Some(mining) = &bft.mining {
            if bft.fees.is_none() {
                return Err(NodeError::Decode("bft.mining needs bft.fees".into()));
            }
            // Rewards are transfers out of the reserve. An unfunded reserve
            // would be a mining chain that silently pays nothing.
            // Decoded, so a `0x`-prefixed reserve entry is counted too.
            let mut funded = U256::zero();
            for allocation in &self.allocations {
                if decode_address(&allocation.address)? == crate::state::mining::MINING_RESERVE {
                    funded = funded.saturating_add(allocation.balance);
                }
            }
            if funded < mining.initial_epoch_reward {
                return Err(NodeError::Decode(
                    "bft.mining: the mining reserve holds less than one epoch's reward".into(),
                ));
            }
            let record = mining.record(staking.epoch_blocks)?;
            // A tail is a promise that mining never ends. Funding every epoch a
            // u64 height reaches keeps it without ever minting.
            if !mining.tail_epoch_reward.is_zero() {
                let lifetime = record.lifetime_emission().ok_or_else(|| {
                    NodeError::Decode("bft.mining: lifetime emission at or above 2^192".into())
                })?;
                if funded < maya_stateless_core::amount::to_u256(lifetime) {
                    return Err(NodeError::Decode(format!(
                        "bft.mining: the reserve must hold the lifetime emission, {}",
                        maya_stateless_core::amount::to_u256(lifetime)
                    )));
                }
            }
            records.insert(crate::state::mining::MINING_KEY.to_vec(), record.encode());
        }
        if staking.bonds.len() != bft.validators.len() {
            return Err(NodeError::Decode(
                "bft.staking.bonds must name one bond per validator".to_string(),
            ));
        }
        if staking.epoch_blocks == 0 {
            return Err(NodeError::Decode(
                "bft.staking.epoch_blocks must be positive".into(),
            ));
        }
        // Seated with registration open: the genesis bonds are the bootstrap
        // committee that the opening time (ADR-185), set right after, keeps
        // closed to anyone else.
        let params = staking.params();
        let mut state = maya_staking::Staking::new(maya_staking::Params {
            opening_time: 0,
            ..params
        })
        .map_err(|e| NodeError::Decode(format!("bft.staking params: {e:?}")))?;
        let mut active = Vec::new();
        for (key, bond) in bft.verifying_keys()?.iter().zip(&staking.bonds) {
            let encoded = key.to_bytes();
            let id = validator_id(&encoded);
            let operator = decode_address(&bond.operator)?;
            state
                .register(operator, id, to_amount(bond.bond), bond.commission_bps)
                .map_err(|e| NodeError::Decode(format!("genesis bond refused: {e:?}")))?;
            records.insert(
                key_record(&id),
                crate::state::staking::encode_key_value(&encoded),
            );
            active.push(id);
        }
        state.active.clone_from(&active);
        state.params.opening_time = params.opening_time;
        // STK-26: where time matters the clock starts at the genesis
        // timestamp. Left at 0, stake bonded in block 1 would be ready at
        // `min_stake_age_secs` after 1970 and vote at the first boundary.
        // Devnets (both zero) keep the clock at 0 and their version-3 record.
        if params.opening_time != 0 || params.min_stake_age_secs != 0 {
            state.observe_time(self.timestamp);
        }
        // Genesis bonds are eligible for epoch 0's rewards, not pending.
        state.pending_self.clear();
        state.pending_delegations.clear();
        // And they are the committee at once: the churn cap and the minimum
        // stake age (ADR-185) pace stake entering a running chain,
        // and genesis is where the first committee is written down.
        state.entering.clear();
        let weights = crate::state::staking::stake_weights(&state, &active);
        let record = StakingRecord {
            staking: state,
            epoch_blocks: staking.epoch_blocks,
            last_round: 0,
            expected: std::collections::BTreeMap::new(),
            authored: std::collections::BTreeMap::new(),
        };
        records.insert(STATE_KEY.to_vec(), record.encode());
        records.insert(committee_record(0), encode_committee(&active));
        if staking.stake_weighted {
            records.insert(
                crate::state::staking::committee_weights_record(0),
                crate::state::staking::encode_weights(&weights),
            );
        }
        Ok(records)
    }

    /// The target genesis and its immediate descendants must satisfy.
    #[must_use]
    pub fn difficulty_target(&self) -> [u8; 32] {
        target_from_leading_zero_bits(self.difficulty_bits)
    }

    /// The network's difficulty floor.
    #[must_use]
    pub fn pow_limit(&self) -> [u8; 32] {
        target_from_leading_zero_bits(self.pow_limit_bits)
    }

    /// Domain-separated commitment to the chain id, used as genesis `prev_hash`.
    ///
    /// Genesis has no parent, so the field is free. Binding the chain id here
    /// makes every network's genesis hash distinct.
    ///
    /// Bumped to v2 for the move to hybrid signing. That change replaced the
    /// address derivation, so every allocation in a genesis file names a
    /// different account than the same hex string named before — a node running
    /// the old rules and a node running these would disagree about who owns the
    /// premine while agreeing on the genesis hash. Rotating the domain makes
    /// the two chains visibly distinct from block zero instead.
    #[must_use]
    pub fn chain_id_commitment(&self) -> [u8; 32] {
        let base = self.weighting_commitment(self.committee_commitment());
        let base = self.shielded_commitment(base);
        let base = self.pow_limit_commitment(base);
        let base = self.upgrade_commitment(base);
        let base = self.suite_sunset_commitment(base);
        launch_phase::commitment(
            base,
            self.format_freeze_height,
            self.single_operator().as_ref(),
        )
    }

    /// The disclosed single operator, decoded (`validate` refuses one that
    /// does not decode, so no id is ever used with it missing).
    fn single_operator(&self) -> Option<Address> {
        let named = self
            .bft
            .as_ref()?
            .staking
            .as_ref()?
            .single_operator
            .as_ref()?;
        decode_address(named).ok()
    }

    /// Folds an explicit shielded activation into the id. Only when the field
    /// is present, so every genesis written before ADR-037 keeps its id.
    fn shielded_commitment(&self, base: [u8; 32]) -> [u8; 32] {
        let Some(activation) = self.shielded_activation_height else {
            return base;
        };
        let mut h = blake3::Hasher::new_derive_key("maya2c genesis shielded activation v1");
        h.update(&base);
        h.update(&activation.to_le_bytes());
        *h.finalize().as_bytes()
    }

    /// Folds the proof-of-work difficulty floor into a proof-of-work id
    /// (ADR-082). Two operators who disagree about the floor would otherwise
    /// accept different retargets from block zero. A DAG-BFT genesis ignores
    /// the field, so its id does not change. Pre-genesis, so every `PoW` id
    /// changes once; the tree pins no `PoW` id.
    fn pow_limit_commitment(&self, base: [u8; 32]) -> [u8; 32] {
        if self.bft.is_some() {
            return base;
        }
        let mut h = blake3::Hasher::new_derive_key("maya2c genesis pow limit v1");
        h.update(&base);
        h.update(&self.pow_limit_bits.to_le_bytes());
        *h.finalize().as_bytes()
    }

    /// Folds a non-empty upgrade schedule into the id (ADR-082). Sorted by
    /// height, so the order a file lists it in does not matter.
    fn upgrade_commitment(&self, base: [u8; 32]) -> [u8; 32] {
        if self.protocol_upgrades.is_empty() {
            return base;
        }
        let mut upgrades = self.protocol_upgrades.clone();
        upgrades.sort_by_key(|u| u.activation_height);
        let mut h = blake3::Hasher::new_derive_key("maya2c genesis protocol upgrades v1");
        h.update(&base);
        h.update(&(upgrades.len() as u64).to_le_bytes());
        for u in &upgrades {
            h.update(&u.version.to_le_bytes());
            h.update(&u.activation_height.to_le_bytes());
            h.update(&u.features.0.to_le_bytes());
        }
        *h.finalize().as_bytes()
    }

    /// Folds a non-empty suite deprecation schedule into the id (ADR-082),
    /// sorted by suite byte so file order does not matter. `validate` refuses
    /// an invalid schedule before any id is used.
    fn suite_sunset_commitment(&self, base: [u8; 32]) -> [u8; 32] {
        if self.suite_deprecations.is_empty() {
            return base;
        }
        let mut sunsets = self.suite_deprecations.clone();
        sunsets.sort_by_key(|d| d.suite);
        let mut h = blake3::Hasher::new_derive_key("maya2c genesis suite deprecations v1");
        h.update(&base);
        h.update(&(sunsets.len() as u64).to_le_bytes());
        for d in &sunsets {
            h.update(&[d.suite]);
            h.update(&d.announced_at.to_le_bytes());
            h.update(&d.sunset_height.to_le_bytes());
            h.update(&[u8::from(d.emergency)]);
        }
        *h.finalize().as_bytes()
    }

    /// Folds ADR-040's stake weighting into the id, only when it is on: every
    /// genesis written before keeps the id it always had.
    fn weighting_commitment(&self, base: [u8; 32]) -> [u8; 32] {
        let weighted = self
            .bft
            .as_ref()
            .and_then(|b| b.staking.as_ref())
            .is_some_and(|s| s.stake_weighted);
        let base = if weighted {
            blake3::derive_key("maya2c genesis stake-weighted committee v1", &base)
        } else {
            base
        };
        self.opening_commitment(self.rules_commitment(self.delegation_commitment(base)))
    }

    /// Folds written staking rules into the id, so operators who disagree
    /// about a penalty disagree about block zero; a genesis without them
    /// keeps the id it always had.
    fn rules_commitment(&self, base: [u8; 32]) -> [u8; 32] {
        self.bft
            .as_ref()
            .and_then(|b| b.staking.as_ref())
            .and_then(|s| s.rules.as_ref())
            .map_or(base, |rules| rules.commitment(base))
    }

    /// Folds a named opening time into the id (ADR-185), so operators who
    /// disagree about when registration opens disagree about block zero; a
    /// genesis without one keeps the id it had.
    fn opening_commitment(&self, base: [u8; 32]) -> [u8; 32] {
        let Some(opening) = self
            .bft
            .as_ref()
            .and_then(|b| b.staking.as_ref())
            .and_then(|s| s.opening_time)
        else {
            return base;
        };
        let mut h = blake3::Hasher::new_derive_key("maya2c genesis staking opening v1");
        h.update(&base);
        h.update(&opening.to_le_bytes());
        *h.finalize().as_bytes()
    }

    /// Folds a non-default `min_delegation` into the id, so operators who
    /// disagree about it disagree about block zero; a default one leaves every
    /// earlier id unchanged.
    fn delegation_commitment(&self, base: [u8; 32]) -> [u8; 32] {
        let Some(staking) = self.bft.as_ref().and_then(|b| b.staking.as_ref()) else {
            return base;
        };
        if StakingGenesis::is_default_min_delegation(&staking.min_delegation) {
            return base;
        }
        let mut h = blake3::Hasher::new_derive_key("maya2c genesis min delegation v1");
        h.update(&base);
        h.update(&amount_bytes(staking.min_delegation));
        *h.finalize().as_bytes()
    }

    /// First height at which shielded join-splits execute on this network:
    /// never, where the genesis names none (P4).
    #[must_use]
    pub fn shielded_activation(&self) -> u64 {
        self.shielded_activation_height.unwrap_or(SHIELDED_NEVER)
    }

    /// The chain id, and the DAG-BFT committee where there is one.
    fn committee_commitment(&self) -> [u8; 32] {
        let chain = blake3::derive_key(
            "custom-l1-node genesis chain id v2",
            self.chain_id.as_bytes(),
        );
        let Some(bft) = &self.bft else {
            return chain;
        };
        // Only when a committee is configured, so every proof-of-work genesis
        // keeps the id it always had.
        let mut h = blake3::Hasher::new_derive_key("maya2c genesis bft committee v1");
        h.update(&chain);
        h.update(&bft.anchor_timeout_ms.to_le_bytes());
        h.update(&(bft.batch_size as u64).to_le_bytes());
        h.update(&bft.round_interval_ms.to_le_bytes());
        if let Some(fees) = &bft.fees {
            h.update(b"fees");
            // The two fees are 256-bit like every amount (ADR-066); the rest are
            // counts. Fixed-width, so no length prefix is needed.
            h.update(&amount_bytes(fees.initial_base_fee));
            h.update(&amount_bytes(fees.min_base_fee));
            h.update(&fees.target_block_bytes.to_le_bytes());
            h.update(&fees.change_denominator.to_le_bytes());
        }
        if let Some(staking) = &bft.staking {
            h.update(b"staking");
            h.update(&staking.epoch_blocks.to_le_bytes());
            h.update(&amount_bytes(staking.min_self_bond));
            h.update(&staking.max_validators.to_le_bytes());
            for bond in &staking.bonds {
                h.update(bond.operator.to_ascii_lowercase().as_bytes());
                h.update(&amount_bytes(bond.bond));
                h.update(&bond.commission_bps.to_le_bytes());
            }
        }
        h.update(&(bft.validators.len() as u64).to_le_bytes());
        for key in &bft.validators {
            h.update(key.to_ascii_lowercase().as_bytes());
        }
        *h.finalize().as_bytes()
    }

    /// Builds the genesis block.
    ///
    /// # Errors
    ///
    /// Propagates validation failures.
    pub fn genesis_block(&self) -> Result<Block> {
        Ok(Block::new(
            BlockHeader {
                version: 0,
                prev_hash: self.chain_id_commitment(),
                state_root: self.state_root()?,
                timestamp: self.timestamp,
                nonce: 0,
                difficulty_target: self.difficulty_target(),
                // Set by `Block::new`: the root of no transactions.
                tx_root: [0; 32],
            },
            Vec::new(),
        ))
    }

    /// Writes the allocations into `state` and verifies the resulting root.
    ///
    /// Idempotent: re-seeding an already-seeded database writes the same values
    /// and leaves the root unchanged, so a node restart is safe.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::StateRootMismatch`] if the seeded database does not
    /// reproduce the config's declared state root, which means the two have
    /// diverged and the node must not start.
    pub fn seed_state(&self, state: &StateDB) -> Result<[u8; 32]> {
        for (address, account) in self.accounts()? {
            state.put_account(&address, &account)?;
        }

        // The oracle is optional, and a chain configured without one has no
        // authority set, no beacon, and therefore no `o:` records — which means
        // the state root below is exactly what it would have been before this
        // subsystem existed. A network that does not want a trusted party does
        // not get one by upgrading.
        if let Some(oracle) = &self.oracle {
            state.seed_oracle(&oracle.registry()?, &self.chain_id)?;
        }

        // Likewise optional, and likewise a decision rather than a default: a
        // committee is a set of parties who can read the mempool before anyone
        // else, and installing one has to be something a network chose.
        if let Some(sealed) = &self.sealed {
            state.seed_sealed_committee(&sealed.record()?)?;
        }

        // Staking and the council, when configured: records, not accounts.
        for (key, value) in self.seeded_records()? {
            state.raw_put(&key, &value)?;
        }

        let expected = self.state_root()?;
        let actual = state.state_root()?;
        if actual != expected {
            return Err(NodeError::StateRootMismatch {
                expected: hex::encode(expected),
                actual: hex::encode(actual),
            });
        }

        Ok(actual)
    }

    /// Parses a configuration from JSON.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Decode`] if the JSON is malformed or invalid.
    pub fn from_json(json: &str) -> Result<Self> {
        let config: Self = serde_json::from_str(json)
            .map_err(|e| NodeError::Decode(format!("invalid genesis JSON: {e}")))?;
        config.validate()?;
        Ok(config)
    }

    /// Serializes to pretty-printed JSON with a trailing newline.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Decode`] if serialization fails.
    pub fn to_json(&self) -> Result<String> {
        let mut json = serde_json::to_string_pretty(self)
            .map_err(|e| NodeError::Decode(format!("serializing genesis: {e}")))?;
        json.push('\n');
        Ok(json)
    }
}

/// Decodes a hex address, tolerating an optional `0x` prefix.
///
/// # Errors
///
/// Returns [`NodeError::Decode`] if the value is not 32 bytes of hex.
pub fn decode_address(value: &str) -> Result<Address> {
    let bytes = hex::decode(value.trim_start_matches("0x"))
        .map_err(|e| NodeError::Decode(format!("address {value} is not valid hex: {e}")))?;
    <Address>::try_from(bytes.as_slice()).map_err(|_| {
        NodeError::Decode(format!(
            "address {value} must be 32 bytes, got {}",
            bytes.len()
        ))
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::state::staking::{STATE_KEY, StakingRecord};
    use maya_staking::{Effect, Participation};

    #[test]
    fn genesis_stake_earns_at_the_first_epoch_boundary() {
        let validator = crate::crypto::validator_keys::signing_key_from_seed(&[0x61; 32]).unwrap();
        let config = GenesisConfig {
            format_freeze_height: 0,
            chain_id: "genesis-earn".to_string(),
            timestamp: 1_000_000,
            difficulty_bits: 0,
            pow_limit_bits: 0,
            allocations: Vec::new(),
            oracle: None,
            sealed: None,
            treasury: None,
            protocol_upgrades: Vec::new(),
            suite_deprecations: Vec::new(),
            security_council: None,
            shielded_activation_height: None,
            bft: Some(BftGenesis {
                validators: vec![hex::encode(validator.verifying_key().to_bytes())],
                anchor_timeout_ms: 1_000,
                batch_size: 100,
                round_interval_ms: 500,
                staking: Some(StakingGenesis::with_bonds(
                    600,
                    vec![GenesisBond {
                        operator: hex::encode([0x0a; 32]),
                        bond: U256::from(10_000),
                        commission_bps: 0,
                    }],
                )),
                fees: None,
                mining: None,
            }),
        };
        let records = config.staking_records().unwrap();
        let bytes = records.get(STATE_KEY).unwrap().clone();
        let mut record = StakingRecord::decode(&bytes).unwrap();
        assert_eq!(record.encode(), bytes);
        let pool = to_amount(U256::from(1_000));
        let out = record
            .staking
            .end_epoch(&Participation::default(), pool)
            .unwrap();
        assert!(out.effects.contains(&Effect::Credit([0x0a; 32], pool)));
        assert!(!out.effects.iter().any(|e| matches!(e, Effect::Burn(_))));
    }

    #[test]
    fn an_anchor_timeout_below_the_floor_is_refused() {
        let with_timeout = |anchor_timeout_ms: u64| GenesisConfig {
            format_freeze_height: 0,
            chain_id: "anchor-floor".to_string(),
            timestamp: 1_000_000,
            difficulty_bits: 0,
            pow_limit_bits: 0,
            allocations: Vec::new(),
            oracle: None,
            sealed: None,
            treasury: None,
            protocol_upgrades: Vec::new(),
            suite_deprecations: Vec::new(),
            security_council: None,
            shielded_activation_height: None,
            bft: Some(BftGenesis {
                validators: vec!["00".repeat(32)],
                anchor_timeout_ms,
                batch_size: 100,
                round_interval_ms: 500,
                staking: None,
                fees: None,
                mining: None,
            }),
        };
        let about_the_timeout = |t: u64| {
            with_timeout(t)
                .validate()
                .is_err_and(|e| e.to_string().contains("anchor_timeout_ms"))
        };
        // 0 and 1 give a resend interval of 0: every limit off.
        for refused in [0, 1, MIN_ANCHOR_TIMEOUT_MS - 1] {
            assert!(about_the_timeout(refused), "{refused} ms was accepted");
        }
        // The floor itself, the default every config in the tree uses, and more.
        for accepted in [MIN_ANCHOR_TIMEOUT_MS, 1_000, 10_000] {
            assert!(!about_the_timeout(accepted), "{accepted} ms was refused");
        }
    }

    /// A default `min_delegation` leaves the bytes and the id of every earlier
    /// genesis alone; a stated one is committed into the id and reaches the
    /// staking parameters.
    #[test]
    fn min_delegation_keeps_old_ids_and_binds_new_ones() {
        let staking = StakingGenesis::with_bonds(
            600,
            vec![GenesisBond {
                operator: hex::encode([0x0a; 32]),
                bond: U256::from(10_000),
                commission_bps: 0,
            }],
        );
        let config = |staking: StakingGenesis| GenesisConfig {
            format_freeze_height: 0,
            chain_id: "min-delegation".to_string(),
            timestamp: 1_000_000,
            difficulty_bits: 0,
            pow_limit_bits: 0,
            allocations: Vec::new(),
            oracle: None,
            sealed: None,
            treasury: None,
            protocol_upgrades: Vec::new(),
            suite_deprecations: Vec::new(),
            security_council: None,
            shielded_activation_height: None,
            bft: Some(BftGenesis {
                validators: vec!["00".repeat(32)],
                anchor_timeout_ms: 1_000,
                batch_size: 100,
                round_interval_ms: 500,
                staking: Some(staking),
                fees: None,
                mining: None,
            }),
        };
        let old = config(staking.clone());
        let json = serde_json::to_string(&old).unwrap();
        assert!(!json.contains("min_delegation"), "a default is not written");
        let reread: GenesisConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(reread.chain_id_commitment(), old.chain_id_commitment());

        let mut stated = staking;
        stated.min_delegation = U256::from(10).pow(U256::from(24));
        assert_eq!(
            stated.params().min_delegation,
            to_amount(stated.min_delegation)
        );
        let new = config(stated);
        assert_ne!(new.chain_id_commitment(), old.chain_id_commitment());
    }
}
