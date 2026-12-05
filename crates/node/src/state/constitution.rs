//! Compiled promises that no vote can lift (owner decisions 13 and 14,
//! 2026-11-30, hook X9; ADR-082 amendment 2026-12-05; ADR-170; invariant 35).
//!
//! Pure checks with no state access, so every caller (governance proposal,
//! governance execution, the council, the parameter path) runs the same rule
//! on the same inputs. One function per kind of act, each named after the
//! promises it holds (spec/11 R13):
//!
//! | Rule | Promise | Check |
//! |---|---|---|
//! | CNS-1 | no bit outside the mainnet allow-list on a value-bearing chain | [`admit_entry`] |
//! | CNS-2 | no classical-only suite is ever allowed for accounts or consensus keys | compile time, and [`admit_param_change`] |
//! | CNS-3 | no sunset leaves a post-quantum family without a live suite, except an emergency that retires the broken one while the other lives | [`admit_suite_change`] |
//! | CNS-4 | no governable parameter change raises issuance above the compiled schedule | [`admit_param_change`] |
//! | CNS-5 | every council power carries an expiry height, and an act at or after it is refused | [`admit_council_term`], [`admit_council_action`] |
//!
//! What this module cannot do, said plainly: an admission check sees what an
//! entry *names* (a version, a height, feature bits, a release hash, suite
//! sunsets, a parameter key and value), never what the code it activates
//! does. The written promises of spec/11 R13 (how balances may be reduced,
//! how records may leave the state, that delegated keys never govern, that
//! account proofs stay verifiable) are held by pinned vectors that only grow,
//! by certificates that name their rules, and in the open, not here.
//!
//! Why refuse at scheduling rather than halt at activation: an entry naming a
//! bit this binary does not implement is admitted and halts the node at its
//! height (ADR-082 amendment 2026-11-12). On a value-bearing chain that would
//! let a passed vote stop the network. The allow-list below is compiled, so it
//! is one uniform rule for every node running this binary: widening it takes a
//! new binary first, then a vote, and never a halt.
//!
//! The rule that keeps this from forking at the vote, binding on every later
//! binary: a binary that widens [`MAINNET_ALLOWED`] applies the wider list only
//! from the activation height of the version entry that introduced it, through
//! [`mainnet_allowed_at`], which every check calls with the height it runs at.
//! Before that height every node, old or new, refuses the same entries; after
//! it, every node still running has that version, because the older ones
//! halted at it. The list is named bit by bit, so defining or implementing a
//! bit never widens it by accident.

use crate::crypto::suites::SuiteSunset;
use crate::error::{NodeError, Result};
use crate::state::upgrades::ScheduleRequest;
use crate::upgrade::FeatureSet;
use maya_crypto_pq::agility::{Network, SuitePolicy};
use maya_crypto_pq::suite::SuiteId;
use maya_governance::limits::{MAX_SCHEDULE_HORIZON_BLOCKS, MIN_UPGRADE_LEAD_BLOCKS};
use maya_governance::params::ParameterKey;

/// The error every promise refuses with: governance's, naming the rule.
fn refuse(rule: &str, reason: String) -> Result<()> {
    Err(NodeError::Governance {
        reason: format!("{rule}: {reason}"),
    })
}

/// Feature bits a governance entry may switch on when the chain carries value,
/// as the genesis binary compiles them.
///
/// Named bit by bit, never derived from [`FeatureSet::IMPLEMENTED`] or
/// [`FeatureSet::KNOWN`]: a later binary that defines or implements a bit must
/// not put it on this list by accident, because the binaries still running
/// would then disagree about the same vote. Everything else (DVP, the RESEARCH
/// bits, work claims, zkML, and every bit a later binary defines) needs a new
/// binary and a height in [`mainnet_allowed_at`] to enable on mainnet.
pub const MAINNET_ALLOWED: u128 = FeatureSet::RWA_STRICT;

// The list can only name bits this binary runs: an entry it admits must never
// halt it.
const _: () = assert!(MAINNET_ALLOWED & !FeatureSet::IMPLEMENTED == 0);

/// The allow-list in force at `height` on a value-bearing chain.
///
/// The genesis list at every height today. This is where a later binary puts
/// a wider list, and only from the activation height of the version entry
/// that introduced it (ADR-082 amendment 2026-12-05): before that height
/// every node, old or new, refuses the same entries; after it, every node
/// still running has that version, because the older ones halted at it.
#[must_use]
pub const fn mainnet_allowed_at(_height: u64) -> u128 {
    MAINNET_ALLOWED
}

/// Whether `chain_id` names a value-bearing network (case and surrounding
/// spaces ignored).
///
/// Any id containing "mainnet" counts, the rule `genesis-ceremony` uses, so a
/// spelling such as `maya2c-mainnet` cannot skip the allow-list. It is broader
/// than the node binary's exact startup list on purpose: a wrong answer here
/// should refuse more, never less.
#[must_use]
pub fn is_value_bearing(chain_id: &str) -> bool {
    chain_id.trim().to_ascii_lowercase().contains("mainnet")
}

/// The chain-level inputs of the allow-list check: whether the chain carries
/// value, and the height of the block running the check.
///
/// `height` is the block that proposes, executes or acts on the entry, never
/// the entry's activation or a proposal's last execution height: a node may
/// only apply a list that every node running at that block already agrees on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainRule {
    /// Whether the chain carries value ([`is_value_bearing`]).
    pub value_bearing: bool,
    /// The height of the block running the check.
    pub height: u64,
}

impl ChainRule {
    /// A chain that carries no value: the halt-at-activation model for every bit.
    pub const DEVNET: Self = Self {
        value_bearing: false,
        height: 0,
    };

    /// A value-bearing chain checked by the block at `height`.
    #[must_use]
    pub const fn value_bearing_at(height: u64) -> Self {
        Self {
            value_bearing: true,
            height,
        }
    }
}

/// Refuses a schedule entry that names a feature bit outside the allow-list
/// in force at `rule.height` ([`mainnet_allowed_at`]) on a value-bearing chain.
///
/// A chain that does not carry value (a devnet or testnet) keeps the
/// halt-at-activation model for every bit: it may schedule DVP or a bit a later
/// binary defines, and this binary halts at that entry's height.
///
/// # Errors
///
/// [`NodeError::Governance`] naming CNS-1 and the refused bits.
pub fn admit_entry(rule: ChainRule, request: &ScheduleRequest) -> Result<()> {
    let allowed = mainnet_allowed_at(rule.height);
    let outside = request.features.0 & !allowed;
    if rule.value_bearing && outside != 0 {
        return refuse(
            "CNS-1",
            format!(
                "feature bits {outside:#x} are outside the compiled mainnet allow-list \
                 {allowed:#x}; enabling them takes a new binary"
            ),
        );
    }
    Ok(())
}

// --- CNS-2: no classical-only signature path ---------------------------------

/// Whether `suite`'s signatures rest on classical assumptions alone: its id is
/// in the classical range (`0x0_`, spec/11 R14), or the registry claims no
/// post-quantum security for it. Either is enough, so a mislabelled row fails
/// closed.
#[must_use]
pub const fn is_classical_only(suite: SuiteId) -> bool {
    suite.to_byte() >> 4 == 0 || suite.info().pq_security_bits == 0
}

// CNS-2 at compile time: no suite the registry lets sign on mainnet is
// classical-only. `SuitePolicy::permitted` reads `mainnet_allowed` for both
// mainnet and testnet, and the consensus verification policy is the mainnet
// one on every network (`crypto::suites::verification_policy`), so this one
// assertion covers every suite an account or a consensus key can sign under.
// A binary that adds such a row does not build.
const _: () = {
    let mut i = 0;
    while i < SuiteId::ALL.len() {
        let suite = SuiteId::ALL[i];
        assert!(!(suite.info().mainnet_allowed && is_classical_only(suite)));
        i += 1;
    }
};

// --- CNS-3: the post-quantum family floor ------------------------------------

/// The hardness assumption a suite id names by its high nibble (spec/11 R14).
/// Hybrids (`0x3_`) count toward neither family: the floor asks for a suite
/// that stands on one assumption alone, so that a break of the other leaves
/// something to move to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    Lattice,
    HashBased,
}

impl Family {
    const BOTH: [Self; 2] = [Self::Lattice, Self::HashBased];

    const fn of(suite: SuiteId) -> Option<Self> {
        match suite.to_byte() >> 4 {
            0x1 => Some(Self::Lattice),
            0x2 => Some(Self::HashBased),
            _ => None,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Lattice => "lattice (ML-DSA)",
            Self::HashBased => "hash-based (SLH-DSA)",
        }
    }
}

/// Refuses a suite schedule, the sunsets already written plus those an entry
/// adds, that would break the family floor.
///
/// Counted against the schedule as it stands after every sunset has taken
/// effect, not at one height: a floor that held only until the next window
/// closed would not be a floor. For each post-quantum family, some suite of it
/// that mainnet permits must carry no sunset at all, unless the family has an
/// emergency sunset among its entries (it is the broken one) and the other
/// family keeps such a suite. So ordinary sunsets never retire a family, an
/// emergency may retire the broken family, and nothing retires both. The test
/// reads the set of entries, never their order, so a node replaying the
/// schedule in key order reaches the verdict admission did.
///
/// # Errors
///
/// [`NodeError::Governance`] naming CNS-3 and the family left without a suite.
pub fn admit_suite_change(sunsets: &[SuiteSunset]) -> Result<()> {
    let policy = SuitePolicy::genesis(Network::Mainnet);
    let survives = |family: Family| {
        SuiteId::ALL.into_iter().any(|suite| {
            Family::of(suite) == Some(family)
                && policy.permitted(suite)
                && !sunsets.iter().any(|s| s.suite == suite)
        })
    };
    let emergency_in = |family: Family| {
        sunsets
            .iter()
            .any(|s| s.emergency && Family::of(s.suite) == Some(family))
    };
    if !Family::BOTH.into_iter().any(survives) {
        return refuse(
            "CNS-3",
            "the schedule would retire every lattice and every hash-based suite".into(),
        );
    }
    for family in Family::BOTH {
        if !survives(family) && !emergency_in(family) {
            return refuse(
                "CNS-3",
                format!(
                    "the schedule would leave no {} suite without a sunset, and only an \
                     emergency sunset may retire a whole family",
                    family.name()
                ),
            );
        }
    }
    Ok(())
}

// --- CNS-2 and CNS-4: governable parameters ----------------------------------

/// Refuses a governable parameter change that would break a promise.
///
/// CNS-4: no governable parameter may raise issuance above the compiled
/// emission schedule. No parameter this binary defines touches issuance at
/// all, so each is listed below as issuance-neutral, and a key that is not on
/// the list is refused: a later binary that adds a key cannot make it
/// governable without deciding here whether it mints, and with what ceiling.
///
/// CNS-2: `DefaultSignatureSuite` never names a classical-only suite. Its
/// governance bounds already start at `0x10`; this holds the promise even if
/// those bounds move.
///
/// # Errors
///
/// [`NodeError::Governance`] naming CNS-2 or CNS-4.
pub fn admit_param_change(key: ParameterKey, value: maya_dex::Amount) -> Result<()> {
    match key {
        ParameterKey::DefaultSignatureSuite => {
            // A value that is not one byte, or a byte that names no suite, is
            // refused by the node's registry check (`crypto::suites`); here
            // only the classical range and classical-only rows are refused.
            let byte = value.to_u64().and_then(|v| u8::try_from(v).ok());
            let classical = match byte {
                Some(b) if b >> 4 == 0 => true,
                Some(b) => SuiteId::try_from(b).is_ok_and(is_classical_only),
                None => false,
            };
            if classical {
                return refuse("CNS-2", format!("default suite {value} is classical-only"));
            }
            Ok(())
        }
        // Issuance-neutral: limits, a swap fee taken from trades (a transfer,
        // not a mint), a refundable deposit, and gas caps.
        ParameterKey::DexProtocolFeeBps
        | ParameterKey::DexMaxFillsPerBlock
        | ParameterKey::DexMaxOrdersPerBook
        | ParameterKey::OracleMaxFeedSubmissionsPerBlock
        | ParameterKey::ShieldedMaxPerBlock
        | ParameterKey::VmMaxMemoryPages
        | ParameterKey::VmMaxModuleBytes
        | ParameterKey::VmDefaultGasLimit
        | ParameterKey::GovernanceProposalDeposit
        | ParameterKey::VmMaxTxGas
        | ParameterKey::VmMaxBlockGas => Ok(()),
        // `ParameterKey` is non-exhaustive: a key added after this binary is
        // refused until somebody classifies it here.
        other => refuse(
            "CNS-4",
            format!(
                "parameter {} has no issuance classification in the compiled constitution",
                other.label()
            ),
        ),
    }
}

// --- CNS-5: council powers expire ---------------------------------------------

/// The shortest council term: twice the governance upgrade lead (owner
/// decision X16, 2026-11-30), so that a council can always outlast one full
/// governance cycle and an emergency power never lapses before governance
/// could renew it. Derived, so it follows the lead if the lead moves.
pub const MIN_COUNCIL_TERM_BLOCKS: u64 = 2 * MIN_UPGRADE_LEAD_BLOCKS;

/// The longest council term: the schedule horizon, the furthest ahead
/// anything on this chain may be fixed. Proposed in ADR-170, pending the
/// owner's confirmation; without a ceiling, "every power expires" is met by an
/// expiry nobody will live to see.
pub const MAX_COUNCIL_TERM_BLOCKS: u64 = MAX_SCHEDULE_HORIZON_BLOCKS;

// The floor must fit under the ceiling, or no term could ever be granted.
const _: () = assert!(MIN_COUNCIL_TERM_BLOCKS <= MAX_COUNCIL_TERM_BLOCKS);

/// Refuses a council term, granted or renewed at `granted_at` to end at
/// `expires_at`, that does not expire, or expires sooner than
/// [`MIN_COUNCIL_TERM_BLOCKS`] or later than [`MAX_COUNCIL_TERM_BLOCKS`] after
/// it is granted.
///
/// # Errors
///
/// [`NodeError::Governance`] naming CNS-5.
pub fn admit_council_term(granted_at: u64, expires_at: u64) -> Result<()> {
    if expires_at == 0 {
        return refuse(
            "CNS-5",
            "a council power must carry an expiry height".into(),
        );
    }
    let term = expires_at.saturating_sub(granted_at);
    if term < MIN_COUNCIL_TERM_BLOCKS {
        return refuse(
            "CNS-5",
            format!(
                "council term of {term} blocks from {granted_at} is under the \
                 {MIN_COUNCIL_TERM_BLOCKS}-block minimum"
            ),
        );
    }
    if term > MAX_COUNCIL_TERM_BLOCKS {
        return refuse(
            "CNS-5",
            format!(
                "council term of {term} blocks from {granted_at} is over the \
                 {MAX_COUNCIL_TERM_BLOCKS}-block maximum"
            ),
        );
    }
    Ok(())
}

/// Refuses a council act at `height` under a power that expires at
/// `expires_at`: at or after the expiry, or under a power with none.
///
/// # Errors
///
/// [`NodeError::Governance`] naming CNS-5.
pub fn admit_council_action(expires_at: u64, height: u64) -> Result<()> {
    if expires_at == 0 {
        return refuse("CNS-5", "the council power carries no expiry height".into());
    }
    if height >= expires_at {
        return refuse(
            "CNS-5",
            format!("the council power expired at {expires_at}; this act is at {height}"),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(features: u128) -> ScheduleRequest {
        ScheduleRequest {
            activation: 10,
            version: Some(crate::upgrade::SUPPORTED_PROTOCOL_VERSION),
            features: FeatureSet(features),
            binary_hash: [0; 32],
            rules_digest: [0x72; 32],
            vectors_root: [0; 32],
            vectors_len: 0,
            shadow_blocks: 0,
            sunsets: Vec::new(),
        }
    }

    #[test]
    fn the_excluded_bits_are_not_on_the_list() {
        for bit in [
            FeatureSet::DVP,
            FeatureSet::STATELESS,
            FeatureSet::HTLC_LATTICE,
            FeatureSet::IOT,
            FeatureSet::THREAT_INTEL,
            FeatureSet::WORK_CLAIM,
            FeatureSet::ZKML,
        ] {
            assert_eq!(MAINNET_ALLOWED & bit, 0, "bit {bit:#x}");
        }
        assert_eq!(MAINNET_ALLOWED & !FeatureSet::IMPLEMENTED, 0);
    }

    #[test]
    fn the_genesis_list_holds_at_every_height() {
        for height in [0, 1, 1_000_000, u64::MAX] {
            assert_eq!(mainnet_allowed_at(height), MAINNET_ALLOWED, "{height}");
        }
    }

    #[test]
    fn every_bit_outside_the_list_is_refused_on_a_value_bearing_chain() {
        for bit in 0..u128::BITS {
            let features = 1u128 << bit;
            let refused = admit_entry(ChainRule::value_bearing_at(0), &entry(features)).is_err();
            assert_eq!(refused, features & MAINNET_ALLOWED == 0, "bit {bit}");
            assert!(
                admit_entry(ChainRule::DEVNET, &entry(features)).is_ok(),
                "bit {bit}"
            );
        }
        assert!(admit_entry(ChainRule::value_bearing_at(0), &entry(0)).is_ok());
    }

    #[test]
    fn a_known_or_implemented_bit_not_named_in_the_list_is_refused() {
        // Fail-closed: being defined, or even implemented, by this binary does
        // not put a bit on the mainnet list. Only naming it does.
        let unnamed = (FeatureSet::KNOWN | FeatureSet::IMPLEMENTED) & !MAINNET_ALLOWED;
        assert_ne!(unnamed, 0);
        for bit in 0..u128::BITS {
            let features = 1u128 << bit;
            if unnamed & features != 0 {
                assert!(
                    admit_entry(ChainRule::value_bearing_at(u64::MAX), &entry(features)).is_err(),
                    "bit {bit}"
                );
            }
        }
    }

    #[test]
    fn mainnet_spellings_are_value_bearing() {
        for id in [
            "maya-mainnet",
            "mainnet",
            " Maya-MainNet-1 ",
            "maya2c-mainnet",
        ] {
            assert!(is_value_bearing(id), "{id}");
        }
        for id in ["maya-testnet-2", "unknown-bit-halt", "devnet", ""] {
            assert!(!is_value_bearing(id), "{id}");
        }
    }
}
