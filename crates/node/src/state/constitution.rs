//! Compiled promises that no vote can lift (owner decisions 13 and 14,
//! 2026-11-30; ADR-082 amendment 2026-12-05).
//!
//! Pure checks with no state access, so every caller (governance proposal,
//! governance execution, and later the council and parameter paths) runs the
//! same rule on the same inputs. This module carries only the scheduling
//! check today; the rest of the promise list lands with the constitution
//! change that extends it.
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

use crate::error::{NodeError, Result};
use crate::state::upgrades::ScheduleRequest;
use crate::upgrade::FeatureSet;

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
/// [`NodeError::Governance`] naming the refused bits.
pub fn admit_entry(rule: ChainRule, request: &ScheduleRequest) -> Result<()> {
    let allowed = mainnet_allowed_at(rule.height);
    let outside = request.features.0 & !allowed;
    if rule.value_bearing && outside != 0 {
        return Err(NodeError::Governance {
            reason: format!(
                "feature bits {outside:#x} are outside the compiled mainnet allow-list \
                 {allowed:#x}; enabling them takes a new binary"
            ),
        });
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
