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
//! from the activation height of the version entry that introduced it. Before
//! that height every node, old or new, refuses the same entries; after it,
//! every node still running has that version, because the older ones halted
//! at it.

use crate::error::{NodeError, Result};
use crate::state::upgrades::ScheduleRequest;
use crate::upgrade::FeatureSet;

/// Feature bits a governance entry may switch on when the chain carries value.
///
/// [`FeatureSet::IMPLEMENTED`] less DVP, the RESEARCH bits (sparse-tree
/// activation, lattice HTLCs, `IoT` anchors, attack attestations), work claims
/// and zkML. Each excluded bit needs a new binary to enable on mainnet.
pub const MAINNET_ALLOWED: u64 = FeatureSet::IMPLEMENTED
    & !(FeatureSet::DVP
        | FeatureSet::STATELESS
        | FeatureSet::HTLC_LATTICE
        | FeatureSet::IOT
        | FeatureSet::THREAT_INTEL
        | FeatureSet::WORK_CLAIM
        | FeatureSet::ZKML);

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

/// Refuses a schedule entry that names a feature bit outside
/// [`MAINNET_ALLOWED`] on a value-bearing chain.
///
/// A chain that does not carry value (a devnet or testnet) keeps the
/// halt-at-activation model for every bit: it may schedule DVP or a bit a later
/// binary defines, and this binary halts at that entry's height.
///
/// # Errors
///
/// [`NodeError::Governance`] naming the refused bits.
pub fn admit_entry(chain_is_value_bearing: bool, request: &ScheduleRequest) -> Result<()> {
    let outside = request.features.0 & !MAINNET_ALLOWED;
    if chain_is_value_bearing && outside != 0 {
        return Err(NodeError::Governance {
            reason: format!(
                "feature bits {outside:#x} are outside the compiled mainnet allow-list \
                 {MAINNET_ALLOWED:#x}; enabling them takes a new binary"
            ),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(features: u64) -> ScheduleRequest {
        ScheduleRequest {
            activation: 10,
            version: Some(crate::upgrade::SUPPORTED_PROTOCOL_VERSION),
            features: FeatureSet(features),
            sunsets: Vec::new(),
        }
    }

    #[test]
    fn the_allow_list_is_implemented_less_the_excluded_bits() {
        assert_eq!(MAINNET_ALLOWED, FeatureSet::RWA_STRICT);
        assert_eq!(MAINNET_ALLOWED & !FeatureSet::IMPLEMENTED, 0);
    }

    #[test]
    fn every_bit_outside_the_list_is_refused_on_a_value_bearing_chain() {
        for bit in 0..u64::BITS {
            let features = 1u64 << bit;
            let refused = admit_entry(true, &entry(features)).is_err();
            assert_eq!(refused, features & MAINNET_ALLOWED == 0, "bit {bit}");
            assert!(admit_entry(false, &entry(features)).is_ok(), "bit {bit}");
        }
        assert!(admit_entry(true, &entry(0)).is_ok());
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
