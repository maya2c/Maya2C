//! Genesis canaries (hook X1; spec/11 R16, CAN-1 to CAN-4; ADR-198).
//!
//! A canary is a public key that nobody holds a secret for, published in the
//! genesis document under one signature suite. Its bytes come out of a hash:
//! `BLAKE3-XOF` in derive-key mode under [`CANARY_DOMAIN`], over the chain id,
//! the suite byte and an index. For ML-DSA every byte string of the right
//! length decodes as a public key (`rho ‖ t1`, FIPS 204 `pkDecode` has no
//! range check to fail), and for SLH-DSA every one decodes as
//! `PK.seed ‖ PK.root` (FIPS 205). So the key is valid, and a signature under
//! it exists only for someone who can forge under that suite: a spend from a
//! canary's address, or a signature by its key, is evidence that the suite
//! is broken, without anyone having to agree that it is.
//!
//! What this module fixes, and why at genesis: the list and its derivation.
//! A canary's age is part of its evidence (a key published at block 0 and
//! spent at block N was unforgeable for N blocks), and that age can only
//! start at block 0 if the list is in the genesis document. What a spend
//! *triggers* (a `ProveCanary` transaction, tag 69, refused until its
//! activation; R1) is later code, and nothing here depends on it.
//!
//! The reasoning that the derived bytes are a key with no known secret is the
//! map's and this module's; it needs a cryptography reviewer (ADR-198).

use maya_crypto_pq::suite::{SuiteId, suite_address};
use serde::{Deserialize, Serialize};

use crate::error::{NodeError, Result};

/// Derive-key context of a canary public key (CAN-1).
pub const CANARY_DOMAIN: &str = "maya2c canary v1";

/// Derive-key context that folds a non-empty canary list into the genesis id
/// (CAN-4).
pub const CANARY_COMMITMENT_DOMAIN: &str = "maya2c genesis canaries v1";

/// Most canaries one genesis lists (CAN-3). Five suites are allowed on
/// mainnet today; the bound leaves room for a second index under each while
/// keeping the document small (an ML-DSA-87 key is 2,592 bytes).
pub const MAX_CANARIES: usize = 16;

/// One canary as the genesis document lists it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct CanaryGenesis {
    /// The suite's wire byte (`SuiteId`, spec/11 R14).
    pub suite: u8,
    /// Distinguishes two canaries under one suite.
    pub index: u32,
    /// Hex public key: the derivation's output, which [`check`] recomputes.
    pub public_key: String,
    /// Hex address the key controls: the suite-tagged account address of
    /// `public_key`, which [`check`] recomputes. Genesis funds it like any
    /// account; spending from it needs a forged signature.
    pub address: String,
}

/// The bytes the canary key is derived from (CAN-1):
/// `u64 LE len(chain_id) ‖ chain_id ‖ suite ‖ u32 LE index`.
#[must_use]
pub fn transcript(chain_id: &str, suite: u8, index: u32) -> Vec<u8> {
    let id = chain_id.as_bytes();
    let mut out = Vec::with_capacity(8 + id.len() + 1 + 4);
    out.extend_from_slice(&(id.len() as u64).to_le_bytes());
    out.extend_from_slice(id);
    out.push(suite);
    out.extend_from_slice(&index.to_le_bytes());
    out
}

/// The canary public key for `suite` at `index` on `chain_id` (CAN-1): the
/// first `public_key_len(suite)` bytes of the derive-key XOF.
#[must_use]
pub fn derive_public_key(chain_id: &str, suite: SuiteId, index: u32) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new_derive_key(CANARY_DOMAIN);
    hasher.update(&transcript(chain_id, suite.to_byte(), index));
    let mut key = vec![0u8; suite.info().public_key_len];
    hasher.finalize_xof().fill(&mut key);
    key
}

/// The canary entry for `suite` at `index` on `chain_id`.
#[must_use]
pub fn derive(chain_id: &str, suite: SuiteId, index: u32) -> CanaryGenesis {
    let key = derive_public_key(chain_id, suite, index);
    CanaryGenesis {
        suite: suite.to_byte(),
        index,
        address: hex::encode(suite_address(suite, &key)),
        public_key: hex::encode(key),
    }
}

/// The suites a canary may be listed under (CAN-2): those allowed to sign on
/// mainnet, in id order. Ed25519 is not one of them: it is classical, and a
/// random 32-byte string is not always a curve point.
#[must_use]
pub fn eligible_suites() -> impl Iterator<Item = SuiteId> {
    SuiteId::ALL
        .into_iter()
        .filter(|suite| suite.info().mainnet_allowed)
}

/// One canary at index 0 under every eligible suite: the list a launch
/// genesis carries.
#[must_use]
pub fn launch_list(chain_id: &str) -> Vec<CanaryGenesis> {
    eligible_suites()
        .map(|suite| derive(chain_id, suite, 0))
        .collect()
}

/// Checks a genesis's canary list (CAN-1 to CAN-3). Run at load, so a
/// document whose list does not re-derive is refused before any id is used.
///
/// # Errors
///
/// [`NodeError::Decode`] for more than [`MAX_CANARIES`] entries, entries not
/// in strictly ascending `(suite, index)` order (which also refuses a
/// duplicate), a suite that is unknown or not eligible, or a public key or
/// address that is not the derivation's.
pub fn check(chain_id: &str, canaries: &[CanaryGenesis]) -> Result<()> {
    if canaries.len() > MAX_CANARIES {
        return Err(NodeError::Decode(format!(
            "at most {MAX_CANARIES} canaries, got {}",
            canaries.len()
        )));
    }
    for pair in canaries.windows(2) {
        if (pair[0].suite, pair[0].index) >= (pair[1].suite, pair[1].index) {
            return Err(NodeError::Decode(format!(
                "canaries must be in strictly ascending (suite, index) order: \
                 ({:#04x}, {}) is followed by ({:#04x}, {})",
                pair[0].suite, pair[0].index, pair[1].suite, pair[1].index
            )));
        }
    }
    for canary in canaries {
        check_one(chain_id, canary)?;
    }
    Ok(())
}

fn check_one(chain_id: &str, canary: &CanaryGenesis) -> Result<()> {
    let suite = SuiteId::try_from(canary.suite)
        .map_err(|e| NodeError::Decode(format!("canary {}: {e}", canary.index)))?;
    if !suite.info().mainnet_allowed {
        return Err(NodeError::Decode(format!(
            "canary under {suite:?}: only a suite allowed on mainnet may carry one"
        )));
    }
    let want = derive(chain_id, suite, canary.index);
    let key = hex::decode(canary.public_key.trim_start_matches("0x")).map_err(|e| {
        NodeError::Decode(format!(
            "canary {suite:?}/{}: public key: {e}",
            canary.index
        ))
    })?;
    if hex::encode(&key) != want.public_key {
        return Err(NodeError::Decode(format!(
            "canary {suite:?}/{}: the public key is not the derivation's (CAN-1)",
            canary.index
        )));
    }
    let address = crate::genesis::decode_address(&canary.address)?;
    if hex::encode(address) != want.address {
        return Err(NodeError::Decode(format!(
            "canary {suite:?}/{}: the address is not the key's suite-tagged address (CAN-1)",
            canary.index
        )));
    }
    Ok(())
}

/// Folds a non-empty canary list into the genesis id (CAN-4); an empty one
/// leaves `base` unchanged, so every genesis written before keeps its id.
/// The list is in canonical order once [`check`] passes, so file order is
/// the committed order.
#[must_use]
pub fn commitment(base: [u8; 32], canaries: &[CanaryGenesis]) -> [u8; 32] {
    if canaries.is_empty() {
        return base;
    }
    let mut h = blake3::Hasher::new_derive_key(CANARY_COMMITMENT_DOMAIN);
    h.update(&base);
    h.update(&(canaries.len() as u64).to_le_bytes());
    for canary in canaries {
        h.update(&[canary.suite]);
        h.update(&canary.index.to_le_bytes());
        // A malformed address cannot reach here past `check`; one that did
        // would commit as zeros and its load would already have failed.
        let address = crate::genesis::decode_address(&canary.address).unwrap_or([0; 32]);
        h.update(&address);
    }
    *h.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn the_launch_list_covers_every_mainnet_suite_and_checks() {
        let list = launch_list("maya-mainnet");
        let suites: Vec<u8> = list.iter().map(|c| c.suite).collect();
        assert_eq!(suites, vec![0x10, 0x11, 0x20, 0x21, 0x30]);
        check("maya-mainnet", &list).unwrap();
    }

    #[test]
    fn a_key_has_its_suites_length_and_differs_by_chain_suite_and_index() {
        for suite in eligible_suites() {
            let key = derive_public_key("c", suite, 0);
            assert_eq!(key.len(), suite.info().public_key_len);
            assert_ne!(key, derive_public_key("d", suite, 0));
            assert_ne!(key, derive_public_key("c", suite, 1));
        }
    }

    #[test]
    fn a_list_from_another_chain_is_refused() {
        let list = launch_list("maya-testnet");
        assert!(check("maya-mainnet", &list).is_err());
    }

    fn vectors() -> serde_json::Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../spec/tests/canaries.json"
        );
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    fn entries(case: &serde_json::Value) -> Vec<CanaryGenesis> {
        case["canaries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| CanaryGenesis {
                suite: u8::from_str_radix(
                    e["suite"].as_str().unwrap().trim_start_matches("0x"),
                    16,
                )
                .unwrap(),
                index: e["index"].as_str().unwrap().parse().unwrap(),
                public_key: e["public_key"].as_str().unwrap().to_string(),
                address: e["address"].as_str().unwrap().to_string(),
            })
            .collect()
    }

    /// CAN-4 against the spec reference: the fold of every accepted list.
    #[test]
    fn the_genesis_id_fold_is_the_spec_references() {
        let doc = vectors();
        let base: [u8; 32] = hex::decode(doc["base"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let mut folded = 0;
        for case in doc["cases"].as_array().unwrap() {
            if case["expect"]["result"] != "ok" {
                continue;
            }
            let list = entries(case);
            check(case["chain_id"].as_str().unwrap(), &list).unwrap();
            assert_eq!(
                hex::encode(commitment(base, &list)),
                case["expect"]["commitment"].as_str().unwrap(),
                "{}",
                case["id"]
            );
            folded += 1;
        }
        assert!(folded >= 3);
    }

    /// The list the ceremony writes is the one the spec vectors pin.
    #[test]
    fn the_launch_list_is_the_vectors_launch_list() {
        let doc = vectors();
        let launch = doc["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "launch-list")
            .unwrap();
        assert_eq!(launch_list("maya-mainnet"), entries(launch));
    }

    /// Every canary key has its suite's exact length, so verification reaches
    /// the scheme and refuses a signature as a forgery, never as a malformed
    /// key or signature (the decode argument itself is in ADR-198).
    #[test]
    fn a_canary_key_refuses_a_signature_as_a_forgery() {
        for suite in eligible_suites() {
            let key = derive_public_key("maya-mainnet", suite, 0);
            let signature = vec![0u8; suite.info().signature_len];
            let refused = maya_crypto_pq::suite::verify(suite, &key, b"canary", &signature);
            assert!(
                matches!(
                    refused,
                    Err(maya_crypto_pq::suite::SuiteError::Verification(_))
                ),
                "{suite:?}: {refused:?}"
            );
        }
    }
}
