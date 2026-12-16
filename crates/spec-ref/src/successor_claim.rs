//! `spec/11-registry.md` R15 (hook X17): the successor claim's signed bytes
//! and every check of SCL-2 short of the signature itself.
//!
//! Written from the spec text. The signature step is not re-implemented
//! (see the crate docs); a vector says whether its signature verifies, and
//! this module checks that everything before that step refuses what the
//! vector says it refuses, in the order SCL-2 states.

/// SCL-1: the leading domain, 25 ASCII bytes.
pub const DOMAIN: &[u8] = b"maya2c.successor-claim.v1";
/// SCL-1: the length of a version-1 claim.
pub const CLAIM_LEN: usize = DOMAIN.len() + 32 + 8 + 32 + 32 + 32 + 32;
/// SCL-1: where `address` starts.
pub const ADDRESS_AT: usize = DOMAIN.len() + 32 + 8 + 32;
/// SCL-2: the suite-tagged address context (`crypto-pq` `suite_address`).
const TAGGED_ADDRESS_CONTEXT: &str = "maya2c 2026-09-21 suite-tagged account address v1";
/// TX-2: the untagged address domain, which a suite `0x30` key also controls.
const UNTAGGED_ADDRESS_DOMAIN: &[u8] = b"custom-l1-node.address.v3";
/// R14: the hybrid ML-DSA-65 + SLH-DSA-SHA2-128s suite.
const HYBRID: u8 = 0x30;
/// R14: suites live and allowed on mainnet (Ed25519, `0x01`, is live but not
/// allowed on mainnet).
const MAINNET_SUITES: [u8; 5] = [0x10, 0x11, 0x20, 0x21, HYBRID];

/// The fields SCL-1 lays out after the domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Claim {
    /// TX-5: the genesis id of the claimed chain.
    pub chain_tag: [u8; 32],
    /// The height of the finalized block whose root is named.
    pub finalized_height: u64,
    /// That block's state root.
    pub state_root: [u8; 32],
    /// The account claimed.
    pub address: [u8; 32],
    /// The successor's name, or zero for a proof of control.
    pub successor_id: [u8; 32],
    /// Defined by the successor; a verifier's challenge when the successor is zero.
    pub new_key_commitment: [u8; 32],
}

impl Claim {
    /// SCL-1: `domain ‖ chain_tag ‖ height (u64 LE) ‖ state_root ‖ address ‖
    /// successor_id ‖ new_key_commitment`.
    #[must_use]
    pub fn signed_bytes(&self) -> Vec<u8> {
        let mut out = DOMAIN.to_vec();
        out.extend_from_slice(&self.chain_tag);
        out.extend_from_slice(&self.finalized_height.to_le_bytes());
        out.extend_from_slice(&self.state_root);
        out.extend_from_slice(&self.address);
        out.extend_from_slice(&self.successor_id);
        out.extend_from_slice(&self.new_key_commitment);
        out
    }
}

/// SCL-2's refusals before the signature, in its order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The suite is not live and allowed on mainnet.
    Suite,
    /// The bytes are not 193 long.
    Length,
    /// The bytes do not begin with the version-1 domain.
    Domain,
    /// The key does not control the claimed address.
    Address,
}

impl Refusal {
    /// The name SCL-2 gives the refusal.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Suite => "suite",
            Self::Length => "length",
            Self::Domain => "domain",
            Self::Address => "address",
        }
    }
}

/// The suite-tagged address of a key (spec/02, `crypto-pq` `suite_address`).
#[must_use]
pub fn tagged_address(suite: u8, public_key: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(TAGGED_ADDRESS_CONTEXT);
    hasher.update(&[suite]);
    hasher.update(public_key);
    *hasher.finalize().as_bytes()
}

/// TX-2's untagged address of a hybrid public key.
#[must_use]
pub fn untagged_address(public_key: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(UNTAGGED_ADDRESS_DOMAIN);
    hasher.update(public_key);
    *hasher.finalize().as_bytes()
}

/// SCL-2 up to, not including, the signature.
///
/// # Errors
///
/// The first [`Refusal`] the claim meets.
pub fn check_before_signature(suite: u8, public_key: &[u8], claim: &[u8]) -> Result<(), Refusal> {
    if !MAINNET_SUITES.contains(&suite) {
        return Err(Refusal::Suite);
    }
    if claim.len() != CLAIM_LEN {
        return Err(Refusal::Length);
    }
    if !claim.starts_with(DOMAIN) {
        return Err(Refusal::Domain);
    }
    let address = &claim[ADDRESS_AT..ADDRESS_AT + 32];
    let tagged = tagged_address(suite, public_key);
    let untagged = suite == HYBRID && untagged_address(public_key).as_slice() == address;
    if tagged.as_slice() != address && !untagged {
        return Err(Refusal::Address);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use serde_json::Value;

    fn unhex(s: &str) -> Vec<u8> {
        assert!(s.len().is_multiple_of(2), "odd hex length");
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    fn arr(v: &Value) -> [u8; 32] {
        unhex(v.as_str().unwrap()).try_into().unwrap()
    }

    fn suite_byte(v: &Value) -> u8 {
        u8::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
    }

    #[test]
    fn the_layout_is_193_bytes_with_the_address_at_97() {
        assert_eq!(CLAIM_LEN, 193);
        assert_eq!(ADDRESS_AT, 97);
    }

    #[test]
    fn every_vector_matches_the_spec_text() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../spec/tests/successor_claims.json"
        );
        let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(doc["domain"].as_str().unwrap().as_bytes(), DOMAIN);

        let keys = doc["keys"].as_array().unwrap();
        for k in keys {
            let suite = suite_byte(&k["suite"]);
            let pk = unhex(k["public_key"].as_str().unwrap());
            assert_eq!(
                tagged_address(suite, &pk),
                arr(&k["tagged_address"]),
                "{}",
                k["name"]
            );
            if suite == HYBRID {
                assert_eq!(
                    untagged_address(&pk),
                    arr(&k["untagged_address"]),
                    "{}",
                    k["name"]
                );
            }
        }

        let cases = doc["cases"].as_array().unwrap();
        assert!(
            cases.len() >= 19,
            "three accepted claims and sixteen refusals"
        );
        for c in cases {
            let id = c["id"].as_str().unwrap();
            let claim = unhex(c["claim_bytes"].as_str().unwrap());
            if let Some(f) = c.get("fields") {
                let fields = Claim {
                    chain_tag: arr(&f["chain_tag"]),
                    finalized_height: f["finalized_height"].as_str().unwrap().parse().unwrap(),
                    state_root: arr(&f["state_root"]),
                    address: arr(&f["address"]),
                    successor_id: arr(&f["successor_id"]),
                    new_key_commitment: arr(&f["new_key_commitment"]),
                };
                assert_eq!(fields.signed_bytes(), claim, "{id}: fields re-encode");
            }
            let key = keys.iter().find(|k| k["name"] == c["key"]).unwrap();
            let pk = unhex(key["public_key"].as_str().unwrap());
            let got = check_before_signature(suite_byte(&c["suite"]), &pk, &claim);
            // A claim that passes every check here is accepted or refused by
            // its signature alone, which this crate takes from the vector.
            let want = match c["expect"]["error"].as_str() {
                None | Some("signature") => Ok(()),
                Some(name) => Err(name),
            };
            assert_eq!(got.map_err(Refusal::name), want, "{id}");
        }
    }
}
