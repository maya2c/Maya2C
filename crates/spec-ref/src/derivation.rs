//! `spec/08-crypto.md` CRY-10..12: the hash steps of key derivation.
//!
//! Written from the spec text. Key generation itself (FIPS 204 and 205) is
//! not re-implemented, as everywhere in this crate: what is recomputed here is
//! every BLAKE3 step from a chain key to the seeds each suite's key generation
//! consumes, the two address forms, the validator id, and the one link to an
//! SLH-DSA key a hash can check (`PK.seed`, the first `n` bytes of the public
//! key). The BIP-39 and SLIP-0010 steps need SHA-512, which this crate does not
//! carry; the TypeScript verifier recomputes those.

use serde_json::Value;

use crate::Address;
use crate::wire::address_of;

/// CRY-10: the 0x30 lattice seed's domain.
pub const HYBRID_LATTICE_SEED_DOMAIN: &[u8] = b"custom-l1-node.hybrid-seed.ml-dsa-65.v1";
/// CRY-10: the 0x30 hash seed's domain.
pub const HYBRID_HASH_SEED_DOMAIN: &[u8] = b"custom-l1-node.hybrid-seed.slh-dsa-sha2-128s.v1";
/// CRY-10: the prefix expanding the 0x30 hash seed into SLH-DSA's three seeds.
pub const HASH_HALF_EXPANSION: &[u8] = b"maya2c.slh-dsa-sha2-128s.seed.v1";
/// CRY-10: the derive-key context of a suite-tagged address.
pub const SUITE_ADDRESS_CONTEXT: &str = "maya2c 2026-09-21 suite-tagged account address v1";
/// CRY-11 (CRY-7): the derive-key context of a validator id.
pub const VALIDATOR_ID_CONTEXT: &str = "maya2c validator id v1";

/// Bytes of `PK.seed` (and of each SLH-DSA seed) for SLH-DSA-SHA2-128s.
const SLH_128_N: usize = 16;
/// Bytes of each SLH-DSA seed for SLH-DSA-SHAKE-256f.
const SLH_256_N: usize = 32;
/// ML-DSA-65's public key length: where the 0x30 key's hash half starts.
const ML_DSA_65_PK_LEN: usize = 1952;

/// CRY-10: a single-key suite's derive-key context and output length, for
/// the four suites other than the hybrid.
#[must_use]
pub fn suite_seed(suite: u8) -> Option<(&'static str, usize)> {
    match suite {
        0x10 => Some(("maya2c 2026-09-21 suite 0x10 ml-dsa-65 xi v1", 32)),
        0x11 => Some(("maya2c 2026-09-21 suite 0x11 ml-dsa-87 xi v1", 32)),
        0x20 => Some((
            "maya2c 2026-09-21 suite 0x20 slh-dsa-sha2-128s seeds v1",
            3 * SLH_128_N,
        )),
        0x21 => Some((
            "maya2c 2026-09-21 suite 0x21 slh-dsa-shake-256f seeds v1",
            3 * SLH_256_N,
        )),
        _ => None,
    }
}

/// `derive-key(context, input, len)`.
#[must_use]
pub fn derive_key(context: &str, input: &[u8], len: usize) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new_derive_key(context);
    hasher.update(input);
    let mut out = vec![0; len];
    hasher.finalize_xof().fill(&mut out);
    out
}

/// CRY-10: the 0x30 key's two seeds, `(s_L, s_H)`.
#[must_use]
pub fn hybrid_seeds(chain_key: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let seed = |domain: &[u8]| {
        let mut bytes = domain.to_vec();
        bytes.extend_from_slice(chain_key);
        *blake3::hash(&bytes).as_bytes()
    };
    (
        seed(HYBRID_LATTICE_SEED_DOMAIN),
        seed(HYBRID_HASH_SEED_DOMAIN),
    )
}

/// CRY-10: `SK.seed ‖ SK.prf ‖ PK.seed` of the 0x30 key's hash half.
#[must_use]
pub fn hash_half_seeds(hash_seed: &[u8; 32]) -> [u8; 3 * SLH_128_N] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(HASH_HALF_EXPANSION);
    hasher.update(hash_seed);
    let mut out = [0; 3 * SLH_128_N];
    hasher.finalize_xof().fill(&mut out);
    out
}

/// CRY-10: the address of a suite-tagged key.
#[must_use]
pub fn tagged_address(suite: u8, public_key: &[u8]) -> Address {
    let mut hasher = blake3::Hasher::new_derive_key(SUITE_ADDRESS_CONTEXT);
    hasher.update(&[suite]);
    hasher.update(public_key);
    *hasher.finalize().as_bytes()
}

/// CRY-11: a validator's id.
#[must_use]
pub fn validator_id(public_key: &[u8]) -> [u8; 32] {
    blake3::derive_key(VALIDATOR_ID_CONTEXT, public_key)
}

fn unhex(s: &str) -> Result<Vec<u8>, String> {
    // Byte-wise over ASCII only: slicing a `&str` at an odd byte offset of a
    // multi-byte character would panic instead of reporting a bad vector.
    if !s.is_ascii() {
        return Err("non-ASCII hex".to_string());
    }
    if !s.len().is_multiple_of(2) {
        return Err(format!("odd-length hex {s}"));
    }
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let digits = std::str::from_utf8(pair).map_err(|e| e.to_string())?;
            u8::from_str_radix(digits, 16).map_err(|e| e.to_string())
        })
        .collect()
}

fn field(v: &Value, key: &str, what: &str) -> Result<Vec<u8>, String> {
    unhex(v[key].as_str().ok_or_else(|| format!("{what}: no {key}"))?)
}

fn expect(ok: bool, what: &str) -> Result<(), String> {
    if ok { Ok(()) } else { Err(what.to_string()) }
}

/// SLH-DSA's public key begins with `PK.seed`, the last third of its seeds.
fn pk_seed_matches(public_key: &[u8], seeds: &[u8]) -> bool {
    let n = seeds.len() / 3;
    public_key.len() >= n && public_key[..n] == seeds[2 * n..]
}

/// Recomputes every hash step of `keys.json` §`derivation`. Returns how many
/// accounts and validators were checked, or the first disagreement.
///
/// # Errors
///
/// A message naming the entry and the step that disagrees.
pub fn check(derivation: &Value) -> Result<usize, String> {
    let accounts = derivation["accounts"]
        .as_array()
        .ok_or("derivation: no accounts")?;
    let validators = derivation["validators"]
        .as_array()
        .ok_or("derivation: no validators")?;
    // An empty list would pass every check below vacuously; the TS verifier
    // refuses it too.
    expect(!accounts.is_empty(), "derivation: accounts is empty")?;
    expect(!validators.is_empty(), "derivation: validators is empty")?;
    for a in accounts {
        let name = a["name"].as_str().unwrap_or("?");
        let chain_key: [u8; 32] = field(a, "chain_key", name)?
            .try_into()
            .map_err(|_| format!("{name}: chain key is not 32 bytes"))?;
        let s = &a["suites"];
        let hybrid = &s["30"];
        let (lattice, hash) = hybrid_seeds(&chain_key);
        expect(
            field(hybrid, "lattice_seed", name)? == lattice,
            &format!("CRY-10 {name}: 0x30 lattice seed"),
        )?;
        expect(
            field(hybrid, "hash_seed", name)? == hash,
            &format!("CRY-10 {name}: 0x30 hash seed"),
        )?;
        let seeds = hash_half_seeds(&hash);
        expect(
            field(hybrid, "hash_material", name)? == seeds,
            &format!("CRY-10 {name}: 0x30 hash-half seeds"),
        )?;
        let pk30 = field(hybrid, "public_key", name)?;
        expect(
            pk30.len() > ML_DSA_65_PK_LEN && pk_seed_matches(&pk30[ML_DSA_65_PK_LEN..], &seeds),
            &format!("CRY-10 {name}: 0x30 PK.seed"),
        )?;
        expect(
            field(hybrid, "address", name)? == address_of(&pk30),
            &format!("CRY-10 {name}: 0x30 untagged address (TX-2)"),
        )?;
        expect(
            field(hybrid, "tagged_address", name)? == tagged_address(0x30, &pk30),
            &format!("CRY-10 {name}: 0x30 tagged address"),
        )?;
        for suite in [0x10u8, 0x11, 0x20, 0x21] {
            let entry = &s[format!("{suite:02x}")];
            let (context, len) = suite_seed(suite).ok_or("unlisted suite")?;
            let seed_key = if len == 32 { "xi" } else { "material" };
            let seeds = derive_key(context, &chain_key, len);
            expect(
                field(entry, seed_key, name)? == seeds,
                &format!("CRY-10 {name}: 0x{suite:02x} seed"),
            )?;
            let pk = field(entry, "public_key", name)?;
            if len > 32 {
                expect(
                    pk_seed_matches(&pk, &seeds),
                    &format!("CRY-10 {name}: 0x{suite:02x} PK.seed"),
                )?;
            }
            expect(
                field(entry, "tagged_address", name)? == tagged_address(suite, &pk),
                &format!("CRY-10 {name}: 0x{suite:02x} tagged address"),
            )?;
        }
    }
    for v in validators {
        let name = v["name"].as_str().unwrap_or("?");
        let pk = field(v, "public_key", name)?;
        expect(
            field(v, "validator_id", name)? == validator_id(&pk),
            &format!("CRY-11 {name}: validator id"),
        )?;
    }
    Ok(accounts.len() + validators.len())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn the_two_hybrid_seeds_differ() {
        let (lattice, hash) = hybrid_seeds(&[7; 32]);
        assert_ne!(lattice, hash);
    }

    #[test]
    fn every_single_key_suite_has_its_own_context() {
        let contexts: Vec<_> = [0x10, 0x11, 0x20, 0x21]
            .into_iter()
            .map(|s| suite_seed(s).unwrap().0)
            .collect();
        for (i, a) in contexts.iter().enumerate() {
            assert!(contexts[i + 1..].iter().all(|b| a != b));
        }
    }

    #[test]
    fn the_hybrid_and_retired_ids_have_no_single_key_seed() {
        assert_eq!(suite_seed(0x30), None);
        assert_eq!(suite_seed(0x01), None);
        assert_eq!(suite_seed(0x31), None);
    }

    #[test]
    fn a_tagged_address_commits_to_the_suite_byte() {
        assert_ne!(
            tagged_address(0x10, &[1; 32]),
            tagged_address(0x11, &[1; 32])
        );
    }

    #[test]
    fn derive_key_at_32_bytes_is_blake3_derive_key() {
        assert_eq!(
            derive_key(VALIDATOR_ID_CONTEXT, b"pk", 32),
            blake3::derive_key(VALIDATOR_ID_CONTEXT, b"pk")
        );
    }

    fn pinned() -> Value {
        let doc: Value = serde_json::from_str(
            &std::fs::read_to_string(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/tests/keys.json"),
            )
            .unwrap(),
        )
        .unwrap();
        doc["derivation"].clone()
    }

    #[test]
    fn an_empty_case_list_is_refused() {
        let mut d = pinned();
        d["validators"] = Value::Array(Vec::new());
        assert_eq!(
            check(&d),
            Err("derivation: validators is empty".to_string())
        );
        let mut d = pinned();
        d["accounts"] = Value::Array(Vec::new());
        assert_eq!(check(&d), Err("derivation: accounts is empty".to_string()));
    }

    #[test]
    fn non_ascii_hex_is_an_error_not_a_panic() {
        // "é" is two bytes, so a byte-offset slice of it would split a char.
        assert!(unhex("0é0").is_err());
        assert!(unhex("é").is_err());
        assert!(unhex("zz").is_err());
        assert_eq!(unhex("00ff"), Ok(vec![0x00, 0xff]));
    }

    #[test]
    fn a_changed_chain_key_is_refused() {
        let mut d = pinned();
        assert_eq!(check(&d), Ok(3));
        let key = d["accounts"][0]["chain_key"].as_str().unwrap().to_string();
        let flipped = format!("{}{}", if &key[..1] == "0" { "1" } else { "0" }, &key[1..]);
        d["accounts"][0]["chain_key"] = Value::String(flipped);
        assert!(check(&d).unwrap_err().contains("d0: 0x30 lattice seed"));
    }
}
