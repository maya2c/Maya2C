//! spec/08 CRY-13 (hook X18): a suite `0x30` key whose two halves are held by
//! two parties, each derived from that party's own seed.
//!
//! The lattice holder runs CRY-10's lattice step on chain key `K_A` and keeps
//! only the ML-DSA-65 half; the hash holder runs CRY-10's hash step on `K_B`
//! and keeps only the SLH-DSA-SHA2-128s half. Neither ever sees the other's
//! seed. Each signs the same bytes on its own, and the two signatures
//! concatenate, lattice half first (CRY-2), into an ordinary `0x30` signature.
//! Nothing in consensus changes: a node sees 1,984 bytes of public key and
//! 11,165 bytes of signature, exactly as for a key made from one seed.
//!
//! The halves here are made **without** the suite's own signing code: the
//! lattice half straight from the `ml-dsa` crate at `ξ = s_L`, the hash half
//! from `sig::signing_key_from_seed(s_H)`. Only verification goes through
//! `HybridMlDsa65SlhDsa128s`, so a pass shows that two independently produced
//! halves are what the suite accepts, not that the suite agrees with itself.
//!
//! Both halves must sign deterministically, because the txid hashes the
//! signature bytes (TX-3, spec/02): a hedged half would give one transfer two
//! txids. `spec/tests/split_keys.json` pins one split key and its signature;
//! regenerate with `MAYA_SPEC_BLESS=1`, otherwise it is checked byte for byte.
//!
//! Not tested here: the seed-proof rescue accepting two seed proofs for one
//! split address. That rescue is a wallet feature that is not built (ADR-159).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use maya_crypto_pq::sig;
use maya_crypto_pq::suite::{
    self, HybridMlDsa65SlhDsa128s, MasterSeed, SignatureSuite, SuiteId, suite_address,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

/// CRY-10's domains, verbatim from spec/08.
const LATTICE_SEED_DOMAIN: &[u8] = b"custom-l1-node.hybrid-seed.ml-dsa-65.v1";
const HASH_SEED_DOMAIN: &[u8] = b"custom-l1-node.hybrid-seed.slh-dsa-sha2-128s.v1";
const HASH_HALF_EXPANSION: &[u8] = b"maya2c.slh-dsa-sha2-128s.seed.v1";
/// TX-2's untagged-address domain.
const ADDRESS_DOMAIN: &[u8] = b"custom-l1-node.address.v3";

const ML_DSA_65_PK_LEN: usize = 1952;
const ML_DSA_65_SIG_LEN: usize = 3309;
const SLH_PK_LEN: usize = 32;
const SLH_SIG_LEN: usize = 7856;

/// What the pinned split key signs. Any bytes would do: CRY-13 is about who
/// holds which half, not about the message.
const MESSAGE: &[u8] = b"maya2c split custody vector v1";

/// `BLAKE3(domain ‖ chain_key)`, CRY-10's seed step.
fn seed(domain: &[u8], chain_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(chain_key);
    Zeroizing::new(*hasher.finalize().as_bytes())
}

/// The lattice holder: ML-DSA-65 at `ξ = s_L`, from the `ml-dsa` crate
/// directly, never through the hybrid suite.
struct LatticeHolder {
    key: ml_dsa::SigningKey<ml_dsa::MlDsa65>,
}

impl LatticeHolder {
    fn from_chain_key(chain_key: &[u8; 32]) -> Self {
        let xi = seed(LATTICE_SEED_DOMAIN, chain_key);
        Self {
            key: ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&(*xi).into()),
        }
    }

    fn public_key(&self) -> Vec<u8> {
        self.key.expanded_key().verifying_key().encode().to_vec()
    }

    /// Deterministic, empty FIPS 204 context: the node's choice (CRY-2).
    fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.key
            .expanded_key()
            .sign_deterministic(message, b"")
            .expect("ML-DSA-65 signs")
            .encode()
            .to_vec()
    }
}

/// The hash holder: SLH-DSA-SHA2-128s from `s_H`.
struct HashHolder {
    key: sig::SigningKey,
}

impl HashHolder {
    fn from_chain_key(chain_key: &[u8; 32]) -> Self {
        Self {
            key: sig::signing_key_from_seed(&seed(HASH_SEED_DOMAIN, chain_key)),
        }
    }

    fn public_key(&self) -> [u8; SLH_PK_LEN] {
        self.key.verifying_key().to_bytes()
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.key.sign(message).to_vec()
    }
}

fn concat(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = a.to_vec();
    out.extend_from_slice(b);
    out
}

fn verify_0x30(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let by_suite = HybridMlDsa65SlhDsa128s::verify(public_key, message, signature).is_ok();
    let by_id = suite::verify(
        SuiteId::HybridMlDsa65SlhDsa128s,
        public_key,
        message,
        signature,
    )
    .is_ok();
    assert_eq!(by_suite, by_id, "the suite and the id dispatch disagree");
    by_suite
}

fn spec(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../spec/tests")
        .join(name)
}

/// The two holders' chain keys are the CRY-12 chain keys of `keys.json`'s
/// mnemonic accounts `d0` and `d1`: each holder is an ordinary wallet that
/// keeps one half of its own 0x30 key.
fn holder_chain_key(name: &str) -> [u8; 32] {
    let doc: Value =
        serde_json::from_str(&std::fs::read_to_string(spec("keys.json")).unwrap()).unwrap();
    let account = doc["derivation"]["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == name)
        .unwrap_or_else(|| panic!("keys.json has no derivation account {name}"));
    hex::decode(account["chain_key"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

#[test]
fn halves_signed_apart_concatenate_to_a_valid_0x30_signature() {
    let lattice = LatticeHolder::from_chain_key(&[0xa1; 32]);
    let hash = HashHolder::from_chain_key(&[0xb2; 32]);
    let public_key = concat(&lattice.public_key(), &hash.public_key());
    let signature = concat(&lattice.sign(MESSAGE), &hash.sign(MESSAGE));
    assert_eq!(public_key.len(), ML_DSA_65_PK_LEN + SLH_PK_LEN);
    assert_eq!(signature.len(), ML_DSA_65_SIG_LEN + SLH_SIG_LEN);
    assert!(verify_0x30(&public_key, MESSAGE, &signature));
    assert!(!verify_0x30(&public_key, b"another message", &signature));
}

#[test]
fn each_half_signs_deterministically() {
    let lattice = LatticeHolder::from_chain_key(&[0xa1; 32]);
    let hash = HashHolder::from_chain_key(&[0xb2; 32]);
    assert_eq!(lattice.sign(MESSAGE), lattice.sign(MESSAGE));
    assert_eq!(hash.sign(MESSAGE), hash.sign(MESSAGE));
    // A holder rebuilt from the same seed signs the same bytes: a restored
    // wallet does not change the txid of a transaction it re-signs.
    assert_eq!(
        LatticeHolder::from_chain_key(&[0xa1; 32]).sign(MESSAGE),
        lattice.sign(MESSAGE)
    );
    assert_eq!(
        HashHolder::from_chain_key(&[0xb2; 32]).sign(MESSAGE),
        hash.sign(MESSAGE)
    );
}

#[test]
fn one_seed_for_both_halves_is_the_cry_10_key() {
    // CRY-13 is CRY-10 with the two halves allowed to come from different
    // chain keys: when they come from one, the key and signature are the
    // suite's own, byte for byte.
    let chain_key = [0x5c; 32];
    let stock = HybridMlDsa65SlhDsa128s::signing_key_from_seed(&MasterSeed::from_bytes(chain_key));
    let lattice = LatticeHolder::from_chain_key(&chain_key);
    let hash = HashHolder::from_chain_key(&chain_key);
    assert_eq!(
        concat(&lattice.public_key(), &hash.public_key()),
        HybridMlDsa65SlhDsa128s::public_key(&stock)
    );
    assert_eq!(
        concat(&lattice.sign(MESSAGE), &hash.sign(MESSAGE)),
        HybridMlDsa65SlhDsa128s::sign(&stock, MESSAGE).unwrap()
    );
}

#[test]
fn a_holder_can_use_the_stock_wallet_code_and_keep_one_half() {
    // Each holder may derive a whole 0x30 key from its own seed with the
    // suite's code and discard the other half: the half it keeps is the same.
    let (k_a, k_b) = ([0xa1; 32], [0xb2; 32]);
    let from_a = HybridMlDsa65SlhDsa128s::signing_key_from_seed(&MasterSeed::from_bytes(k_a));
    let from_b = HybridMlDsa65SlhDsa128s::signing_key_from_seed(&MasterSeed::from_bytes(k_b));
    let pk_a = HybridMlDsa65SlhDsa128s::public_key(&from_a);
    let pk_b = HybridMlDsa65SlhDsa128s::public_key(&from_b);
    let sig_a = HybridMlDsa65SlhDsa128s::sign(&from_a, MESSAGE).unwrap();
    let sig_b = HybridMlDsa65SlhDsa128s::sign(&from_b, MESSAGE).unwrap();
    assert_eq!(
        pk_a[..ML_DSA_65_PK_LEN],
        LatticeHolder::from_chain_key(&k_a).public_key()
    );
    assert_eq!(
        pk_b[ML_DSA_65_PK_LEN..],
        HashHolder::from_chain_key(&k_b).public_key()
    );
    let public_key = concat(&pk_a[..ML_DSA_65_PK_LEN], &pk_b[ML_DSA_65_PK_LEN..]);
    let signature = concat(&sig_a[..ML_DSA_65_SIG_LEN], &sig_b[ML_DSA_65_SIG_LEN..]);
    assert!(verify_0x30(&public_key, MESSAGE, &signature));
}

#[test]
fn a_half_from_any_other_seed_is_refused() {
    let lattice = LatticeHolder::from_chain_key(&[0xa1; 32]);
    let hash = HashHolder::from_chain_key(&[0xb2; 32]);
    let public_key = concat(&lattice.public_key(), &hash.public_key());
    let intruder_lattice = LatticeHolder::from_chain_key(&[0xc3; 32]);
    let intruder_hash = HashHolder::from_chain_key(&[0xc3; 32]);

    // One holder alone, with a half from a third seed: refused either way.
    let forged_hash_half = concat(&lattice.sign(MESSAGE), &intruder_hash.sign(MESSAGE));
    assert!(!verify_0x30(&public_key, MESSAGE, &forged_hash_half));
    let forged_lattice_half = concat(&intruder_lattice.sign(MESSAGE), &hash.sign(MESSAGE));
    assert!(!verify_0x30(&public_key, MESSAGE, &forged_lattice_half));

    // One holder alone, with the other half zeroed: refused.
    let lone = concat(&lattice.sign(MESSAGE), &[0u8; SLH_SIG_LEN]);
    assert!(!verify_0x30(&public_key, MESSAGE, &lone));
    let lone = concat(&[0u8; ML_DSA_65_SIG_LEN], &hash.sign(MESSAGE));
    assert!(!verify_0x30(&public_key, MESSAGE, &lone));

    // Halves in the wrong order: the length matches, the signature does not.
    let swapped = concat(&hash.sign(MESSAGE), &lattice.sign(MESSAGE));
    assert_eq!(swapped.len(), ML_DSA_65_SIG_LEN + SLH_SIG_LEN);
    assert!(!verify_0x30(&public_key, MESSAGE, &swapped));
}

fn h(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(bytes)
}

fn split_case(name: &str, lattice_holder: &str, hash_holder: &str) -> Value {
    let k_a = holder_chain_key(lattice_holder);
    let k_b = holder_chain_key(hash_holder);
    let lattice = LatticeHolder::from_chain_key(&k_a);
    let hash = HashHolder::from_chain_key(&k_b);
    let s_l = seed(LATTICE_SEED_DOMAIN, &k_a);
    let s_h = seed(HASH_SEED_DOMAIN, &k_b);
    let mut material = [0u8; 48];
    let mut xof = blake3::Hasher::new();
    xof.update(HASH_HALF_EXPANSION);
    xof.update(&*s_h);
    xof.finalize_xof().fill(&mut material);

    let lattice_pk = lattice.public_key();
    let hash_pk = hash.public_key();
    let public_key = concat(&lattice_pk, &hash_pk);
    let lattice_sig = lattice.sign(MESSAGE);
    let hash_sig = hash.sign(MESSAGE);
    let signature = concat(&lattice_sig, &hash_sig);
    assert!(verify_0x30(&public_key, MESSAGE, &signature));
    // The hash half's PK.seed is the last third of its seeds (FIPS 205).
    assert_eq!(hash_pk[..16], material[32..]);

    let mut untagged = blake3::Hasher::new();
    untagged.update(ADDRESS_DOMAIN);
    untagged.update(&public_key);
    json!({
        "name": name,
        "lattice_holder": lattice_holder,
        "hash_holder": hash_holder,
        "lattice_chain_key": h(k_a),
        "hash_chain_key": h(k_b),
        "lattice_seed": h(*s_l),
        "hash_seed": h(*s_h),
        "hash_material": h(material),
        "lattice_public_key": h(&lattice_pk),
        "hash_public_key": h(hash_pk),
        "address": h(untagged.finalize().as_bytes()),
        "tagged_address": h(suite_address(SuiteId::HybridMlDsa65SlhDsa128s, &public_key)),
        "message": h(MESSAGE),
        "lattice_signature": h(&lattice_sig),
        "hash_signature": h(&hash_sig),
        "signature_blake3": h(blake3::hash(&signature).as_bytes()),
    })
}

#[test]
fn split_key_vectors_match() {
    let doc = json!({
        "note": "spec/08 CRY-13 (X18): a 0x30 key whose ML-DSA-65 half comes from one holder's chain key and whose SLH-DSA-SHA2-128s half comes from another's. The holders' chain keys are keys.json derivation accounts. Each half is signed on its own, deterministically; signature = lattice_signature ‖ hash_signature and public key = lattice_public_key ‖ hash_public_key. Produced by crates/crypto-pq/tests/split_hybrid_tests.rs (MAYA_SPEC_BLESS=1).",
        "cases": [split_case("s0", "d0", "d1")],
    });
    let text = serde_json::to_string_pretty(&doc).unwrap() + "\n";
    if std::env::var("MAYA_SPEC_BLESS").is_ok() {
        std::fs::write(spec("split_keys.json"), &text).unwrap();
    }
    let committed = std::fs::read_to_string(spec("split_keys.json")).unwrap_or_default();
    if committed != text {
        // A hosted runner cannot write back to the tree, so a stale or missing
        // file prints the expected bytes, hex-encoded on one line, for
        // whoever regenerates it from the job log.
        println!("SPLIT_KEYS_JSON_HEX={}", hex::encode(&text));
    }
    assert!(
        committed == text,
        "split_keys.json is stale or missing: MAYA_SPEC_BLESS=1"
    );
}
