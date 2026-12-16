//! `spec/tests/keys.json` §`derivation`: spec/08 CRY-10..12, written down.
//!
//! Each value is derived through the code that really makes keys, which is
//! the wallet's BIP-39 and SLIP-0010 (`maya_wallet_core::hd`), the node's
//! hybrid, and the suite registry. Every intermediate the file carries is
//! then checked against that code, so the reference and the TypeScript
//! verifier can recompute a step from the file and know it is the step the
//! code takes, not one this test invented. A mismatch fails here, before the
//! file is written.

use custom_l1_node::crypto::{hybrid, keys, suites::suite_address};
use custom_l1_node::state::staking::validator_id;
use maya_crypto_pq::suite::{
    HybridMlDsa65SlhDsa128s, MasterSeed, MlDsa65, MlDsa87, SignatureSuite, SlhDsaSha2_128s,
    SlhDsaShake256f, ValidatorSigningKey,
};
use maya_wallet_core::hd;
use serde_json::{Value, json};

/// BIP-39's test mnemonic for 256 bits of zero entropy. Under the passphrase
/// `TREZOR` its seed is BIP-39's own published vector, so the first step of
/// `d0` is checkable against the standard and not only against this tree.
const MNEMONIC_ZERO: &str = "abandon abandon abandon abandon abandon abandon abandon abandon \
abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
abandon abandon abandon art";
/// BIP-39's test mnemonic for 256 bits of `0x7f`, used with no passphrase.
const MNEMONIC_7F: &str = "legal winner thank year wave sausage worth useful legal winner thank \
year wave sausage worth useful legal winner thank year wave sausage worth title";

/// CRY-12 inputs: name, mnemonic, passphrase and account path.
const ACCOUNTS: [(&str, &str, &str, &str); 2] = [
    ("d0", MNEMONIC_ZERO, "TREZOR", "m/44'/2992'/0'/0'/0'"),
    ("d1", MNEMONIC_7F, "", "m/44'/2992'/1'/0'/7'"),
];

/// CRY-10 domains, as spec/08 lists them. The test restates them rather than
/// importing them: an import would follow a renamed constant silently.
const LATTICE_SEED_DOMAIN: &[u8] = b"custom-l1-node.hybrid-seed.ml-dsa-65.v1";
const HASH_SEED_DOMAIN: &[u8] = b"custom-l1-node.hybrid-seed.slh-dsa-sha2-128s.v1";
const HASH_HALF_EXPANSION: &[u8] = b"maya2c.slh-dsa-sha2-128s.seed.v1";
const XI_0X10: &str = "maya2c 2026-09-21 suite 0x10 ml-dsa-65 xi v1";
const XI_0X11: &str = "maya2c 2026-09-21 suite 0x11 ml-dsa-87 xi v1";
const SEEDS_0X20: &str = "maya2c 2026-09-21 suite 0x20 slh-dsa-sha2-128s seeds v1";
const SEEDS_0X21: &str = "maya2c 2026-09-21 suite 0x21 slh-dsa-shake-256f seeds v1";

/// ML-DSA-65's public key length: where the 0x30 key's hash half starts.
const LATTICE_PK_LEN: usize = 1952;

/// The section `keys.json` carries under `derivation`.
pub fn table() -> Value {
    let accounts: Vec<Value> = ACCOUNTS
        .iter()
        .map(|&(name, mnemonic, passphrase, path)| account(name, mnemonic, passphrase, path))
        .collect();
    let validators = vec![validator(
        "v0",
        core::array::from_fn(|i| u8::try_from(i).unwrap()),
    )];
    json!({"accounts": accounts, "validators": validators})
}

/// `BLAKE3(domain ‖ key)`.
fn prefixed(domain: &[u8], key: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(domain);
    h.update(key);
    *h.finalize().as_bytes()
}

/// The first `len` bytes of the XOF of `hasher` after absorbing `input`.
fn xof(mut hasher: blake3::Hasher, input: &[u8], len: usize) -> Vec<u8> {
    hasher.update(input);
    let mut out = vec![0; len];
    hasher.finalize_xof().fill(&mut out);
    out
}

/// SLH-DSA's public key starts with `PK.seed`, the last third of its seeds:
/// the one link from a seed to an SLH-DSA key a checker can see without
/// running key generation.
fn assert_pk_seed(name: &str, public_key: &[u8], material: &[u8]) {
    let n = material.len() / 3;
    assert_eq!(public_key[..n], material[2 * n..], "{name}: PK.seed");
}

fn account(name: &str, mnemonic: &str, passphrase: &str, path_text: &str) -> Value {
    let seed = hd::seed_from_mnemonic(mnemonic, passphrase).unwrap();
    let path = hd::DerivationPath::parse(path_text).unwrap();
    let chain_key = hd::derive_path(&seed[..], &path).unwrap().key;
    let master = MasterSeed::from_bytes(chain_key);

    // 0x30, through the node's hybrid; the registry's 0x30 and the wallet
    // must name the same key and address.
    let node_key = hybrid::signing_key_from_seed(&chain_key).unwrap();
    let mut pk30 = Vec::new();
    node_key.public_key().encode_into(&mut pk30);
    assert_eq!(
        pk30,
        HybridMlDsa65SlhDsa128s::public_key(&HybridMlDsa65SlhDsa128s::signing_key_from_seed(
            &master
        )),
        "{name}: node and registry 0x30 keys"
    );
    assert_eq!(
        node_key.address(),
        hd::address_at(&seed[..], &path).unwrap(),
        "{name}: wallet address"
    );
    let lattice_seed = prefixed(LATTICE_SEED_DOMAIN, &chain_key);
    let hash_seed = prefixed(HASH_SEED_DOMAIN, &chain_key);
    let hash_material = xof(
        blake3::Hasher::new().update(HASH_HALF_EXPANSION).clone(),
        &hash_seed,
        48,
    );
    assert_eq!(
        keys::signing_key_from_seed(&lattice_seed)
            .unwrap()
            .verifying_key()
            .to_bytes()[..],
        pk30[..LATTICE_PK_LEN],
        "{name}: 0x30 lattice seed"
    );
    assert_eq!(
        maya_crypto_pq::sig::signing_key_from_seed(&hash_seed)
            .verifying_key()
            .to_bytes()[..],
        pk30[LATTICE_PK_LEN..],
        "{name}: 0x30 hash seed"
    );
    assert_pk_seed(name, &pk30[LATTICE_PK_LEN..], &hash_material);

    let pk10 = MlDsa65::public_key(&MlDsa65::signing_key_from_seed(&master));
    let xi10 = blake3::derive_key(XI_0X10, &chain_key);
    assert_eq!(
        keys::signing_key_from_seed(&xi10)
            .unwrap()
            .verifying_key()
            .to_bytes()[..],
        pk10[..],
        "{name}: 0x10 xi"
    );
    let pk11 = MlDsa87::public_key(&MlDsa87::signing_key_from_seed(&master));
    let xi11 = blake3::derive_key(XI_0X11, &chain_key);
    assert_eq!(
        ValidatorSigningKey::from_seed(&xi11).public_key()[..],
        pk11[..],
        "{name}: 0x11 xi"
    );
    let pk20 = SlhDsaSha2_128s::public_key(&SlhDsaSha2_128s::signing_key_from_seed(&master));
    let seeds20 = xof(blake3::Hasher::new_derive_key(SEEDS_0X20), &chain_key, 48);
    assert_pk_seed(name, &pk20, &seeds20);
    let pk21 = SlhDsaShake256f::public_key(&SlhDsaShake256f::signing_key_from_seed(&master));
    let seeds21 = xof(blake3::Hasher::new_derive_key(SEEDS_0X21), &chain_key, 96);
    assert_pk_seed(name, &pk21, &seeds21);

    let tagged = |suite: maya_crypto_pq::suite::SuiteId, pk: &[u8]| h(suite_address(suite, pk));
    json!({
        "name": name,
        "mnemonic": mnemonic,
        "passphrase": passphrase,
        "path": path_text,
        "bip39_seed": h(&seed[..]),
        "chain_key": h(chain_key),
        "suites": {
            "10": {"xi": h(xi10), "public_key": h(&pk10), "tagged_address": tagged(MlDsa65::ID, &pk10)},
            "11": {"xi": h(xi11), "public_key": h(&pk11), "tagged_address": tagged(MlDsa87::ID, &pk11)},
            "20": {"material": h(&seeds20), "public_key": h(&pk20), "tagged_address": tagged(SlhDsaSha2_128s::ID, &pk20)},
            "21": {"material": h(&seeds21), "public_key": h(&pk21), "tagged_address": tagged(SlhDsaShake256f::ID, &pk21)},
            "30": {
                "lattice_seed": h(lattice_seed),
                "hash_seed": h(hash_seed),
                "hash_material": h(&hash_material),
                "public_key": h(&pk30),
                "address": h(node_key.address()),
                "tagged_address": tagged(HybridMlDsa65SlhDsa128s::ID, &pk30),
            },
        },
    })
}

fn h(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(bytes)
}

/// CRY-11: the seed is the key; no domain step.
fn validator(name: &str, xi: [u8; 32]) -> Value {
    let public_key = ValidatorSigningKey::from_seed(&xi).public_key();
    json!({
        "name": name,
        "xi": hex::encode(xi),
        "public_key": hex::encode(public_key),
        "validator_id": hex::encode(validator_id(&public_key)),
    })
}
