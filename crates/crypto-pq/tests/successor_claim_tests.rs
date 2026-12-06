//! spec/11 R15 (hook X17, ADR-161): the successor claim.
//!
//! A holder signs, with the key that controls an account, 193 bytes naming
//! one finalized state of this chain and the chain that may honour the claim
//! next. Nothing in this chain reads a claim; the format is fixed before
//! genesis so that every wallet released at launch writes claims a later
//! reader parses one way.
//!
//! This file writes `spec/tests/successor_claims.json` and checks it byte for
//! byte (regenerate with `MAYA_SPEC_BLESS=1`). Its claim checker is the
//! SCL-2 procedure as the spec states it, built on the suite registry's own
//! `verify` and `suite_address`, so a vector here is what the suites accept.
//! `crates/spec-ref` and `spec/verifier-ts` recompute the layout, addresses
//! and refusal order independently; `crates/node/tests/signing_domain_tests.rs`
//! checks that the node's own hybrid agrees and that no node decoder accepts
//! a claim (SCL-3). SCL-4, what a successor checks before it honours a
//! claim, reads this chain's state and has no vectors here.
//!
//! The seeds below are public test values. No key made from them may hold
//! value anywhere.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use maya_crypto_pq::suite::{
    self, Ed25519, HybridMlDsa65SlhDsa128s, MasterSeed, MlDsa87, SignatureSuite, SuiteId,
    suite_address,
};
use serde_json::{Value, json};

/// SCL-1's domain, verbatim from spec/11 R15.
const DOMAIN: &[u8] = b"maya2c.successor-claim.v1";
/// `domain (25) ‖ chain_tag (32) ‖ height (8) ‖ state_root (32) ‖ address (32)
/// ‖ successor_id (32) ‖ new_key_commitment (32)`.
const CLAIM_LEN: usize = 193;
/// Where `address` starts: after the domain, chain tag, height and root.
const ADDRESS_AT: usize = 25 + 32 + 8 + 32;
/// TX-2's untagged address, which a suite 0x30 key also controls.
const UNTAGGED_ADDRESS_DOMAIN: &[u8] = b"custom-l1-node.address.v3";

/// A height wider than 32 bits, so a 4-byte or big-endian encoder differs.
const HEIGHT: u64 = 4_242_424_242;

fn spec(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../spec/tests")
        .join(name)
}

/// A fixed 32-byte test value, named by what it stands for.
fn label(what: &str) -> [u8; 32] {
    *blake3::hash(format!("successor-claim vector: {what}").as_bytes()).as_bytes()
}

fn untagged_address(public_key: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(UNTAGGED_ADDRESS_DOMAIN);
    hasher.update(public_key);
    *hasher.finalize().as_bytes()
}

#[derive(Clone)]
struct Fields {
    chain_tag: [u8; 32],
    finalized_height: u64,
    state_root: [u8; 32],
    address: [u8; 32],
    successor_id: [u8; 32],
    new_key_commitment: [u8; 32],
}

impl Fields {
    fn base(address: [u8; 32]) -> Self {
        Self {
            chain_tag: label("chain tag"),
            finalized_height: HEIGHT,
            state_root: label("state root"),
            address,
            successor_id: label("successor genesis document"),
            new_key_commitment: label("address on the successor"),
        }
    }

    fn bytes_under(&self, domain: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(CLAIM_LEN);
        out.extend_from_slice(domain);
        out.extend_from_slice(&self.chain_tag);
        out.extend_from_slice(&self.finalized_height.to_le_bytes());
        out.extend_from_slice(&self.state_root);
        out.extend_from_slice(&self.address);
        out.extend_from_slice(&self.successor_id);
        out.extend_from_slice(&self.new_key_commitment);
        out
    }

    fn bytes(&self) -> Vec<u8> {
        self.bytes_under(DOMAIN)
    }

    fn json(&self) -> Value {
        json!({
            "chain_tag": hex::encode(self.chain_tag),
            "finalized_height": self.finalized_height.to_string(),
            "state_root": hex::encode(self.state_root),
            "address": hex::encode(self.address),
            "successor_id": hex::encode(self.successor_id),
            "new_key_commitment": hex::encode(self.new_key_commitment),
        })
    }
}

/// The refusals SCL-2 names, in the order it checks them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    Suite,
    Length,
    Domain,
    Address,
    Signature,
}

impl Refusal {
    fn name(self) -> &'static str {
        match self {
            Self::Suite => "suite",
            Self::Length => "length",
            Self::Domain => "domain",
            Self::Address => "address",
            Self::Signature => "signature",
        }
    }
}

/// SCL-2, as spec/11 states it.
fn check(suite_byte: u8, public_key: &[u8], claim: &[u8], signature: &[u8]) -> Result<(), Refusal> {
    let suite = SuiteId::try_from(suite_byte)
        .ok()
        .filter(|s| s.info().mainnet_allowed)
        .ok_or(Refusal::Suite)?;
    if claim.len() != CLAIM_LEN {
        return Err(Refusal::Length);
    }
    if !claim.starts_with(DOMAIN) {
        return Err(Refusal::Domain);
    }
    let address = &claim[ADDRESS_AT..ADDRESS_AT + 32];
    let tagged = suite_address(suite, public_key);
    let untagged = suite == SuiteId::HybridMlDsa65SlhDsa128s
        && untagged_address(public_key).as_slice() == address;
    if tagged.as_slice() != address && !untagged {
        return Err(Refusal::Address);
    }
    suite::verify(suite, public_key, claim, signature).map_err(|_| Refusal::Signature)
}

/// A key's signing function, holding its secret half.
type Signer = Box<dyn Fn(&[u8]) -> Vec<u8>>;

/// One test key, its public half and what it signs.
struct Key {
    name: &'static str,
    suite: SuiteId,
    seed: [u8; 32],
    public_key: Vec<u8>,
    sign: Signer,
}

impl Key {
    fn new<S: SignatureSuite + 'static>(name: &'static str) -> Self {
        let seed = label(&format!("{name} seed"));
        let signing = S::signing_key_from_seed(&MasterSeed::from_bytes(seed));
        let public_key = S::public_key(&signing);
        Self {
            name,
            suite: S::ID,
            seed,
            public_key,
            sign: Box::new(move |m| S::sign(&signing, m).expect("the suite signs")),
        }
    }

    fn tagged(&self) -> [u8; 32] {
        suite_address(self.suite, &self.public_key)
    }

    fn json(&self) -> Value {
        let mut k = json!({
            "name": self.name,
            "suite": format!("0x{:02x}", self.suite.to_byte()),
            "seed": hex::encode(self.seed),
            "public_key": hex::encode(&self.public_key),
            "tagged_address": hex::encode(self.tagged()),
        });
        if self.suite == SuiteId::HybridMlDsa65SlhDsa128s {
            k["untagged_address"] = json!(hex::encode(untagged_address(&self.public_key)));
        }
        k
    }
}

/// One vector, checked by [`check`] as it is written.
struct Case {
    id: &'static str,
    rules: &'static [&'static str],
    suite: u8,
    key: &'static str,
    fields: Option<Fields>,
    claim: Vec<u8>,
    /// The case whose signature this one reuses, or `None` for its own.
    signature_of: Option<&'static str>,
    signature: Vec<u8>,
    expect: Result<(), Refusal>,
}

struct Book {
    keys: Vec<Key>,
    cases: Vec<Case>,
}

impl Book {
    fn key(&self, name: &str) -> &Key {
        self.keys.iter().find(|k| k.name == name).unwrap()
    }

    fn case(&self, id: &str) -> &Case {
        self.cases.iter().find(|c| c.id == id).unwrap()
    }

    /// A case signed by its own key over its own bytes.
    fn signed(
        &mut self,
        id: &'static str,
        rules: &'static [&'static str],
        key: &'static str,
        fields: Option<Fields>,
        claim: Vec<u8>,
        expect: Result<(), Refusal>,
    ) {
        let k = self.key(key);
        let (suite, signature) = (k.suite.to_byte(), (k.sign)(&claim));
        self.push(Case {
            id,
            rules,
            suite,
            key,
            fields,
            claim,
            signature_of: None,
            signature,
            expect,
        });
    }

    /// A case that reuses another case's signature over different bytes or
    /// under a different suite byte.
    #[allow(clippy::too_many_arguments)]
    fn replayed(
        &mut self,
        id: &'static str,
        rules: &'static [&'static str],
        from: &'static str,
        suite: Option<u8>,
        fields: Option<Fields>,
        claim: Vec<u8>,
        expect: Result<(), Refusal>,
    ) {
        let base = self.case(from);
        let (key, signature) = (base.key, base.signature.clone());
        let suite = suite.unwrap_or(base.suite);
        self.push(Case {
            id,
            rules,
            suite,
            key,
            fields,
            claim,
            signature_of: Some(from),
            signature,
            expect,
        });
    }

    fn push(&mut self, case: Case) {
        let public_key = &self.key(case.key).public_key;
        assert_eq!(
            check(case.suite, public_key, &case.claim, &case.signature),
            case.expect,
            "{}",
            case.id
        );
        self.cases.push(case);
    }
}

const BOTH: &[&str] = &["SCL-1", "SCL-2"];
const LAYOUT: &[&str] = &["SCL-1"];
const VALIDITY: &[&str] = &["SCL-2"];

fn book() -> Book {
    let mut b = Book {
        keys: vec![
            Key::new::<MlDsa87>("k11"),
            Key::new::<HybridMlDsa65SlhDsa128s>("k30"),
            Key::new::<Ed25519>("k01"),
        ],
        cases: Vec::new(),
    };
    let k11 = b.key("k11").tagged();
    let k30_tagged = b.key("k30").tagged();
    let k30_untagged = untagged_address(&b.key("k30").public_key);
    let k11_untagged = untagged_address(&b.key("k11").public_key);
    let k01 = b.key("k01").tagged();

    // Accepted: ML-DSA-87 naming a successor; the hybrid's untagged (v5/v6)
    // account as a proof of control with a verifier's challenge; the
    // hybrid's suite-tagged (v7) account naming a successor.
    let p11 = Fields::base(k11);
    b.signed(
        "scl-0x11-successor",
        BOTH,
        "k11",
        Some(p11.clone()),
        p11.bytes(),
        Ok(()),
    );
    let p30u = Fields {
        successor_id: [0; 32],
        new_key_commitment: label("verifier challenge"),
        ..Fields::base(k30_untagged)
    };
    b.signed(
        "scl-0x30-untagged-control",
        BOTH,
        "k30",
        Some(p30u.clone()),
        p30u.bytes(),
        Ok(()),
    );
    let p30t = Fields::base(k30_tagged);
    b.signed(
        "scl-0x30-tagged-successor",
        BOTH,
        "k30",
        Some(p30t.clone()),
        p30t.bytes(),
        Ok(()),
    );

    // A signature binds every field: moved to another chain, height,
    // successor or challenge, it no longer verifies.
    let sig = Err(Refusal::Signature);
    let f = Fields {
        chain_tag: label("another chain"),
        ..p11.clone()
    };
    b.replayed(
        "scl-refuse-other-chain",
        VALIDITY,
        "scl-0x11-successor",
        None,
        Some(f.clone()),
        f.bytes(),
        sig,
    );
    let f = Fields {
        finalized_height: HEIGHT + 1,
        ..p11.clone()
    };
    b.replayed(
        "scl-refuse-other-height",
        VALIDITY,
        "scl-0x11-successor",
        None,
        Some(f.clone()),
        f.bytes(),
        sig,
    );
    let f = Fields {
        state_root: label("another state root"),
        ..p11.clone()
    };
    b.replayed(
        "scl-refuse-other-root",
        VALIDITY,
        "scl-0x11-successor",
        None,
        Some(f.clone()),
        f.bytes(),
        sig,
    );
    let f = Fields {
        successor_id: label("another successor"),
        ..p30t.clone()
    };
    b.replayed(
        "scl-refuse-other-successor",
        VALIDITY,
        "scl-0x30-tagged-successor",
        None,
        Some(f.clone()),
        f.bytes(),
        sig,
    );
    let f = Fields {
        new_key_commitment: label("another verifier's challenge"),
        ..p30u.clone()
    };
    b.replayed(
        "scl-refuse-other-challenge",
        VALIDITY,
        "scl-0x30-untagged-control",
        None,
        Some(f.clone()),
        f.bytes(),
        sig,
    );

    // Layout (SCL-1): one byte short, one byte over, another domain of the
    // same length (signed, so only the domain is wrong).
    let full = p11.bytes();
    b.replayed(
        "scl-refuse-short",
        LAYOUT,
        "scl-0x11-successor",
        None,
        None,
        full[..CLAIM_LEN - 1].to_vec(),
        Err(Refusal::Length),
    );
    let mut long = full.clone();
    long.push(0);
    b.replayed(
        "scl-refuse-long",
        LAYOUT,
        "scl-0x11-successor",
        None,
        None,
        long,
        Err(Refusal::Length),
    );
    b.signed(
        "scl-refuse-other-domain",
        LAYOUT,
        "k11",
        None,
        p11.bytes_under(b"maya2c.successor-claim.v2"),
        Err(Refusal::Domain),
    );

    // Address (SCL-2): the untagged form is the hybrid's alone, and no key
    // claims another key's account; both carry valid signatures.
    let f = Fields::base(k11_untagged);
    b.signed(
        "scl-refuse-untagged-for-0x11",
        VALIDITY,
        "k11",
        Some(f.clone()),
        f.bytes(),
        Err(Refusal::Address),
    );
    let f = Fields::base(k30_tagged);
    b.signed(
        "scl-refuse-another-keys-account",
        VALIDITY,
        "k11",
        Some(f.clone()),
        f.bytes(),
        Err(Refusal::Address),
    );

    // Suite (SCL-2): Ed25519 is not allowed on mainnet even with a valid
    // signature, and 0x31 (reserved) names no live suite.
    let f = Fields::base(k01);
    b.signed(
        "scl-refuse-ed25519",
        VALIDITY,
        "k01",
        Some(f.clone()),
        f.bytes(),
        Err(Refusal::Suite),
    );
    b.replayed(
        "scl-refuse-reserved-suite",
        VALIDITY,
        "scl-0x11-successor",
        Some(0x31),
        Some(p11.clone()),
        p11.bytes(),
        Err(Refusal::Suite),
    );

    // Order (SCL-2): two faults at once, so the refusal named is the earlier
    // check's. Each pair of neighbouring checks is split by one case; a
    // checker that swaps any two of them names the wrong refusal here.
    let mut short_other_domain = p11.bytes_under(b"maya2c.successor-claim.v2");
    short_other_domain.pop();
    b.signed(
        "scl-refuse-short-other-domain",
        BOTH,
        "k11",
        None,
        short_other_domain,
        Err(Refusal::Length),
    );
    b.signed(
        "scl-refuse-other-domain-another-keys-account",
        BOTH,
        "k11",
        None,
        Fields::base(k30_tagged).bytes_under(b"maya2c.successor-claim.v2"),
        Err(Refusal::Domain),
    );
    let f = Fields::base(k30_tagged);
    b.replayed(
        "scl-refuse-another-keys-account-replayed",
        VALIDITY,
        "scl-0x11-successor",
        None,
        Some(f.clone()),
        f.bytes(),
        Err(Refusal::Address),
    );
    let mut ed25519_short = Fields::base(k01).bytes();
    ed25519_short.pop();
    b.signed(
        "scl-refuse-ed25519-short",
        BOTH,
        "k01",
        None,
        ed25519_short,
        Err(Refusal::Suite),
    );
    b
}

fn case_json(c: &Case) -> Value {
    let mut v = json!({
        "id": c.id,
        "rules": c.rules,
        "suite": format!("0x{:02x}", c.suite),
        "key": c.key,
    });
    if let Some(f) = &c.fields {
        v["fields"] = f.json();
    }
    v["claim_bytes"] = json!(hex::encode(&c.claim));
    match c.signature_of {
        Some(from) => v["signature_of"] = json!(from),
        None => v["signature"] = json!(hex::encode(&c.signature)),
    }
    v["expect"] = match c.expect {
        Ok(()) => json!({ "result": "ok" }),
        Err(r) => json!({ "result": "error", "error": r.name() }),
    };
    v
}

#[test]
fn every_field_sits_where_scl_1_says() {
    let f = Fields::base(label("address"));
    let b = f.bytes();
    assert_eq!(b.len(), CLAIM_LEN);
    assert_eq!(&b[..25], DOMAIN);
    assert_eq!(&b[25..57], &f.chain_tag);
    assert_eq!(&b[57..65], &HEIGHT.to_le_bytes());
    assert_eq!(&b[65..97], &f.state_root);
    assert_eq!(&b[ADDRESS_AT..ADDRESS_AT + 32], &f.address);
    assert_eq!(&b[129..161], &f.successor_id);
    assert_eq!(&b[161..], &f.new_key_commitment);
}

#[test]
fn signing_a_claim_is_deterministic() {
    // The vectors pin signature bytes, so a hedged signer would make them
    // unreproducible; the suites sign deterministically (CRY-2).
    let k = Key::new::<HybridMlDsa65SlhDsa128s>("k30");
    let claim = Fields::base(k.tagged()).bytes();
    assert_eq!((k.sign)(&claim), (k.sign)(&claim));
}

#[test]
fn successor_claim_vectors_match() {
    let b = book();
    let doc = json!({
        "note": "spec/11 R15 (hook X17, ADR-161): successor claims. claim_bytes = \"maya2c.successor-claim.v1\" ‖ chain_tag ‖ finalized_height (u64 LE) ‖ state_root ‖ address ‖ successor_id ‖ new_key_commitment, 193 bytes. A case verifies its claim_bytes under its suite byte with its key's public key and its signature (or the signature of the case named by signature_of); fields, where present, re-encode to claim_bytes. The seeds are public test values: no key made from them may hold value. Produced by crates/crypto-pq/tests/successor_claim_tests.rs (MAYA_SPEC_BLESS=1).",
        "domain": std::str::from_utf8(DOMAIN).unwrap(),
        "keys": b.keys.iter().map(Key::json).collect::<Vec<_>>(),
        "cases": b.cases.iter().map(case_json).collect::<Vec<_>>(),
    });
    let text = serde_json::to_string_pretty(&doc).unwrap() + "\n";
    let path = spec("successor_claims.json");
    if std::env::var("MAYA_SPEC_BLESS").is_ok() {
        std::fs::write(&path, &text).unwrap();
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    if committed != text {
        // A hosted runner cannot write back to the tree, so a stale or
        // missing file prints the expected bytes, hex in numbered lines
        // short enough for the job log to keep, for whoever regenerates it.
        let encoded = hex::encode(&text);
        for (i, chunk) in encoded.as_bytes().chunks(4096).enumerate() {
            println!(
                "SUCCESSOR_CLAIMS_JSON_HEX {i:04} {}",
                std::str::from_utf8(chunk).unwrap()
            );
        }
    }
    assert!(
        committed == text,
        "successor_claims.json is stale or missing: MAYA_SPEC_BLESS=1"
    );
}

#[test]
fn a_claim_signature_is_no_transaction_signature() {
    // SCL-3 from the signer's side: the same key over the claim and over a
    // transaction's signed bytes gives different signatures, and neither
    // verifies over the other's bytes, because the leading domains differ.
    let k = Key::new::<MlDsa87>("k11");
    let claim = Fields::base(k.tagged()).bytes();
    let mut tx_like = b"custom-l1-node.tx.suite.v2".to_vec();
    tx_like.extend_from_slice(&claim[DOMAIN.len()..]);
    let on_claim = (k.sign)(&claim);
    let on_tx = (k.sign)(&tx_like);
    assert!(suite::verify(k.suite, &k.public_key, &claim, &on_claim).is_ok());
    assert!(suite::verify(k.suite, &k.public_key, &tx_like, &on_claim).is_err());
    assert!(suite::verify(k.suite, &k.public_key, &claim, &on_tx).is_err());
    assert!(check(k.suite.to_byte(), &k.public_key, &tx_like, &on_tx).is_err());
}
