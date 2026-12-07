//! `spec/11-registry.md` R16, CAN-1 to CAN-4: genesis canaries (hook X1).
//!
//! Written from the spec text, sharing no code with the node: the key lengths
//! are the R16 table's, not the suite registry's.

/// Derive-key context of a canary public key (CAN-1).
pub const CANARY_DOMAIN: &str = "maya2c canary v1";
/// Derive-key context of the genesis-id fold (CAN-4).
pub const COMMITMENT_DOMAIN: &str = "maya2c genesis canaries v1";
/// Derive-key context of a suite-tagged account address (CAN-1, R11).
pub const SUITE_ADDRESS_DOMAIN: &str = "maya2c 2026-09-21 suite-tagged account address v1";
/// Most canaries one genesis lists (CAN-3).
pub const MAX_CANARIES: usize = 16;

/// The public-key length of an eligible suite (CAN-2), or `None` if the
/// suite may not carry a canary.
#[must_use]
pub fn key_len(suite: u8) -> Option<usize> {
    match suite {
        0x10 => Some(1952), // ML-DSA-65
        0x11 => Some(2592), // ML-DSA-87
        0x20 => Some(32),   // SLH-DSA-SHA2-128s
        0x21 => Some(64),   // SLH-DSA-SHAKE-256f
        0x30 => Some(1984), // ML-DSA-65 ‖ SLH-DSA-SHA2-128s
        _ => None,
    }
}

/// `u64 LE len(chain_id) ‖ chain_id ‖ suite ‖ u32 LE index` (CAN-1).
#[must_use]
pub fn transcript(chain_id: &str, suite: u8, index: u32) -> Vec<u8> {
    let mut out = (chain_id.len() as u64).to_le_bytes().to_vec();
    out.extend_from_slice(chain_id.as_bytes());
    out.push(suite);
    out.extend_from_slice(&index.to_le_bytes());
    out
}

/// The canary key and its address (CAN-1), or `None` for an ineligible suite.
#[must_use]
pub fn derive(chain_id: &str, suite: u8, index: u32) -> Option<(Vec<u8>, [u8; 32])> {
    let len = key_len(suite)?;
    let mut xof = blake3::Hasher::new_derive_key(CANARY_DOMAIN);
    xof.update(&transcript(chain_id, suite, index));
    let mut key = vec![0u8; len];
    xof.finalize_xof().fill(&mut key);
    let mut addr = blake3::Hasher::new_derive_key(SUITE_ADDRESS_DOMAIN);
    addr.update(&[suite]);
    addr.update(&key);
    Some((key, *addr.finalize().as_bytes()))
}

/// One listed canary: suite, index, public key, address.
pub type Entry = (u8, u32, Vec<u8>, [u8; 32]);

/// Why a list is refused, named as the spec names the check (CAN-1 to CAN-3),
/// in the order the checks run: the count, the order, then each entry's
/// suite, key and address.
#[must_use]
pub fn check(chain_id: &str, list: &[Entry]) -> Option<&'static str> {
    if list.len() > MAX_CANARIES {
        return Some("TooMany");
    }
    if list
        .windows(2)
        .any(|w| (w[0].0, w[0].1) >= (w[1].0, w[1].1))
    {
        return Some("NotAscending");
    }
    for (suite, index, key, address) in list {
        let Some((want_key, want_address)) = derive(chain_id, *suite, *index) else {
            return Some("IneligibleSuite");
        };
        if *key != want_key {
            return Some("WrongKey");
        }
        if *address != want_address {
            return Some("WrongAddress");
        }
    }
    None
}

/// CAN-4: `base` unchanged for an empty list; otherwise
/// `derive_key(COMMITMENT_DOMAIN, base ‖ u64 LE count ‖ (suite ‖ u32 LE index ‖ address)*)`.
#[must_use]
pub fn commitment(base: [u8; 32], list: &[Entry]) -> [u8; 32] {
    if list.is_empty() {
        return base;
    }
    let mut material = base.to_vec();
    material.extend_from_slice(&(list.len() as u64).to_le_bytes());
    for (suite, index, _, address) in list {
        material.push(*suite);
        material.extend_from_slice(&index.to_le_bytes());
        material.extend_from_slice(address);
    }
    blake3::derive_key(COMMITMENT_DOMAIN, &material)
}

/// The vectors of `spec/tests/canaries.json`: one canary-list check per
/// case, with the CAN-4 fold from a fixed base when the list passes.
#[must_use]
pub fn vectors() -> serde_json::Value {
    use serde_json::json;
    const BASE: [u8; 32] = [0x42; 32];
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let entry = |chain: &str, suite: u8, index: u32| -> Entry {
        let (key, address) = derive(chain, suite, index).unwrap_or_default();
        (suite, index, key, address)
    };
    let case = |id: &str, rules: &[&str], chain: &str, list: Vec<Entry>| {
        let listed: Vec<_> = list
            .iter()
            .map(|(suite, index, key, address)| {
                json!({
                    "suite": format!("{suite:#04x}"),
                    "index": index.to_string(),
                    "public_key": hex(key),
                    "address": hex(address),
                })
            })
            .collect();
        let expect = match check(chain, &list) {
            None => json!({"result": "ok", "commitment": hex(&commitment(BASE, &list))}),
            Some(error) => json!({"result": "error", "error": error}),
        };
        json!({
            "id": id,
            "fn": "canary_list",
            "rules": rules,
            "chain_id": chain,
            "transcripts": list.iter().map(|e| hex(&transcript(chain, e.0, e.1))).collect::<Vec<_>>(),
            "canaries": listed,
            "expect": expect,
        })
    };
    let mainnet = "maya-mainnet";
    let launch: Vec<Entry> = [0x10, 0x11, 0x20, 0x21, 0x30]
        .into_iter()
        .map(|s| entry(mainnet, s, 0))
        .collect();
    let mut tampered_key = entry(mainnet, 0x20, 0);
    tampered_key.2[0] ^= 1;
    let mut readdressed = blake3::Hasher::new_derive_key(SUITE_ADDRESS_DOMAIN);
    readdressed.update(&[0x20]);
    readdressed.update(&tampered_key.2);
    tampered_key.3 = *readdressed.finalize().as_bytes();
    let mut tampered_address = entry(mainnet, 0x21, 0);
    tampered_address.3[31] ^= 0x80;
    let foreign = |suite: u8, len: usize| (suite, 0, vec![0x5a; len], [0x5a; 32]);
    let run = |n: u32| {
        (0..n)
            .map(|i| entry("maya-testnet", 0x20, i))
            .collect::<Vec<_>>()
    };
    let cases = vec![
        case(
            "launch-list",
            &["CAN-1", "CAN-2", "CAN-3", "CAN-4"],
            mainnet,
            launch,
        ),
        case("empty-list-keeps-the-base", &["CAN-4"], mainnet, Vec::new()),
        case(
            "two-indices-under-one-suite",
            &["CAN-1", "CAN-3", "CAN-4"],
            "maya-testnet",
            vec![
                entry("maya-testnet", 0x21, 0),
                entry("maya-testnet", 0x21, 1),
            ],
        ),
        case("sixteen-is-the-most", &["CAN-3"], "maya-testnet", run(16)),
        case("tampered-key", &["CAN-1"], mainnet, vec![tampered_key]),
        case(
            "tampered-address",
            &["CAN-1"],
            mainnet,
            vec![tampered_address],
        ),
        case(
            "another-chains-canary",
            &["CAN-1"],
            mainnet,
            vec![entry("maya-testnet", 0x20, 0)],
        ),
        case(
            "ed25519-is-ineligible",
            &["CAN-2"],
            mainnet,
            vec![foreign(0x01, 32)],
        ),
        case(
            "reserved-suite-is-ineligible",
            &["CAN-2"],
            mainnet,
            vec![foreign(0x31, 32)],
        ),
        case(
            "unassigned-suite-is-ineligible",
            &["CAN-2"],
            mainnet,
            vec![foreign(0x00, 32)],
        ),
        case(
            "a-duplicate-is-refused",
            &["CAN-3"],
            mainnet,
            vec![entry(mainnet, 0x20, 0), entry(mainnet, 0x20, 0)],
        ),
        case(
            "descending-order-is-refused",
            &["CAN-3"],
            mainnet,
            vec![entry(mainnet, 0x21, 0), entry(mainnet, 0x20, 0)],
        ),
        case("seventeen-is-too-many", &["CAN-3"], "maya-testnet", run(17)),
    ];
    json!({
        "format": 1,
        "generator": "maya-spec-ref spec-vectors",
        "spec": "spec/11-registry.md R16",
        "base": hex(&BASE),
        "u64": "decimal strings",
        "cases": cases,
    })
}
