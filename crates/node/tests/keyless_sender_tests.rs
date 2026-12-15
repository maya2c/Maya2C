//! STF-11 (ADR-157): the keyless protocol addresses never send.
//!
//! The mining reserve, the fee collector, the fee sink and the promise-bond
//! reserve are not hashes of any key pair, so no test can sign a transaction
//! whose derived sender is one of them. The rule is therefore pinned three
//! ways: the check itself refuses each address; the two places a transaction
//! enters (`StateDB::stage_transaction` and `Mempool::admit`) call it before
//! anything else reads the sender; every other route that acts for a sender
//! (payload dispatch, sealed reveals, the stateless verifier) is closed over
//! the node's whole source tree; and the node's list is the list the
//! reference implementation's vectors use. A transaction that merely *pays* a
//! keyless address is still valid, which the last test runs end to end.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use custom_l1_node::core::{Block, BlockHeader, Transaction, TxOutput};
use custom_l1_node::crypto::hybrid::signing_key_from_seed;
use custom_l1_node::crypto::pow::target_from_leading_zero_bits;
use custom_l1_node::error::NodeError;
use custom_l1_node::network::mempool::Mempool;
use custom_l1_node::state::fees::FEE_COLLECTOR;
use custom_l1_node::state::keyless::{self, KEYLESS, PROMISE_BOND};
use custom_l1_node::state::mining::MINING_RESERVE;
use custom_l1_node::state::shielded::FEE_SINK;
use custom_l1_node::state::{Account, Address, BlockContext, StateDB};
use primitive_types::U256;
use serde_json::Value;
use tempfile::TempDir;

mod common;

const SEED: [u8; 32] = [42; 32];

#[test]
fn every_keyless_address_is_refused_as_a_sender() {
    for address in KEYLESS {
        match keyless::check_sender(&address) {
            Err(NodeError::KeylessSender { address: named }) => {
                assert_eq!(named, hex::encode(address), "the error names the sender");
            }
            other => panic!("{} was not refused: {other:?}", hex::encode(address)),
        }
    }
}

#[test]
fn a_key_derived_address_is_not_keyless() {
    let address = signing_key_from_seed(&SEED).unwrap().address();
    assert!(!keyless::is_keyless(&address));
    keyless::check_sender(&address).unwrap();
}

#[test]
fn the_list_is_the_four_protocol_reserves() {
    assert_eq!(
        KEYLESS,
        [MINING_RESERVE, FEE_COLLECTOR, FEE_SINK, PROMISE_BOND],
        "adding or dropping a keyless address is a consensus change (STF-11)"
    );
    let distinct: BTreeSet<Address> = KEYLESS.into_iter().collect();
    assert_eq!(distinct.len(), KEYLESS.len());
}

/// The reference implementation (`crates/spec-ref`) keeps its own copy of
/// the list. Its STF-11 vectors must name exactly the node's addresses, so a
/// list changed on one side only fails here.
#[test]
fn the_spec_vectors_refuse_exactly_the_node_list() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/tests/state_transitions.json");
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut refused = BTreeSet::new();
    for case in doc["cases"].as_array().unwrap() {
        if case["expect"]["error"] != "KeylessSender" {
            continue;
        }
        assert!(
            case["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r == "STF-11"),
            "{}: a KeylessSender case names STF-11",
            case["id"]
        );
        let at = usize::try_from(case["expect"]["tx_index"].as_u64().unwrap()).unwrap();
        let from = case["block"][at]["from"].as_str().unwrap();
        let address: Address = hex::decode(from).unwrap().try_into().unwrap();
        refused.insert(address);
    }
    let node: BTreeSet<Address> = KEYLESS.into_iter().collect();
    assert_eq!(
        refused, node,
        "spec vectors and node disagree on the keyless list"
    );
}

/// The body of `fn <name>(` in `source`, up to the next item at the same
/// indentation.
fn body<'a>(source: &'a str, name: &str) -> &'a str {
    let start = source
        .find(&format!("fn {name}("))
        .unwrap_or_else(|| panic!("fn {name} not found"));
    let rest = &source[start..];
    let end = [
        "\n    fn ",
        "\n    pub fn ",
        "\n    pub(crate) fn ",
        "\nfn ",
        "\npub fn ",
        "\npub(crate) fn ",
    ]
    .iter()
    .filter_map(|item| rest[1..].find(item))
    .min()
    .map_or(rest.len(), |at| at + 1);
    &rest[..end]
}

/// No key exists for a keyless address, so neither entry point can be driven
/// with one. This pins that each calls the check, and calls it before the
/// first thing that uses the sender, so removing or moving the call fails.
#[test]
fn both_entry_points_check_the_sender_first() {
    let stage = body(include_str!("../src/state/db.rs"), "stage_transaction");
    let check = stage
        .find("keyless::check_sender(&sender_address)")
        .expect("stage_transaction no longer applies STF-11");
    let nonce = stage
        .find("self.load(overlay, &sender_address)")
        .expect("stage_transaction reads the sender's account");
    assert!(check < nonce, "STF-11 must precede the nonce read (STF-1)");

    let admit = body(include_str!("../src/network/mempool.rs"), "admit");
    let check = admit
        .find("keyless::check_sender(&sender)")
        .expect("mempool admission no longer applies STF-11");
    let first_use = admit
        .find("self.read_pool()")
        .expect("admission's duplicate check");
    assert!(
        check < first_use,
        "STF-11 must precede admission's first lookup"
    );

    // A preflight (`Mempool::validate`) gives admission's verdict.
    let validate = body(include_str!("../src/network/mempool.rs"), "validate_with");
    let check = validate
        .find("keyless::check_sender(&tx.sender())")
        .expect("mempool preflight no longer applies STF-11");
    let share = validate
        .find("TxKind::MiningShare")
        .expect("preflight's mining-share shortcut");
    assert!(
        check < share,
        "STF-11 must precede the mining-share shortcut"
    );
}

/// The stateless verifier (`verify_block_under`, which the light client calls)
/// is a second implementation of the transfer rules. Without STF-11 it would
/// accept a block every full node refuses. Pinned the same way as the full
/// node: the check runs once the body is committed, before anything needs
/// the witness, and its refusal is `Invalid`, not `Unverifiable`.
#[test]
fn the_stateless_verifier_checks_the_sender_first() {
    let source = include_str!("../src/state/stateless.rs");
    let verify = body(source, "verify_block_under");
    let tx_root = verify
        .find("check_tx_root()")
        .expect("verify_block_under checks the body against tx_root");
    let check = verify
        .find("check_senders(block)?")
        .expect("verify_block_under no longer applies STF-11");
    let eligible = verify
        .find("check_eligible(block")
        .expect("verify_block_under's eligibility check");
    let signature = verify
        .find("tx.verify_at(")
        .expect("verify_block_under verifies signatures");
    assert!(tx_root < check, "STF-11 runs on the committed body only");
    assert!(
        check < eligible && check < signature,
        "STF-11 must precede the witness and the signatures"
    );

    let senders = body(source, "check_senders");
    assert!(
        senders.contains("for tx in &block.transactions"),
        "STF-11 covers every transaction"
    );
    assert!(
        senders.contains("keyless::check_sender(&tx.sender())"),
        "check_senders applies the node's list"
    );
    assert!(
        senders.contains("StatelessError::Invalid"),
        "a keyless sender makes the block invalid, not unverifiable"
    );
}

/// Every `.rs` file under `crates/node/src`, as (path relative to `src` with
/// `/` separators, contents).
fn node_sources() -> Vec<(String, String)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut pending = vec![root.clone()];
    let mut out = Vec::new();
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let rel = path.strip_prefix(&root).unwrap().to_string_lossy();
                let text = std::fs::read_to_string(&path).unwrap();
                out.push((rel.replace('\\', "/"), text));
            }
        }
    }
    assert!(out.len() > 50, "the node's sources were not found");
    out
}

/// Each line of the node's sources containing `needle`, as
/// (file, enclosing `fn`, line). The enclosing function is the nearest
/// preceding line that declares one.
fn sites(sources: &[(String, String)], needle: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for (file, text) in sources {
        let mut current = String::new();
        for line in text.lines() {
            let trimmed = line.trim_start();
            let decl = [
                "fn ",
                "pub fn ",
                "pub(crate) fn ",
                "const fn ",
                "pub const fn ",
            ]
            .iter()
            .find_map(|p| trimmed.strip_prefix(p));
            if let Some(rest) = decl {
                let end = rest.find(['(', '<']).unwrap_or(rest.len());
                current = rest[..end].to_string();
            }
            if line.contains(needle) {
                out.push((file.clone(), current.clone(), trimmed.to_string()));
            }
        }
    }
    out.sort();
    out
}

/// The (file, function) pairs of [`sites`].
fn callers(sources: &[(String, String)], needle: &str) -> BTreeSet<(String, String)> {
    sites(sources, needle)
        .into_iter()
        .map(|(file, function, _)| (file, function))
        .collect()
}

fn pairs(expected: &[(&str, &str)]) -> BTreeSet<(String, String)> {
    expected
        .iter()
        .map(|(f, n)| ((*f).to_string(), (*n).to_string()))
        .collect()
}

/// STF-11 on every path, not only the two entry points. No key exists for a
/// keyless address, so no test can sign as one; what can be proved is that
/// every route by which state acts under a sender's authority starts at a
/// checked entry. That route set is closed here over the whole node source
/// tree, so a new caller anywhere fails this test until it is reviewed:
///
/// - `Transaction` has no sender field: `sender()` derives it from the keys
///   (a hash of the hybrid key, a suite key or a multisig policy).
/// - The full node executes a transaction only through `stage_transaction`,
///   which applies STF-11 first (`both_entry_points_check_the_sender_first`),
///   and dispatches its payload through `apply_kind`, called from nowhere else.
/// - `apply_kind_for` takes a sender as an argument. Its callers are
///   `apply_kind` (the transaction's own `sender()`) and `apply_revealed`
///   (a sealed envelope's recorded sender).
/// - That recorded sender is written only by `stage_envelope`, reached only
///   from `apply_kind_for`, so it is a sender STF-11 already admitted.
/// - The stateless verifier transfers only in `verify_block_under`, after
///   `check_senders` (`the_stateless_verifier_checks_the_sender_first`).
#[test]
fn every_path_that_acts_for_a_sender_starts_at_the_check() {
    let src = node_sources();

    let decl = include_str!("../src/core/transaction.rs");
    let start = decl.find("pub struct Transaction {").unwrap();
    let fields = &decl[start..start + decl[start..].find("\n}").unwrap()];
    assert!(
        fields
            .lines()
            .map(str::trim_start)
            .filter(|l| !l.starts_with("//"))
            .all(|l| !l.contains("sender")),
        "a Transaction field naming the sender would bypass the key derivation"
    );
    let sender = body(decl, "sender");
    for derivation in [
        "multisig_tx::multisig_address(auth.policy())",
        "suite_address(auth.suite, &auth.public_key)",
        "self.public_key.address()",
    ] {
        assert!(
            sender.contains(derivation),
            "sender() derives via {derivation}"
        );
    }

    assert_eq!(
        callers(&src, ".apply_kind("),
        pairs(&[("state/db.rs", "stage_transaction")]),
        "a payload is dispatched only from the checked entry point"
    );
    assert_eq!(
        callers(&src, ".apply_kind_for("),
        pairs(&[
            ("state/settlement.rs", "apply_kind"),
            ("state/sealed_exec.rs", "apply_revealed"),
        ]),
        "a new route acting for a sender must be reviewed against STF-11"
    );
    let kind = body(include_str!("../src/state/settlement.rs"), "apply_kind");
    assert!(kind.contains("let sender = tx.sender();"));
    assert!(kind.contains("self.apply_kind_for(overlay, &sender,"));

    let revealed = sites(&src, ".apply_revealed(");
    assert!(!revealed.is_empty());
    for (file, function, line) in &revealed {
        assert_eq!(
            (file.as_str(), function.as_str()),
            ("state/sealed_exec.rs", "settle_due")
        );
        assert!(
            line.contains("&record.sender"),
            "reveal acts for the recorded sender: {line}"
        );
    }
    assert_eq!(
        callers(&src, ".stage_envelope("),
        pairs(&[("state/settlement.rs", "apply_kind_for")]),
        "an envelope is recorded only for an admitted sender"
    );
    let written: BTreeSet<(String, String)> = sites(&src, "EnvelopeRecord {")
        .into_iter()
        .filter(|(_, _, line)| !line.starts_with("pub struct") && !line.starts_with("impl"))
        .map(|(file, function, _)| (file, function))
        .collect();
    assert_eq!(
        written,
        pairs(&[("state/sealed_exec.rs", "stage_envelope")]),
        "an envelope's sender is written only where it is staged"
    );
    let staged = body(
        include_str!("../src/state/sealed_exec.rs"),
        "stage_envelope",
    );
    assert!(staged.contains("sender: *sender,"));

    assert_eq!(
        callers(&src, " apply_transfer(&mut tree"),
        pairs(&[("state/stateless.rs", "verify_block_under")]),
        "the stateless verifier transfers only after check_senders"
    );
}

fn block_of(transactions: Vec<Transaction>) -> Block {
    let header = BlockHeader {
        version: 0,
        prev_hash: [0; 32],
        state_root: [0; 32],
        timestamp: 1_756_252_800,
        nonce: 0,
        difficulty_target: target_from_leading_zero_bits(0),
        tx_root: [0; 32],
    };
    Block::new(header, transactions)
}

/// The rule restricts senders only: paying a keyless address (a fee, a burn,
/// a bond) stays valid at admission and at apply.
#[test]
fn paying_a_keyless_address_is_still_valid() {
    let dir = TempDir::new().unwrap();
    let state = Arc::new(StateDB::open(dir.path()).unwrap());
    common::bind(&state);
    let key = signing_key_from_seed(&SEED).unwrap();
    state
        .put_account(
            &key.address(),
            &Account {
                balance: U256::from(1_000),
                nonce: 0,
            },
        )
        .unwrap();

    let outputs = KEYLESS
        .iter()
        .map(|recipient| TxOutput {
            amount: U256::from(5),
            recipient: *recipient,
        })
        .collect();
    let mut tx = Transaction::new(vec![], outputs, 0);
    tx.sign(&key, &common::test_chain()).unwrap();

    let pool = Mempool::new(Arc::clone(&state));
    assert!(pool.insert(tx.clone()).unwrap(), "admitted");

    state
        .apply_block(&block_of(vec![tx]), BlockContext::GENESIS)
        .unwrap();
    for address in KEYLESS {
        assert_eq!(state.get_account(&address).unwrap().balance, U256::from(5));
    }
}
