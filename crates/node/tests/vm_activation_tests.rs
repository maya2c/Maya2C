//! The VM activation height (ADR-181, finding `vm-sandbox-escape-key-theft`).
//!
//! Contract code runs inside the validator's process. Mainnet launches with
//! deploy and call refused until a height somebody writes down after an
//! external review; a testnet names zero, or nothing, and keeps its contracts.
//! These pin the gate at every layer that decides it: the apply path, the
//! genesis parameter and its id commitment, and the chain's block contexts.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use custom_l1_node::consensus::{Chain, ChainConfig};
use custom_l1_node::core::payload::{ContractCall, ContractDeploy, derive_contract_id};
use custom_l1_node::core::{Block, BlockHeader, Transaction, TxKind, TxOutput};
use custom_l1_node::crypto::hybrid::{HybridSigningKey, generate_signing_key};
use custom_l1_node::crypto::pow::target_from_leading_zero_bits;
use custom_l1_node::error::NodeError;
use custom_l1_node::genesis::{Allocation, GenesisConfig};
use custom_l1_node::state::context::{VM_ACTIVATION_HEIGHT, VM_NEVER};
use custom_l1_node::state::{Account, Address, BlockContext, StateDB};
use tempfile::TempDir;

mod common;

/// Writes one storage key, so a call that ran is visible in the state root.
const WRITER_WAT: &str = r#"(module
    (import "env" "storage_write" (func $write (param i32 i32 i32 i32)))
    (memory (export "memory") 1)
    (func (export "invoke") (param i32) (result i64)
      (i32.store8 (i32.const 0) (i32.const 107))
      (i32.store (i32.const 16) (i32.const 1234))
      (call $write (i32.const 0) (i32.const 1) (i32.const 16) (i32.const 4))
      (i64.const 0)))"#;

fn open_state(funded: &[(Address, u64)]) -> (StateDB, TempDir) {
    let dir = TempDir::new().expect("temp dir");
    let db = StateDB::open(dir.path()).expect("open");
    common::bind(&db);
    for (address, balance) in funded {
        db.put_account(
            address,
            &Account {
                balance: primitive_types::U256::from(*balance),
                nonce: 0,
            },
        )
        .expect("fund");
    }
    (db, dir)
}

fn block_of(transactions: Vec<Transaction>) -> Block {
    Block::new(
        BlockHeader {
            version: 0,
            prev_hash: [0u8; 32],
            state_root: [0u8; 32],
            timestamp: 1_756_252_800,
            nonce: 0,
            difficulty_target: target_from_leading_zero_bits(0),
            tx_root: [0; 32],
        },
        transactions,
    )
}

fn signed(kind: TxKind, nonce: u64, key: &HybridSigningKey) -> Transaction {
    let mut tx = Transaction::with_kind(kind, nonce);
    tx.sign(key, &common::test_chain()).expect("sign");
    tx
}

fn deploy_tx(key: &HybridSigningKey, code: &[u8], nonce: u64) -> Transaction {
    signed(
        TxKind::DeployContract(ContractDeploy {
            code: code.to_vec(),
        }),
        nonce,
        key,
    )
}

fn call_tx(key: &HybridSigningKey, contract: [u8; 32], nonce: u64) -> Transaction {
    signed(
        TxKind::CallContract(ContractCall {
            contract,
            input: Vec::new(),
            gas_limit: 10_000_000,
        }),
        nonce,
        key,
    )
}

fn balance(db: &StateDB, address: &Address) -> primitive_types::U256 {
    db.get_account(address).expect("read").balance
}

// ---------------------------------------------------------------------------
// the apply path
// ---------------------------------------------------------------------------

#[test]
fn vm_sandbox_escape_key_theft_a_deploy_below_activation_is_refused_and_changes_nothing() {
    let deployer = generate_signing_key().expect("keygen");
    let sender = deployer.address();
    let (db, _dir) = open_state(&[(sender, 1_000)]);
    let root = db.state_root().expect("root");
    let code = wat::parse_str(WRITER_WAT).expect("wat");
    let block = block_of(vec![deploy_tx(&deployer, &code, 0)]);
    let contract = derive_contract_id(&sender, 0, &code);

    for (height, activation) in [(1, VM_NEVER), (9, 10)] {
        let off = BlockContext::at_height(height).with_vm_activation(activation);
        let refused = db.apply_block(&block, off);
        assert!(
            matches!(refused, Err(NodeError::VmInactive { height: h, activation: a })
                if h == height && a == activation),
            "height {height}, activation {activation}: {refused:?}"
        );
        assert_eq!(db.state_root().expect("root"), root, "nothing moved");
        assert_eq!(db.get_code(&contract).expect("read"), None);
        assert_eq!(balance(&db, &sender), primitive_types::U256::from(1_000));
    }

    // The same block applies from its activation height on.
    let on = BlockContext::at_height(10).with_vm_activation(10);
    db.apply_block(&block, on).expect("active at its height");
    assert_eq!(db.get_code(&contract).expect("read"), Some(code));
}

#[test]
fn vm_sandbox_escape_key_theft_a_call_below_activation_is_refused_and_changes_nothing() {
    // A contract that exists (deployed while the VM ran) is still not called
    // under a context that has it off: the gate is per block, not per contract.
    let deployer = generate_signing_key().expect("keygen");
    let caller = generate_signing_key().expect("keygen");
    let (db, _dir) = open_state(&[(deployer.address(), 1_000), (caller.address(), 1_000)]);
    let code = wat::parse_str(WRITER_WAT).expect("wat");
    db.apply_block(
        &block_of(vec![deploy_tx(&deployer, &code, 0)]),
        BlockContext::at_height(1),
    )
    .expect("deploy while the VM runs");
    let contract = derive_contract_id(&deployer.address(), 0, &code);
    let root = db.state_root().expect("root");

    let block = block_of(vec![call_tx(&caller, contract, 0)]);
    for (height, activation) in [(2, VM_NEVER), (9, 10)] {
        let off = BlockContext::at_height(height).with_vm_activation(activation);
        assert!(
            matches!(
                db.apply_block(&block, off),
                Err(NodeError::VmInactive { .. })
            ),
            "height {height}, activation {activation}"
        );
        assert_eq!(db.state_root().expect("root"), root, "nothing moved");
        assert!(
            db.contract_storage(&contract).expect("storage").is_empty(),
            "the module never ran"
        );
    }

    db.apply_block(&block, BlockContext::at_height(10).with_vm_activation(10))
        .expect("active at its height");
    assert_eq!(
        db.get_contract_storage(&contract, b"k").expect("read"),
        Some(1234u32.to_le_bytes().to_vec())
    );
}

#[test]
fn vm_sandbox_escape_key_theft_block_selection_leaves_a_refused_contract_transaction_out() {
    // Under DAG-BFT the block is derived by selection (GAS-9). With the VM
    // off a contract transaction is passed over, and the transfer behind it
    // from another sender still lands: refusing contracts must not stall the
    // block.
    let deployer = generate_signing_key().expect("keygen");
    let payer = generate_signing_key().expect("keygen");
    let (db, _dir) = open_state(&[(deployer.address(), 1_000), (payer.address(), 1_000)]);
    let code = wat::parse_str(WRITER_WAT).expect("wat");
    let mut transfer = Transaction::new(
        vec![],
        vec![TxOutput {
            amount: primitive_types::U256::from(5u64),
            recipient: [7u8; 32],
        }],
        0,
    );
    transfer.sign(&payer, &common::test_chain()).expect("sign");

    let off = BlockContext::at_height(1).with_vm_activation(VM_NEVER);
    let kept = db
        .select_applicable(
            vec![deploy_tx(&deployer, &code, 0), transfer.clone()],
            off,
            target_from_leading_zero_bits(0),
        )
        .expect("select");
    assert_eq!(kept, vec![transfer]);
}

#[test]
fn the_compiled_default_runs_the_vm_from_block_zero() {
    // What every genesis before ADR-181 meant, so a testnet's contracts and
    // every existing contract test keep running unchanged.
    assert_eq!(VM_ACTIVATION_HEIGHT, 0);
    assert!(BlockContext::GENESIS.vm_active());
    assert!(BlockContext::at_height(1).vm_active());
    assert!(
        !BlockContext::at_height(u64::MAX - 1)
            .with_vm_activation(VM_NEVER)
            .vm_active()
    );
}

/// ADR-181: no feature schedule turns the VM on. The VM height is a genesis
/// parameter, so a schedule that activates every dark feature at block zero
/// leaves a genesis's `VM_NEVER` in place.
///
/// The literal names every field: a feature bit added later fails to compile
/// here, and whoever adds a VM bit has to decide this test's assertion again.
#[test]
fn vm_sandbox_escape_key_theft_a_full_feature_schedule_does_not_enable_the_vm() {
    let everything = custom_l1_node::upgrade::FeatureActivations {
        dvp: 0,
        iot: 0,
        threat_intel: 0,
        stateless: 0,
        work_claim: 0,
        htlc_lattice: 0,
        zkml: 0,
        rwa_strict: 0,
    };
    for height in [0, 1, 1_000_000, u64::MAX - 1] {
        let context = BlockContext::at_height(height)
            .with_vm_activation(VM_NEVER)
            .with_features(everything);
        assert!(!context.vm_active(), "height {height}");
        assert_eq!(context.vm_activation, VM_NEVER);
        // In either order.
        let context = BlockContext::at_height(height)
            .with_features(everything)
            .with_vm_activation(VM_NEVER);
        assert!(!context.vm_active(), "height {height}");
    }
}

// ---------------------------------------------------------------------------
// the genesis parameter
// ---------------------------------------------------------------------------

fn config() -> GenesisConfig {
    GenesisConfig {
        chain_id: "l1-testnet-1".to_string(),
        timestamp: 1_756_252_800,
        difficulty_bits: 12,
        pow_limit_bits: 12,
        allocations: vec![Allocation {
            address: hex::encode([1u8; 32]),
            balance: primitive_types::U256::from(1_000_000u64),
        }],
        oracle: None,
        sealed: None,
        treasury: None,
        protocol_upgrades: Vec::new(),
        suite_deprecations: Vec::new(),
        security_council: None,
        shielded_activation_height: None,
        vm_activation_height: None,
        bft: None,
    }
}

#[test]
fn vm_sandbox_escape_key_theft_the_vm_height_is_bound_into_the_genesis_only_when_named() {
    let id = |c: &GenesisConfig| c.genesis_block().expect("block").header.id();
    let unnamed = config();
    let mut zero = config();
    zero.vm_activation_height = Some(0);
    let mut never = config();
    never.vm_activation_height = Some(VM_NEVER);

    assert_eq!(unnamed.vm_activation(), VM_ACTIVATION_HEIGHT);
    assert_eq!(zero.vm_activation(), 0);
    assert_eq!(never.vm_activation(), VM_NEVER);
    assert_ne!(id(&unnamed), id(&never));
    assert_ne!(id(&zero), id(&never));
    assert_ne!(
        id(&unnamed),
        id(&zero),
        "naming it at all is a different genesis"
    );

    // Absent, the JSON is what it was before the field existed, so every
    // existing genesis file keeps its id; named, it survives the round trip.
    assert!(
        !serde_json::to_string(&unnamed)
            .expect("json")
            .contains("vm_activation")
    );
    let parsed: GenesisConfig =
        serde_json::from_str(&serde_json::to_string(&never).expect("json")).expect("parse");
    assert_eq!(id(&parsed), id(&never));

    for bft in [false, true] {
        let mut c = never.clone();
        if bft {
            c.bft = Some(serde_json::from_str(r#"{"validators": []}"#).expect("bft"));
        }
        assert_eq!(c.chain_config().expect("rules").vm_activation, VM_NEVER);
    }
    assert_eq!(
        unnamed.chain_config().expect("rules").vm_activation,
        VM_ACTIVATION_HEIGHT
    );
}

#[test]
fn vm_sandbox_escape_key_theft_a_chain_runs_every_block_under_its_genesis_vm_height() {
    let mut never = config();
    never.vm_activation_height = Some(VM_NEVER);
    let dir = TempDir::new().expect("temp dir");
    let state = Arc::new(StateDB::open(dir.path()).expect("open state"));
    never.seed_state(&state).expect("seed");
    let chain = Chain::open(
        state,
        never.genesis_block().expect("block"),
        ChainConfig::without_pow_verification().with_vm_activation(never.vm_activation()),
    )
    .expect("open");
    for height in [1, 1_000, u64::MAX - 1] {
        assert!(
            !chain.context_at(height).expect("context").vm_active(),
            "height {height}"
        );
    }
}
