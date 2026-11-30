//! Block bytes and transaction count move by vote, inside compiled ceilings
//! (ADR-155 §3, B1 and NEW-4), and the bounds that contradicted them agree
//! (the epoch sync bound, the contract-code decoder).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use custom_l1_node::consensus::bft::certsync;
use custom_l1_node::core::block::{Block, BlockHeader};
use custom_l1_node::core::payload::{ContractDeploy, TxKind};
use custom_l1_node::core::transaction::Transaction;
use custom_l1_node::crypto::pow::target_from_leading_zero_bits;
use custom_l1_node::error::NodeError;
use custom_l1_node::governance::ParameterTable;
use custom_l1_node::state::{BlockContext, StateDB};
use maya_dex::Amount;
use maya_fee_market::limits::{BLOCK_BYTES_CEILING, BLOCK_TXS_CEILING, MAX_BLOCK_BYTES};
use maya_governance::params::ParameterKey;
use tempfile::TempDir;

mod common;

fn header() -> BlockHeader {
    BlockHeader {
        version: 0,
        prev_hash: [0; 32],
        state_root: [0; 32],
        timestamp: 1_790_000_001,
        nonce: 0,
        difficulty_target: target_from_leading_zero_bits(0),
        tx_root: [0; 32],
    }
}

#[test]
fn block_bytes_and_transaction_count_are_governed_under_compiled_ceilings() {
    let bytes = ParameterKey::from_tag(21).unwrap();
    let count = ParameterKey::from_tag(22).unwrap();
    assert_eq!(bytes, ParameterKey::BlockMaxBytes);
    assert_eq!(count, ParameterKey::BlockMaxTransactions);
    // Today's cap is the starting value; the ceiling is the most a vote can set.
    assert_eq!(bytes.bounds().default, Amount::from_u64(MAX_BLOCK_BYTES));
    assert_eq!(bytes.bounds().max, Amount::from_u64(BLOCK_BYTES_CEILING));
    assert_eq!(count.bounds().max, Amount::from_u64(BLOCK_TXS_CEILING));
    const {
        assert!(
            BLOCK_BYTES_CEILING > MAX_BLOCK_BYTES,
            "room above today's cap"
        );
        assert!(BLOCK_TXS_CEILING > 65_536, "room above the old decoder cap");
    }
    // Both decide which blocks are valid, so both wait for the validity lead.
    assert!(bytes.is_validity_rule() && count.is_validity_rule());
    // The governance crate restates the ceilings (it has no dependencies);
    // the two must agree.
    assert_eq!(
        maya_governance::params::BLOCK_BYTES_CEILING,
        BLOCK_BYTES_CEILING
    );
}

#[test]
fn a_block_of_more_than_65536_transactions_decodes() {
    use custom_l1_node::core::suite_tx::SuiteAuth;
    use maya_crypto_pq::suite::SuiteId;
    // The smallest frame that decodes, an unsigned suite-tagged transaction
    // with a 32-byte key: 65,537 of them fit the byte ceiling, which the
    // decoder refuses past before reading a count (PR #702 review).
    let mut small = Transaction::new(vec![], vec![], 0);
    small.suite_auth = Some(Box::new(SuiteAuth {
        suite: SuiteId::Ed25519,
        public_key: vec![0; 32],
        signature: None,
    }));
    let txs = vec![small; 65_537];
    // The decoder's count bound follows the byte ceiling, not a fixed 65,536;
    // whether a block this large is valid is the byte and count caps' call.
    let bytes = Block::new(header(), txs).to_bytes();
    let back = Block::from_bytes(&bytes).unwrap();
    assert_eq!(back.transactions.len(), 65_537);
}

#[test]
fn a_block_over_the_governed_transaction_count_is_refused_where_it_is_staged() {
    let dir = TempDir::new().unwrap();
    let db = StateDB::open(dir.path()).unwrap();
    common::bind(&db);
    // A table that lowers the count to two, as a passed vote would.
    let table = ParameterTable::new().with(ParameterKey::BlockMaxTransactions, Amount::from_u64(2));
    db.raw_put_for_test(b"g:params", &table.encode()).unwrap();
    let txs: Vec<Transaction> = (0..3u64)
        .map(|n| Transaction::new(vec![], vec![], n))
        .collect();
    let refused = db.apply_block(&Block::new(header(), txs), BlockContext::at_height(1));
    assert!(
        matches!(
            refused,
            Err(NodeError::BlockTooManyTransactions { count: 3, cap: 2 })
        ),
        "{refused:?}"
    );
}

#[test]
fn a_block_over_the_governed_byte_cap_is_refused_where_it_is_staged() {
    let dir = TempDir::new().unwrap();
    let db = StateDB::open(dir.path()).unwrap();
    common::bind(&db);
    let floor = ParameterKey::BlockMaxBytes.bounds().min;
    let table = ParameterTable::new().with(ParameterKey::BlockMaxBytes, floor);
    db.raw_put_for_test(b"g:params", &table.encode()).unwrap();
    // Unsigned transactions are enough: the size check runs before any other.
    let block = Block::new(header(), between_floor_and_start());
    assert!((block.to_bytes().len() as u64) < MAX_BLOCK_BYTES);
    assert!(Amount::from_u64(block.to_bytes().len() as u64) > floor);
    let refused = db.apply_block(&block, BlockContext::at_height(1));
    assert!(
        matches!(refused, Err(NodeError::BlockTooLarge { .. })),
        "{refused:?}"
    );
}

/// Deployments (unsigned: size is judged before signatures) whose block is
/// over the lowest byte cap a vote can set and under the starting 5 MiB, each
/// module within the compiled 512 KiB module ceiling.
fn between_floor_and_start() -> Vec<Transaction> {
    let filler = vec![0u8; 480_000];
    (0..9u64)
        .map(|n| {
            Transaction::with_kind(
                TxKind::DeployContract(ContractDeploy {
                    code: filler.clone(),
                }),
                n,
            )
        })
        .collect()
}

#[test]
fn a_side_branch_block_is_not_judged_by_the_caps_at_this_nodes_tip() {
    use custom_l1_node::consensus::{Chain, ChainConfig, InsertOutcome};
    use std::sync::Arc;
    let dir = TempDir::new().unwrap();
    let state = Arc::new(StateDB::open(dir.path()).unwrap());
    let genesis = Block::new(header(), vec![]);
    let mut chain: Chain =
        common::open_chain(state, genesis, ChainConfig::without_pow_verification()).unwrap();
    let genesis_id = chain.genesis();
    let child = |chain: &Chain, timestamp: u64, txs: Vec<Transaction>| {
        let mut h = header();
        h.prev_hash = genesis_id;
        h.timestamp = timestamp;
        h.difficulty_target = chain.next_target(&genesis_id).unwrap();
        Block::new(h, txs)
    };
    let mut tip = child(&chain, 1_790_000_015, vec![]);
    tip.header.state_root = chain
        .state()
        .preview_root(&tip, BlockContext::at_height(1))
        .unwrap();
    chain.insert_block(tip).unwrap();
    // A vote lowering the byte cap is now in force at this node's tip, not at
    // genesis, which the competing block below extends.
    let floor = ParameterKey::BlockMaxBytes.bounds().min;
    let table = ParameterTable::new().with(ParameterKey::BlockMaxBytes, floor);
    chain
        .state()
        .raw_put_for_test(b"g:params", &table.encode())
        .unwrap();
    let rival = child(&chain, 1_790_000_016, between_floor_and_start());
    let len = rival.to_bytes().len() as u64;
    assert!(len < MAX_BLOCK_BYTES && Amount::from_u64(len) > floor);
    let id = rival.header.id();
    // Valid against its own parent's caps, so every node, wherever its tip is,
    // holds it; staging judges it against the parent's table if it is applied.
    assert_eq!(
        chain.insert_block(rival),
        Ok(InsertOutcome::SideBranch { id })
    );
}

#[test]
fn a_block_over_the_compiled_ceiling_is_refused_at_admission() {
    use custom_l1_node::consensus::{Chain, ChainConfig};
    use std::sync::Arc;
    let dir = TempDir::new().unwrap();
    let state = Arc::new(StateDB::open(dir.path()).unwrap());
    let genesis = Block::new(header(), vec![]);
    let mut chain: Chain =
        common::open_chain(state, genesis, ChainConfig::without_pow_verification()).unwrap();
    let genesis_id = chain.genesis();
    // A tip already in place, so the block below is a side branch: without
    // the arrival check it would be stored and never staged, and nothing
    // after admission would refuse it (PR #702 review).
    let mut tip_header = header();
    tip_header.prev_hash = genesis_id;
    tip_header.timestamp = 1_790_000_014;
    tip_header.difficulty_target = chain.next_target(&genesis_id).unwrap();
    let mut tip = Block::new(tip_header, vec![]);
    tip.header.state_root = chain
        .state()
        .preview_root(&tip, BlockContext::at_height(1))
        .unwrap();
    chain.insert_block(tip).unwrap();
    let mut h = header();
    h.prev_hash = genesis_id;
    h.timestamp = 1_790_000_015;
    h.difficulty_target = chain.next_target(&genesis_id).unwrap();
    // More bytes than any vote could allow: refused before it is stored or
    // waits anywhere, whatever any table says.
    let module = vec![0u8; 512 * 1024];
    let txs: Vec<Transaction> = (0..15u64)
        .map(|n| {
            Transaction::with_kind(
                TxKind::DeployContract(ContractDeploy {
                    code: module.clone(),
                }),
                n,
            )
        })
        .collect();
    let block = Block::new(h, txs);
    assert!(block.to_bytes().len() as u64 > BLOCK_BYTES_CEILING);
    let id = block.header.id();
    let refused = chain.insert_block(block);
    assert!(
        matches!(
            refused,
            Err(NodeError::BlockTooLarge {
                cap: BLOCK_BYTES_CEILING,
                ..
            })
        ),
        "{refused:?}"
    );
    assert!(!chain.contains(&id), "refused before it is stored");
    assert!(!chain.state().has_body(&id).unwrap());
}

#[test]
fn a_contract_of_the_governed_module_ceiling_decodes() {
    let ceiling = ParameterKey::VmMaxModuleBytes
        .bounds()
        .max
        .saturating_to_u64();
    let code = vec![0u8; usize::try_from(ceiling).unwrap()];
    let tx = Transaction::with_kind(TxKind::DeployContract(ContractDeploy { code }), 0);
    let back = Transaction::from_bytes(&tx.to_bytes()).unwrap();
    assert_eq!(
        back, tx,
        "a module the vote range allows is one every node can read"
    );
}

#[test]
fn the_epoch_sync_bound_holds_a_full_mainnet_epoch_at_the_ceiling() {
    // 3,600 blocks a mainnet epoch (`staking.epoch_blocks`).
    let epoch_blocks = 3_600;
    assert!(certsync::max_epoch_bytes(epoch_blocks) >= epoch_blocks * BLOCK_BYTES_CEILING);
    // The old fixed bound was 4 GiB: 3,600 blocks at today's 5 MiB alone are 17.58 GiB.
    assert!(certsync::max_epoch_bytes(epoch_blocks) > 4 << 30);
}

#[test]
fn the_lowest_byte_cap_a_vote_can_set_still_holds_the_largest_transaction() {
    use custom_l1_node::core::block::block_wire_len;
    use custom_l1_node::core::transaction::MAX_TX_BYTES;
    let floor = ParameterKey::BlockMaxBytes.bounds().min.saturating_to_u64();
    assert!(block_wire_len([MAX_TX_BYTES]) <= floor);
    // And the contract decoder reads the top of the module range, no more.
    assert_eq!(
        custom_l1_node::core::payload::MAX_CONTRACT_CODE as u64,
        ParameterKey::VmMaxModuleBytes
            .bounds()
            .max
            .saturating_to_u64()
    );
}

/// Selection under governed caps (PR #702 review): every selection test ran
/// on the default table, so a selection that read the compiled 5 MiB again,
/// or ignored the count, would have passed. Under DAG-BFT the selection
/// decides the block, so it is consensus.
mod governed_selection {
    use super::*;
    use custom_l1_node::core::block::block_wire_len;
    use custom_l1_node::core::transaction::TxOutput;
    use custom_l1_node::crypto::hybrid::{HybridSigningKey, generate_signing_key};
    use custom_l1_node::state::Account;
    use primitive_types::U256;

    const BOB: [u8; 32] = [0xB0; 32];
    /// Outputs that take a transfer to about 1.5 MB: three of them are over
    /// the byte floor and under the starting 5 MiB.
    const WIDE: usize = 23_000;

    fn senders(db: &StateDB, count: usize) -> Vec<HybridSigningKey> {
        (0..count)
            .map(|_| {
                let key = generate_signing_key().unwrap();
                db.put_account(
                    &key.address(),
                    &Account {
                        balance: U256::from(1_000_000_000_000u64),
                        nonce: 0,
                    },
                )
                .unwrap();
                key
            })
            .collect()
    }

    /// A signed transfer of `outputs` one-unit outputs: a wide one reaches a
    /// megabyte with one signature, so a block over the byte floor is cheap.
    fn transfer(key: &HybridSigningKey, nonce: u64, outputs: usize) -> Transaction {
        let outputs = (0..outputs)
            .map(|_| TxOutput {
                amount: U256::from(1u64),
                recipient: BOB,
            })
            .collect();
        let mut tx = Transaction::new(vec![], outputs, nonce);
        tx.sign(key, &common::test_chain()).unwrap();
        tx
    }

    fn wire(txs: &[Transaction]) -> u64 {
        block_wire_len(txs.iter().map(|t| t.to_bytes().len()))
    }

    fn ids(txs: &[Transaction]) -> Vec<[u8; 32]> {
        txs.iter().map(Transaction::txid).collect()
    }

    fn set_caps(db: &StateDB, max_bytes: Option<Amount>, max_txs: Option<u64>) {
        let mut table = ParameterTable::new();
        if let Some(bytes) = max_bytes {
            table = table.with(ParameterKey::BlockMaxBytes, bytes);
        }
        if let Some(count) = max_txs {
            table = table.with(ParameterKey::BlockMaxTransactions, Amount::from_u64(count));
        }
        db.raw_put_for_test(b"g:params", &table.encode()).unwrap();
    }

    #[test]
    fn selection_keeps_to_a_lowered_byte_cap_and_the_block_applies() {
        let dir = TempDir::new().unwrap();
        let db = StateDB::open(dir.path()).unwrap();
        common::bind(&db);
        let txs: Vec<Transaction> = senders(&db, 3)
            .iter()
            .map(|k| transfer(k, 0, WIDE))
            .collect();
        let floor = ParameterKey::BlockMaxBytes.bounds().min;
        let all = wire(&txs);
        assert!(
            Amount::from_u64(all) > floor && all < MAX_BLOCK_BYTES,
            "{all}"
        );
        let target = target_from_leading_zero_bits(0);

        // At the starting cap all three fit.
        let kept = db
            .select_applicable(txs.clone(), BlockContext::at_height(1), target)
            .unwrap();
        assert_eq!(kept.len(), 3);

        set_caps(&db, Some(floor), None);
        let kept = db
            .select_applicable(txs.clone(), BlockContext::at_height(1), target)
            .unwrap();
        assert_eq!(ids(&kept), ids(&txs[..2]), "the third waits");
        assert!(Amount::from_u64(wire(&kept)) <= floor);
        db.apply_block(&Block::new(header(), kept), BlockContext::at_height(1))
            .unwrap();
    }

    #[test]
    fn selection_stops_at_a_lowered_transaction_count_and_the_block_applies() {
        let dir = TempDir::new().unwrap();
        let db = StateDB::open(dir.path()).unwrap();
        common::bind(&db);
        let user = senders(&db, 1).remove(0);
        let txs: Vec<Transaction> = (0..3).map(|n| transfer(&user, n, 1)).collect();
        let target = target_from_leading_zero_bits(0);
        set_caps(&db, None, Some(2));
        let kept = db
            .select_applicable(txs.clone(), BlockContext::at_height(1), target)
            .unwrap();
        assert_eq!(ids(&kept), ids(&txs[..2]));
        db.apply_block(&Block::new(header(), kept), BlockContext::at_height(1))
            .unwrap();
    }

    /// A one-vertex sub-DAG at `round` carrying `payloads` in order.
    fn sub_dag_of(round: u64, payloads: Vec<Vec<u8>>) -> maya_dag_bft::SubDag {
        use maya_dag_bft::{Certificate, Vertex};
        let anchor = Certificate {
            vertex: Vertex {
                epoch: 0,
                round,
                author: 0,
                timestamp_ms: (1_000_001 + round) * 1_000,
                parents: Vec::new(),
                batch: payloads,
            },
            votes: Vec::new(),
            signatures: Vec::new(),
        };
        maya_dag_bft::SubDag {
            anchor: anchor.clone(),
            certificates: vec![anchor],
        }
    }

    #[test]
    fn a_dag_bft_block_follows_the_governed_byte_cap_and_its_decode_budget() {
        use custom_l1_node::consensus::bft::builder::{
            DECODE_BUDGET, decode_budget, decode_fair_within,
        };
        use custom_l1_node::consensus::{Chain, ChainConfig};
        use std::sync::Arc;
        let dir = TempDir::new().unwrap();
        let state = Arc::new(StateDB::open(dir.path()).unwrap());
        let mut genesis = Block::new(header(), vec![]);
        genesis.header.timestamp = 1_000_000;
        let mut chain: Chain = common::open_chain(state, genesis, ChainConfig::dag_bft()).unwrap();
        let keys = senders(chain.state(), 3);
        let a = transfer(&keys[0], 0, WIDE);
        let b = transfer(&keys[1], 0, WIDE);
        let small = transfer(&keys[2], 0, 1);
        // Undecodable bytes ahead of them: charged to the decode budget, never
        // in a block.
        let junk = vec![0xff; 3_500_000];
        let sub_dag = sub_dag_of(2, vec![junk, a.to_bytes(), b.to_bytes(), small.to_bytes()]);
        let floor = ParameterKey::BlockMaxBytes.bounds().min;
        set_caps(chain.state(), Some(floor), None);

        // The starting budget decodes all three transfers, and the floor cap
        // would then keep `a`, `b` and `small`; the floor's own budget stops
        // the walk at `b`, so only `a` can be in the block.
        let (at_start, _) = decode_fair_within(&sub_dag, 1, DECODE_BUDGET);
        assert_eq!(at_start.len(), 3);
        let (at_floor, _) =
            decode_fair_within(&sub_dag, 1, decode_budget(floor.saturating_to_u64()));
        assert_eq!(ids(&at_floor), ids(std::slice::from_ref(&a)));

        let block = custom_l1_node::consensus::bft::build_block(&chain, &sub_dag, 1).unwrap();
        assert_eq!(ids(&block.transactions), ids(std::slice::from_ref(&a)));
        assert!(Amount::from_u64(block.to_bytes().len() as u64) <= floor);
        chain.insert_block(block).unwrap();
    }
}
