//! Mining rewards on a live chain (ADR-044).
//!
//! A valid share is paid from the reserve, never minted; a replayed share, a
//! share for the wrong epoch, a share over the block cap and work that misses
//! the target are all refused; an epoch boundary pays the committee's part,
//! retargets, and anchors the next epoch to the boundary block. Value is
//! conserved throughout.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use custom_l1_node::consensus::U256;
use custom_l1_node::consensus::chain::{Chain, ChainConfig};
use custom_l1_node::core::mining_payload::MiningShare;
use custom_l1_node::core::payload::TxKind;
use custom_l1_node::core::transaction::{Transaction, TxInput, TxOutput};
use custom_l1_node::crypto::dag::Params;
use custom_l1_node::crypto::dag::hashimoto::hashimoto_light;
use custom_l1_node::crypto::dag::registry::{CacheRegistry, DagConfig};
use custom_l1_node::crypto::hybrid::{HybridSigningKey, signing_key_from_seed};
use custom_l1_node::crypto::pow::meets_target;
use custom_l1_node::crypto::validator_keys as keys;
use custom_l1_node::error::NodeError;
use custom_l1_node::genesis::{
    Allocation, BftGenesis, FeesGenesis, GenesisBond, GenesisConfig, StakingGenesis,
};
use custom_l1_node::network::mempool::Mempool;
use custom_l1_node::state::db::StateDB;
use custom_l1_node::state::fees::FEE_COLLECTOR;
use custom_l1_node::state::mining::{DagProfile, MINING_RESERVE, MiningGenesis, share_header};
use tempfile::TempDir;

mod common;

const EPOCH_BLOCKS: u64 = 5;
const RESERVE: u64 = 1_000_000_000;
const EPOCH_REWARD: u64 = 1_000_000;
const TARGET_SHARES: u64 = 10;
/// Easy enough that a test finds a share in a few dozen tries.
const TARGET: [u8; 32] = [0x0f; 32];

fn miner() -> HybridSigningKey {
    signing_key_from_seed(&[0x51; 32]).unwrap()
}

fn mining() -> MiningGenesis {
    MiningGenesis {
        initial_epoch_reward: primitive_types::U256::from(EPOCH_REWARD),
        halving_epochs: 100,
        tail_epoch_reward: primitive_types::U256::zero(),
        miner_share_bps: 7_000,
        target_shares: TARGET_SHARES,
        max_shares_per_block: 2,
        initial_target: hex::encode(TARGET),
        dag: DagProfile::Testing,
    }
}

fn config(mining: Option<MiningGenesis>) -> GenesisConfig {
    let validator = keys::signing_key_from_seed(&[1; 32]).unwrap();
    GenesisConfig {
        chain_id: "mining-live".to_string(),
        timestamp: 1_000_000,
        difficulty_bits: 0,
        pow_limit_bits: 0,
        allocations: vec![Allocation {
            address: hex::encode(MINING_RESERVE),
            balance: primitive_types::U256::from(RESERVE),
        }],
        oracle: None,
        sealed: None,
        treasury: None,
        protocol_upgrades: Vec::new(),
        suite_deprecations: Vec::new(),
        security_council: None,
        shielded_activation_height: None,
        bft: Some(BftGenesis {
            validators: vec![hex::encode(validator.verifying_key().to_bytes())],
            anchor_timeout_ms: 1_000,
            batch_size: 100,
            round_interval_ms: 500,
            staking: Some(StakingGenesis::with_bonds(
                EPOCH_BLOCKS,
                vec![GenesisBond {
                    operator: hex::encode([0x0a; 32]),
                    bond: primitive_types::U256::from(10_000),
                    commission_bps: 0,
                }],
            )),
            fees: Some(FeesGenesis {
                initial_base_fee: primitive_types::U256::one(),
                min_base_fee: primitive_types::U256::one(),
                target_block_bytes: 100_000,
                change_denominator: 8,
            }),
            mining,
        }),
    }
}

fn chain(dir: &TempDir, mining: Option<MiningGenesis>) -> Chain {
    chain_from(dir, &config(mining))
}

fn chain_from(dir: &TempDir, config: &GenesisConfig) -> Chain {
    let state = Arc::new(StateDB::open(dir.path()).unwrap());
    config.seed_state(&state).unwrap();
    common::open_chain(
        state,
        config.genesis_block().unwrap(),
        ChainConfig::without_pow_verification(),
    )
    .unwrap()
}

/// Nonces at or after `from` whose work meets the target, for `epoch`.
fn find_shares(c: &Chain, epoch: u64, from: u64, count: usize) -> Vec<u64> {
    let record = c.state().committed_mining().unwrap().unwrap();
    let header = share_header(
        &common::test_chain().0,
        epoch,
        &record.anchor,
        &miner().address(),
    );
    let registry = CacheRegistry::new(DagConfig {
        params: Params::TESTING,
        activation_height: 0,
        activation_target: [0xff; 32],
    });
    let start = epoch * EPOCH_BLOCKS;
    let cache = registry
        .cache_for_epoch(start / Params::TESTING.epoch_length)
        .unwrap();
    (from..)
        .filter(|&n| meets_target(&hashimoto_light(&cache, &header, n).result, &record.target))
        .take(count)
        .collect()
}

fn share(epoch: u64, nonce: u64, tx_nonce: u64) -> Transaction {
    let mut tx = Transaction::new(vec![], vec![], tx_nonce);
    tx.kind = TxKind::MiningShare(MiningShare { epoch, nonce });
    tx.sign(&miner(), &common::test_chain()).unwrap();
    tx
}

fn balance(c: &Chain, who: &[u8; 32]) -> u64 {
    u64::try_from(c.state().get_account(who).unwrap().balance).expect("test balances fit u64")
}

fn mine(c: &mut Chain, height: u64, txs: Vec<Transaction>) -> Result<(), NodeError> {
    let block = c.candidate_block(1_000_000 + height, txs)?;
    c.insert_block(block).map(|_| ())
}

fn per_share() -> u64 {
    EPOCH_REWARD * 7 / 10 / TARGET_SHARES
}

fn validators_part() -> u64 {
    EPOCH_REWARD - EPOCH_REWARD * 7 / 10
}

/// Mines epoch 0 empty. Mining opens at its boundary, anchored to a block.
fn to_epoch_one(c: &mut Chain) {
    for h in 1..=EPOCH_BLOCKS {
        mine(c, h, Vec::new()).unwrap();
    }
    assert_eq!(c.state().committed_mining().unwrap().unwrap().epoch, 1);
}

const H1: u64 = EPOCH_BLOCKS + 1;

#[test]
fn epoch_zero_work_is_refused_because_its_anchor_was_known_before_launch() {
    let dir = TempDir::new().unwrap();
    let c = chain(&dir, Some(mining()));
    let nonce = find_shares(&c, 0, 0, 1)[0];
    let err = c
        .candidate_block(1_000_001, vec![share(0, nonce, 0)])
        .unwrap_err();
    assert!(matches!(err, NodeError::Mining(_)), "{err:?}");
}

#[test]
fn a_share_is_paid_from_the_reserve_and_a_new_miner_pays_no_fee() {
    let dir = TempDir::new().unwrap();
    let mut c = chain(&dir, Some(mining()));
    to_epoch_one(&mut c);
    let nonce = find_shares(&c, 1, 0, 1)[0];

    mine(&mut c, H1, vec![share(1, nonce, 0)]).unwrap();

    assert_eq!(balance(&c, &miner().address()), per_share());
    assert_eq!(
        balance(&c, &MINING_RESERVE),
        RESERVE - validators_part() - per_share()
    );
    let record = c.state().committed_mining().unwrap().unwrap();
    assert_eq!(
        (record.shares, record.paid),
        (1, maya_ledger_math::Amount::from_u64(per_share()))
    );
}

/// Register `fee-free-bytes-bloat-and-base-fee`: a fee-free share's bytes
/// counted toward the base-fee step, so a producer could fill blocks past
/// target with free shares and raise the price every paying sender owes.
/// The step counts only bytes the base fee priced (ADR-191, FEE-5).
#[test]
fn fee_free_bytes_bloat_and_base_fee_a_free_share_does_not_move_the_base_fee() {
    // The smallest target the fee market accepts, a base fee above its floor,
    // and a share cap high enough that free shares alone overfill the target:
    // the attack as a producer would run it.
    const FEE_TARGET: u64 = 64 * 1024;
    let mut config = config(Some(MiningGenesis {
        max_shares_per_block: TARGET_SHARES,
        ..mining()
    }));
    config.bft.as_mut().unwrap().fees = Some(FeesGenesis {
        initial_base_fee: primitive_types::U256::from(1_000),
        min_base_fee: primitive_types::U256::one(),
        target_block_bytes: FEE_TARGET,
        change_denominator: 8,
    });
    let dir = TempDir::new().unwrap();
    let mut c = chain_from(&dir, &config);
    to_epoch_one(&mut c);

    let one = u64::try_from(share(1, 0, 0).to_bytes().len()).unwrap();
    let count = usize::try_from(FEE_TARGET / one + 1).unwrap();
    assert!(
        u64::try_from(count).unwrap() <= TARGET_SHARES,
        "{count} shares of {one} bytes must fit the cap and the epoch budget"
    );
    let free: Vec<Transaction> = find_shares(&c, 1, 0, count)
        .into_iter()
        .zip(0..)
        .map(|(nonce, tx_nonce)| share(1, nonce, tx_nonce))
        .collect();
    let bytes: u64 = free
        .iter()
        .map(|tx| u64::try_from(tx.to_bytes().len()).unwrap())
        .sum();
    assert!(
        bytes > FEE_TARGET,
        "free shares must overfill the target: {bytes} bytes"
    );
    let parent = c.state().committed_fees().unwrap().unwrap();

    let block = c.candidate_block(1_000_000 + H1, free).unwrap();
    assert_eq!(
        block.transactions.len(),
        count,
        "every free share was included"
    );
    c.insert_block(block).unwrap();

    let after = c.state().committed_fees().unwrap().unwrap();
    assert!(
        parent.next(bytes).base_fee > parent.base_fee,
        "counted, these bytes would raise the base fee"
    );
    assert_eq!(
        after.base_fee,
        parent.next(0).base_fee,
        "a free share's bytes must not step the base fee"
    );
    assert!(after.base_fee < parent.base_fee);
    assert_eq!(
        balance(&c, &miner().address()),
        per_share() * u64::try_from(count).unwrap(),
        "still paid"
    );
}

#[test]
fn the_mempool_admits_a_paying_share_from_an_empty_account_and_refuses_bad_work() {
    let dir = TempDir::new().unwrap();
    let mut c = chain(&dir, Some(mining()));
    to_epoch_one(&mut c);
    let pool = Mempool::new(Arc::clone(c.state()));
    let good = find_shares(&c, 1, 0, 64);
    let miss = (0..).find(|n| !good.contains(n)).unwrap();

    assert!(pool.validate(&share(1, good[0], 0)).is_ok());
    let err = pool.validate(&share(1, miss, 0)).unwrap_err();
    assert!(matches!(err, NodeError::Mining(_)), "{err:?}");
    let err = pool.validate(&share(2, good[0], 0)).unwrap_err();
    assert!(matches!(err, NodeError::Mining(_)), "{err:?}");
}

#[test]
fn a_share_cannot_be_paid_twice() {
    let dir = TempDir::new().unwrap();
    let mut c = chain(&dir, Some(mining()));
    to_epoch_one(&mut c);
    let nonce = find_shares(&c, 1, 0, 1)[0];
    mine(&mut c, H1, vec![share(1, nonce, 0)]).unwrap();

    // Same work, fresh transaction nonce: still the same share.
    let err = c
        .candidate_block(1_000_000 + H1 + 1, vec![share(1, nonce, 1)])
        .unwrap_err();
    assert!(matches!(err, NodeError::Mining(_)), "{err:?}");
}

/// Found on the local mining devnet: once an epoch's miner budget was paid,
/// further shares still landed paying 0, taking block slots fee-free and
/// spending the miner's nonces.
#[test]
fn a_share_past_the_epoch_budget_is_refused_by_pool_and_block() {
    let dir = TempDir::new().unwrap();
    let mut c = chain(
        &dir,
        Some(MiningGenesis {
            target_shares: 2,
            ..mining()
        }),
    );
    to_epoch_one(&mut c);
    let found = find_shares(&c, 1, 0, 3);
    mine(
        &mut c,
        H1,
        vec![share(1, found[0], 0), share(1, found[1], 1)],
    )
    .unwrap();
    let record = c.state().committed_mining().unwrap().unwrap();
    assert_eq!(
        record.share_reward(),
        maya_ledger_math::Amount::from_u64(0),
        "budget spent"
    );

    let late = share(1, found[2], 2);
    let pool = Mempool::new(Arc::clone(c.state()));
    let err = pool.validate(&late).unwrap_err();
    assert!(matches!(err, NodeError::Mining(_)), "{err:?}");
    let err = c
        .candidate_block(1_000_000 + H1 + 1, vec![late])
        .unwrap_err();
    assert!(matches!(err, NodeError::Mining(_)), "{err:?}");
}

/// Security review of the budget refusal: with shares past the budget
/// refused, the share count alone could only ease the target. A budget
/// drained in the epoch's first block must harden the next one.
#[test]
fn a_budget_drained_early_hardens_the_next_epochs_target() {
    let dir = TempDir::new().unwrap();
    let mut c = chain(
        &dir,
        Some(MiningGenesis {
            target_shares: 2,
            ..mining()
        }),
    );
    to_epoch_one(&mut c);
    let found = find_shares(&c, 1, 0, 2);
    mine(
        &mut c,
        H1,
        vec![share(1, found[0], 0), share(1, found[1], 1)],
    )
    .unwrap();
    assert_eq!(
        c.state().committed_mining().unwrap().unwrap().spent_after,
        1
    );
    for h in H1 + 1..=2 * EPOCH_BLOCKS {
        mine(&mut c, h, Vec::new()).unwrap();
    }

    let next = c.state().committed_mining().unwrap().unwrap();
    assert_eq!((next.epoch, next.spent_after), (2, 0));
    // 2 shares in 1 of 5 blocks is demand of 10 against 2: clamped at x4.
    let quarter = U256::from_be_bytes(&TARGET).mul_div_u64(1, 4).unwrap();
    assert_eq!(U256::from_be_bytes(&next.target), quarter);
}

#[test]
fn work_for_another_epoch_or_below_target_is_refused() {
    let dir = TempDir::new().unwrap();
    let mut c = chain(&dir, Some(mining()));
    to_epoch_one(&mut c);
    let good = find_shares(&c, 1, 0, 64);

    let err = c
        .candidate_block(1_000_000 + H1, vec![share(2, good[0], 0)])
        .unwrap_err();
    assert!(matches!(err, NodeError::Mining(_)), "{err:?}");

    let miss = (0..).find(|n| !good.contains(n)).unwrap();
    let err = c
        .candidate_block(1_000_000 + H1, vec![share(1, miss, 0)])
        .unwrap_err();
    assert!(matches!(err, NodeError::Mining(_)), "{err:?}");
}

#[test]
fn a_block_over_the_share_cap_is_refused() {
    let dir = TempDir::new().unwrap();
    let mut c = chain(&dir, Some(mining()));
    to_epoch_one(&mut c);
    let txs = find_shares(&c, 1, 0, 3)
        .iter()
        .zip(0..)
        .map(|(&n, i)| share(1, n, i))
        .collect();
    let err = c.candidate_block(1_000_000 + H1, txs).unwrap_err();
    assert!(matches!(err, NodeError::Mining(_)), "{err:?}");
}

#[test]
fn the_epoch_boundary_pays_the_committee_reanchors_and_prunes_spent_shares() {
    let dir = TempDir::new().unwrap();
    let mut c = chain(&dir, Some(mining()));
    to_epoch_one(&mut c);
    let anchor_one = c.state().committed_mining().unwrap().unwrap().anchor;
    assert_ne!(anchor_one, [0; 32], "anchored to the boundary block");
    let nonce = find_shares(&c, 1, 0, 1)[0];
    mine(&mut c, H1, vec![share(1, nonce, 0)]).unwrap();
    assert_eq!(c.state().committed_seen_shares(1).unwrap(), 1);
    for h in H1 + 1..=2 * EPOCH_BLOCKS {
        mine(&mut c, h, Vec::new()).unwrap();
    }

    let record = c.state().committed_mining().unwrap().unwrap();
    assert_eq!(record.epoch, 2);
    assert_eq!(
        (record.shares, record.paid),
        (0, maya_ledger_math::Amount::ZERO)
    );
    assert_ne!(record.anchor, anchor_one);
    // One share against a target of ten would ease the target, but never past
    // the genesis target.
    assert_eq!(record.target, TARGET);
    assert_eq!(c.state().committed_seen_shares(1).unwrap(), 0, "pruned");
    assert_eq!(
        balance(&c, &MINING_RESERVE),
        RESERVE - 2 * validators_part() - per_share(),
        "the committee's part left the reserve at both boundaries"
    );

    // Work from epoch 1 is worthless now.
    let err = c
        .candidate_block(1_000_100, vec![share(1, nonce, 1)])
        .unwrap_err();
    assert!(matches!(err, NodeError::Mining(_)), "{err:?}");
}

#[test]
fn a_chain_without_mining_refuses_shares() {
    let dir = TempDir::new().unwrap();
    let c = chain(&dir, None);
    let err = c
        .candidate_block(1_000_001, vec![share(0, 0, 0)])
        .unwrap_err();
    assert!(matches!(err, NodeError::Mining(_)), "{err:?}");
}

#[test]
fn mining_without_fees_is_refused_at_genesis() {
    let mut config = config(Some(mining()));
    if let Some(bft) = config.bft.as_mut() {
        bft.fees = None;
    }
    let dir = TempDir::new().unwrap();
    let state = StateDB::open(dir.path()).unwrap();
    assert!(config.seed_state(&state).is_err());
}

#[test]
fn the_work_handed_to_miners_finds_shares_the_chain_pays() {
    let dir = TempDir::new().unwrap();
    let mut c = chain(&dir, Some(mining()));
    to_epoch_one(&mut c);
    let record = c.state().committed_mining().unwrap().unwrap();

    let (header, dag_epoch) = c
        .state()
        .committed_share_work(&record, &miner().address())
        .unwrap();
    let registry = CacheRegistry::new(DagConfig {
        params: Params::TESTING,
        activation_height: 0,
        activation_target: [0xff; 32],
    });
    let cache = registry.cache_for_epoch(dag_epoch).unwrap();
    let nonce = (0..)
        .find(|&n| meets_target(&hashimoto_light(&cache, &header, n).result, &record.target))
        .unwrap();

    assert_eq!(
        nonce,
        find_shares(&c, 1, 0, 1)[0],
        "same header as the chain"
    );
    mine(&mut c, H1, vec![share(1, nonce, 0)]).unwrap();
    assert_eq!(balance(&c, &miner().address()), per_share());

    // Another payee gets another header: work cannot be lifted.
    let (other, _) = c
        .state()
        .committed_share_work(&record, &[0x77; 32])
        .unwrap();
    assert_ne!(other, header);
}

#[test]
fn a_tail_needs_a_reserve_that_pays_it_until_the_last_height() {
    let tailed = MiningGenesis {
        tail_epoch_reward: primitive_types::U256::from(EPOCH_REWARD / 10),
        ..mining()
    };
    let lifetime = tailed
        .record(EPOCH_BLOCKS)
        .unwrap()
        .lifetime_emission()
        .unwrap();
    let lifetime = primitive_types::U256::from_little_endian(&lifetime.to_le_bytes());

    let short = TempDir::new().unwrap();
    let mut config = config(Some(tailed.clone()));
    config.allocations[0].balance = lifetime - 1;
    let state = Arc::new(StateDB::open(short.path()).unwrap());
    let err = config.seed_state(&state).unwrap_err().to_string();
    assert!(err.contains("lifetime emission"), "{err}");

    let funded = TempDir::new().unwrap();
    config.allocations[0].balance = lifetime;
    let state = Arc::new(StateDB::open(funded.path()).unwrap());
    config.seed_state(&state).unwrap();
}

/// One share's work signed under many transaction nonces is still one share:
/// only the first copy can ever be paid, so only the first may be pooled.
/// Before, every copy was admitted fee-free and outside the per-sender cap.
#[test]
fn one_shares_work_under_many_tx_nonces_is_pooled_once() {
    let dir = TempDir::new().unwrap();
    let mut c = chain(&dir, Some(mining()));
    to_epoch_one(&mut c);
    let pool = Mempool::new(Arc::clone(c.state()));
    let good = find_shares(&c, 1, 0, 2);

    assert!(pool.insert(share(1, good[0], 0)).unwrap());
    for tx_nonce in 1..4 {
        let err = pool.insert(share(1, good[0], tx_nonce)).unwrap_err();
        assert!(matches!(err, NodeError::MempoolRejected(_)), "{err:?}");
    }
    // Different work under the next nonce is a different share.
    assert!(pool.insert(share(1, good[1], 1)).unwrap());
    assert_eq!(pool.len(), 2);
}

/// A share is executed at its exact nonce like any transaction, so one that
/// leaves a gap can never run and would only be re-proposed fee-free: it
/// waits, unproposed, until the gap fills, and past the window it is refused.
#[test]
fn a_share_whose_nonce_leaves_a_gap_waits_unproposed() {
    let dir = TempDir::new().unwrap();
    let mut c = chain(&dir, Some(mining()));
    to_epoch_one(&mut c);
    let pool = Mempool::new(Arc::clone(c.state()));
    let good = find_shares(&c, 1, 0, 2);

    assert!(pool.insert(share(1, good[0], 1)).unwrap());
    assert_eq!((pool.len(), pool.queued_len()), (0, 1));
    let far = custom_l1_node::network::mempool::MAX_NONCE_AHEAD + 1;
    let err = pool.insert(share(1, good[0], far)).unwrap_err();
    assert!(matches!(err, NodeError::MempoolRejected(_)), "{err:?}");

    assert!(pool.insert(share(1, good[1], 0)).unwrap());
    assert_eq!((pool.len(), pool.queued_len()), (2, 0), "the gap is filled");
}

/// A pooled share's work was hashed at admission and cannot go bad, so the
/// per-round prune on the BFT consensus task must not hash it again: a pool
/// of shares past the block's share cap would otherwise cost every validator
/// ~2 ms per share every round (review of #653).
#[test]
fn pruning_dropped_shares_does_not_hash_their_work_again() {
    let dir = TempDir::new().unwrap();
    let mut c = chain(&dir, Some(mining()));
    to_epoch_one(&mut c);
    let pool = Mempool::new(Arc::clone(c.state()));
    let good = find_shares(&c, 1, 0, 3);
    let txs: Vec<Transaction> = (0u64..)
        .zip(&good)
        .map(|(tx_nonce, &work)| share(1, work, tx_nonce))
        .collect();
    for tx in &txs {
        assert!(pool.insert(tx.clone()).unwrap());
    }

    let before = c.state().share_proofs();
    let ids: Vec<_> = txs.iter().map(Transaction::txid).collect();
    assert_eq!(pool.prune_invalid(&ids), 0, "every share can still pay");
    assert_eq!(c.state().share_proofs(), before, "the prune re-hashed work");
    assert_eq!(pool.len(), 3);
}

/// The cheap share rules still prune: once the epoch closes, a pooled share
/// for it can never pay, and it goes without its work being hashed.
#[test]
fn a_dropped_share_from_a_closed_epoch_is_pruned_without_hashing() {
    let dir = TempDir::new().unwrap();
    let mut c = chain(&dir, Some(mining()));
    to_epoch_one(&mut c);
    let pool = Mempool::new(Arc::clone(c.state()));
    let work = find_shares(&c, 1, 0, 1)[0];
    let tx = share(1, work, 0);
    assert!(pool.insert(tx.clone()).unwrap());
    for h in H1..=2 * EPOCH_BLOCKS {
        mine(&mut c, h, Vec::new()).unwrap();
    }
    assert_eq!(c.state().committed_mining().unwrap().unwrap().epoch, 2);

    let before = c.state().share_proofs();
    assert_eq!(pool.prune_invalid(&[tx.txid()]), 1);
    assert_eq!(c.state().share_proofs(), before);
    assert!(pool.is_empty());
}

#[test]
fn the_mempool_charges_a_share_that_names_an_input_the_base_fee() {
    // Valid epoch and work, but an input the share spends: it is not
    // fee-free, so admission refuses it for the fee, as the block would.
    let dir = TempDir::new().unwrap();
    let mut c = chain(&dir, Some(mining()));
    to_epoch_one(&mut c);
    let pool = Mempool::new(Arc::clone(c.state()));
    let good = find_shares(&c, 1, 0, 64);

    let mut tx = Transaction::new(
        vec![TxInput {
            prev_tx: [0; 32],
            index: 0,
        }],
        vec![],
        0,
    );
    tx.kind = TxKind::MiningShare(MiningShare {
        epoch: 1,
        nonce: good[0],
    });
    tx.sign(&miner(), &common::test_chain()).unwrap();

    let err = pool.validate(&tx).unwrap_err();
    assert!(matches!(err, NodeError::FeeTooLow { .. }), "{err:?}");
}

#[test]
fn a_block_refuses_a_share_that_names_an_input_without_its_base_fee() {
    // The executor applies the same rule as the pool: only a share with no
    // inputs and no outputs is exempt from the base fee.
    let dir = TempDir::new().unwrap();
    let mut c = chain(&dir, Some(mining()));
    to_epoch_one(&mut c);
    let good = find_shares(&c, 1, 0, 1);

    let mut tx = Transaction::new(
        vec![TxInput {
            prev_tx: [0; 32],
            index: 0,
        }],
        vec![],
        0,
    );
    tx.kind = TxKind::MiningShare(MiningShare {
        epoch: 1,
        nonce: good[0],
    });
    tx.sign(&miner(), &common::test_chain()).unwrap();

    let err = c.candidate_block(1_000_000 + H1, vec![tx]).unwrap_err();
    assert!(matches!(err, NodeError::FeeTooLow { .. }), "{err:?}");
}

/// A share that pays `outputs`, so it is not fee-free (FEE-8).
fn paying_share(epoch: u64, nonce: u64, tx_nonce: u64, outputs: Vec<TxOutput>) -> Transaction {
    let mut tx = Transaction::new(vec![], outputs, tx_nonce);
    tx.kind = TxKind::MiningShare(MiningShare { epoch, nonce });
    tx.sign(&miner(), &common::test_chain()).unwrap();
    tx
}

fn to_collector(amount: u64) -> TxOutput {
    TxOutput {
        amount: primitive_types::U256::from(amount),
        recipient: FEE_COLLECTOR,
    }
}

/// The base fee a one-output paying share owes at this chain's base fee of 1
/// per byte. The encoding's size does not depend on the amount.
fn paying_share_due() -> u64 {
    u64::try_from(
        paying_share(1, 0, 1, vec![to_collector(0)])
            .to_bytes()
            .len(),
    )
    .unwrap()
}

/// Funds the miner by paying it one free share at `H1`, and returns the work
/// nonces found for epoch 1 (the first already spent).
fn fund_miner(c: &mut Chain) -> Vec<u64> {
    to_epoch_one(c);
    let good = find_shares(c, 1, 0, 64);
    mine(c, H1, vec![share(1, good[0], 0)]).unwrap();
    assert_eq!(balance(c, &miner().address()), per_share());
    good
}

/// A share that pays its fee takes the general admission path, but it is
/// only worth pooling if it would pay: one with junk work could never
/// execute and would be re-proposed every round (#584 review).
#[test]
fn a_share_that_pays_a_fee_is_still_refused_at_admission_for_junk_work() {
    let dir = TempDir::new().unwrap();
    let mut c = chain(&dir, Some(mining()));
    let good = fund_miner(&mut c);
    let pool = Mempool::new(Arc::clone(c.state()));
    let miss = (0..).find(|n| !good.contains(n)).unwrap();
    let due = paying_share_due();

    let paid = paying_share(1, good[1], 1, vec![to_collector(due)]);
    pool.validate(&paid).unwrap();
    let junk = paying_share(1, miss, 1, vec![to_collector(due)]);
    let err = pool.validate(&junk).unwrap_err();
    assert!(matches!(err, NodeError::Mining(_)), "{err:?}");
    let spent = paying_share(1, good[0], 1, vec![to_collector(due)]);
    let err = pool.validate(&spent).unwrap_err();
    assert!(matches!(err, NodeError::Mining(_)), "{err:?}");
}

/// The prune applies the share rules to a paying share too: once its epoch
/// closes it can never pay, though its fee and balance still pass.
#[test]
fn a_pooled_paying_share_from_a_closed_epoch_is_pruned() {
    let dir = TempDir::new().unwrap();
    let mut c = chain(&dir, Some(mining()));
    let good = fund_miner(&mut c);
    let pool = Mempool::new(Arc::clone(c.state()));
    let tx = paying_share(1, good[1], 1, vec![to_collector(paying_share_due())]);
    assert!(pool.insert(tx.clone()).unwrap());
    for h in H1 + 1..=2 * EPOCH_BLOCKS {
        mine(&mut c, h, Vec::new()).unwrap();
    }
    assert_eq!(c.state().committed_mining().unwrap().unwrap().epoch, 2);

    let before = c.state().share_proofs();
    assert_eq!(pool.prune_invalid(&[tx.txid()]), 1);
    assert_eq!(c.state().share_proofs(), before);
    assert!(pool.is_empty());
}

/// `charge_fee` itself, which the FEE-8 vectors do not replay: a paying share
/// one unit short of its base fee, or paying it to anyone but the collector,
/// fails its block; one paying exactly the base fee is executed and paid.
#[test]
fn a_block_charges_a_paying_share_exactly_its_base_fee_at_the_collector() {
    let dir = TempDir::new().unwrap();
    let mut c = chain(&dir, Some(mining()));
    let good = fund_miner(&mut c);
    let due = paying_share_due();
    let at = 1_000_000 + H1 + 1;

    let short = paying_share(1, good[1], 1, vec![to_collector(due - 1)]);
    let err = c.candidate_block(at, vec![short]).unwrap_err();
    assert!(matches!(err, NodeError::FeeTooLow { .. }), "{err:?}");
    let elsewhere = TxOutput {
        amount: primitive_types::U256::from(due),
        recipient: [0x77; 32],
    };
    let misdirected = paying_share(1, good[1], 1, vec![elsewhere]);
    let err = c.candidate_block(at, vec![misdirected]).unwrap_err();
    assert!(matches!(err, NodeError::FeeTooLow { .. }), "{err:?}");

    let exact = paying_share(1, good[1], 1, vec![to_collector(due)]);
    mine(&mut c, H1 + 1, vec![exact]).unwrap();
    assert_eq!(balance(&c, &miner().address()), 2 * per_share() - due);
}
