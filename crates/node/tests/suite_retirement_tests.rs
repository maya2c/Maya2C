//! Zero-downtime suite retirement (ADR-199), through the node's own state
//! transition: recovery commitments, rotation, the bounded per-block sweep
//! and the vault only the committed key opens.
//!
//! The retired suite is ML-DSA-65 (`0x10`) on an emergency schedule; the
//! upgraded keys are ML-DSA-87 (`0x11`). Blocks are applied straight to a
//! bound `StateDB` at the heights under test, so the sunset is reached without
//! running the 259,200 blocks in between (`sunset_tests.rs` does that).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use custom_l1_node::core::retirement_payload::{RecoveryKey, RetirementAction};
use custom_l1_node::core::{Block, BlockHeader, Transaction, TxKind, TxOutput};
use custom_l1_node::crypto::pow::target_from_leading_zero_bits;
use custom_l1_node::crypto::suites::{SuiteSunset, SuiteSunsets, suite_address};
use custom_l1_node::state::retirement::SWEEP_BUDGET_PER_BLOCK;
use custom_l1_node::state::{Account, Address, BlockContext, StateDB};
use maya_crypto_pq::agility::MIN_EMERGENCY_WINDOW;
use maya_crypto_pq::suite::{MasterSeed, MlDsa65, MlDsa87, SignatureSuite, SuiteId};
use primitive_types::U256;
use tempfile::TempDir;

mod common;

const FUNDS: u64 = 10_000;
/// Deprecation height. Heights below it see `0x10` as active.
const ANNOUNCED: u64 = 10;
/// First height at which `0x10` no longer signs.
const SUNSET: u64 = ANNOUNCED + MIN_EMERGENCY_WINDOW;

fn schedule() -> SuiteSunsets {
    SuiteSunsets::new(&[SuiteSunset {
        suite: SuiteId::MlDsa65,
        announced_at: ANNOUNCED,
        sunset_height: SUNSET,
        emergency: true,
    }])
    .unwrap()
}

/// A key of either suite, with the address it controls.
enum Key {
    Old(<MlDsa65 as SignatureSuite>::SigningKey),
    New(<MlDsa87 as SignatureSuite>::SigningKey),
}

impl Key {
    fn old(seed: u8) -> Self {
        Self::Old(MlDsa65::signing_key_from_seed(&MasterSeed::from_bytes(
            [seed; 32],
        )))
    }

    fn new(seed: u8) -> Self {
        Self::New(MlDsa87::signing_key_from_seed(&MasterSeed::from_bytes(
            [seed; 32],
        )))
    }

    fn address(&self) -> Address {
        match self {
            Self::Old(k) => suite_address(SuiteId::MlDsa65, &MlDsa65::public_key(k)),
            Self::New(k) => suite_address(SuiteId::MlDsa87, &MlDsa87::public_key(k)),
        }
    }

    fn recovery(&self) -> RecoveryKey {
        let suite = match self {
            Self::Old(_) => SuiteId::MlDsa65,
            Self::New(_) => SuiteId::MlDsa87,
        };
        RecoveryKey {
            suite,
            commitment: self.address(),
        }
    }

    fn sign(&self, mut tx: Transaction) -> Transaction {
        let chain = common::test_chain();
        match self {
            Self::Old(k) => tx.sign_with_suite::<MlDsa65>(k, &chain),
            Self::New(k) => tx.sign_with_suite::<MlDsa87>(k, &chain),
        }
        .unwrap();
        tx
    }
}

struct Chain {
    db: StateDB,
    _dir: TempDir,
}

impl Chain {
    fn new(funded: &[Address]) -> Self {
        let dir = TempDir::new().unwrap();
        let db = StateDB::open(dir.path()).unwrap();
        common::bind(&db);
        for a in funded {
            db.put_account(
                a,
                &Account {
                    balance: U256::from(FUNDS),
                    nonce: 0,
                },
            )
            .unwrap();
        }
        Self { db, _dir: dir }
    }

    /// Applies `txs` as the block at `height`; `Err` if it is refused.
    fn block(
        &self,
        height: u64,
        sunsets: SuiteSunsets,
        txs: Vec<Transaction>,
    ) -> Result<[u8; 32], String> {
        let block = Block::new(
            BlockHeader {
                version: 0,
                prev_hash: [0; 32],
                state_root: [0; 32],
                timestamp: 1_790_000_000 + height,
                nonce: 0,
                difficulty_target: target_from_leading_zero_bits(0),
                tx_root: [0; 32],
            },
            txs,
        );
        let context = BlockContext::at_height(height).with_suite_sunsets(sunsets);
        self.db
            .apply_block(&block, context)
            .map_err(|e| e.to_string())
    }

    fn at(&self, height: u64, txs: Vec<Transaction>) -> Result<[u8; 32], String> {
        self.block(height, schedule(), txs)
    }

    fn balance(&self, a: &Address) -> u64 {
        self.db.get_account(a).unwrap().balance.as_u64()
    }

    fn nonce(&self, a: &Address) -> u64 {
        self.db.get_account(a).unwrap().nonce
    }

    fn vaulted(&self, a: &Address) -> Option<u64> {
        self.db
            .committed_retirement_entry(a)
            .unwrap()
            .map(|e| e.balance.as_u64())
    }

    fn action(&self, key: &Key, action: RetirementAction) -> Transaction {
        let tx = Transaction::with_kind(
            TxKind::Retirement(Box::new(action)),
            self.nonce(&key.address()),
        );
        key.sign(tx)
    }

    fn pay(&self, key: &Key, to: Address, amount: u64) -> Transaction {
        self.pay_next(key, to, amount, 0)
    }

    /// A payment `ahead` transactions after the sender's committed nonce, for
    /// a second transaction from one sender in the same block.
    fn pay_next(&self, key: &Key, to: Address, amount: u64, ahead: u64) -> Transaction {
        let tx = Transaction::new(
            vec![],
            vec![TxOutput {
                amount: U256::from(amount),
                recipient: to,
            }],
            self.nonce(&key.address()) + ahead,
        );
        key.sign(tx)
    }

    /// Invariant 25: every key the retirement layer wrote is under the root.
    fn assert_covered(&self) {
        let keys = self.db.uncovered_keys().unwrap();
        assert!(keys.is_empty(), "uncovered: {keys:?}");
    }
}

#[test]
fn with_no_sunset_scheduled_the_sweep_is_a_no_op() {
    let alice = Key::old(1);
    let alice_new = Key::new(2);
    let chain = Chain::new(&[alice.address()]);
    chain
        .block(
            2,
            SuiteSunsets::EMPTY,
            vec![chain.action(
                &alice,
                RetirementAction::CommitRecovery(alice_new.recovery()),
            )],
        )
        .unwrap();
    // Empty blocks far past where a sunset would be: nothing moves, the root
    // does not change, and the account still spends.
    let first = chain.block(SUNSET, SuiteSunsets::EMPTY, vec![]).unwrap();
    let again = chain
        .block(SUNSET + 1, SuiteSunsets::EMPTY, vec![])
        .unwrap();
    assert_eq!(first, again);
    assert_eq!(chain.vaulted(&alice.address()), None);
    assert_eq!(chain.balance(&alice.address()), FUNDS);
    chain
        .block(
            SUNSET + 2,
            SuiteSunsets::EMPTY,
            vec![chain.pay(&alice, [7; 32], 1)],
        )
        .unwrap();
    chain.assert_covered();
}

#[test]
fn a_sunset_freezes_the_old_key_and_sweeps_while_other_accounts_transact() {
    let alice = Key::old(1);
    let alice_new = Key::new(2);
    let bob = Key::old(3); // registers nothing
    let carol = Key::new(4); // already on an active suite
    let chain = Chain::new(&[alice.address(), bob.address(), carol.address()]);

    chain
        .at(
            2,
            vec![chain.action(
                &alice,
                RetirementAction::CommitRecovery(alice_new.recovery()),
            )],
        )
        .unwrap();
    // Deprecated, not yet sunset: the old key still spends and nothing is swept.
    chain
        .at(SUNSET - 1, vec![chain.pay(&alice, carol.address(), 100)])
        .unwrap();
    assert_eq!(chain.vaulted(&alice.address()), None);

    // At the sunset, in one block: carol pays alice and bob, and the sweep
    // moves alice's balance, including that payment, into her vault entry.
    chain
        .at(
            SUNSET,
            vec![
                chain.pay(&carol, alice.address(), 5),
                chain.pay_next(&carol, bob.address(), 5, 1),
            ],
        )
        .unwrap();
    assert_eq!(chain.balance(&alice.address()), 0);
    assert_eq!(chain.vaulted(&alice.address()), Some(FUNDS - 100 + 5));
    assert_eq!(chain.balance(&carol.address()), FUNDS + 100 - 10);
    // Unregistered: not swept, and frozen by the sunset itself.
    assert_eq!(chain.balance(&bob.address()), FUNDS + 5);
    assert_eq!(chain.vaulted(&bob.address()), None);
    assert!(
        chain
            .at(SUNSET + 1, vec![chain.pay(&bob, carol.address(), 1)])
            .is_err()
    );
    // The old key can no longer move anything, nor re-register.
    assert!(
        chain
            .at(SUNSET + 1, vec![chain.pay(&alice, carol.address(), 1)])
            .is_err()
    );
    let eve = Key::new(9);
    assert!(
        chain
            .at(
                SUNSET + 1,
                vec![chain.action(&alice, RetirementAction::CommitRecovery(eve.recovery()))]
            )
            .is_err()
    );
    // Carol keeps transacting.
    chain
        .at(SUNSET + 1, vec![chain.pay(&carol, [7; 32], 1)])
        .unwrap();
    chain.assert_covered();
}

#[test]
fn the_old_key_never_opens_the_vault_and_the_committed_key_does() {
    let alice = Key::old(1);
    let alice_new = Key::new(2);
    let eve = Key::new(9);
    let funder = Key::new(4);
    let chain = Chain::new(&[alice.address(), funder.address()]);
    chain
        .at(
            2,
            vec![chain.action(
                &alice,
                RetirementAction::CommitRecovery(alice_new.recovery()),
            )],
        )
        .unwrap();
    chain.at(SUNSET, vec![]).unwrap();
    assert_eq!(chain.vaulted(&alice.address()), Some(FUNDS));

    let claim = RetirementAction::Claim {
        owner: alice.address(),
    };
    // The old key: refused at the signature (sunset), whatever it signs.
    assert!(
        chain
            .at(SUNSET + 1, vec![chain.action(&alice, claim.clone())])
            .is_err()
    );
    // An active key that is not the committed one: refused by the vault.
    chain
        .at(SUNSET + 1, vec![chain.pay(&funder, eve.address(), 1)])
        .unwrap();
    assert!(
        chain
            .at(SUNSET + 2, vec![chain.action(&eve, claim.clone())])
            .is_err()
    );
    assert_eq!(chain.vaulted(&alice.address()), Some(FUNDS));

    // The committed key opens it, once.
    chain
        .at(SUNSET + 2, vec![chain.action(&alice_new, claim.clone())])
        .unwrap();
    assert_eq!(chain.vaulted(&alice.address()), None);
    assert_eq!(chain.balance(&alice_new.address()), FUNDS);
    assert!(
        chain
            .at(SUNSET + 3, vec![chain.action(&alice_new, claim)])
            .is_err()
    );
    chain.assert_covered();
}

#[test]
fn a_deprecated_key_cannot_redirect_a_registered_recovery_key() {
    let alice = Key::old(1);
    let alice_new = Key::new(2);
    let late = Key::old(5);
    let eve = Key::new(9);
    let chain = Chain::new(&[alice.address(), late.address()]);
    chain
        .at(
            2,
            vec![chain.action(
                &alice,
                RetirementAction::CommitRecovery(alice_new.recovery()),
            )],
        )
        .unwrap();
    let deprecated = ANNOUNCED + 1;
    assert!(
        chain
            .at(
                deprecated,
                vec![chain.action(&alice, RetirementAction::CommitRecovery(eve.recovery()))]
            )
            .is_err(),
        "a suspect key must not move the vault to another key"
    );
    assert!(
        chain
            .at(
                deprecated,
                vec![chain.action(&alice, RetirementAction::Rotate(eve.recovery()))]
            )
            .is_err()
    );
    // Re-stating the same key, and a first registration, are still allowed.
    chain
        .at(
            deprecated,
            vec![
                chain.action(
                    &alice,
                    RetirementAction::CommitRecovery(alice_new.recovery()),
                ),
                chain.action(&late, RetirementAction::CommitRecovery(eve.recovery())),
            ],
        )
        .unwrap();
    // A target that is not active is refused: the deprecated suite itself.
    let fresh = Key::old(7);
    let other_old = Key::old(6);
    assert!(
        chain
            .at(
                deprecated + 1,
                vec![chain.action(
                    &fresh,
                    RetirementAction::CommitRecovery(other_old.recovery())
                )]
            )
            .is_err()
    );
    chain.assert_covered();
}

#[test]
fn a_rotation_moves_the_balance_and_later_payments_follow_the_new_key() {
    let dave = Key::old(1);
    let dave_new = Key::new(2);
    let carol = Key::new(4);
    let chain = Chain::new(&[dave.address(), carol.address()]);
    chain
        .at(
            2,
            vec![chain.action(&dave, RetirementAction::Rotate(dave_new.recovery()))],
        )
        .unwrap();
    assert_eq!(chain.balance(&dave.address()), 0);
    assert_eq!(chain.balance(&dave_new.address()), FUNDS);
    // Someone still pays the old address after the sunset...
    chain
        .at(SUNSET, vec![chain.pay(&carol, dave.address(), 40)])
        .unwrap();
    // ...and only the new key can collect it.
    assert_eq!(chain.vaulted(&dave.address()), Some(40));
    chain
        .at(
            SUNSET + 1,
            vec![chain.action(
                &dave_new,
                RetirementAction::Claim {
                    owner: dave.address(),
                },
            )],
        )
        .unwrap();
    assert_eq!(chain.balance(&dave_new.address()), FUNDS + 40);
    // Rotating to yourself is refused.
    assert!(
        chain
            .at(
                SUNSET + 2,
                vec![chain.action(&carol, RetirementAction::Rotate(carol.recovery()))]
            )
            .is_err()
    );
}

/// Writes a registration record straight into committed state, in the
/// spec's layout (RET-2): `1 ‖ signer ‖ recovery suite ‖ commitment[32]`.
fn seed_registration(db: &StateDB, address: &Address, recovery: &Address) {
    let mut key = b"sr:a:".to_vec();
    key.extend_from_slice(address);
    let mut value = vec![1, SuiteId::MlDsa65.to_byte(), SuiteId::MlDsa87.to_byte()];
    value.extend_from_slice(recovery);
    db.raw_put_for_test(&key, &value).unwrap();
}

#[test]
fn the_sweep_examines_at_most_its_budget_per_block_and_finishes_the_pass() {
    let extra = 44;
    let total = SWEEP_BUDGET_PER_BLOCK + extra;
    let addresses: Vec<Address> = (0..total)
        .map(|i| *blake3::hash(&(i as u64).to_le_bytes()).as_bytes())
        .collect();
    let carol = Key::new(4);
    let mut funded = addresses.clone();
    funded.push(carol.address());
    let chain = Chain::new(&funded);
    for a in &addresses {
        seed_registration(&chain.db, a, &[0xAB; 32]);
    }
    let vaulted = |chain: &Chain| {
        addresses
            .iter()
            .filter(|a| chain.vaulted(a).is_some())
            .count()
    };

    // First sunset block: exactly the budget, and carol's transfer lands too.
    chain
        .at(SUNSET, vec![chain.pay(&carol, [7; 32], 1)])
        .unwrap();
    assert_eq!(vaulted(&chain), SWEEP_BUDGET_PER_BLOCK);
    // Second: the rest, and the pass completes.
    let second = chain
        .at(SUNSET + 1, vec![chain.pay(&carol, [7; 32], 1)])
        .unwrap();
    assert_eq!(vaulted(&chain), total);
    assert!(addresses.iter().all(|a| chain.balance(a) == 0));
    assert_eq!(chain.balance(&[7; 32]), 2);
    // A completed pass leaves no cursor. The next pass walks again, moving
    // nothing: mid-pass the cursor is the only change, and at its end the
    // root is the one the first pass finished on.
    let third = chain.at(SUNSET + 2, vec![]).unwrap();
    let fourth = chain.at(SUNSET + 3, vec![]).unwrap();
    assert_ne!(second, third);
    assert_eq!(second, fourth);
    chain.assert_covered();
}
