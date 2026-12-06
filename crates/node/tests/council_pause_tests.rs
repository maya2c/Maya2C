//! Emergency-pause rehearsal (Master Prompts 9 and 16): the security council
//! pauses a module, the pause bites, transfers keep working, the pause
//! expires on its own or is lifted early, and nothing short of a quorum works.
//!
//! Timed in blocks: how long from the council's decision to the module being
//! closed, and how long the chain stays usable meanwhile.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use custom_l1_node::consensus::chain::{Chain, ChainConfig};
use custom_l1_node::core::council_payload::{CouncilAction, CouncilKind};
use custom_l1_node::core::governance_payload::StakeLock;
use custom_l1_node::core::payload::TxKind;
use custom_l1_node::core::transaction::{Transaction, TxOutput};
use custom_l1_node::crypto::hybrid::{HybridSigningKey, signing_key_from_seed};
use custom_l1_node::crypto::keys::{self, SigningKey};
use custom_l1_node::genesis::{Allocation, CouncilGenesis, GenesisConfig};
use custom_l1_node::state::db::StateDB;
use custom_l1_node::state::invariant_guard::Module;
use tempfile::TempDir;

mod common;

const MAX_PAUSE: u64 = 20;

fn user() -> HybridSigningKey {
    signing_key_from_seed(&[0x61; 32]).unwrap()
}

fn member(i: u8) -> SigningKey {
    keys::signing_key_from_seed(&[0x70 + i; 32]).unwrap()
}

fn chain(dir: &TempDir) -> Chain {
    let config = GenesisConfig {
        chain_id: "council-rehearsal".into(),
        timestamp: 1_000_000,
        difficulty_bits: 0,
        pow_limit_bits: 0,
        allocations: vec![Allocation {
            address: hex::encode(user().address()),
            balance: primitive_types::U256::from(10_000_000),
        }],
        oracle: None,
        sealed: None,
        treasury: None,
        protocol_upgrades: Vec::new(),
        suite_deprecations: Vec::new(),
        security_council: Some(CouncilGenesis {
            members: (0..3)
                .map(|i| hex::encode(member(i).verifying_key().to_bytes()))
                .collect(),
            threshold: 2,
            max_pause_blocks: MAX_PAUSE,
        }),
        bft: None,
        shielded_activation_height: None,
    };
    let state = Arc::new(StateDB::open(dir.path()).unwrap());
    config.seed_state(&state).unwrap();
    common::open_chain(
        state,
        config.genesis_block().unwrap(),
        ChainConfig::without_pow_verification(),
    )
    .unwrap()
}

fn signed(kind: TxKind, outputs: Vec<TxOutput>, nonce: u64) -> Transaction {
    let mut tx = Transaction::new(vec![], outputs, nonce);
    tx.kind = kind;
    tx.sign(&user(), &common::test_chain()).unwrap();
    tx
}

fn council(kind: CouncilKind, nonce: u64, signers: &[u8], sender_nonce: u64) -> Transaction {
    let mut action = CouncilAction {
        kind,
        nonce,
        approvals: vec![],
    };
    let message = action.signing_message(&common::test_chain());
    action.approvals = signers
        .iter()
        .map(|i| (*i, Box::new(member(*i).sign(&message).unwrap())))
        .collect();
    signed(TxKind::Council(Box::new(action)), vec![], sender_nonce)
}

fn lock(nonce: u64) -> Transaction {
    signed(
        TxKind::LockStake(StakeLock {
            amount: primitive_types::U256::from(10),
            unlock_height: 1_000,
        }),
        vec![],
        nonce,
    )
}

fn transfer(nonce: u64) -> Transaction {
    signed(
        TxKind::Transfer,
        vec![TxOutput {
            amount: primitive_types::U256::from(1),
            recipient: [9; 32],
        }],
        nonce,
    )
}

fn mine(c: &mut Chain, txs: Vec<Transaction>) -> Result<(), String> {
    let ts = 1_000_000 + c.height() + 1;
    let block = c.candidate_block(ts, txs).map_err(|e| e.to_string())?;
    c.insert_block(block).map_err(|e| e.to_string())?;
    Ok(())
}

#[test]
fn a_council_quorum_pauses_one_module_transfers_continue_and_the_pause_ends() {
    let dir = TempDir::new().unwrap();
    let mut c = chain(&dir);
    let mut nonce = 0;
    mine(&mut c, vec![lock(nonce)]).unwrap();
    nonce += 1;

    // One member alone is not a quorum.
    let lone = council(
        CouncilKind::Pause {
            module: Module::Governance.tag(),
            blocks: 10,
        },
        0,
        &[1],
        nonce,
    );
    assert!(
        mine(&mut c, vec![lone]).is_err(),
        "one approval paused a module"
    );

    // Two of three: the pause lands in the block that carries it.
    let decided = c.height() + 1;
    mine(
        &mut c,
        vec![council(
            CouncilKind::Pause {
                module: Module::Governance.tag(),
                blocks: 10,
            },
            0,
            &[0, 2],
            nonce,
        )],
    )
    .unwrap();
    nonce += 1;
    let record = c
        .state()
        .stored_breaker(Module::Governance)
        .unwrap()
        .unwrap();
    assert_eq!((record.tripped_at, record.until), (decided, decided + 10));

    // The module is closed; transfers are not.
    let err = mine(&mut c, vec![lock(nonce)]).unwrap_err();
    assert!(err.contains("halted") || err.contains("Halted"), "{err}");
    mine(&mut c, vec![transfer(nonce)]).unwrap();
    nonce += 1;

    // A replayed approval (old nonce) does nothing.
    let replay = council(
        CouncilKind::Resume {
            module: Module::Governance.tag(),
        },
        0,
        &[0, 2],
        nonce,
    );
    assert!(
        mine(&mut c, vec![replay]).is_err(),
        "a replayed approval was accepted"
    );

    // Longer than the council may impose: refused.
    let too_long = council(
        CouncilKind::Pause {
            module: Module::Dex.tag(),
            blocks: MAX_PAUSE + 1,
        },
        1,
        &[0, 1],
        nonce,
    );
    assert!(mine(&mut c, vec![too_long]).is_err());

    // Resume early with a fresh quorum; the module opens in the next block.
    let resumed_at = c.height() + 1;
    mine(
        &mut c,
        vec![council(
            CouncilKind::Resume {
                module: Module::Governance.tag(),
            },
            1,
            &[1, 2],
            nonce,
        )],
    )
    .unwrap();
    nonce += 1;
    mine(&mut c, vec![lock(nonce)]).unwrap();
    println!(
        "pause rehearsal: quorum decided at height {decided} and the module closed in that block (0 blocks' \
         latency); transfers landed throughout; resumed at {resumed_at} after {} of the 10 paused blocks; \
         a lone member, a replayed approval and an over-long pause were each refused",
        resumed_at - decided
    );
}

#[test]
fn a_pause_expires_without_anyone_acting() {
    let dir = TempDir::new().unwrap();
    let mut c = chain(&dir);
    mine(
        &mut c,
        vec![council(
            CouncilKind::Pause {
                module: Module::Governance.tag(),
                blocks: 3,
            },
            0,
            &[0, 1],
            0,
        )],
    )
    .unwrap();
    assert!(mine(&mut c, vec![lock(1)]).is_err());
    mine(&mut c, vec![]).unwrap();
    mine(&mut c, vec![]).unwrap();
    mine(&mut c, vec![lock(1)]).expect("the pause expired after its three blocks");
}

/// ADR-050 review finding (2026-10-19): a quorum's approvals for another
/// chain, same council keys, same nonce, are refused here; the same action
/// signed for this chain lands.
#[test]
fn approvals_signed_for_another_chain_are_refused() {
    let dir = TempDir::new().unwrap();
    let mut c = chain(&dir);
    let kind = CouncilKind::Pause {
        module: Module::Governance.tag(),
        blocks: 3,
    };
    let mut action = CouncilAction {
        kind: kind.clone(),
        nonce: 0,
        approvals: vec![],
    };
    let elsewhere = custom_l1_node::core::ChainTag::from_genesis([0xEE; 32]);
    let message = action.signing_message(&elsewhere);
    action.approvals = [0u8, 1]
        .iter()
        .map(|i| (*i, Box::new(member(*i).sign(&message).unwrap())))
        .collect();
    let replayed = signed(TxKind::Council(Box::new(action)), vec![], 0);
    assert!(mine(&mut c, vec![replayed]).is_err());
    mine(&mut c, vec![council(kind, 0, &[0, 1], 0)]).unwrap();
}

#[test]
fn a_council_sunset_is_scheduled_only_at_the_council_lead_and_never_as_a_version() {
    use custom_l1_node::state::upgrades::COUNCIL_SUNSET_LEAD_BLOCKS;
    use custom_l1_node::state::upgrades::SunsetSpec;
    use maya_crypto_pq::agility::MIN_MIGRATION_WINDOW;
    use maya_crypto_pq::suite::SuiteId;

    let dir = TempDir::new().unwrap();
    let mut c = chain(&dir);
    let next = c.height() + 1;
    let sunset = |announced_at: u64| CouncilKind::SunsetSuites {
        announced_at,
        sunsets: vec![SunsetSpec {
            suite: SuiteId::MlDsa65.to_byte(),
            sunset_height: announced_at + MIN_MIGRATION_WINDOW,
            emergency: false,
        }],
    };

    // One block under the council's compiled lead: refused, and nothing changes.
    let short = council(sunset(next + COUNCIL_SUNSET_LEAD_BLOCKS - 1), 0, &[0, 1], 0);
    assert!(mine(&mut c, vec![short]).is_err());
    assert!(
        c.state()
            .effective_schedule()
            .unwrap()
            .sunsets
            .entries()
            .next()
            .is_none()
    );

    // At the lead: accepted, and it is a sunset and nothing else.
    mine(
        &mut c,
        vec![council(
            sunset(next + COUNCIL_SUNSET_LEAD_BLOCKS),
            0,
            &[0, 1],
            0,
        )],
    )
    .unwrap();
    let schedule = c.state().effective_schedule().unwrap();
    assert!(
        schedule.upgrades.entries().is_empty(),
        "no version is scheduled"
    );
    assert!(
        schedule
            .sunsets
            .entries()
            .any(|s| s.suite == SuiteId::MlDsa65)
    );
}

#[test]
fn a_council_sunset_cannot_retire_a_whole_signature_family() {
    // CNS-3 on the council's own path: at the full lead and with a quorum, a
    // council sunset of both SLH-DSA suites is refused by the constitution,
    // and nothing is written.
    use custom_l1_node::state::upgrades::{COUNCIL_SUNSET_LEAD_BLOCKS, SunsetSpec};
    use maya_crypto_pq::agility::MIN_MIGRATION_WINDOW;
    use maya_crypto_pq::suite::SuiteId;

    let dir = TempDir::new().unwrap();
    let mut c = chain(&dir);
    let announced = c.height() + 1 + COUNCIL_SUNSET_LEAD_BLOCKS;
    let spec = |suite: SuiteId| SunsetSpec {
        suite: suite.to_byte(),
        sunset_height: announced + MIN_MIGRATION_WINDOW,
        emergency: false,
    };
    let both = CouncilKind::SunsetSuites {
        announced_at: announced,
        sunsets: vec![
            spec(SuiteId::SlhDsaSha2_128s),
            spec(SuiteId::SlhDsaShake256f),
        ],
    };
    let refused = mine(&mut c, vec![council(both, 0, &[0, 1], 0)]).expect_err("CNS-3");
    assert!(refused.contains("CNS-3"), "{refused}");
    assert!(
        c.state()
            .effective_schedule()
            .unwrap()
            .sunsets
            .entries()
            .next()
            .is_none()
    );
    // One of them is a sunset the council may schedule.
    let one = CouncilKind::SunsetSuites {
        announced_at: announced,
        sunsets: vec![spec(SuiteId::SlhDsaSha2_128s)],
    };
    mine(&mut c, vec![council(one, 0, &[0, 1], 0)]).unwrap();
}

#[test]
fn a_council_sunset_has_no_emergency_window_so_no_path_exits_a_frozen_vault_early() {
    // H3: no council act takes the emergency window, even at the full lead.
    // The council's own check refuses it before admission does (CON-25 is the
    // second wall), and the message pins which one fired, so this test fails
    // if the council check is ever removed and only admission is left.
    use custom_l1_node::state::upgrades::SunsetSpec;
    use maya_crypto_pq::agility::MIN_EMERGENCY_WINDOW;
    use maya_crypto_pq::suite::SuiteId;

    let dir = TempDir::new().unwrap();
    let mut c = chain(&dir);
    let announced = c.height() + 1 + custom_l1_node::state::upgrades::COUNCIL_SUNSET_LEAD_BLOCKS;
    let emergency = CouncilKind::SunsetSuites {
        announced_at: announced,
        sunsets: vec![SunsetSpec {
            suite: SuiteId::MlDsa65.to_byte(),
            sunset_height: announced + MIN_EMERGENCY_WINDOW,
            emergency: true,
        }],
    };
    let refused = mine(&mut c, vec![council(emergency, 0, &[0, 1], 0)])
        .expect_err("a council emergency sunset is refused");
    assert!(
        refused.contains("a council sunset has no emergency window"),
        "refused, but not by the council's own check: {refused}"
    );
    assert!(
        c.state()
            .effective_schedule()
            .unwrap()
            .sunsets
            .entries()
            .next()
            .is_none()
    );
}
