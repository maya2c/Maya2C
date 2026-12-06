//! The DAG-BFT committee a launch genesis names (gate 5).
//!
//! Each validator operator runs `maya2c-node --generate-validator-key <PATH>`
//! on their own machine and sends back only the public key it prints; the
//! secret never leaves that machine. The coordinator lists the keys, one per
//! line, in committee order:
//!
//! ```text
//! # label   validator public key (hex)    [operator address  bond]
//! alice     6db2…de                         c1ef…a8            1000000000
//! bob       9a41…07                         77d0…3c            1000000000
//! ```
//!
//! Operator and bond are all-or-nothing: either every line carries them and
//! the chain stakes from genesis (ADR-028), or none does and the genesis
//! committee orders the chain for ever.

use std::error::Error;
use std::path::Path;

use custom_l1_node::genesis::{BftGenesis, FeesGenesis, GenesisBond, StakingGenesis};

/// Hex characters in an ML-DSA-87 validator public key (ADR-051 option 3).
const VALIDATOR_KEY_HEX: usize = 2 * custom_l1_node::crypto::validator_keys::PUBLIC_KEY_LEN;
/// Hex characters in an address.
const ADDRESS_HEX: usize = 64;
/// Fewest validators a value-bearing launch committee may have: the node's
/// own floor (C5, Eric 2026-11-24), seven seats that survive two faults. The
/// node refuses a smaller value-bearing genesis whatever tool wrote it; this
/// check only says so before a ceremony starts.
pub const MIN_LAUNCH_VALIDATORS: usize = custom_l1_node::genesis::MIN_VALUE_BEARING_VALIDATORS;

/// The staking rules a value-bearing genesis writes out and hashes into its
/// id (Eric 2026-11-24): the values the node has run since ADR-028, written
/// as literals so a change to the devnet defaults can never move a mainnet.
/// The unbonding period is the one exception: owner decision 2026-11-30 #23
/// set it to 833 epochs, read from the one shared constant that
/// `xtask genesis-check` and the light client also read.
pub const LAUNCH_STAKING_RULES: custom_l1_node::genesis::StakingRules =
    custom_l1_node::genesis::StakingRules {
        unbonding_epochs: custom_l1_node::genesis::StakingRules::LAUNCH_UNBONDING_EPOCHS,
        double_sign_slash_bps: 5_000,
        downtime_slash_bps: 100,
        downtime_threshold_bps: 5_000,
        jail_epochs: 2,
        max_commission_bps: 2_000,
    };
/// Blocks per staking epoch unless the coordinator says otherwise; the
/// testnet's value.
pub const DEFAULT_EPOCH_BLOCKS: u64 = 3_600;

/// The fee market the public testnet ran (a 2.5 MiB target, at most 1/8
/// change per block), so a launch starts from exercised parameters. The base
/// fee is that testnet's 1 unit per byte at 18 decimals, which is 10^6 units at
/// 24 (ADR-068); 1 unit would make every byte 10^6 times cheaper to spam
/// (pre-audit S-007).
pub const LAUNCH_MIN_BASE_FEE: u64 = 1_000_000;
const LAUNCH_FEES: FeesGenesis = FeesGenesis {
    initial_base_fee: primitive_types::U256([LAUNCH_MIN_BASE_FEE, 0, 0, 0]),
    min_base_fee: primitive_types::U256([LAUNCH_MIN_BASE_FEE, 0, 0, 0]),
    target_block_bytes: 2_621_440,
    change_denominator: 8,
};

/// One line of the committee file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// The operator's label, for the commitment sheet.
    pub label: String,
    /// The validator's public key, lowercase hex.
    pub key: String,
    /// The operator account and its bond, when the chain stakes.
    pub bond: Option<(String, primitive_types::U256)>,
}

/// Parses a committee file's text.
///
/// # Errors
///
/// A malformed line, a key or address of the wrong length or not hex, a
/// repeated key, bonds on some lines but not others, or an empty file.
pub fn parse(text: &str) -> Result<Vec<Member>, Box<dyn Error>> {
    let mut members: Vec<Member> = Vec::new();
    for (number, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        let member = parse_line(line).map_err(|e| format!("line {}: {e}", number + 1))?;
        if members.iter().any(|m| m.key == member.key) {
            return Err(format!("line {}: repeats an earlier validator key", number + 1).into());
        }
        members.push(member);
    }
    if members.is_empty() {
        return Err("the committee file names no validator".into());
    }
    let staked = members.iter().filter(|m| m.bond.is_some()).count();
    if staked != 0 && staked != members.len() {
        return Err("give every validator an operator and bond, or none".into());
    }
    Ok(members)
}

fn parse_line(line: &str) -> Result<Member, Box<dyn Error>> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    let (label, key, bond) = match fields.as_slice() {
        [label, key] => (*label, *key, None),
        [label, key, operator, bond] => (*label, *key, Some((*operator, *bond))),
        _ => return Err("expected `label key` or `label key operator bond`".into()),
    };
    let key = hex_field(key, VALIDATOR_KEY_HEX, "validator key")?;
    let bond = match bond {
        Some((operator, amount)) => {
            let amount = crate::units(amount, "bond")?;
            if amount.is_zero() {
                return Err("a bond must be non-zero".into());
            }
            Some((
                hex_field(operator, ADDRESS_HEX, "operator address")?,
                amount,
            ))
        }
        None => None,
    };
    Ok(Member {
        label: label.to_owned(),
        key,
        bond,
    })
}

fn hex_field(value: &str, len: usize, what: &str) -> Result<String, Box<dyn Error>> {
    let value = value
        .strip_prefix("0x")
        .unwrap_or(value)
        .to_ascii_lowercase();
    if value.len() != len || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{what} must be {len} hex characters").into());
    }
    Ok(value)
}

/// Reads a committee file.
///
/// # Errors
///
/// The file cannot be read, or [`parse`] refuses it.
pub fn read(path: &Path) -> Result<Vec<Member>, Box<dyn Error>> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    parse(&text).map_err(|e| format!("{}: {e}", path.display()).into())
}

/// The genesis committee for `members`, with the testnet's fee market and,
/// when the members carry bonds, staking over `epoch_blocks`.
#[must_use]
pub fn genesis(members: &[Member], epoch_blocks: u64) -> BftGenesis {
    let mut bft = BftGenesis::with_validators(members.iter().map(|m| m.key.clone()).collect());
    bft.fees = Some(LAUNCH_FEES);
    let bonds: Vec<GenesisBond> = members
        .iter()
        .filter_map(|m| m.bond.clone())
        .map(|(operator, bond)| GenesisBond {
            operator,
            bond,
            commission_bps: 0,
        })
        .collect();
    if !bonds.is_empty() {
        bft.staking = Some(StakingGenesis::with_bonds(epoch_blocks, bonds));
    }
    bft
}

/// Refuses a value-bearing chain whose committee is too small to survive one
/// faulty validator (mainnet gate 4).
///
/// # Errors
///
/// Fewer than [`MIN_LAUNCH_VALIDATORS`] members on a value-bearing chain.
pub fn check_launch_size(value_bearing: bool, members: &[Member]) -> Result<(), Box<dyn Error>> {
    if value_bearing && members.len() < MIN_LAUNCH_VALIDATORS {
        return Err(format!(
            "a value-bearing chain needs at least {MIN_LAUNCH_VALIDATORS} validators run by \
             separate operators (gate 4); this committee has {}",
            members.len()
        )
        .into());
    }
    Ok(())
}

/// Every validator on a value-bearing chain bonds exactly the minimum
/// self-bond (Eric 2026-11-07, the tiny bond). Genesis already refuses a bond
/// below the floor; this refuses one above it, so the bonds are the disclosed
/// seats and nothing more.
///
/// # Errors
///
/// A member without a bond, or a bond that is not `floor`.
pub fn check_tiny_bonds(
    members: &[Member],
    floor: primitive_types::U256,
) -> Result<(), Box<dyn Error>> {
    for member in members {
        let Some((_, bond)) = &member.bond else {
            return Err(format!("{}: a mainnet validator must bond", member.label).into());
        };
        if *bond != floor {
            return Err(format!(
                "{}: bond {bond} is not --min-self-bond {floor}; mainnet bonds are exactly the minimum",
                member.label
            )
            .into());
        }
    }
    Ok(())
}

/// The commitment sheet's committee section.
#[must_use]
pub fn sheet_lines(members: &[Member]) -> String {
    members
        .iter()
        .enumerate()
        .map(|(i, m)| {
            let fingerprint = &m.key[..16];
            match &m.bond {
                Some((operator, bond)) => format!(
                    "  {i:>2}  {:<16} {fingerprint}…  operator {}…  bond {bond}",
                    m.label,
                    &operator[..12]
                ),
                None => format!("  {i:>2}  {:<16} {fingerprint}…", m.label),
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn key(byte: char) -> String {
        std::iter::repeat_n(byte, VALIDATOR_KEY_HEX).collect()
    }

    fn address(byte: char) -> String {
        std::iter::repeat_n(byte, ADDRESS_HEX).collect()
    }

    #[test]
    fn a_committee_file_parses_with_comments_and_blank_lines() {
        let text = format!(
            "# launch committee\n\nalice {}\nbob {}  # second\n",
            key('a'),
            key('b')
        );
        let members = parse(&text).expect("parse");
        assert_eq!(members.len(), 2);
        assert_eq!(members[1].label, "bob");
        let bft = genesis(&members, DEFAULT_EPOCH_BLOCKS);
        assert_eq!(bft.validators, vec![key('a'), key('b')]);
        assert!(bft.staking.is_none());
        assert_eq!(bft.fees, Some(LAUNCH_FEES));
    }

    #[test]
    fn bonds_turn_on_staking_in_committee_order() {
        let text = format!(
            "a {} {} 10\nb {} {} 20\n",
            key('a'),
            address('1'),
            key('b'),
            address('2')
        );
        let bft = genesis(&parse(&text).expect("parse"), 7);
        let staking = bft.staking.expect("staked");
        assert_eq!(staking.epoch_blocks, 7);
        assert_eq!(staking.bonds[1].operator, address('2'));
        assert_eq!(staking.bonds[1].bond, primitive_types::U256::from(20));
    }

    #[test]
    fn a_ten_coin_bond_at_24_decimals_parses_past_u64() {
        // 10 coins at 10^24 base units is 10^25, above u64::MAX (about 1.8e19).
        let ten_coins = format!("1{}", "0".repeat(25));
        let text = format!("a {} {} {ten_coins}\n", key('a'), address('1'));
        let bft = genesis(&parse(&text).expect("parse"), 7);
        let bond = bft.staking.expect("staked").bonds[0].bond;
        assert_eq!(bond, primitive_types::U256::exp10(25));
        let above = format!("a {} {} 1{}", key('a'), address('1'), "0".repeat(78));
        assert!(parse(&above).is_err(), "above 2^256 - 1 accepted");
    }

    #[test]
    fn malformed_committees_are_refused() {
        let cases = [
            String::new(),
            "alice abc".to_owned(),
            format!("a {}\nb {}", key('a'), key('a')),
            format!("a {} {} 10\nb {}", key('a'), address('1'), key('b')),
            format!("a {} {} 0", key('a'), address('1')),
            format!("a {} {} ten", key('a'), address('1')),
            format!("a {} {} +10", key('a'), address('1')),
            format!("a {} xyz 10", key('a')),
        ];
        for case in &cases {
            assert!(
                parse(case).is_err(),
                "accepted: {}",
                &case[..case.len().min(40)]
            );
        }
    }

    #[test]
    fn mainnet_bonds_must_be_exactly_the_floor() {
        let floor = primitive_types::U256::from(10);
        let staked = |bonds: &[u64]| -> Vec<Member> {
            let lines = bonds
                .iter()
                .zip(['a', 'b', 'c'])
                .fold(String::new(), |mut s, (b, c)| {
                    use std::fmt::Write as _;
                    let _ = writeln!(s, "{c} {} {} {b}", key(c), address(c));
                    s
                });
            parse(&lines).expect("parse")
        };
        assert!(check_tiny_bonds(&staked(&[10, 10, 10]), floor).is_ok());
        let err = check_tiny_bonds(&staked(&[10, 11, 10]), floor).unwrap_err();
        assert!(err.to_string().starts_with("b: bond 11"), "{err}");
        assert!(check_tiny_bonds(&staked(&[9]), floor).is_err());
        let unbonded = parse(&format!("a {}\n", key('a'))).expect("parse");
        let err = check_tiny_bonds(&unbonded, floor).unwrap_err();
        assert!(err.to_string().contains("must bond"), "{err}");
    }

    #[test]
    fn a_key_repeated_in_another_case_or_with_0x_is_still_a_repeat() {
        let upper = key('a').to_ascii_uppercase();
        let text = format!("a {}\nb 0x{upper}\n", key('a'));
        assert!(parse(&text).unwrap_err().to_string().contains("repeats"));
    }

    #[test]
    fn mainnet_needs_seven_validators_a_testnet_does_not() {
        let six: Vec<Member> = ['a', 'b', 'c', 'd', 'e', 'f']
            .iter()
            .map(|c| Member {
                label: c.to_string(),
                key: key(*c),
                bond: None,
            })
            .collect();
        assert_eq!(MIN_LAUNCH_VALIDATORS, 7);
        assert!(check_launch_size(true, &six).is_err());
        assert!(check_launch_size(false, &six).is_ok());
        let mut seven = six.clone();
        seven.push(Member {
            label: "g".into(),
            key: key('0'),
            bond: None,
        });
        assert!(check_launch_size(true, &seven).is_ok());
    }

    #[test]
    fn the_launch_rules_are_the_values_the_node_has_always_run() {
        // Written out, not inherited: equal today, independent from now on.
        // The unbonding period alone differs (owner decision 2026-11-30 #23).
        assert_eq!(
            LAUNCH_STAKING_RULES,
            custom_l1_node::genesis::StakingRules {
                unbonding_epochs: LAUNCH_STAKING_RULES.unbonding_epochs,
                ..custom_l1_node::genesis::StakingRules::DEVNET
            }
        );
    }

    #[test]
    fn decision_23_a_launch_unbonds_over_833_epochs() {
        assert_eq!(LAUNCH_STAKING_RULES.unbonding_epochs, 833);
        assert_eq!(
            LAUNCH_STAKING_RULES.unbonding_epochs,
            custom_l1_node::genesis::StakingRules::LAUNCH_UNBONDING_EPOCHS
        );
    }
}
