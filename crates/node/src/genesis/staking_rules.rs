//! The staking rules a genesis writes out, and the committee bounds a
//! value-bearing genesis must meet (Eric 2026-11-24).
//!
//! Before this, slashing, jail, unbonding, downtime and commission came from
//! `Params::DEVNET` whatever the file said, and none of them reached the
//! genesis id: two operators could disagree about the penalty for downtime
//! and still agree about block zero. Now a genesis may carry every one of
//! them in `bft.staking.rules`, each required once the section is present,
//! and the section is hashed into the id. A value-bearing chain must carry it.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::{NodeError, Result};

use super::BftGenesis;

/// Fewest genesis validators a value-bearing chain may start with (C5): seven
/// seats survive two faults (n = 3f + 1 with f = 2), where the four-seat
/// committee floor survives one.
pub const MIN_VALUE_BEARING_VALIDATORS: usize = 7;

/// Fewest distinct bond operators a value-bearing genesis may bond (CON-06,
/// STK-25): the 20% operator cap can only hold among
/// `10_000 ÷ MAX_OPERATOR_WEIGHT_BPS` = 5 or more operators, and below that
/// `cap_operator_weights` returns the weights uncapped. Seven seats under one
/// operator would be one party with the whole vote, so the floor is on
/// operators, not seats. A genesis with a non-zero format-freeze height may
/// instead bond one operator if it names it (`launch_phase`). Judged on the
/// genesis only: no in-run check at the freeze height is built yet.
pub const MIN_VALUE_BEARING_OPERATORS: usize = 5;

// The floor is the cap's own arithmetic: moving the cap without it fails here.
const _: () = assert!(10_000 / crate::state::weight_cap::MAX_OPERATOR_WEIGHT_BPS == 5);

/// Slashing, jail, unbonding, downtime and commission. No field has a
/// default: a genesis that names the section names every value.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StakingRules {
    /// Epochs between an unbond and the release of its funds: the window in
    /// which evidence can still reach them.
    pub unbonding_epochs: u64,
    /// Share of everything bonded to a validator burned for a double-sign
    /// (proposal or attestation), basis points.
    pub double_sign_slash_bps: u16,
    /// Share of the self bond burned for downtime, basis points.
    pub downtime_slash_bps: u16,
    /// A validator that authored fewer than this share of its anchor slots in
    /// an epoch is down, basis points.
    pub downtime_threshold_bps: u16,
    /// Epochs a downtime-jailed validator sits out.
    pub jail_epochs: u64,
    /// Highest commission a validator may set, basis points.
    pub max_commission_bps: u16,
}

impl StakingRules {
    /// The values a genesis without the section runs: `Params::DEVNET`'s.
    pub const DEVNET: Self = Self {
        unbonding_epochs: maya_staking::Params::DEVNET.unbonding_epochs,
        double_sign_slash_bps: maya_staking::Params::DEVNET.double_sign_slash_bps,
        downtime_slash_bps: maya_staking::Params::DEVNET.downtime_slash_bps,
        downtime_threshold_bps: maya_staking::Params::DEVNET.downtime_threshold_bps,
        jail_epochs: maya_staking::Params::DEVNET.jail_epochs,
        max_commission_bps: maya_staking::Params::DEVNET.max_commission_bps,
    };

    /// The unbonding period, and so the evidence window, a value-bearing
    /// launch writes (owner decision 2026-11-30 #23): `maya_staking`'s
    /// constant, re-exported here so the ceremony and the light client read
    /// the one value without a dependency of their own.
    pub const LAUNCH_UNBONDING_EPOCHS: u64 = maya_staking::LAUNCH_UNBONDING_EPOCHS;

    /// `params` with these rules in place of its own.
    #[must_use]
    pub const fn apply(&self, params: maya_staking::Params) -> maya_staking::Params {
        maya_staking::Params {
            unbonding_epochs: self.unbonding_epochs,
            double_sign_slash_bps: self.double_sign_slash_bps,
            downtime_slash_bps: self.downtime_slash_bps,
            downtime_threshold_bps: self.downtime_threshold_bps,
            jail_epochs: self.jail_epochs,
            max_commission_bps: self.max_commission_bps,
            ..params
        }
    }

    /// Folds the rules into `base`, every value fixed-width, in field order.
    #[must_use]
    pub fn commitment(&self, base: [u8; 32]) -> [u8; 32] {
        let mut h = blake3::Hasher::new_derive_key("maya2c genesis staking rules v1");
        h.update(&base);
        h.update(&self.unbonding_epochs.to_le_bytes());
        h.update(&self.double_sign_slash_bps.to_le_bytes());
        h.update(&self.downtime_slash_bps.to_le_bytes());
        h.update(&self.downtime_threshold_bps.to_le_bytes());
        h.update(&self.jail_epochs.to_le_bytes());
        h.update(&self.max_commission_bps.to_le_bytes());
        *h.finalize().as_bytes()
    }
}

/// Whether `chain_id` names a value-bearing network: any name containing
/// "mainnet", case and surrounding whitespace ignored (inner spaces are not
/// removed, so `maya main net` is not one), the rule `genesis-ceremony` applies,
/// so `maya2c-mainnet` cannot skip these bounds by spelling.
#[must_use]
pub fn is_value_bearing(chain_id: &str) -> bool {
    chain_id.trim().to_ascii_lowercase().contains("mainnet")
}

/// The committee bounds every DAG-BFT genesis must meet (the certificate
/// log's `MAX_COMMITTEE`, and C4), and the ones a value-bearing genesis must
/// also meet (C5, the written rules, and the operator floor as it stands at
/// height zero under `format_freeze_height`, STK-25).
///
/// # Errors
///
/// [`NodeError::Decode`] naming the bound that failed.
pub fn check_committee(chain_id: &str, bft: &BftGenesis, format_freeze_height: u64) -> Result<()> {
    let seats = bft.validators.len();
    if bft.staking.as_ref().is_some_and(|staking| {
        usize::from(staking.max_validators) > crate::consensus::bft::store::MAX_COMMITTEE
    }) {
        return Err(NodeError::Decode(format!(
            "bft.staking.max_validators must be at most {}",
            crate::consensus::bft::store::MAX_COMMITTEE
        )));
    }
    if let Some(staking) = &bft.staking
        && seats > usize::from(staking.max_validators)
    {
        return Err(NodeError::Decode(format!(
            "bft.validators number {seats}, above bft.staking.max_validators {}",
            staking.max_validators
        )));
    }
    // On any chain a disclosure must be true: it names the operator of every
    // bond, so the id never commits to a claim the bonds contradict.
    if let Some(staking) = &bft.staking
        && let Some(named) = &staking.single_operator
    {
        let named = super::decode_address(named)?;
        for bond in &staking.bonds {
            if super::decode_address(&bond.operator)? != named {
                return Err(NodeError::Decode(format!(
                    "bft.staking.single_operator {} is not the operator of every bond ({} is \
                     another)",
                    hex::encode(named),
                    bond.operator
                )));
            }
        }
    }
    if !is_value_bearing(chain_id) {
        return Ok(());
    }
    if seats < MIN_VALUE_BEARING_VALIDATORS {
        return Err(NodeError::Decode(format!(
            "a value-bearing chain starts with at least {MIN_VALUE_BEARING_VALIDATORS} validators; \
             this genesis names {seats}"
        )));
    }
    let staking = match &bft.staking {
        Some(staking) if staking.rules.is_some() => staking,
        Some(_) => {
            return Err(NodeError::Decode(
                "a value-bearing chain must write bft.staking.rules: no staking rule is inherited \
             from the devnet defaults"
                    .to_string(),
            ));
        }
        None => {
            return Err(NodeError::Decode(
                "a value-bearing chain must configure bft.staking".to_string(),
            ));
        }
    };
    // Decoded, as `xtask genesis-check` compares them: `0xAB…` and `ab…` are
    // one address and so one operator.
    let operators = staking
        .bonds
        .iter()
        .map(|bond| super::decode_address(&bond.operator))
        .collect::<Result<BTreeSet<_>>>()?;
    let disclosed = staking
        .single_operator
        .as_deref()
        .map(super::decode_address)
        .transpose()?;
    // Genesis is height zero. Until the format-freeze height one disclosed
    // operator may run the chain (owner decision 2026-11-30 #3, STK-25).
    super::launch_phase::check_operator_floor(
        0,
        format_freeze_height,
        &operators,
        disclosed.as_ref(),
    )?;
    // STK-24: a stake-weighted chain counts seats per operator, so its
    // seven are seven seats. Seven validators under fewer operators survive
    // fewer faults by seat, whatever their number; the seat floor fills a
    // committee to four seats, never to seven, so this needs seven
    // operators.
    //
    // Waived, like the operator floor just above, in a disclosed one-operator
    // launch before the format-freeze height (STK-25, owner decision
    // 2026-11-30 #3): the seat floor gives one operator four seats, never
    // seven, and seats under one party protect nothing. The validator count
    // (C5) still binds. Checked after the floor so an undisclosed
    // one-operator genesis is told to name its operator.
    if staking.stake_weighted
        && !super::launch_phase::one_operator_launch(
            0,
            format_freeze_height,
            &operators,
            disclosed.as_ref(),
        )
    {
        let bonded = staking
            .bonds
            .iter()
            .map(|b| super::decode_address(&b.operator))
            .collect::<Result<Vec<_>>>()?;
        let operator_seats = maya_staking::seat_count(bonded, maya_staking::MAX_SEATS_PER_OPERATOR);
        if operator_seats < MIN_VALUE_BEARING_VALIDATORS {
            return Err(NodeError::Decode(format!(
                "a value-bearing chain starts with at least {MIN_VALUE_BEARING_VALIDATORS} seats \
                 (STK-24: at most {} per operator); this genesis's operators hold {operator_seats}",
                maya_staking::MAX_SEATS_PER_OPERATOR
            )));
        }
    }
    Ok(())
}
