//! Equivocation evidence on disk, and back into a `ReportEquivocation`.
//!
//! A node that sees a validator sign two proposals for one slot cannot file
//! the report itself: that is a transaction, signed by an account that pays
//! the fee, and a validator process holds no account key. So it writes the pair
//! here, and an operator files it with `l1-wallet report-equivocation`.
//! Evidence of an offence in epoch `e`, the epoch the two signed frames name,
//! is admissible through the end of epoch `e + unbonding_epochs − 1` and
//! refused from epoch `e + unbonding_epochs` on (STK-21,
//! `Staking::report_double_sign`), whether or not the offender is still
//! bonded. The chain keeps that epoch's committee record one epoch longer
//! (`staking_exec` prunes older ones), so pruning never refuses evidence the
//! window admits. That is the usual evidence age limit (Cosmos ties it to the
//! unbonding period too), so file promptly. The file must outlive a restart.

use maya_dag_bft::Equivocation;

use super::wire::encode_signed_header;
use crate::core::staking_payload::StakingAction;
use crate::error::{NodeError, Result};

/// The two conflicting proposals as the staking module expects them: each a
/// signed vertex header, so the report is a few kilobytes at any block size
/// (NEW-1, ADR-155). The action is evidence kind 0, equivocation (CON-18).
#[must_use]
pub fn report(evidence: &Equivocation) -> StakingAction {
    StakingAction::ReportEquivocation {
        first: encode_signed_header(&evidence.first, &evidence.first_signature),
        second: encode_signed_header(&evidence.second, &evidence.second_signature),
    }
}

/// File name for `evidence`: who, which epoch, which round. Re-detecting the
/// same pair overwrites rather than piling up.
#[must_use]
pub fn file_name(evidence: &Equivocation) -> String {
    format!(
        "equivocation-e{}-r{}-v{}.hex",
        evidence.first.epoch, evidence.first.round, evidence.first.author
    )
}

/// Two lines of hex, one signed vertex header each (CON-18).
#[must_use]
pub fn to_text(evidence: &Equivocation) -> String {
    match report(evidence) {
        StakingAction::ReportEquivocation { first, second } => {
            format!("{}\n{}\n", hex::encode(first), hex::encode(second))
        }
        _ => unreachable!("report builds a ReportEquivocation"),
    }
}

/// Reads what [`to_text`] wrote, as evidence kind 0. The file holds two
/// signed vertex headers (CON-18) and no kind byte: the kind is fixed by the
/// writer, and this writer only ever writes equivocation. Files written before
/// ADR-155 hold whole wire-v1 `Propose` frames instead; this reads them as
/// hex, but the chain refuses them as signed headers, so evidence from before
/// the re-genesis cannot be filed.
///
/// # Errors
///
/// Not exactly two lines of hex.
pub fn from_text(text: &str) -> Result<StakingAction> {
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let mut next = || -> Result<Vec<u8>> {
        let line = lines.next().ok_or_else(|| {
            NodeError::Decode("evidence file needs two signed headers".to_string())
        })?;
        hex::decode(line).map_err(|e| NodeError::Decode(format!("evidence is not hex: {e}")))
    };
    let (first, second) = (next()?, next()?);
    if lines.next().is_some() {
        return Err(NodeError::Decode(
            "evidence file has extra lines".to_string(),
        ));
    }
    Ok(StakingAction::ReportEquivocation { first, second })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use maya_dag_bft::Vertex;

    fn vertex(round: u64, timestamp_ms: u64) -> Vertex {
        Vertex {
            epoch: 2,
            round,
            author: 3,
            timestamp_ms,
            parents: vec![],
            batch: vec![],
        }
    }

    fn pair() -> Equivocation {
        Equivocation {
            first: vertex(7, 1).header(),
            first_signature: vec![9; 4],
            second: vertex(7, 2).header(),
            second_signature: vec![8; 4],
        }
    }

    #[test]
    fn evidence_survives_the_file_round_trip_and_names_its_proposals() {
        let e = pair();
        let action = from_text(&to_text(&e)).unwrap();
        assert_eq!(action, report(&e));
        let StakingAction::ReportEquivocation { first, second } = action else {
            panic!("wrong action");
        };
        for (bytes, want, sig) in [
            (first, &e.first, &e.first_signature),
            (second, &e.second, &e.second_signature),
        ] {
            let (header, signature) = super::super::wire::decode_signed_header(&bytes).unwrap();
            assert_eq!(&header, want);
            assert_eq!(&signature, sig);
        }
        assert_eq!(file_name(&e), "equivocation-e2-r7-v3.hex");
    }

    #[test]
    fn a_report_and_a_filed_report_are_evidence_kind_zero() {
        let e = pair();
        for action in [report(&e), from_text(&to_text(&e)).unwrap()] {
            let mut bytes = Vec::new();
            action.encode_into(&mut bytes);
            assert_eq!(bytes[..2], [5, 0], "staking tag 5, evidence kind 0");
        }
    }

    #[test]
    fn a_damaged_file_is_refused() {
        for bad in ["", "zz\nzz\n", "00\n", "00\n11\n22\n"] {
            assert!(from_text(bad).is_err(), "accepted {bad:?}");
        }
    }
}
