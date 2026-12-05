//! What the operator hears about a collected attestation (hook X12, CON-24).
//!
//! One function for the live epoch and the epoch just closed, so a late
//! attestation of the previous epoch is reported in the same words as a
//! live one.

use super::{Collected, Step};
use crate::consensus::rules::{self, rules_digest_at};
use crate::error::Result;

/// Pushes the notices for one collected attestation. `foreign` is the
/// attestation's [`crate::consensus::bft::attest::Attestation::foreign_rules`] notice, taken before the
/// attestation was moved into the collector.
///
/// Counted, ignored, a new checkpoint, or a forged attestation refused
/// before it counted: of these only an equivocation is for the node to act
/// on. An attestation under other rules is collected under its own digest,
/// so it never counts toward this node's checkpoint; that is said only once
/// it has verified and been newly held, so a forged or replayed frame cannot
/// fill the log. A quorum under other rules is said once, as the stall it is.
pub(super) fn note_collected(outcome: Result<Collected>, foreign: Option<String>, step: &mut Step) {
    match outcome {
        Ok(Collected::Equivocation(pair)) => step.notices.push(format!(
            "validator {} signed two statements at height {} of epoch {} — evidence held",
            pair.1.validator, pair.1.height, pair.1.epoch
        )),
        Ok(Collected::ForeignQuorum {
            epoch,
            height,
            rules_digest,
        }) => {
            step.notices.extend(foreign);
            step.notices.push(format!(
                "a quorum of epoch {epoch} attested height {height} under rules {}, this node \
                 runs {}: not followed, so this node makes no checkpoint there; upgrade if \
                 those rules are the scheduled ones",
                rules::short(&rules_digest),
                rules::short(&rules_digest_at(height))
            ));
        }
        Ok(Collected::Counted | Collected::Checkpoint(_)) => step.notices.extend(foreign),
        Ok(Collected::Ignored) | Err(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::bft::attest::Attestation;
    use crate::error::NodeError;

    fn attestation(rules_digest: [u8; 32]) -> Attestation {
        Attestation {
            epoch: 4,
            height: 9,
            block: [1; 32],
            rules_digest,
            validator: 2,
            signature: Vec::new(),
        }
    }

    fn notices(outcome: Result<Collected>, foreign: Option<String>) -> Vec<String> {
        let mut step = Step::default();
        note_collected(outcome, foreign, &mut step);
        step.notices
    }

    #[test]
    fn an_equivocation_says_two_statements_and_the_epoch() {
        let pair = (attestation([0; 32]), attestation([0xEE; 32]));
        let said = notices(Ok(Collected::Equivocation(Box::new(pair))), None);
        assert_eq!(
            said,
            ["validator 2 signed two statements at height 9 of epoch 4 — evidence held"]
        );
    }

    #[test]
    fn a_foreign_attestation_is_named_only_once_it_was_held() {
        let foreign = attestation([0xEE; 32]).foreign_rules(&rules_digest_at(9));
        assert!(foreign.is_some());
        assert_eq!(notices(Ok(Collected::Counted), foreign.clone()).len(), 1);
        assert!(notices(Ok(Collected::Ignored), foreign.clone()).is_empty());
        let refused = Err(NodeError::Decode("forged".to_string()));
        assert!(notices(refused, foreign).is_empty());
    }

    #[test]
    fn a_foreign_quorum_names_both_digests_once() {
        let foreign = attestation([0xEE; 32]).foreign_rules(&rules_digest_at(9));
        let said = notices(
            Ok(Collected::ForeignQuorum {
                epoch: 4,
                height: 9,
                rules_digest: [0xEE; 32],
            }),
            foreign,
        );
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(said[1].contains("eeeeeeee"), "{said:?}");
        assert!(said[1].contains("height 9"), "{said:?}");
    }
}
