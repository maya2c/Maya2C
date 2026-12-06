//! Staking transactions (ADR-028): what a sender can do to the validator set.
//!
//! ```text
//! action = 0 suite:u8 key[2592] bond:u256 commission:u16 possession[4627]   register
//!        | 1 id[32] amount:u256                                    bond more
//!        | 2 id[32] amount:u256                                    unbond
//!        | 3 id[32] amount:u256                                    delegate
//!        | 4 id[32] amount:u256                                    undelegate
//!        | 5 kind:u8 evidence                                     evidence
//!
//! evidence (kind 0) = len:u64 frame len:u64 frame             equivocation
//! frame = signed vertex header | attestation frame (first byte 0xA7)
//! ```
//!
//! The suite byte names the key's signature suite (NEW-2, ADR-153): today
//! only `0x11`, ML-DSA-87 under the validator context; any other byte is a
//! decode error until an upgrade adds a validator suite.
//!
//! A registration carries the validator's ML-DSA-87 key and a *proof of
//! possession*: that key's signature over the sender's address. Without it
//! anyone could register someone else's key, and the real holder's votes would
//! then count toward a validator they do not control.
//!
//! Equivocation evidence is two signed DAG-BFT vertex headers
//! (`consensus::bft::wire::encode_signed_header`): the parents and the batch
//! folded into roots, so a report is a few kilobytes however large the two
//! vertices were (NEW-1, ADR-155), or two checkpoint attestations to
//! different blocks at one height (CON-05), told apart by the attestation
//! frame's first byte (`attest::ATTEST_FRAME`, never `wire::HEADER_VERSION`).
//! The state machine re-verifies both signatures against the committee of
//! the epoch they name.
//!
//! The byte after the evidence tag names the evidence kind (CON-18, ADR-155
//! amendment 2026-12-01). Kind 0 is consensus equivocation, the only kind
//! this build decodes. Kinds 1 (an invalid state transition) and 2 (an
//! account contradicting itself) are reserved: one frame, checked by
//! arithmetic, can later prove more than a double sign without a second
//! evidence action. Their bodies have no format yet, so this build refuses
//! them at decode, exactly like a kind nobody reserved; a binary that
//! activates one adds its decoder.

use crate::core::codec::ByteReader;
use crate::crypto::validator_keys::{
    DEFAULT_VALIDATOR_SUITE, PUBLIC_KEY_LEN, SIGNATURE_LENGTH, validator_suite,
};
use crate::error::{NodeError, Result};

/// Domain of the proof-of-possession signature.
pub const POSSESSION_DOMAIN: &[u8] = b"maya2c/staking/possession/v1";

/// Most bytes one evidence header may claim: a signed vertex header, which
/// does not grow with the vertex's batch.
const MAX_EVIDENCE_FRAME: usize = crate::consensus::bft::wire::MAX_SIGNED_HEADER_BYTES;

const REGISTER: u8 = 0;
const BOND_MORE: u8 = 1;
const UNBOND: u8 = 2;
const DELEGATE: u8 = 3;
const UNDELEGATE: u8 = 4;
const EVIDENCE: u8 = 5;

/// Evidence kind 0: two conflicting signatures by one validator for one slot.
pub const EVIDENCE_KIND_EQUIVOCATION: u8 = 0;
/// Evidence kind 1, reserved: a certified block whose state transition is
/// invalid. Refused at decode until a binary that defines its body activates
/// it under feature bit 55 (`EVIDENCE_TRANSITION`, spec/11 R4 and R9).
pub const EVIDENCE_KIND_INVALID_TRANSITION: u8 = 1;
/// Evidence kind 2, reserved: a bonded account signing two contradictory
/// statements. Refused at decode until a binary that defines its body
/// activates it under feature bit 56 (`SINGLE_VOICE`, spec/11 R4 and R9).
pub const EVIDENCE_KIND_SINGLE_VOICE: u8 = 2;

/// One staking action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StakingAction {
    /// Register a validator key, bonding `bond` from the sender.
    Register {
        /// The validator's ML-DSA-65 verifying key.
        key: Box<[u8; PUBLIC_KEY_LEN]>,
        /// Self bond.
        bond: primitive_types::U256,
        /// Commission on rewards, basis points.
        commission_bps: u16,
        /// The key's signature over [`POSSESSION_DOMAIN`] ‖ sender address.
        possession: Box<[u8; SIGNATURE_LENGTH]>,
    },
    /// Add to the sender's own bond.
    BondMore {
        /// Validator id.
        validator: [u8; 32],
        /// Amount.
        amount: primitive_types::U256,
    },
    /// Start unbonding the sender's own bond.
    Unbond {
        /// Validator id.
        validator: [u8; 32],
        /// Amount.
        amount: primitive_types::U256,
    },
    /// Delegate to a validator.
    Delegate {
        /// Validator id.
        validator: [u8; 32],
        /// Amount.
        amount: primitive_types::U256,
    },
    /// Start unbonding a delegation.
    Undelegate {
        /// Validator id.
        validator: [u8; 32],
        /// Amount.
        amount: primitive_types::U256,
    },
    /// Two conflicting signed proposals, or two attestations to different
    /// blocks at one height (CON-05), by one validator: evidence kind
    /// [`EVIDENCE_KIND_EQUIVOCATION`]. Anyone may submit.
    ReportEquivocation {
        /// The first signed vertex header or attestation frame.
        first: Vec<u8>,
        /// The second.
        second: Vec<u8>,
    },
}

impl StakingAction {
    /// The message a proof of possession signs.
    #[must_use]
    pub fn possession_message(sender: &[u8; 32]) -> Vec<u8> {
        [POSSESSION_DOMAIN, sender.as_slice()].concat()
    }

    /// Appends the encoding.
    pub fn encode_into(&self, buf: &mut Vec<u8>) {
        let amount_op =
            |buf: &mut Vec<u8>, tag: u8, id: &[u8; 32], amount: primitive_types::U256| {
                buf.push(tag);
                buf.extend_from_slice(id);
                crate::core::codec::put_amount(buf, &amount);
            };
        match self {
            Self::Register {
                key,
                bond,
                commission_bps,
                possession,
            } => {
                buf.push(REGISTER);
                buf.push(DEFAULT_VALIDATOR_SUITE.to_byte());
                buf.extend_from_slice(key.as_slice());
                crate::core::codec::put_amount(buf, bond);
                buf.extend_from_slice(&commission_bps.to_le_bytes());
                buf.extend_from_slice(possession.as_slice());
            }
            Self::BondMore { validator, amount } => amount_op(buf, BOND_MORE, validator, *amount),
            Self::Unbond { validator, amount } => amount_op(buf, UNBOND, validator, *amount),
            Self::Delegate { validator, amount } => amount_op(buf, DELEGATE, validator, *amount),
            Self::Undelegate { validator, amount } => {
                amount_op(buf, UNDELEGATE, validator, *amount);
            }
            Self::ReportEquivocation { first, second } => {
                buf.push(EVIDENCE);
                buf.push(EVIDENCE_KIND_EQUIVOCATION);
                for frame in [first, second] {
                    buf.extend_from_slice(&(frame.len() as u64).to_le_bytes());
                    buf.extend_from_slice(frame);
                }
            }
        }
    }

    /// Decodes one action.
    ///
    /// # Errors
    ///
    /// [`NodeError::Decode`] for an unknown sub-tag, truncation, an evidence
    /// kind this build does not decode (reserved or unknown), or an evidence
    /// frame over its bound.
    pub fn decode(r: &mut ByteReader<'_>) -> Result<Self> {
        let tag = r.read_u8()?;
        let amount_op = |r: &mut ByteReader<'_>| -> Result<([u8; 32], primitive_types::U256)> {
            Ok((r.read_array()?, r.read_amount()?))
        };
        Ok(match tag {
            REGISTER => Self::Register {
                key: {
                    validator_suite(r.read_u8()?)?;
                    Box::new(r.read_array()?)
                },
                bond: r.read_amount()?,
                commission_bps: u16::from_le_bytes(r.read_array()?),
                possession: Box::new(r.read_array()?),
            },
            BOND_MORE => {
                let (validator, amount) = amount_op(r)?;
                Self::BondMore { validator, amount }
            }
            UNBOND => {
                let (validator, amount) = amount_op(r)?;
                Self::Unbond { validator, amount }
            }
            DELEGATE => {
                let (validator, amount) = amount_op(r)?;
                Self::Delegate { validator, amount }
            }
            UNDELEGATE => {
                let (validator, amount) = amount_op(r)?;
                Self::Undelegate { validator, amount }
            }
            EVIDENCE => match r.read_u8()? {
                EVIDENCE_KIND_EQUIVOCATION => Self::ReportEquivocation {
                    first: read_frame(r)?,
                    second: read_frame(r)?,
                },
                kind @ (EVIDENCE_KIND_INVALID_TRANSITION | EVIDENCE_KIND_SINGLE_VOICE) => {
                    return Err(NodeError::Decode(format!(
                        "evidence kind {kind} is reserved and not active"
                    )));
                }
                kind => return Err(NodeError::Decode(format!("evidence kind {kind}"))),
            },
            other => return Err(NodeError::Decode(format!("staking action tag {other}"))),
        })
    }
}

fn read_frame(r: &mut ByteReader<'_>) -> Result<Vec<u8>> {
    let len = usize::try_from(r.read_u64()?)
        .ok()
        .filter(|l| *l <= MAX_EVIDENCE_FRAME)
        .ok_or_else(|| NodeError::Decode("evidence frame over its bound".to_string()))?;
    Ok(r.read_slice(len)?.to_vec())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn round_trip(a: &StakingAction) -> StakingAction {
        let mut buf = Vec::new();
        a.encode_into(&mut buf);
        let mut r = ByteReader::new(&buf);
        let back = StakingAction::decode(&mut r).unwrap();
        r.finish().unwrap();
        back
    }

    #[test]
    fn every_action_round_trips() {
        let actions = [
            StakingAction::Register {
                key: Box::new([3; PUBLIC_KEY_LEN]),
                bond: primitive_types::U256::from(5_000),
                commission_bps: 700,
                possession: Box::new([4; SIGNATURE_LENGTH]),
            },
            StakingAction::BondMore {
                validator: [1; 32],
                amount: primitive_types::U256::from(9),
            },
            StakingAction::Unbond {
                validator: [1; 32],
                amount: primitive_types::U256::from(9),
            },
            StakingAction::Delegate {
                validator: [2; 32],
                amount: primitive_types::U256::from(10),
            },
            StakingAction::Undelegate {
                validator: [2; 32],
                amount: primitive_types::U256::from(10),
            },
            StakingAction::ReportEquivocation {
                first: vec![1, 2, 3],
                second: vec![],
            },
        ];
        for a in &actions {
            assert_eq!(&round_trip(a), a);
        }
    }

    #[test]
    fn a_registration_names_its_key_suite_and_only_a_validator_suite_decodes() {
        // NEW-2: the byte after the tag is the key's suite.
        let register = StakingAction::Register {
            key: Box::new([3; PUBLIC_KEY_LEN]),
            bond: primitive_types::U256::from(1),
            commission_bps: 0,
            possession: Box::new([4; SIGNATURE_LENGTH]),
        };
        let mut buf = Vec::new();
        register.encode_into(&mut buf);
        assert_eq!(buf[..2], [REGISTER, 0x11]);
        for other in [0x10_u8, 0x21, 0x30, 0xFF] {
            let mut forged = buf.clone();
            forged[1] = other;
            assert!(
                StakingAction::decode(&mut ByteReader::new(&forged)).is_err(),
                "suite 0x{other:02x}"
            );
        }
    }

    #[test]
    fn an_oversized_evidence_frame_is_refused_before_allocation() {
        let mut buf = vec![EVIDENCE, EVIDENCE_KIND_EQUIVOCATION];
        buf.extend_from_slice(&u64::MAX.to_le_bytes());
        assert!(StakingAction::decode(&mut ByteReader::new(&buf)).is_err());
    }

    #[test]
    fn equivocation_is_evidence_kind_zero_and_no_other_kind_decodes() {
        let report = StakingAction::ReportEquivocation {
            first: vec![1, 2, 3],
            second: vec![4],
        };
        let mut buf = Vec::new();
        report.encode_into(&mut buf);
        assert_eq!(buf[..2], [EVIDENCE, EVIDENCE_KIND_EQUIVOCATION]);
        for kind in [
            EVIDENCE_KIND_INVALID_TRANSITION,
            EVIDENCE_KIND_SINGLE_VOICE,
            3,
            0xFF,
        ] {
            let mut other = buf.clone();
            other[1] = kind;
            assert!(
                StakingAction::decode(&mut ByteReader::new(&other)).is_err(),
                "evidence kind {kind}"
            );
        }
    }
}
