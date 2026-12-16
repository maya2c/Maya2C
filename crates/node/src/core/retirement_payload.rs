//! Suite retirement actions (ADR-199): the node's door to the agility
//! migration rules of `maya_crypto_pq::agility::migration`.
//!
//! ```text
//! action = 0 suite:u8 commitment[32]   commit a recovery key
//!        | 1 suite:u8 commitment[32]   rotate to it now
//!        | 2 owner[32]                 open a retirement vault entry
//! ```
//!
//! A commitment is the 32-byte address the upgraded key controls
//! (`suite_address(suite, pk)`, or the hybrid address for an untagged `0x30`
//! key): a hash, so registering it reveals nothing about the key and survives
//! any break of the signature it will later verify.

use maya_crypto_pq::suite::SuiteId;

use crate::core::codec::ByteReader;
use crate::error::{NodeError, Result};

const COMMIT: u8 = 0;
const ROTATE: u8 = 1;
const CLAIM: u8 = 2;

/// An upgraded key, named by its suite and the address it controls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryKey {
    /// The suite the upgraded key signs in.
    pub suite: SuiteId,
    /// The address that key controls.
    pub commitment: [u8; 32],
}

/// One suite retirement action. The sender is always the account acting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RetirementAction {
    /// Register the key that may open this account's vault entry if its suite
    /// is retired. Signed by the current key.
    CommitRecovery(RecoveryKey),
    /// Register the key and move the whole balance to its address now.
    Rotate(RecoveryKey),
    /// Open `owner`'s vault entry. Signed by the registered recovery key.
    Claim {
        /// The retired account whose entry is opened.
        owner: [u8; 32],
    },
}

impl RecoveryKey {
    fn encode_into(&self, buf: &mut Vec<u8>) {
        buf.push(self.suite.to_byte());
        buf.extend_from_slice(&self.commitment);
    }

    fn decode(r: &mut ByteReader<'_>) -> Result<Self> {
        let suite =
            SuiteId::try_from(r.read_u8()?).map_err(|e| NodeError::Decode(e.to_string()))?;
        Ok(Self {
            suite,
            commitment: r.read_array()?,
        })
    }
}

impl RetirementAction {
    /// Appends the encoding.
    pub fn encode_into(&self, buf: &mut Vec<u8>) {
        match self {
            Self::CommitRecovery(key) => {
                buf.push(COMMIT);
                key.encode_into(buf);
            }
            Self::Rotate(key) => {
                buf.push(ROTATE);
                key.encode_into(buf);
            }
            Self::Claim { owner } => {
                buf.push(CLAIM);
                buf.extend_from_slice(owner);
            }
        }
    }

    /// Decodes an action.
    ///
    /// # Errors
    ///
    /// [`NodeError::Decode`] for an unknown action or suite byte, or truncation.
    pub fn decode(r: &mut ByteReader<'_>) -> Result<Self> {
        match r.read_u8()? {
            COMMIT => Ok(Self::CommitRecovery(RecoveryKey::decode(r)?)),
            ROTATE => Ok(Self::Rotate(RecoveryKey::decode(r)?)),
            CLAIM => Ok(Self::Claim {
                owner: r.read_array()?,
            }),
            other => Err(NodeError::Decode(format!("retirement action {other}"))),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn actions_round_trip_and_unknown_bytes_are_refused() {
        let key = RecoveryKey {
            suite: SuiteId::MlDsa87,
            commitment: [9; 32],
        };
        for action in [
            RetirementAction::CommitRecovery(key),
            RetirementAction::Rotate(key),
            RetirementAction::Claim { owner: [4; 32] },
        ] {
            let mut buf = Vec::new();
            action.encode_into(&mut buf);
            let mut r = ByteReader::new(&buf);
            assert_eq!(RetirementAction::decode(&mut r).unwrap(), action);
            r.finish().unwrap();
        }
        assert!(RetirementAction::decode(&mut ByteReader::new(&[3])).is_err());
        // 0xEE names no suite: a decode error, never a fallback (CRY-3).
        let mut bad = vec![COMMIT, 0xEE];
        bad.extend_from_slice(&[0; 32]);
        assert!(RetirementAction::decode(&mut ByteReader::new(&bad)).is_err());
    }
}
