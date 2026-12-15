//! Zero-downtime suite retirement (ADR-199): the node's side of
//! `maya_crypto_pq::agility::migration`.
//!
//! Three records under `sr:`, one layer of the state root:
//!
//! - `sr:a:<address>` — the suite the account signs in and the recovery key
//!   it registered while that suite could still sign;
//! - `sr:v:<address>` — a vault entry: a balance swept out of an account
//!   whose suite reached sunset, and the one key that may open it;
//! - `sr:c` — the sweep cursor, the last address the sweep examined.
//!
//! The sweep runs once per block and examines at most
//! [`SWEEP_BUDGET_PER_BLOCK`] registered accounts, so retiring a suite never
//! stops the chain: every other account keeps transacting in the same blocks.
//! With no suite at sunset it reads and writes nothing, so a chain with no
//! retirement scheduled has the root it had before this module existed.
//!
//! An account that registered nothing is never swept. It is already frozen,
//! because a sunset suite cannot sign (`check_admissible`), and a vault entry
//! nobody can open would change nothing but the root.

use maya_crypto_pq::agility::{SuitePolicy, SuiteStatus};
use maya_crypto_pq::suite::SuiteId;
use primitive_types::U256;

use crate::core::Transaction;
use crate::core::codec::{ByteReader, put_amount};
use crate::core::retirement_payload::{RecoveryKey, RetirementAction};
use crate::error::{NodeError, Result};
use crate::state::account::Address;
use crate::state::context::BlockContext;
use crate::state::db::{Overlay, StateDB};

/// The retirement layer's prefix.
pub(crate) const RETIREMENT_PREFIX: &[u8] = b"sr:";
const ACCOUNT_PREFIX: &[u8] = b"sr:a:";
/// Prefix of vault entries, for the conservation guard.
pub(crate) const ENTRY_PREFIX: &[u8] = b"sr:v:";
const CURSOR_KEY: &[u8] = b"sr:c";

/// Registered accounts the sweep examines per block. A fixed constant, so
/// every node does the same bounded work: a million registered accounts take
/// 3,907 blocks to walk, inside the shortest (emergency) migration window.
pub const SWEEP_BUDGET_PER_BLOCK: usize = 256;

const RECORD_VERSION: u8 = 1;

/// What `sr:a:<address>` holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registration {
    /// The suite the account's own key signs in.
    pub signer: SuiteId,
    /// The upgraded key.
    pub recovery: RecoveryKey,
}

/// What `sr:v:<address>` holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VaultEntry {
    /// The suite the balance was held under.
    pub from: SuiteId,
    /// The only key that may open it.
    pub recovery: RecoveryKey,
    /// The swept balance.
    pub balance: U256,
}

fn suite(byte: u8) -> Result<SuiteId> {
    SuiteId::try_from(byte).map_err(|e| NodeError::Decode(e.to_string()))
}

fn put_key(out: &mut Vec<u8>, key: &RecoveryKey) {
    out.push(key.suite.to_byte());
    out.extend_from_slice(&key.commitment);
}

fn read_key(r: &mut ByteReader<'_>) -> Result<RecoveryKey> {
    Ok(RecoveryKey {
        suite: suite(r.read_u8()?)?,
        commitment: r.read_array()?,
    })
}

fn read_version(r: &mut ByteReader<'_>) -> Result<()> {
    match r.read_u8()? {
        RECORD_VERSION => Ok(()),
        v => Err(NodeError::Decode(format!("retirement record version {v}"))),
    }
}

impl Registration {
    fn encode(&self) -> Vec<u8> {
        let mut out = vec![RECORD_VERSION, self.signer.to_byte()];
        put_key(&mut out, &self.recovery);
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = ByteReader::new(bytes);
        read_version(&mut r)?;
        let out = Self {
            signer: suite(r.read_u8()?)?,
            recovery: read_key(&mut r)?,
        };
        r.finish()?;
        Ok(out)
    }
}

impl VaultEntry {
    fn encode(&self) -> Vec<u8> {
        let mut out = vec![RECORD_VERSION, self.from.to_byte()];
        put_key(&mut out, &self.recovery);
        put_amount(&mut out, &self.balance);
        out
    }

    /// Decodes an entry.
    ///
    /// # Errors
    ///
    /// [`NodeError::Decode`] for a wrong version, an unknown suite or bad length.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = ByteReader::new(bytes);
        read_version(&mut r)?;
        let out = Self {
            from: suite(r.read_u8()?)?,
            recovery: read_key(&mut r)?,
            balance: r.read_amount()?,
        };
        r.finish()?;
        Ok(out)
    }
}

fn registration_key(address: &Address) -> Vec<u8> {
    [ACCOUNT_PREFIX, address.as_slice()].concat()
}

fn entry_key(address: &Address) -> Vec<u8> {
    [ENTRY_PREFIX, address.as_slice()].concat()
}

fn refuse<T>(why: impl Into<String>) -> Result<T> {
    Err(NodeError::SignatureSuite(why.into()))
}

fn require_active(policy: &SuitePolicy, suite: SuiteId, height: u64) -> Result<()> {
    if policy.status(suite, height) == SuiteStatus::Active {
        Ok(())
    } else {
        refuse(format!("{suite:?} is not an active suite at height {height}"))
    }
}

/// The suite a transaction's own key signs in: its tag, or `0x30` for an
/// untagged hybrid frame. A multisig account has several keys and no one
/// suite, so it registers nothing here.
fn signer_suite(tx: &Transaction) -> Result<SuiteId> {
    if tx.multisig.is_some() {
        return refuse("a multisig account cannot register a retirement recovery key");
    }
    Ok(tx
        .suite_auth
        .as_ref()
        .map_or(SuiteId::HybridMlDsa65SlhDsa128s, |auth| auth.suite))
}

impl StateDB {
    fn registration(&self, overlay: &Overlay, address: &Address) -> Result<Option<Registration>> {
        self.record(overlay, &registration_key(address))?
            .map(|b| Registration::decode(&b))
            .transpose()
    }

    fn vault_entry(&self, overlay: &Overlay, address: &Address) -> Result<Option<VaultEntry>> {
        self.record(overlay, &entry_key(address))?
            .map(|b| VaultEntry::decode(&b))
            .transpose()
    }

    /// The committed registration of `address`, for RPC and tests.
    ///
    /// # Errors
    ///
    /// Storage failure or a damaged record.
    pub fn committed_retirement_registration(
        &self,
        address: &Address,
    ) -> Result<Option<Registration>> {
        self.raw_get(&registration_key(address))?
            .map(|b| Registration::decode(&b))
            .transpose()
    }

    /// The committed retirement vault entry of `address`, for RPC and tests.
    ///
    /// # Errors
    ///
    /// Storage failure or a damaged record.
    pub fn committed_retirement_entry(&self, address: &Address) -> Result<Option<VaultEntry>> {
        self.raw_get(&entry_key(address))?
            .map(|b| VaultEntry::decode(&b))
            .transpose()
    }

    /// Executes a retirement action carried by `tx`, whose signature has
    /// already been verified under the policy at `context.height`.
    ///
    /// # Errors
    ///
    /// [`NodeError::SignatureSuite`] for a refused action; balance and storage
    /// errors.
    pub(crate) fn apply_retirement(
        &self,
        overlay: &mut Overlay,
        tx: &Transaction,
        action: &RetirementAction,
        context: BlockContext,
    ) -> Result<()> {
        let policy = crate::crypto::suites::verification_policy(&context.suite_sunsets)?;
        let sender = tx.sender();
        let signer = signer_suite(tx)?;
        let height = context.height;
        match action {
            RetirementAction::CommitRecovery(key) => {
                self.register(overlay, &sender, signer, *key, &policy, height)
            }
            RetirementAction::Rotate(key) => {
                if key.commitment == sender {
                    return refuse("a rotation must name a different key");
                }
                self.register(overlay, &sender, signer, *key, &policy, height)?;
                let mut from = self.load(overlay, &sender)?;
                let moved = std::mem::take(&mut from.balance);
                overlay.accounts.insert(sender, from);
                self.retirement_credit(overlay, &key.commitment, moved)
            }
            RetirementAction::Claim { owner } => {
                self.claim(overlay, owner, &sender, signer, &policy, height)
            }
        }
    }

    /// A first registration needs only a key that may sign; replacing one
    /// needs the suite to be still active. Once a suite is deprecated it is
    /// suspect, and a key that may be broken must not be able to redirect the
    /// vault entry to its attacker (agility migration, "Vault").
    fn register(
        &self,
        overlay: &mut Overlay,
        sender: &Address,
        signer: SuiteId,
        key: RecoveryKey,
        policy: &SuitePolicy,
        height: u64,
    ) -> Result<()> {
        require_active(policy, key.suite, height)?;
        if let Some(existing) = self.registration(overlay, sender)? {
            if existing.recovery != key && policy.status(signer, height) != SuiteStatus::Active {
                return refuse(format!(
                    "{signer:?} is deprecated: the registered recovery key can no longer change"
                ));
            }
        }
        let record = Registration {
            signer,
            recovery: key,
        };
        StateDB::put_record(overlay, registration_key(sender), record.encode());
        Ok(())
    }

    fn retirement_credit(&self, overlay: &mut Overlay, to: &Address, amount: U256) -> Result<()> {
        let mut account = self.load(overlay, to)?;
        account.balance = account
            .balance
            .checked_add(amount)
            .ok_or(NodeError::BalanceOverflow)?;
        overlay.accounts.insert(*to, account);
        Ok(())
    }

    fn claim(
        &self,
        overlay: &mut Overlay,
        owner: &Address,
        claimer: &Address,
        signer: SuiteId,
        policy: &SuitePolicy,
        height: u64,
    ) -> Result<()> {
        let Some(entry) = self.vault_entry(overlay, owner)? else {
            return refuse("no retirement vault entry for that account");
        };
        let presented = RecoveryKey {
            suite: signer,
            commitment: *claimer,
        };
        if presented != entry.recovery {
            return refuse("only the registered recovery key may open a retirement vault entry");
        }
        require_active(policy, signer, height)?;
        StateDB::delete_record(overlay, entry_key(owner));
        self.retirement_credit(overlay, claimer, entry.balance)
    }

    /// The per-block sweep: examines at most [`SWEEP_BUDGET_PER_BLOCK`]
    /// registered accounts after the cursor, moving every balance held under a
    /// sunset suite into that account's vault entry.
    ///
    /// The walk reads committed keys, so a registration written in this block
    /// is first examined on the next pass; each record and balance is read
    /// through the overlay, so the block's own transfers are swept with it.
    ///
    /// # Errors
    ///
    /// Storage failure, a damaged record, or a balance overflow.
    pub(crate) fn settle_retirement(
        &self,
        overlay: &mut Overlay,
        context: BlockContext,
    ) -> Result<()> {
        let policy = crate::crypto::suites::verification_policy(&context.suite_sunsets)?;
        let height = context.height;
        let sunset = |suite| policy.status(suite, height) == SuiteStatus::Sunset;
        if !context.suite_sunsets.entries().any(|s| sunset(s.suite)) {
            return Ok(());
        }
        let cursor = self.record(overlay, CURSOR_KEY)?;
        let page = self.scan_prefix_page(
            ACCOUNT_PREFIX,
            cursor.as_deref(),
            SWEEP_BUDGET_PER_BLOCK,
        )?;
        for (key, _) in &page {
            let address: Address = key[ACCOUNT_PREFIX.len()..]
                .try_into()
                .map_err(|_| NodeError::Decode("retirement registration key".into()))?;
            let Some(registration) = self.registration(overlay, &address)? else {
                continue;
            };
            if sunset(registration.signer) {
                self.sweep_one(overlay, &address, registration)?;
            }
        }
        match page.last() {
            Some((key, _)) if page.len() == SWEEP_BUDGET_PER_BLOCK => {
                StateDB::put_record(
                    overlay,
                    CURSOR_KEY.to_vec(),
                    key[ACCOUNT_PREFIX.len()..].to_vec(),
                );
            }
            // Pass complete: the next block starts again from the first key.
            _ if cursor.is_some() => StateDB::delete_record(overlay, CURSOR_KEY.to_vec()),
            _ => {}
        }
        Ok(())
    }

    fn sweep_one(
        &self,
        overlay: &mut Overlay,
        address: &Address,
        registration: Registration,
    ) -> Result<()> {
        let mut account = self.load(overlay, address)?;
        if account.balance.is_zero() {
            return Ok(());
        }
        let held = self
            .vault_entry(overlay, address)?
            .map_or(U256::zero(), |e| e.balance);
        let entry = VaultEntry {
            from: registration.signer,
            recovery: registration.recovery,
            balance: held
                .checked_add(account.balance)
                .ok_or(NodeError::BalanceOverflow)?,
        };
        account.balance = U256::zero();
        overlay.accounts.insert(*address, account);
        StateDB::put_record(overlay, entry_key(address), entry.encode());
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn records_round_trip_and_refuse_other_versions() {
        let recovery = RecoveryKey {
            suite: SuiteId::MlDsa87,
            commitment: [3; 32],
        };
        let reg = Registration {
            signer: SuiteId::MlDsa65,
            recovery,
        };
        assert_eq!(Registration::decode(&reg.encode()).unwrap(), reg);
        let entry = VaultEntry {
            from: SuiteId::MlDsa65,
            recovery,
            balance: U256::from(77),
        };
        assert_eq!(VaultEntry::decode(&entry.encode()).unwrap(), entry);
        let mut old = entry.encode();
        old[0] = 2;
        assert!(VaultEntry::decode(&old).is_err());
        assert!(Registration::decode(&reg.encode()[..10]).is_err());
    }

    #[test]
    fn prefixes_nest_under_the_layer_and_do_not_overlap() {
        for p in [ACCOUNT_PREFIX, ENTRY_PREFIX, CURSOR_KEY] {
            assert!(p.starts_with(RETIREMENT_PREFIX));
        }
        assert!(!ENTRY_PREFIX.starts_with(CURSOR_KEY) && !ACCOUNT_PREFIX.starts_with(CURSOR_KEY));
    }
}
