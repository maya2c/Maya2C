//! Contract deployment and invocation as state transitions.
//!
//! ## Reverting
//!
//! A contract call runs entirely against an owned [`ChainHost`]. Its writes
//! reach the block overlay **only** when execution succeeds. A call that traps
//! or exhausts gas therefore leaves nothing behind: there is no partial write to
//! undo because no write ever left the host.
//!
//! ## Gas caps (ADR-142)
//!
//! A call's `gas_limit` is capped at `min(vm.max_tx_gas, vm.max_block_gas)`,
//! and the block's contract work at `vm.max_block_gas`: calls add the gas they
//! used, deployments the compile they cost. Both are refused before any work
//! (GAS-1, GAS-2 in `spec/10-vm-gas.md`). The first call to a contract in a
//! block compiles it and pays for that; later calls in the block reuse the
//! module held in the overlay and pay only to instantiate it (GAS-3).
//!
//! A call or deployment that fails still spends what it ran: a call the gas
//! it used, a deployment its compile, counted before the compile. The block
//! builder moves a failed trial's gas to a count of its own, so it bounds the
//! builder's work without taking room from calls that apply. Revealed
//! sealed actions count against their own budget, [`sealed_gas_budget`], so
//! plaintext calls cannot use up the gas a due sealed call needs.
//!
//! ## Determinism
//!
//! The VM is configured deterministically and its wasmtime version is pinned;
//! see `maya_vm::config`. What this layer must not do is introduce
//! non-determinism of its own, which is why the host is populated from committed
//! state through ordered maps and nothing else.

use std::collections::BTreeMap;

use maya_governance::params::ParameterKey;
use maya_vm::gas;

use crate::core::TxKind;
use crate::core::payload::{ChannelId, ContractCall, ContractDeploy, derive_contract_id};
use crate::error::{NodeError, Result};
use crate::state::account::Address;
use crate::state::context::BlockContext;
use crate::state::contracts::ChainHost;
use crate::state::db::{Overlay, StateDB, code_key, contract_storage_key, contract_storage_prefix};

/// GAS-1 and GAS-2: whether a call naming `gas_limit` may run in a block that
/// has spent `block_used` of `block_cap`.
///
/// # Errors
///
/// [`NodeError::GasAboveCap`] above `min(tx_cap, block_cap)`, then
/// [`NodeError::BlockGasExhausted`] above what the block has left.
pub fn admit_call_gas(gas_limit: u64, tx_cap: u64, block_cap: u64, block_used: u64) -> Result<()> {
    let cap = tx_cap.min(block_cap);
    if gas_limit > cap {
        return Err(NodeError::GasAboveCap {
            limit: gas_limit,
            cap,
        });
    }
    admit_block_gas(gas_limit, block_cap, block_used)
}

/// GAS-2 for a deployment whose compile costs `needed` (`gas::cold_call_fuel`).
///
/// # Errors
///
/// [`NodeError::GasAboveCap`] when the compile alone is above the block cap,
/// then [`NodeError::BlockGasExhausted`] above what the block has left.
pub fn admit_deploy_gas(needed: u64, block_cap: u64, block_used: u64) -> Result<()> {
    if needed > block_cap {
        return Err(NodeError::GasAboveCap {
            limit: needed,
            cap: block_cap,
        });
    }
    admit_block_gas(needed, block_cap, block_used)
}

/// How many parts of `vm.max_block_gas` the revealed sealed actions of one
/// height share between them (GAS-2). Their own budget, separate from the
/// plaintext calls': settle runs after every plaintext transaction, so a
/// shared budget let one plaintext call that used it all void every sealed
/// call due in that block (PR #549 review).
pub const SEALED_GAS_PARTS: u64 = 4;

/// GAS-2: the contract gas the revealed actions of one block may spend.
#[must_use]
pub const fn sealed_gas_budget(block_cap: u64) -> u64 {
    block_cap / SEALED_GAS_PARTS
}

/// How many times `vm.max_block_gas` block selection may run of applied and
/// failed contract work together (GAS-9). Two: failed work keeps its own
/// count, so up to one cap of it never takes room from the calls that apply
/// (PR #549 review).
///
/// **Consensus constant.** Under DAG-BFT every validator derives the block
/// with this selection (CON-12), so a node with another value derives
/// another block and state root. Changed only by a hard fork.
pub const BUILDER_GAS_CAPS: u64 = 2;

/// Room over [`BUILDER_GAS_CAPS`] caps for what a failed trial reports past
/// the bound it was admitted on: the most memory a call can hold (GAS-7), so
/// a failure at the cap never stops a call that fits after it.
///
/// **Consensus constant**, as [`BUILDER_GAS_CAPS`] is (GAS-9).
pub const BUILDER_GAS_SLACK: u64 = gas::MEMORY_PAGE_FUEL * maya_vm::config::MAX_MEMORY_PAGES as u64;

/// The most contract work a selection trial of `kind` counts, known before it
/// runs (GAS-9): a call's `gas_limit`, past which only the memory it held can
/// take it (GAS-7, at most `256 × 6,000`); a deployment's `remaining`, what
/// the block has left, which [`StateDB::deploy_contract`] refuses above
/// before it counts anything. No scan: bounding a deployment by its shape
/// scanned up to 512 KiB for every deployment considered, before any count.
fn trial_gas_bound(kind: &TxKind, remaining: u64) -> u64 {
    match kind {
        TxKind::CallContract(call) => call.gas_limit,
        TxKind::DeployContract(_) => remaining,
        _ => 0,
    }
}

/// A deployment costing `needed` could ever apply: within the block cap and
/// within `gas::MAX_COLD_CALL_FUEL`, past which `Vm::validate` refuses it.
fn admit_deployable(needed: u64, block_cap: u64) -> Result<()> {
    let cap = block_cap.min(gas::MAX_COLD_CALL_FUEL);
    if needed > cap {
        return Err(NodeError::GasAboveCap { limit: needed, cap });
    }
    Ok(())
}

/// The most contract gas one transaction can ever spend in a block, for
/// admission: the block cap (GAS-2), and one sender's share of it (GAS-12).
fn admission_block_cap(table: &crate::governance::ParameterTable) -> u64 {
    table
        .get(ParameterKey::VmMaxBlockGas)
        .saturating_to_u64()
        .min(
            table
                .get(ParameterKey::VmMaxSenderBlockGas)
                .saturating_to_u64(),
        )
}

/// A VM failure as the node sees it. A fault of this node's engine (the
/// operating system refused memory) is `Storage`, as a database fault is: it
/// says nothing about the transaction, so the block is refused here and the
/// selection passes it up, rather than this node recording a failure the
/// healthy validators do not (#647 review). Everything else is the call's.
pub(crate) fn vm_failure(error: &maya_vm::VmError) -> NodeError {
    match error {
        maya_vm::VmError::LocalFault(_) => NodeError::Storage(error.to_string()),
        _ => NodeError::Vm(error.to_string()),
    }
}

fn admit_block_gas(needed: u64, block_cap: u64, block_used: u64) -> Result<()> {
    let remaining = block_cap.saturating_sub(block_used);
    if needed > remaining {
        return Err(NodeError::BlockGasExhausted { needed, remaining });
    }
    Ok(())
}

impl StateDB {
    /// Reads deployed contract code.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Storage`] on a read failure.
    pub fn get_code(&self, contract: &ChannelId) -> Result<Option<Vec<u8>>> {
        self.raw_get(&code_key(contract))
    }

    /// Reads one contract storage key from committed state.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Storage`] on a read failure.
    pub fn get_contract_storage(
        &self,
        contract: &ChannelId,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        self.raw_get(&contract_storage_key(contract, key))
    }

    /// Reads a contract's entire storage.
    ///
    /// For explorers, RPC and tests. A call no longer loads this (ADR-142):
    /// its host reads one key at a time, see [`ChainHost`].
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Storage`] on an iteration failure.
    pub fn contract_storage(&self, contract: &ChannelId) -> Result<BTreeMap<Vec<u8>, Vec<u8>>> {
        let prefix = contract_storage_prefix(contract);
        let mut out = BTreeMap::new();

        for (key, value) in self.scan_prefix(&prefix)? {
            out.insert(key[prefix.len()..].to_vec(), value);
        }

        Ok(out)
    }

    /// Stores a contract module, returning its derived address.
    pub(crate) fn deploy_contract(
        &self,
        overlay: &mut Overlay,
        deployer: &Address,
        nonce: u64,
        deploy: &ContractDeploy,
    ) -> Result<ChannelId> {
        // The cold price is the length price plus the shape's, so a length
        // price that does not fit is refused whatever the shape, before the
        // scan and before anything is counted (GAS-2; as a cold call, 09 R-5).
        let (_, block_cap) = self.gas_caps(overlay)?;
        let length_price = gas::deploy_fuel(deploy.code.len());
        admit_deploy_gas(length_price, block_cap, overlay.vm_gas)?;
        // GAS-12 on the length price too, before the scan: refused here it
        // did no contract work, and admitted here a refusal on the whole
        // price after the scan keeps its sender inside its share (it adds
        // the length price, below).
        self.admit_sender_gas(overlay, deployer, length_price)?;

        let contract = derive_contract_id(deployer, nonce, &deploy.code);
        if overlay.code.contains_key(&contract) || self.get_code(&contract)?.is_some() {
            return Err(NodeError::ContractExists(hex::encode(contract)));
        }

        // Validating compiles the module, so it counts against the block's
        // contract gas (GAS-2), and is refused before the compile when it
        // does not fit. The price reads the module's shape as well as its
        // length: a linear scan that refuses a shape over the VM's limits
        // before anything compiles. A refusal after the scan counts the
        // length price it reached, as a cold call refused after its scan
        // does: so the builder records the sender and counts the work, and a
        // pooled deployment that never fits is not scanned free every block
        // (PR #549 review of amendment 4). The length price fits (above).
        let needed = gas::cold_call_fuel(&deploy.code)
            .map_err(|error| NodeError::Vm(error.to_string()))
            .and_then(|needed| {
                admit_deploy_gas(needed, block_cap, overlay.vm_gas).map(|()| needed)
            });
        let needed = match needed {
            Ok(needed) => needed,
            Err(refused) => {
                overlay.vm_gas = overlay.vm_gas.saturating_add(length_price);
                return Err(refused);
            }
        };
        // GAS-12, then GAS-11 and GAS-13: the sender's share of the block,
        // and the cold price and the code as new state paid for, before the
        // compile. Found only after the scan, so a shortfall is the VM's
        // verdict on the deployment (GAS-8): it is included, its nonce moves,
        // and it pays the length price it reached out of its reservation
        // (GAS-11). Left out instead, it was free contract work that one
        // validator could re-propose every round (PR #701 review).
        let growth = crate::state::contract_fee::deploy_growth(deploy.code.len());
        let affordable = self
            .admit_sender_gas(overlay, deployer, needed)
            .map_err(|refused| NodeError::Vm(refused.to_string()))
            .and_then(|()| match overlay.contract_fee {
                Some(fee) if !overlay.revealing && !fee.affords(needed, growth) => {
                    Err(NodeError::Vm(format!(
                        "out of fee: {} owed for the cold price and the code, {} offered",
                        fee.owed(needed, growth),
                        fee.left()
                    )))
                }
                _ => Ok(()),
            });
        if let Err(refused) = affordable {
            overlay.vm_gas = overlay.vm_gas.saturating_add(length_price);
            return Err(refused);
        }
        // Spent before the compile, not after it: a module that compiles in
        // full and then fails its import check ran the whole compile, and a
        // caller that keeps going after a failed deployment (a revealed sealed
        // action, the block builder) keeps it counted (PR #549 review).
        overlay.vm_gas = overlay.vm_gas.saturating_add(needed);

        // Validate at deploy time. A module that only fails at first call would
        // let a deployer publish garbage that every future caller pays to
        // discover.
        self.vm()?
            .validate(&deploy.code)
            .map_err(|e| vm_failure(&e))?;

        if !overlay.revealing {
            overlay.vm_growth = growth;
        }
        overlay.code.insert(contract, deploy.code.clone());
        Ok(contract)
    }

    /// Bytes of new contract state `writes` would add to `contract` (GAS-13):
    /// each key read through this block's staged writes, then committed
    /// state. One point read a written key; a write costs at least
    /// `STORAGE_WRITE_FUEL`, so gas bounds how many there are.
    fn storage_growth(
        &self,
        overlay: &Overlay,
        contract: &ChannelId,
        writes: &BTreeMap<Vec<u8>, Vec<u8>>,
    ) -> Result<u64> {
        let mut growth: u64 = 0;
        for (key, value) in writes {
            let before = match overlay.contract_storage.get(&(*contract, key.clone())) {
                Some(staged) => Some(staged.len()),
                None => self.get_contract_storage(contract, key)?.map(|v| v.len()),
            };
            growth =
                growth.saturating_add(crate::state::contract_fee::write_growth(key, value, before));
        }
        Ok(growth)
    }

    /// Mempool admission for contract gas (GAS-1, GAS-2, GAS-12), against
    /// committed parameters: a call naming more than one transaction may, or
    /// a deployment no block could hold, can never be included. Nor can one
    /// above one sender's share of a block: governance may set
    /// `vm.max_sender_block_gas` below `vm.max_tx_gas`, and GAS-12 refuses
    /// such a call before any VM work, so it would never pay and never leave
    /// the pool (PR #701 review).
    ///
    /// Constant work, so it runs before the signature: a deployment is judged
    /// here by its length alone. Its shape is a scan of the whole module, so
    /// that waits for the signature ([`StateDB::admit_deploy_shape`]): an
    /// unsigned deployment must not buy a 512 KiB scan (PR #549 review).
    ///
    /// # Errors
    ///
    /// [`NodeError::GasAboveCap`], or [`NodeError::Storage`] on a read failure.
    pub(crate) fn admit_vm_gas(&self, kind: &TxKind) -> Result<()> {
        let table = self.parameters()?;
        let block_cap = admission_block_cap(&table);
        match kind {
            TxKind::CallContract(call) => {
                let tx_cap = table.get(ParameterKey::VmMaxTxGas).saturating_to_u64();
                admit_call_gas(call.gas_limit, tx_cap, block_cap, 0)
            }
            TxKind::DeployContract(deploy) => {
                admit_deployable(gas::deploy_fuel(deploy.code.len()), block_cap)
            }
            _ => Ok(()),
        }
    }

    /// Mempool admission for a deployment's shape, after its signature: its
    /// whole cold price (GAS-3) must fit a block and must not be above
    /// `gas::MAX_COLD_CALL_FUEL`, which `Vm::validate` refuses. Either way it
    /// could never apply, and pooled it would cost every builder its scan
    /// every block.
    ///
    /// Returns a deployment's cold price, so admission's fee check does not
    /// scan it again; `None` for any other kind.
    ///
    /// # Errors
    ///
    /// [`NodeError::GasAboveCap`], [`NodeError::Vm`] for a module the scan
    /// refuses, or [`NodeError::Storage`] on a read failure.
    pub(crate) fn admit_deploy_shape(&self, kind: &TxKind) -> Result<Option<u64>> {
        let TxKind::DeployContract(deploy) = kind else {
            return Ok(None);
        };
        let needed = gas::cold_call_fuel(&deploy.code).map_err(|e| NodeError::Vm(e.to_string()))?;
        admit_deployable(needed, admission_block_cap(&self.parameters()?))?;
        Ok(Some(needed))
    }

    /// GAS-9, block selection (consensus under DAG-BFT): whether selection
    /// may still trial-run contract transaction `kind`, having applied
    /// `overlay.vm_gas` and seen `failed` of failed contract work. Whether it
    /// applies is still GAS-1 and GAS-2 against `overlay.vm_gas` alone.
    pub(crate) fn builder_may_try(
        &self,
        overlay: &Overlay,
        failed: u64,
        kind: &TxKind,
    ) -> Result<bool> {
        let (_, block_cap) = self.gas_caps(overlay)?;
        let budget = block_cap
            .saturating_mul(BUILDER_GAS_CAPS)
            .saturating_add(BUILDER_GAS_SLACK);
        let remaining = block_cap.saturating_sub(overlay.vm_gas);
        Ok(overlay
            .vm_gas
            .saturating_add(failed)
            .saturating_add(trial_gas_bound(kind, remaining))
            <= budget)
    }

    /// `(vm.max_tx_gas, the block cap that applies)`: `vm.max_block_gas` for a
    /// plaintext transaction, [`sealed_gas_budget`] of it while revealed sealed
    /// actions run (GAS-2).
    fn gas_caps(&self, overlay: &Overlay) -> Result<(u64, u64)> {
        let tx_cap = self.parameter_u64(overlay, ParameterKey::VmMaxTxGas)?;
        let block_cap = self.parameter_u64(overlay, ParameterKey::VmMaxBlockGas)?;
        Ok(if overlay.revealing {
            (tx_cap, sealed_gas_budget(block_cap))
        } else {
            (tx_cap, block_cap)
        })
    }

    /// The host a call to `contract` runs against: lazy committed storage
    /// behind this block's earlier writes to it (ADR-142), the caller's and the
    /// contract's balances, and the oracle view.
    fn contract_host(
        &self,
        overlay: &Overlay,
        caller: &Address,
        contract: &ChannelId,
        context: BlockContext,
    ) -> Result<ChainHost> {
        // Balances the call may observe. The host owns its data, so the set is
        // fixed up front: the caller and the contract's own account. A contract
        // querying anything else sees zero, which is a documented limit of this
        // design rather than an accident.
        let mut balances = BTreeMap::new();
        balances.insert(*caller, self.load_balance(overlay, caller)?);
        balances.insert(*contract, self.load_balance(overlay, contract)?);

        // The oracle view. Every feed is loaded, not just the ones this call
        // turns out to read: which feeds a contract reads is a function of its
        // input, and a host that fetched them lazily would be a host whose cost
        // depended on control flow the gas meter cannot see.
        //
        // The randomness is the *previous* block's, because the accumulator
        // folds after execution. That is what makes it unpredictable to the
        // transactions in this block rather than merely unknown to them.
        Ok(ChainHost::new(context.height)
            .with_caller(*caller)
            // This block's earlier writes, read through the overlay's shared
            // map rather than copied: a copy was O(entries) work per call.
            .with_staged(
                std::sync::Arc::clone(&overlay.contract_storage),
                std::sync::Arc::clone(&overlay.vm_reads),
                *contract,
            )
            .with_committed(self.shared_db(), contract_storage_prefix(contract))
            .with_balances(balances)
            .with_oracle(
                self.beacon_through(overlay)?.map(|state| state.value),
                self.feeds_through(overlay)?,
            )
            .with_zkml(context.zkml_active()))
    }

    /// Invokes a contract, staging its writes only on success.
    pub(crate) fn call_contract(
        &self,
        overlay: &mut Overlay,
        caller: &Address,
        call: &ContractCall,
        context: BlockContext,
    ) -> Result<Vec<u8>> {
        // The caps first, before the code is read or compiled (GAS-1, GAS-2).
        let (tx_cap, block_cap) = self.gas_caps(overlay)?;
        admit_call_gas(call.gas_limit, tx_cap, block_cap, overlay.vm_gas)?;
        self.admit_sender_gas(overlay, caller, call.gas_limit)?;

        let code = match overlay.code.get(&call.contract) {
            Some(code) => code.clone(),
            None => self
                .get_code(&call.contract)?
                .ok_or_else(|| NodeError::UnknownContract(hex::encode(call.contract)))?,
        };

        // Warm if this block already compiled it (GAS-3). A call that cannot
        // pay its upfront price is refused here, before the compile; the VM
        // applies the same price again and would refuse it too.
        let warm = overlay.vm_modules.get(&call.contract).cloned();
        let length_price = gas::deploy_fuel(code.len());
        // Whether the shape scan runs: cold, and the length price reached.
        let scanned = warm.is_none() && call.gas_limit >= length_price;
        let upfront = match &warm {
            Some(compiled) => compiled.call_fuel(true),
            // The cold price is the length price plus the shape's, so below
            // the length price the call is refused whatever the shape is and
            // the scan is not run (09 R-5).
            None if !scanned => length_price,
            // The module's shape as well as its length: stored code passed
            // the same scan at deployment, so this fails only after a release
            // tightened a shape bound, and the scan it ran still counts.
            None => match gas::cold_call_fuel(&code) {
                Ok(price) => price,
                Err(error) => {
                    overlay.vm_gas = overlay.vm_gas.saturating_add(length_price);
                    return Err(NodeError::Vm(error.to_string()));
                }
            },
        };
        if call.gas_limit < upfront {
            // Not free: the code was read, and maybe scanned. A caller that
            // keeps going (the builder, a revealed sealed call) counts that,
            // so a pool of such calls is inside GAS-2's bound too (PR #549
            // review): the read at one unit a byte over the call base, and a
            // scan at the length price the call reached, which a scan of
            // 512 KiB stays far inside (ADR-142 amendment 4, 09 R-5).
            let spent = if scanned {
                length_price
            } else {
                gas::priced(gas::CALL_BASE_FUEL, 1, code.len() as u64)
            };
            overlay.vm_gas = overlay.vm_gas.saturating_add(spent);
            return Err(NodeError::Vm(
                maya_vm::VmError::OutOfGas {
                    limit: call.gas_limit,
                }
                .to_string(),
            ));
        }
        let vm = self.vm()?;
        let (compiled, is_warm) = match warm {
            Some(compiled) => (compiled, true),
            None => match vm.compile(&code) {
                Ok(compiled) => (compiled, false),
                Err(error) => {
                    // The compile ran; it is what the upfront price is for.
                    overlay.vm_gas = overlay.vm_gas.saturating_add(upfront);
                    return Err(vm_failure(&error));
                }
            },
        };

        let host = self.contract_host(overlay, caller, &call.contract, context)?;
        let execution = vm.execute_compiled(
            &compiled,
            is_warm,
            call.contract,
            &call.input,
            call.gas_limit,
            host,
        );

        // A database fault during a lazy read is this node's, not the call's:
        // it fails as `Storage`, whatever the contract made of the miss.
        if let Some(error) = execution.state.read_error() {
            return Err(NodeError::Storage(error.to_string()));
        }
        let outcome = match execution.outcome {
            Ok(outcome) => outcome,
            Err(error) => {
                // The work ran, as far as the gas it used: a caller that keeps
                // going after a failed call (a revealed sealed action, the
                // block builder) keeps that spent. The gas used, not the limit
                // named: a call that traps on its first instruction ran almost
                // nothing, and charging it its limit let one transaction empty
                // the budget for free (PR #549 review). A plaintext transaction
                // that fails fails its block, so only the builder sees this.
                overlay.vm_gas = overlay.vm_gas.saturating_add(execution.gas_used);
                return Err(vm_failure(&error));
            }
        };

        // Only now do the writes leave the host. Reaching this line means the
        // call completed within its gas, which `admit_call_gas` bounded by what
        // the block had left.
        overlay.vm_gas = overlay.vm_gas.saturating_add(outcome.gas_used);
        // Events are not kept (the node stores no receipts yet). The host's
        // handles on the shared maps go with it, so these write in place
        // unless a clone of the overlay is still alive.
        let (writes, reads) = execution.state.into_writes_and_reads();
        // GAS-13 (R-1): new state is paid for before it is staged. A call
        // that cannot pay for the state it would add fails like one out of
        // gas: included, its gas paid, nothing written (GAS-8).
        let growth = self.storage_growth(overlay, &call.contract, &writes)?;
        if let Some(fee) = overlay.contract_fee
            && !overlay.revealing
            && !fee.affords(outcome.gas_used.min(call.gas_limit), growth)
        {
            return Err(NodeError::Vm(format!(
                "out of fee: {growth} bytes of new contract state are not paid for"
            )));
        }
        if !overlay.revealing {
            overlay.vm_growth = growth;
        }
        overlay.vm_modules.insert(call.contract, compiled);
        let staged = std::sync::Arc::make_mut(&mut overlay.contract_storage);
        for (key, value) in writes {
            staged.insert((call.contract, key), value);
        }
        if !reads.is_empty() {
            let read = std::sync::Arc::make_mut(&mut overlay.vm_reads);
            read.extend(reads.into_iter().map(|key| (call.contract, key)));
        }

        Ok(outcome.output)
    }

    /// Reads a balance through the overlay, 256-bit (ADR-046): contracts see
    /// the exact value through `get_balance_u256`.
    fn load_balance(&self, overlay: &Overlay, address: &Address) -> Result<maya_vm::Amount> {
        let balance = match overlay.accounts.get(address) {
            Some(account) => account.balance,
            None => self.get_account(address)?.balance,
        };
        Ok(maya_stateless_core::amount::to_amount(balance))
    }
}

#[cfg(test)]
#[path = "vm_exec_tests.rs"]
mod tests;
