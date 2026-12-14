//! Permissioned finance, as tested libraries.
//!
//! - [`cbdc`] — a permissioned vault: an issuer mints and redeems, accounts
//!   are admitted only with a STARK proof that an issuer-anchored credential
//!   meets the KYC tier, transfers respect per-tier limits and freezes.
//! - [`darkpool`] — sealed-bid batch matching: orders are hiding commitments
//!   until the batch closes, then clear at one uniform price; an auditor
//!   opening reveals exactly the orders an auditor key was given.
//! - [`mpc_darkpool`] — the same auction cleared over additive secret shares:
//!   servers see only aggregate curves, never an order.
//! - [`mpc_spdz`] — the same aggregation with SPDZ-style MACs, so a server
//!   that alters its shares is caught.
//! - [`tax`] — per-jurisdiction capital-gains calculators as pure integer
//!   functions over a transaction history.
//!
//! # Status and honest limits
//!
//! RESEARCH: nothing in consensus calls these. [`darkpool`] hides orders
//! *until the batch closes* (commit-reveal); [`mpc_darkpool`] never reveals
//! an order to the servers, only the aggregate curves, under a semi-honest
//! model (no share MACs, so a malformed share is not caught). The ZK-KYC proof
//! shows a credential in the issuer's tree meets the tier without revealing
//! which credential; binding that proof to the account being admitted needs
//! the subject as a public input, which the credential circuit does not yet
//! expose (listed in `reports/06-finance.md`).

pub mod cbdc;
pub mod darkpool;
pub mod mpc_darkpool;
pub mod mpc_spdz;
pub mod tax;

/// An account.
pub type Account = [u8; 32];
