//! The wallet session: accounts, pending transfers, and broadcast.
//!
//! A [`Wallet`] holds an unlocked seed for the duration of a session. It is the
//! only place key material lives outside the keychain, and it zeroizes on drop.
//!
//! Broadcasting is deliberately separate from signing: [`Wallet::sign`]
//! needs no network, so a signing device never has to have one.

use std::collections::BTreeMap;

use jsonrpsee::core::client::ClientT;
use jsonrpsee::http_client::{HttpClient, HttpClientBuilder};
use jsonrpsee::rpc_params;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

// Re-exported: the desktop app names the chain it signs for without linking the node.
pub use custom_l1_node::core::ChainTag;

use custom_l1_node::core::Transaction;
use custom_l1_node::crypto::hybrid::HybridSigningKey;

use crate::chat_pay::{BindingTerms, sign_binding};
use crate::confirm::{Confirmation, confirmation, confirmation_with};
use crate::error::{Result, WalletError};
use crate::hd::{self, DerivationPath, SEED_LEN};
use crate::node_url::check_node_url;
use crate::payment::{
    self, FEE_SINK, FeeTier, SignedTransfer, check_fee_collector, decode_address, finish_transfer,
    transfer_size, transfer_tx,
};

/// A derived account.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Account {
    /// Index within the wallet.
    pub index: u32,
    /// Derivation path, for display and for recovery elsewhere.
    pub path: String,
    /// Hex-encoded address.
    pub address: String,
}

/// Where a broadcast transfer has got to.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum TransferStatus {
    /// Signed but not yet sent. An offline device stops here.
    Signed,
    /// Accepted into a node's mempool.
    Broadcast,
    /// Seen in a block.
    Confirmed,
    /// Rejected by the node.
    Failed,
}

/// A transfer the wallet has signed.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingTransfer {
    /// The signed transaction.
    pub transfer: SignedTransfer,
    /// Current status.
    pub status: TransferStatus,
    /// Why it failed, when it did.
    pub detail: Option<String>,
}

/// An unlocked wallet session.
///
/// Holds the seed in [`Zeroizing`], so it is wiped when the session ends
/// rather than lingering in a freed allocation.
pub struct Wallet {
    seed: Zeroizing<[u8; SEED_LEN]>,
    accounts: BTreeMap<u32, Account>,
    history: Vec<PendingTransfer>,
    /// Signing hash of the last confirm screen, spent by one successful sign.
    /// The hash alone can be computed by any caller; this slot makes
    /// [`Wallet::sign`] (the GUI's only signing path) accept only a transaction
    /// this session put on screen, once. The key-level functions in `payment`
    /// and `compose` sign for whoever already holds a key and are not gated.
    reviewed: Option<String>,
}

impl core::fmt::Debug for Wallet {
    /// Redacted: a wallet in a log or panic message is a leaked seed.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Wallet")
            .field("seed", &"<redacted>")
            .field("accounts", &self.accounts.len())
            .field("history", &self.history.len())
            .finish()
    }
}

impl Wallet {
    /// Opens a session over an unlocked seed.
    #[must_use]
    pub fn from_seed(seed: Zeroizing<[u8; SEED_LEN]>) -> Self {
        Self {
            seed,
            accounts: BTreeMap::new(),
            history: Vec::new(),
            reviewed: None,
        }
    }

    /// Opens a session from a recovery phrase.
    ///
    /// # Errors
    ///
    /// Propagates mnemonic validation failures.
    pub fn from_mnemonic(phrase: &str, passphrase: &str) -> Result<Self> {
        Ok(Self::from_seed(hd::seed_from_mnemonic(phrase, passphrase)?))
    }

    /// The key that seals this wallet's address book. Derived from the seed,
    /// which at rest is sealed under the vault's Argon2id passphrase key, so
    /// the book opens only in an unlocked session and without a second
    /// passphrase prompt per save.
    #[must_use]
    pub fn address_book_key(&self) -> crate::address_book::BookKey {
        crate::address_book::BookKey::derive(self.seed.as_ref())
    }

    /// Derives and remembers account `index`.
    ///
    /// # Errors
    ///
    /// Propagates derivation failures.
    pub fn account(&mut self, index: u32) -> Result<Account> {
        if let Some(existing) = self.accounts.get(&index) {
            return Ok(existing.clone());
        }

        let path = DerivationPath::try_account(0, index)?;
        let address = hd::address_at(self.seed.as_ref(), &path)?;
        let account = Account {
            index,
            path: path.to_string(),
            address: hex::encode(address),
        };

        self.accounts.insert(index, account.clone());
        Ok(account)
    }

    /// Every account derived so far, in index order.
    #[must_use]
    pub fn accounts(&self) -> Vec<Account> {
        self.accounts.values().cloned().collect()
    }

    /// The transfer from account `index` that `terms` describe, unsigned.
    fn unsigned(
        &self,
        index: u32,
        recipient: &str,
        amount: primitive_types::U256,
        terms: &SignTerms<'_>,
    ) -> Result<(HybridSigningKey, Transaction)> {
        let path = DerivationPath::try_account(0, index)?;
        let signing_key = hd::signing_key_at(self.seed.as_ref(), &path)?;
        // A Bech32m recipient for another network is refused here as well as
        // in the send form, so no frontend path can sign across networks.
        let network = crate::networks::address_network(&hex::encode(terms.chain.as_bytes()));
        crate::payment::decode_address_for(recipient, network)?;
        let fee_recipient = match terms.fee_to {
            Some(collector) => {
                check_fee_collector(collector)?;
                decode_address(collector)?
            }
            None => FEE_SINK,
        };
        let tx = transfer_tx(
            &signing_key,
            recipient,
            amount,
            terms.fee,
            fee_recipient,
            terms.nonce,
        )?;
        Ok((signing_key, tx))
    }

    /// What the confirm screen shows for this transfer. Signs nothing.
    ///
    /// # Errors
    ///
    /// Propagates derivation, address and fee-collector failures.
    pub fn confirm(
        &mut self,
        index: u32,
        recipient: &str,
        amount: primitive_types::U256,
        terms: &SignTerms<'_>,
    ) -> Result<Confirmation> {
        self.confirm_with(
            index,
            recipient,
            amount,
            terms,
            &maya_clear_sign::Context::default(),
        )
    }

    /// [`Wallet::confirm`], reviewed against `ctx`: the address book's
    /// contacts and the sender's balance, so look-alike and drain warnings
    /// reach the confirm screen. The signing hash does not depend on `ctx`.
    ///
    /// # Errors
    ///
    /// As [`Wallet::confirm`].
    pub fn confirm_with(
        &mut self,
        index: u32,
        recipient: &str,
        amount: primitive_types::U256,
        terms: &SignTerms<'_>,
        ctx: &maya_clear_sign::Context,
    ) -> Result<Confirmation> {
        let (_, tx) = self.unsigned(index, recipient, amount, terms)?;
        let mut shown = confirmation_with(&tx, terms.chain, ctx);
        shown.recipient_unchecked = !crate::payment::has_checksum(recipient);
        if shown.recipient_unchecked {
            // In `warnings`, not only the bool: the webview renders `warnings`.
            shown
                .warnings
                .push(crate::confirm::UNCHECKED_RECIPIENT.to_string());
        }
        self.reviewed = Some(shown.signing_hash.clone());
        Ok(shown)
    }

    /// Signs a transfer from account `index`, but only the one `confirmed_hash`
    /// names. No network required.
    ///
    /// `confirmed_hash` is [`Confirmation::signing_hash`] from [`Wallet::confirm`]
    /// with the same arguments. Any difference (recipient, amount, fee, nonce,
    /// chain, collector) changes the hash and nothing is signed.
    ///
    /// # Errors
    ///
    /// [`WalletError::Signing`] when the hash does not match; otherwise
    /// propagates derivation and signing failures.
    ///
    /// `terms` are what the node said while online: see [`SignTerms`].
    pub fn sign(
        &mut self,
        index: u32,
        recipient: &str,
        amount: primitive_types::U256,
        terms: &SignTerms<'_>,
        confirmed_hash: &str,
    ) -> Result<SignedTransfer> {
        // A mismatch leaves the slot alone: only a signature spends a review.
        if self.reviewed.as_deref() != Some(confirmed_hash) {
            return Err(WalletError::Signing(
                "no confirm screen in this session shows this transaction; nothing was signed"
                    .to_string(),
            ));
        }
        check_fee_cap(terms.fee, amount, terms.allow_high_fee)?;
        let (signing_key, tx) = self.unsigned(index, recipient, amount, terms)?;
        if confirmation(&tx, terms.chain).signing_hash != confirmed_hash {
            return Err(WalletError::Signing(
                "the transaction differs from the one on the confirm screen; nothing was signed"
                    .to_string(),
            ));
        }
        let transfer = finish_transfer(
            tx,
            &signing_key,
            recipient,
            amount,
            terms.fee,
            terms.nonce,
            terms.chain,
        )?;
        self.reviewed = None;

        self.history.push(PendingTransfer {
            transfer: transfer.clone(),
            status: TransferStatus::Signed,
            detail: None,
        });

        Ok(transfer)
    }

    /// Signs a chat binding (or revocation) for account `index`: see
    /// [`crate::chat_pay`]. No network. It authorizes no transfer: it lets a
    /// chat identity name this account as where payments to it go.
    ///
    /// # Errors
    ///
    /// Propagates derivation failures and [`crate::chat_pay::sign_binding`]'s.
    pub fn chat_binding(&self, index: u32, terms: &BindingTerms) -> Result<Vec<u8>> {
        let path = DerivationPath::account(0, index);
        let signing_key = hd::signing_key_at(self.seed.as_ref(), &path)?;
        sign_binding(&signing_key, terms)
    }

    /// Bytes a fee-paying transfer from account `index` will occupy.
    ///
    /// # Errors
    ///
    /// Propagates derivation, address and signing failures.
    pub fn transfer_size(
        &self,
        index: u32,
        fee_to: &str,
        nonce: u64,
        chain: &ChainTag,
    ) -> Result<u64> {
        let path = DerivationPath::try_account(0, index)?;
        let signing_key = hd::signing_key_at(self.seed.as_ref(), &path)?;
        transfer_size(&signing_key, fee_to, nonce, chain)
    }

    /// Signed transfers, newest first.
    #[must_use]
    pub fn history(&self) -> Vec<PendingTransfer> {
        self.history.iter().rev().cloned().collect()
    }

    /// Records the outcome of a broadcast.
    pub fn record_outcome(&mut self, txid: &str, status: TransferStatus, detail: Option<String>) {
        if let Some(entry) = self
            .history
            .iter_mut()
            .find(|entry| entry.transfer.txid == txid)
        {
            entry.status = status;
            entry.detail = detail;
        }
    }
}

/// Broadcasts raw transaction hex to a node.
///
/// Takes hex rather than a [`Wallet`], so a transaction signed on an offline
/// device can be carried across by any means and broadcast from a machine that
/// never held the key.
///
/// # Errors
///
/// Returns [`WalletError::Node`] if the node is unreachable or rejects it.
pub async fn broadcast(node_url: &str, raw_hex: &str) -> Result<String> {
    let client = connect(node_url)?;

    let result: serde_json::Value = client
        .request("send_raw_transaction", rpc_params![raw_hex])
        .await
        .map_err(|e| WalletError::Node(e.to_string()))?;

    result
        .get("txid")
        .and_then(|txid| txid.as_str())
        .map(str::to_string)
        .ok_or_else(|| WalletError::Node(format!("unexpected response: {result}")))
}

/// What a node charges, and where the fee goes (ADR-029).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FeeQuote {
    /// Whether this chain charges fees at all.
    pub active: bool,
    /// Base fee per serialized byte for the next block: 256-bit (ADR-066).
    #[serde(with = "custom_l1_node::state::amount_serde::lenient")]
    pub base_fee: primitive_types::U256,
    /// Hex address the fee output must pay.
    pub collector: String,
}

impl FeeQuote {
    /// The fee for each tier ([`FeeTier::all`] order) that a wallet offers for
    /// a transfer of `size` bytes under this quote. The desktop wallet's
    /// `fee_options` shows exactly these, so the rule is pinned here rather
    /// than in the UI shell.
    ///
    /// Where fees are on, each tier is a multiple of `base_fee x size` plus
    /// one random tip below `2^32` base units shared by the three
    /// ([`payment::offered_fee_tiers`], hook X6). Where fees are off, nothing
    /// is required, `size` is not read, and the fixed
    /// [`FeeTier::suggested_fee`] values stand.
    ///
    /// # Errors
    ///
    /// As [`payment::offered_fee_tiers`].
    pub fn offered_fees(&self, size: u64) -> Result<[(FeeTier, primitive_types::U256); 3]> {
        let tiers = FeeTier::all();
        let fees = if self.active {
            payment::offered_fee_tiers(self.base_fee, size)?
        } else {
            tiers.map(FeeTier::suggested_fee)
        };
        let [a, b, c] = tiers;
        let [fa, fb, fc] = fees;
        Ok([(a, fa), (b, fb), (c, fc)])
    }
}

/// Reads the node's current fee terms.
///
/// # Errors
///
/// Returns [`WalletError::Node`] if the node is unreachable.
pub async fn fee_quote(node_url: &str) -> Result<FeeQuote> {
    let client = connect(node_url)?;

    let info: custom_l1_node::rpc::FeeInfo = client
        .request("get_fee_info", rpc_params![])
        .await
        .map_err(|e| WalletError::Node(e.to_string()))?;

    if info.active {
        check_fee_collector(&info.collector)?;
    }
    Ok(FeeQuote {
        active: info.active,
        base_fee: primitive_types::U256::from_dec_str(&info.base_fee)
            .map_err(|_| WalletError::Node(format!("bad base_fee {:?}", info.base_fee)))?,
        collector: info.collector,
    })
}

/// Everything a signature needs from the node, fetched while online and then
/// used offline: the fee and where it goes, the nonce, and the chain.
#[derive(Clone, Copy, Debug)]
pub struct SignTerms<'a> {
    /// The fee, in base units: 256-bit like every amount (ADR-046).
    pub fee: primitive_types::U256,
    /// The fee collector from [`fee_quote`] on a fee-market chain; `None`
    /// burns the fee, which only a chain without fees accepts.
    pub fee_to: Option<&'a str>,
    /// The account's next nonce.
    pub nonce: u64,
    /// The genesis the signature commits to (ADR-036), from [`chain_info`].
    pub chain: &'a ChainTag,
    /// Signs a fee above [`max_transfer_fee`] or above the amount. Set by a person who chose it, never by a node.
    pub allow_high_fee: bool,
}

/// The most a transfer may pay in fees without the override: one whole MAYA
/// (`maya_amount::ONE_COIN`), the same bound as the CLI's `DEFAULT_MAX_FEE`.
// shortcut: a judgment, not a fee-market figure; upgrade from testnet fee data.
#[must_use]
pub fn max_transfer_fee() -> primitive_types::U256 {
    primitive_types::U256::from(maya_amount::ONE_COIN)
}

/// Refuses a fee above [`max_transfer_fee`], or larger than the amount sent,
/// unless `allow_high_fee` is set. A node cannot set the override: only the
/// caller of the core API can.
///
/// # Errors
///
/// [`WalletError::Signing`] when the fee is over either bound and not overridden.
pub fn check_fee_cap(
    fee: primitive_types::U256,
    amount: primitive_types::U256,
    allow_high_fee: bool,
) -> Result<()> {
    if allow_high_fee {
        return Ok(());
    }
    if fee > max_transfer_fee() {
        return Err(WalletError::Signing(
            "the fee is above the 1 MAYA cap; nothing was signed".to_string(),
        ));
    }
    if fee > amount {
        return Err(WalletError::Signing(
            "the fee is larger than the amount sent; nothing was signed".to_string(),
        ));
    }
    Ok(())
}

/// The JSON-RPC client for `node_url`, once the URL passes [`check_node_url`].
fn connect(node_url: &str) -> Result<HttpClient> {
    check_node_url(node_url)?;
    HttpClientBuilder::default()
        .build(node_url)
        .map_err(|e| WalletError::Node(format!("connecting to {node_url}: {e}")))
}

/// Fetches the chain's genesis block id (for transaction signing).
///
/// # Errors
///
/// Returns [`WalletError::Node`] if the node is unreachable.
pub async fn chain_info(node_url: &str) -> Result<ChainTag> {
    let client = connect(node_url)?;

    let info: custom_l1_node::rpc::ChainInfo = client
        .request("get_chain_info", rpc_params![])
        .await
        .map_err(|e| WalletError::Node(e.to_string()))?;

    info.chain_tag()
        .map_err(|e| WalletError::Node(e.to_string()))
}

/// What the home screen shows about the network: which one, and that it is
/// moving.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkStatus {
    /// The network's name (`maya-testnet-1`), if the node gave one.
    pub network: Option<String>,
    /// The genesis id, hex: the one chain this wallet's signatures are for.
    pub genesis: String,
    /// The node's tip height.
    pub height: u64,
    /// What the genesis says the network is; never the name alone.
    pub class: crate::networks::NetworkClass,
    /// The genesis id's two ends, for comparing with the published one.
    pub fingerprint: String,
}

/// Reads the network's name, genesis and tip height in one call.
///
/// # Errors
///
/// Returns [`WalletError::Node`] if the node is unreachable.
pub async fn network_status(node_url: &str) -> Result<NetworkStatus> {
    let client = connect(node_url)?;
    let info: custom_l1_node::rpc::ChainInfo = client
        .request("get_chain_info", rpc_params![])
        .await
        .map_err(|e| WalletError::Node(e.to_string()))?;
    Ok(NetworkStatus {
        class: crate::networks::classify(info.chain_id.as_deref(), &info.genesis),
        fingerprint: crate::networks::fingerprint(&info.genesis),
        network: info.chain_id,
        genesis: info.genesis,
        height: info.height,
    })
}

/// Reads an account's balance (256-bit base units) and next nonce from a node.
///
/// # Errors
///
/// Returns [`WalletError::Node`] if the node is unreachable.
pub async fn fetch_account(node_url: &str, address: &str) -> Result<(primitive_types::U256, u64)> {
    let client = connect(node_url)?;

    let info: custom_l1_node::rpc::AccountInfo = client
        .request("get_balance", rpc_params![address])
        .await
        .map_err(|e| WalletError::Node(e.to_string()))?;

    Ok((info.balance, info.nonce))
}
