//! The typed edge of the Tauri IPC bridge.
//!
//! Every call here crosses out of the WASM sandbox into the Rust core. Keeping
//! them in one module makes the trust boundary something you can read in a
//! single file rather than something scattered through the UI.
//!
//! Nothing in this module can obtain key material: the core does not expose a
//! command that returns one. The recovery phrase arrives exactly once, from
//! [`create_wallet`], and is never requestable again.

use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
unsafe extern "C" {
    /// Tauri's IPC entry point, injected into the webview by the host.
    #[wasm_bindgen(js_namespace = ["window", "__TAURI__", "core"], js_name = invoke, catch)]
    async fn tauri_invoke(cmd: &str, args: JsValue) -> Result<JsValue, JsValue>;
}

/// An account as the UI sees it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Account {
    /// Index within the wallet.
    pub index: u32,
    /// Derivation path.
    pub path: String,
    /// Hex-encoded address.
    pub address: String,
}

/// A parsed payment request.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PaymentRequest {
    /// Hex-encoded recipient.
    pub recipient: String,
    /// Requested amount, if any: a decimal string, as the wallet core sends
    /// every 256-bit amount (ADR-046).
    pub amount: Option<String>,
    /// Requester-supplied label. Untrusted text, never saved as a name.
    pub label: Option<String>,
    /// The address prefix the request names; `None` for a hex address.
    #[serde(default)]
    pub network: Option<String>,
    /// Requester-supplied message. Untrusted text.
    #[serde(default)]
    pub message: Option<String>,
    /// Unix seconds after which the core refuses the request.
    #[serde(default)]
    pub expires_at: Option<u64>,
    /// The requester's reference.
    #[serde(default)]
    pub id: Option<String>,
    /// The chat request this pays, from a chat pay link. Handed back to
    /// `sign_transfer`, which refuses another chain or a paid request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat: Option<ChatRequest>,
}

/// A chat request id and its chain, both hex (ADR-088).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct ChatRequest {
    /// The request id.
    pub request: String,
    /// The chain's genesis id.
    pub chain: String,
}

/// A signed, broadcastable transaction.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedTransfer {
    /// Hex-encoded transaction id.
    pub txid: String,
    /// Hex-encoded sender.
    pub sender: String,
    /// Hex-encoded recipient.
    pub recipient: String,
    /// Amount sent, a decimal string (256-bit, ADR-046).
    pub amount: String,
    /// Nonce used.
    pub nonce: u64,
    /// Fee, a decimal string.
    pub fee: String,
    /// Raw transaction hex.
    pub raw_hex: String,
}

/// A transfer and where it has got to.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingTransfer {
    /// The signed transaction.
    pub transfer: SignedTransfer,
    /// `Signed`, `Broadcast`, `Confirmed`, or `Failed`.
    pub status: String,
    /// Failure detail, when there is one.
    pub detail: Option<String>,
}

/// A newly created wallet, including its one-time recovery phrase.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CreatedWallet {
    /// The 24-word phrase. Shown once; never retrievable.
    pub mnemonic: String,
    /// The first derived account.
    pub account: Account,
}

/// What the confirm screen shows. Computed by the wallet core from the exact
/// transaction that would be signed; the UI renders it and adds nothing.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Confirmation {
    /// Hash of the signing bytes. Handed back to `sign_transfer`.
    pub signing_hash: String,
    /// One sentence from `describe`.
    pub description: String,
    /// `describe`'s detail lines, in full.
    pub details: Vec<(String, String)>,
    /// Genesis id the signature commits to, hex. Shown as `chain_prefix`.
    pub chain_id: String,
    /// Network name, decided by the genesis id alone.
    pub network: String,
    /// The genesis id's two ends.
    pub chain_prefix: String,
    /// The address prefix and what it names.
    pub address_prefix: String,
    /// Sender address, grouped Bech32m.
    pub sender: String,
    /// Nonce.
    pub nonce: u64,
    /// The signed expiry (TX-7): `Block N` or `No expiry`.
    #[serde(default)]
    pub valid_until: String,
    /// Recipient, grouped Bech32m (transfers only).
    pub recipient: Option<String>,
    /// Amount in display units (transfers only).
    pub amount: Option<String>,
    /// Fee in display units (transfers only).
    pub fee: Option<String>,
    /// Fee above the amount: shown as a warning.
    pub fee_exceeds_amount: bool,
    /// The core's pre-sign review, most severe first.
    pub warnings: Vec<String>,
}

/// A fee preset.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FeeOption {
    /// Display name.
    pub label: String,
    /// Suggested fee, base units as a decimal string.
    pub fee: String,
}

/// The fee presets for the next transfer, and where the fee must go.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct FeeTerms {
    /// The collector to pay on a fee-market chain; `None` where fees are off.
    pub collector: Option<String>,
    /// Base fee per byte, a decimal string; "0" where fees are off.
    pub base_fee: String,
    /// Economy, Standard and Priority.
    pub options: Vec<FeeOption>,
    /// The node's genesis id, hex: the one chain a signature is valid on
    /// (ADR-036). Empty until the node has answered.
    pub genesis: String,
}

/// A node's view of an account.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct AccountState {
    /// Spendable balance, base units as a decimal string.
    pub balance: String,
    /// Next required nonce.
    pub nonce: u64,
}

/// Calls a command and deserializes its reply.
async fn call<A: Serialize, R: for<'de> Deserialize<'de>>(
    command: &str,
    args: &A,
) -> Result<R, String> {
    let payload = serde_wasm_bindgen::to_value(args)
        .map_err(|e| format!("could not encode arguments: {e}"))?;

    let value = tauri_invoke(command, payload).await.map_err(|error| {
        // Tauri rejects with a string carrying the core's error message.
        error
            .as_string()
            .unwrap_or_else(|| format!("{command} failed"))
    })?;

    serde_wasm_bindgen::from_value(value)
        .map_err(|e| format!("could not decode the reply to {command}: {e}"))
}

#[derive(Serialize)]
struct NoArgs {}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NameAndPassphrase<'a> {
    name: &'a str,
    passphrase: &'a str,
}

/// Creates a wallet and returns its one-time recovery phrase.
pub async fn create_wallet(name: &str, passphrase: &str) -> Result<CreatedWallet, String> {
    call("create_wallet", &NameAndPassphrase { name, passphrase }).await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RecoverArgs<'a> {
    name: &'a str,
    phrase: &'a str,
    passphrase: &'a str,
}

/// Restores a wallet from a recovery phrase.
pub async fn recover_wallet(name: &str, phrase: &str, passphrase: &str) -> Result<Account, String> {
    call(
        "recover_wallet",
        &RecoverArgs {
            name,
            phrase,
            passphrase,
        },
    )
    .await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PhraseArgs<'a> {
    phrase: &'a str,
}

/// Validates a phrase as the user types, so a bad word is caught early.
pub async fn check_phrase(phrase: &str) -> Result<bool, String> {
    call("check_phrase", &PhraseArgs { phrase }).await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UnlockArgs<'a> {
    name: &'a str,
    passphrase: &'a str,
    accounts: u32,
}

/// Unlocks a stored wallet and derives `accounts` addresses.
pub async fn unlock(name: &str, passphrase: &str, accounts: u32) -> Result<Vec<Account>, String> {
    call(
        "unlock",
        &UnlockArgs {
            name,
            passphrase,
            accounts,
        },
    )
    .await
}

/// A payment link (`maya2c-wallet://pay`) waiting to prefill Send, if any.
/// Taken once: the command clears it, and refuses one for another network.
pub async fn take_pending_pay(genesis: &str) -> Result<Option<PaymentRequest>, String> {
    #[derive(Serialize)]
    struct Args<'a> {
        genesis: &'a str,
    }
    call("take_pending_pay", &Args { genesis }).await
}

/// Locks the wallet, zeroizing the seed.
pub async fn lock() -> Result<(), String> {
    call("lock", &NoArgs {}).await
}

/// Whether a wallet is unlocked; false once it locked itself after idling.
pub async fn is_unlocked() -> Result<bool, String> {
    call("is_unlocked", &NoArgs {}).await
}

/// Whether a wallet exists under `name`.
pub async fn wallet_exists(name: &str) -> Result<bool, String> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args<'a> {
        name: &'a str,
    }
    call("wallet_exists", &Args { name }).await
}

/// Derives an additional account at `index`.
///
/// Deriving is idempotent: the same index always yields the same address, so
/// re-deriving an existing account is harmless.
pub async fn derive_account(index: u32) -> Result<Account, String> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args {
        index: u32,
    }
    call("derive_account", &Args { index }).await
}

/// Accounts derived so far.
pub async fn list_accounts() -> Result<Vec<Account>, String> {
    call("list_accounts", &NoArgs {}).await
}

/// Parses a scanned QR frame. Decoding happens in Rust, not here.
pub async fn scan_qr(png_base64: &str, genesis: &str) -> Result<PaymentRequest, String> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args<'a> {
        png_base64: &'a str,
        genesis: &'a str,
    }
    call(
        "scan_qr",
        &Args {
            png_base64,
            genesis,
        },
    )
    .await
}

/// Parses a pasted address or `maya:` URI.
pub async fn parse_payment_uri(input: &str, genesis: &str) -> Result<PaymentRequest, String> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args<'a> {
        input: &'a str,
        genesis: &'a str,
    }
    call("parse_payment_uri", &Args { input, genesis }).await
}

/// One saved address.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Contact {
    /// Bech32m, ungrouped.
    pub address: String,
    /// Bech32m in groups of four.
    pub grouped: String,
    /// The user's name for it.
    pub name: String,
    /// The user's note.
    pub note: String,
}

/// A name as saved, with any confusable warnings.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct NameCheck {
    /// The cleaned name.
    pub name: String,
    /// Warnings to show.
    pub warnings: Vec<String>,
}

/// What a pasted recipient is.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PasteCheck {
    /// Hex: what the transfer is built from.
    pub address: String,
    /// Grouped Bech32m: what the read-back shows.
    pub grouped: String,
    /// The saved name, when saved.
    pub contact: Option<String>,
    /// A saved contact this looks like without being it.
    pub look_alike_of: Option<String>,
    /// Never saved, never paid.
    pub new_recipient: bool,
}

/// The saved contacts.
pub async fn contacts() -> Result<Vec<Contact>, String> {
    call("contacts", &NoArgs {}).await
}

/// Saves `address` under the name the user typed.
pub async fn add_contact(
    address: &str,
    name: &str,
    note: &str,
    scanned: bool,
    genesis: &str,
) -> Result<NameCheck, String> {
    #[derive(Serialize)]
    struct Args<'a> {
        address: &'a str,
        name: &'a str,
        note: &'a str,
        scanned: bool,
        genesis: &'a str,
    }
    let args = Args {
        address,
        name,
        note,
        scanned,
        genesis,
    };
    call("add_contact", &args).await
}

/// Deletes a saved address.
pub async fn remove_contact(address: &str) -> Result<bool, String> {
    #[derive(Serialize)]
    struct Args<'a> {
        address: &'a str,
    }
    call("remove_contact", &Args { address }).await
}

/// The sealed export, base64.
pub async fn export_contacts() -> Result<String, String> {
    call("export_contacts", &NoArgs {}).await
}

/// Imports a sealed export; returns how many entries were added.
pub async fn import_contacts(data: &str) -> Result<usize, String> {
    #[derive(Serialize)]
    struct Args<'a> {
        data: &'a str,
    }
    call("import_contacts", &Args { data }).await
}

/// Checks a pasted recipient against the book and the network.
pub async fn check_recipient(text: &str, genesis: &str) -> Result<PasteCheck, String> {
    #[derive(Serialize)]
    struct Args<'a> {
        text: &'a str,
        genesis: &'a str,
    }
    call("check_recipient", &Args { text, genesis }).await
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PreviewArgs<'a> {
    index: u32,
    recipient: &'a str,
    amount: &'a str,
    fee: &'a str,
    fee_to: Option<&'a str>,
    nonce: u64,
    genesis: &'a str,
}

/// Computes the confirm screen for a transfer. `amount` and `fee` are
/// base-unit decimal strings: the IPC never carries a JS number. Signs nothing.
pub async fn preview_transfer(
    index: u32,
    recipient: &str,
    amount: &str,
    fee: &str,
    nonce: u64,
    terms: &FeeTerms,
) -> Result<Confirmation, String> {
    call(
        "preview_transfer",
        &PreviewArgs {
            index,
            recipient,
            amount,
            fee,
            fee_to: terms.collector.as_deref(),
            nonce,
            genesis: &terms.genesis,
        },
    )
    .await
}

/// Signs a transfer. No network access.
///
/// `terms.collector` is the fee collector (`None` burns the fee, which only a
/// chain without a fee market accepts) and `terms.genesis` the chain the
/// signature is valid on; both come from [`fee_options`].
#[allow(clippy::too_many_arguments)] // one per argument of the Tauri command
pub async fn sign_transfer(
    index: u32,
    recipient: &str,
    amount: &str,
    fee: &str,
    nonce: u64,
    terms: &FeeTerms,
    confirmed_hash: &str,
    expires_at: Option<u64>,
    chat: Option<&ChatRequest>,
) -> Result<SignedTransfer, String> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args<'a> {
        index: u32,
        recipient: &'a str,
        amount: &'a str,
        fee: &'a str,
        fee_to: Option<&'a str>,
        nonce: u64,
        genesis: &'a str,
        confirmed_hash: &'a str,
        expires_at: Option<u64>,
        chat: Option<&'a ChatRequest>,
    }
    call(
        "sign_transfer",
        &Args {
            index,
            recipient,
            amount,
            fee,
            fee_to: terms.collector.as_deref(),
            nonce,
            genesis: &terms.genesis,
            confirmed_hash,
            expires_at,
            chat,
        },
    )
    .await
}

/// Broadcasts raw hex to a node.
pub async fn broadcast(node_url: &str, raw_hex: &str) -> Result<String, String> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args<'a> {
        node_url: &'a str,
        raw_hex: &'a str,
    }
    call("broadcast", &Args { node_url, raw_hex }).await
}

/// Records a broadcast outcome in the session history.
pub async fn record_outcome(
    txid: &str,
    broadcast_ok: bool,
    detail: Option<String>,
) -> Result<(), String> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args<'a> {
        txid: &'a str,
        broadcast_ok: bool,
        detail: Option<String>,
    }
    call(
        "record_outcome",
        &Args {
            txid,
            broadcast_ok,
            detail,
        },
    )
    .await
}

/// Transfers signed this session.
pub async fn history() -> Result<Vec<PendingTransfer>, String> {
    call("history", &NoArgs {}).await
}

/// Reads balance and nonce from a node.
pub async fn fetch_account(node_url: &str, address: &str) -> Result<AccountState, String> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args<'a> {
        node_url: &'a str,
        address: &'a str,
    }
    call("fetch_account", &Args { node_url, address }).await
}

/// Fee presets for account `index`, priced by the node at `node_url`.
pub async fn fee_options(node_url: &str, index: u32, nonce: u64) -> Result<FeeTerms, String> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args<'a> {
        node_url: &'a str,
        index: u32,
        nonce: u64,
    }
    call(
        "fee_options",
        &Args {
            node_url,
            index,
            nonce,
        },
    )
    .await
}

/// The network the wallet is talking to.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct NetworkStatus {
    /// The network's name (`maya-testnet-1`), if the node gave one.
    pub network: Option<String>,
    /// Genesis id, hex: the chain this wallet's signatures are for.
    pub genesis: String,
    /// The node's tip height.
    pub height: u64,
    /// `mainnet`, `test` or `impostor`, decided by the wallet core from the
    /// genesis id against the pinned mainnet genesis, never from the name.
    /// Missing reads as `test`: the safe direction to be wrong in.
    #[serde(default)]
    pub class: String,
    /// The genesis id's two ends, to compare with the published one.
    #[serde(default)]
    pub fingerprint: String,
}

impl NetworkStatus {
    /// Whether this is a test network, whose coins have no value. Only a
    /// pinned mainnet genesis is mainnet: a node's name is a claim, and a
    /// wallet that mistook a testnet for mainnet is the dangerous direction
    /// to be wrong in.
    #[must_use]
    pub fn is_test_network(&self) -> bool {
        self.class != "mainnet"
    }

    /// A node that claims to be mainnet with a genesis that is not pinned.
    #[must_use]
    pub fn is_impostor(&self) -> bool {
        self.class == "impostor"
    }
}

/// Reads the network's name, genesis and tip height.
pub async fn network_status(node_url: &str) -> Result<NetworkStatus, String> {
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct Args<'a> {
        node_url: &'a str,
    }
    call("network_status", &Args { node_url }).await
}

/// What the Receive screen shows.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReceiveRequest {
    /// The account's address, Bech32m.
    pub address: String,
    /// The same address in groups of four.
    pub grouped: String,
    /// The `maya:` URI the code encodes.
    pub uri: String,
    /// The QR code as an SVG document, drawn by the wallet core.
    pub qr_svg: String,
}

/// Builds the Receive screen's request for account `index`.
pub async fn receive_request(
    index: u32,
    amount: Option<String>,
    genesis: Option<String>,
) -> Result<ReceiveRequest, String> {
    #[derive(Serialize)]
    struct Args {
        index: u32,
        amount: Option<String>,
        genesis: Option<String>,
    }
    call(
        "receive_request",
        &Args {
            index,
            amount,
            genesis,
        },
    )
    .await
}

#[wasm_bindgen]
unsafe extern "C" {
    /// The webview's clipboard. Writing needs no permission prompt inside a
    /// user gesture, which is the only place this is called from.
    #[wasm_bindgen(js_namespace = ["navigator", "clipboard"], js_name = writeText, catch)]
    async fn clipboard_write_text(text: &str) -> Result<JsValue, JsValue>;
}

/// Copies `text` to the clipboard.
pub async fn copy_to_clipboard(text: &str) -> Result<(), String> {
    clipboard_write_text(text).await.map(|_| ()).map_err(|e| {
        e.as_string()
            .unwrap_or_else(|| "the clipboard refused".to_string())
    })
}
