//! Payment requests, QR decoding, and offline signing.
//!
//! ## QR payloads are parsed in Rust
//!
//! A scanned QR code is attacker-controlled input: anyone can print one. Parsing
//! it in the frontend would put that string inside the trust boundary, where a
//! malformed or hostile payload is one bug away from influencing what gets
//! signed. Decoding and parsing both happen here, and the frontend receives a
//! validated [`PaymentRequest`] or an error — never the raw text.
//!
//! ## Offline signing
//!
//! The only signing entry is [`crate::wallet::Wallet::sign`], which refuses
//! unless handed the hash of the confirm screen (see [`crate::confirm`]).
//!
//! [`crate::wallet::Wallet::sign`] needs no network. It produces the raw hex a node accepts,
//! which can be moved to a connected machine by any means — including a QR code
//! displayed on an air-gapped device. Broadcasting is a separate, explicit step
//! so the signing machine never has to touch a network.

use custom_l1_node::core::{ChainTag, Transaction, TxOutput};
use custom_l1_node::crypto::hybrid::HybridSigningKey;
use serde::{Deserialize, Serialize};

use crate::confirm::checksummed;
use crate::error::{Result, WalletError};

/// URI scheme for payment requests.
pub const URI_SCHEME: &str = "maya:";

/// Largest QR image accepted, in pixels.
///
/// A camera frame is bounded; anything larger is not a frame and decoding it
/// would be an easy way to make the wallet spend unbounded time.
pub const MAX_QR_PIXELS: u32 = 4096;

/// Longest payment-request `id`, in characters (ADR-086 §7).
pub const MAX_REQUEST_ID_CHARS: usize = 32;
/// Longest `label`, in characters after invisible characters are removed.
pub const MAX_LABEL_CHARS: usize = 128;
/// Longest `message`, in characters after invisible characters are removed.
pub const MAX_MESSAGE_CHARS: usize = 256;

/// A request's label or message: percent-decoded, invisible and bidi
/// characters removed, and refused past `max` characters.
fn claimed_text(value: &str, max: usize, what: &str) -> Result<String> {
    let text = crate::address_book::strip_invisible(&percent_decode(value));
    if text.chars().count() > max {
        return Err(WalletError::Qr(format!(
            "{what} is longer than {max} characters"
        )));
    }
    Ok(text)
}

/// A request to pay someone (ADR-086 §7, v2):
/// `maya:<bech32m>?amount=<base units>&label=&message=&exp=<unix s>&id=`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PaymentRequest {
    /// Hex-encoded recipient address: checksummed (mixed case) when the
    /// input carried a checksum, lowercase when it did not.
    pub recipient: String,
    /// The address prefix the request was written for (`maya`, `tmaya`,
    /// `dmaya`); `None` for a hex address, which names no network.
    #[serde(default)]
    pub network: Option<String>,
    /// Amount in base units, if the request specifies one: 256-bit (ADR-046),
    /// a decimal string in JSON.
    #[serde(with = "optional_amount", default)]
    pub amount: Option<primitive_types::U256>,
    /// Free-text label supplied by the requester.
    ///
    /// Untrusted and unauthenticated — anyone can put any name here. The UI
    /// must present it as a claim, never as an identity, and never save it as
    /// a contact's name.
    pub label: Option<String>,
    /// Free-text message from the requester. Untrusted, like `label`.
    #[serde(default)]
    pub message: Option<String>,
    /// Unix seconds after which the request is stale. Wallet wall-clock, not
    /// consensus: a sender's clock decides, and a wrong clock only refuses.
    #[serde(default)]
    pub expires_at: Option<u64>,
    /// The requester's reference, matched locally (at most
    /// [`MAX_REQUEST_ID_CHARS`] printable ASCII characters).
    #[serde(default)]
    pub id: Option<String>,
    /// A chat payment request this pays, as 64 hex characters, with the
    /// chain it is for: set only by a `maya2c-wallet://pay` link from the
    /// chat (ADR-088). Signing refuses another chain or a paid request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chat: Option<ChatRequest>,
}

/// The chat request a payment answers: what [`crate::chat_pay`] checks.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChatRequest {
    /// The request id, 64 lowercase hex characters.
    pub request: String,
    /// The chain's genesis id, 64 lowercase hex characters.
    pub chain: String,
}

impl PaymentRequest {
    /// Parses a `maya:` URI.
    ///
    /// Accepted forms:
    ///
    /// ```text
    /// maya:<bech32m-or-64-hex-address>
    /// maya:<address>?amount=1000&label=Coffee&message=Table%204&exp=1767225600&id=inv-42
    /// ```
    ///
    /// A bare address is also accepted, since that is what most people paste.
    /// Unknown parameters are ignored.
    ///
    /// # Errors
    ///
    /// Returns [`WalletError::Qr`] for a malformed URI or parameter, and
    /// [`WalletError::Address`] for an address that does not decode.
    pub fn parse(input: &str) -> Result<Self> {
        let trimmed = input.trim();
        let body = trimmed.strip_prefix(URI_SCHEME).unwrap_or(trimmed);

        let (address, query) = match body.split_once('?') {
            Some((address, query)) => (address, Some(query)),
            None => (body, None),
        };

        let normalized = normalize_address(address)?;
        // Keep the checksum the sender gave (Bech32m or mixed case), so the
        // confirm screen warns only about a recipient that never had one.
        let recipient = if has_checksum(address) {
            checksummed(&decode_address(&normalized)?)
        } else {
            normalized
        };
        let compact: String = address.split_whitespace().collect();
        let network = maya_address::decode_any(&compact)
            .ok()
            .map(|(n, _)| n.hrp().to_string());

        let mut amount = None;
        let mut label = None;
        let mut message = None;
        let mut expires_at = None;
        let mut id = None;

        if let Some(query) = query {
            let mut seen = std::collections::BTreeSet::new();
            for pair in query.split('&').filter(|p| !p.is_empty()) {
                let (key, value) = pair.split_once('=').ok_or_else(|| {
                    WalletError::Qr(format!("malformed query parameter '{pair}'"))
                })?;
                // Two values for one key let a code show one and pay another,
                // depending on which a reader takes. The key is not echoed.
                if !seen.insert(key) {
                    return Err(WalletError::Qr("a parameter appears twice".to_string()));
                }
                match key {
                    "amount" => {
                        // Strict decimal base units: a QR code is untrusted input.
                        // The text is not echoed back: it is attacker-controlled.
                        amount = Some(crate::amount::parse_base_units(value).map_err(|e| {
                            WalletError::Qr(format!("amount is not valid base units: {e}"))
                        })?);
                    }
                    "label" => label = Some(claimed_text(value, MAX_LABEL_CHARS, "label")?),
                    "message" => {
                        message = Some(claimed_text(value, MAX_MESSAGE_CHARS, "message")?);
                    }
                    "exp" => {
                        expires_at = Some(value.parse::<u64>().map_err(|_| {
                            WalletError::Qr("exp is not a whole number of seconds".to_string())
                        })?);
                    }
                    "id" => {
                        let value = percent_decode(value);
                        if value.is_empty()
                            || value.chars().count() > MAX_REQUEST_ID_CHARS
                            || !value.bytes().all(|b| b.is_ascii_graphic())
                        {
                            return Err(WalletError::Qr(format!(
                                "id must be 1 to {MAX_REQUEST_ID_CHARS} printable ASCII characters"
                            )));
                        }
                        id = Some(value);
                    }
                    // Unknown parameters are ignored rather than rejected, so a
                    // newer wallet's extra fields do not break an older one.
                    _ => {}
                }
            }
        }

        Ok(Self {
            recipient,
            network,
            amount,
            label,
            message,
            expires_at,
            id,
            chat: None,
        })
    }

    /// Refuses a request the send form must not open: one written for another
    /// network than `chain`, or one past its `exp` at `now_unix`.
    ///
    /// # Errors
    ///
    /// [`WalletError::Address`] for the wrong network, [`WalletError::Expired`]
    /// for a stale request.
    pub fn check(&self, chain: maya_address::Network, now_unix: u64) -> Result<()> {
        if let Some(hrp) = &self.network {
            let named = maya_address::Network::from_hrp(hrp)
                .ok_or_else(|| WalletError::Address(format!("unknown prefix '{hrp}'")))?;
            if !network_accepts(chain, named) {
                return Err(WalletError::Address(format!(
                    "this request is for the '{hrp}' network; the wallet is on '{}'",
                    chain.hrp()
                )));
            }
        }
        match self.expires_at {
            Some(exp) if now_unix > exp => Err(WalletError::Expired),
            _ => Ok(()),
        }
    }

    /// Renders this request as a `maya:` URI, the address in Bech32m for
    /// `network` (ADR-086 §7: output is always Bech32m).
    ///
    /// # Errors
    ///
    /// [`WalletError::Address`] if `recipient` is not an address.
    pub fn to_uri(&self, network: maya_address::Network) -> Result<String> {
        let address = maya_address::encode(network, &decode_address(&self.recipient)?);
        let mut uri = format!("{URI_SCHEME}{address}");
        let mut params = Vec::new();
        if let Some(amount) = self.amount {
            params.push(format!("amount={amount}"));
        }
        for (key, value) in [
            ("label", &self.label),
            ("message", &self.message),
            ("id", &self.id),
        ] {
            if let Some(value) = value {
                params.push(format!("{key}={}", percent_encode(value)));
            }
        }
        if let Some(exp) = self.expires_at {
            params.push(format!("exp={exp}"));
        }
        if !params.is_empty() {
            uri.push('?');
            uri.push_str(&params.join("&"));
        }
        Ok(uri)
    }
}

/// Whether a wallet on `chain` takes an address written for `named`. Equal
/// networks always; on a chain whose genesis is not pinned (shown as the
/// development prefix) any non-mainnet prefix, since which public test
/// network it is cannot be known from the genesis alone. A mainnet address
/// only on the pinned mainnet.
#[must_use]
pub fn network_accepts(chain: maya_address::Network, named: maya_address::Network) -> bool {
    use maya_address::Network::{Devnet, Mainnet};
    chain == named || (chain == Devnet && named != Mainnet)
}

/// Decodes an address a person pasted for a wallet on `chain`: hex, or
/// Bech32m whose prefix [`network_accepts`]. Spaces (from a grouped display)
/// are ignored.
///
/// # Errors
///
/// [`WalletError::Address`] for anything else.
pub fn decode_address_for(text: &str, chain: maya_address::Network) -> Result<[u8; 32]> {
    let compact: String = text.split_whitespace().collect();
    if let Ok((named, _)) = maya_address::decode_any(&compact)
        && !network_accepts(chain, named)
    {
        return Err(WalletError::Address(format!(
            "this address is for the '{}' network; the wallet is on '{}'",
            named.hrp(),
            chain.hrp()
        )));
    }
    decode_address(&compact)
}

/// Validates and lowercases a hex address.
///
/// # Errors
///
/// Returns [`WalletError::Address`] unless the input is exactly 32 bytes of hex.
pub fn normalize_address(address: &str) -> Result<String> {
    // A grouped display (`maya1 q8f3 …`) copied whole carries spaces; the
    // checksum still covers every character, so dropping them is safe.
    let compact: String = address.split_whitespace().collect();
    let address = compact.as_str();
    let cleaned = address.trim_start_matches("0x");
    // A Bech32m text address (ADR-081) carries its own checksum, so the mixed-case
    // check below does not apply to it. The node still checks the network.
    if !cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
        let (_, id) = maya_address::decode_any(address.trim())
            .map_err(|e| WalletError::Address(format!("'{address}': {e}")))?;
        return Ok(hex::encode(id));
    }
    let bytes = hex::decode(cleaned)
        .map_err(|_| WalletError::Address(format!("'{address}' is not hexadecimal")))?;
    let array: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
        WalletError::Address(format!(
            "an address is 32 bytes; '{address}' decodes to {}",
            bytes.len()
        ))
    })?;
    // Mixed case is a checksum claim (as shown on the confirm screen): a
    // wrong capital is a typo, and the transfer must not go to that address.
    // All-lower or all-upper carries no claim and is accepted.
    let mixed = cleaned.bytes().any(|b| b.is_ascii_lowercase())
        && cleaned.bytes().any(|b| b.is_ascii_uppercase());
    if mixed && cleaned != checksummed(&array) {
        return Err(WalletError::Address(format!(
            "'{address}' fails its checksum: a letter's case is wrong; re-copy the address"
        )));
    }
    Ok(hex::encode(array))
}

/// Whether `address` (already accepted by [`normalize_address`]) carries a
/// checksum: Bech32m, or mixed-case hex. All-lower or all-upper hex does not.
#[must_use]
pub fn has_checksum(address: &str) -> bool {
    let compact: String = address.split_whitespace().collect();
    let cleaned = compact.trim_start_matches("0x");
    if !cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    cleaned.bytes().any(|b| b.is_ascii_lowercase())
        && cleaned.bytes().any(|b| b.is_ascii_uppercase())
}

/// Decodes a `[u8; 32]` address.
///
/// # Errors
///
/// As [`normalize_address`].
pub fn decode_address(address: &str) -> Result<[u8; 32]> {
    let normalized = normalize_address(address)?;
    let bytes = hex::decode(normalized).map_err(|e| WalletError::Address(e.to_string()))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Minimal percent-decoding for label values.
fn percent_decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;

    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hex_pair = core::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or("");
            if let Ok(byte) = u8::from_str_radix(hex_pair, 16) {
                out.push(byte);
                index += 3;
                continue;
            }
        }
        if bytes[index] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[index]);
        }
        index += 1;
    }

    // Invalid UTF-8 becomes replacement characters rather than an error: a bad
    // label should not stop a user reading the address they are paying.
    String::from_utf8_lossy(&out).into_owned()
}

/// Minimal percent-encoding for label values.
fn percent_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Decodes the first QR code in a PNG image.
///
/// # Errors
///
/// Returns [`WalletError::Qr`] if the image cannot be decoded, is larger than
/// [`MAX_QR_PIXELS`] on a side, or contains no readable QR code.
pub fn decode_qr_png(png: &[u8]) -> Result<String> {
    // Dimensions come from the header, so an oversized image is refused before
    // any pixel buffer is allocated for it.
    let (width, height) =
        image::ImageReader::with_format(std::io::Cursor::new(png), image::ImageFormat::Png)
            .into_dimensions()
            .map_err(|e| WalletError::Qr(format!("not a readable PNG: {e}")))?;

    if width > MAX_QR_PIXELS || height > MAX_QR_PIXELS {
        return Err(WalletError::Qr(format!(
            "image is {width}x{height}, larger than the {MAX_QR_PIXELS} pixel limit"
        )));
    }

    let image = image::load_from_memory_with_format(png, image::ImageFormat::Png)
        .map_err(|e| WalletError::Qr(format!("not a readable PNG: {e}")))?;

    let luma = image.to_luma8();
    let mut prepared = rqrr::PreparedImage::prepare(luma);
    let grids = prepared.detect_grids();

    for grid in grids {
        if let Ok((_meta, content)) = grid.decode() {
            return Ok(content);
        }
    }

    Err(WalletError::Qr("no QR code found in the image".to_string()))
}

/// Side of the Receive QR code in pixels: large enough for a phone camera at
/// arm's length, small enough to sit beside the address.
const RECEIVE_QR_PIXELS: u32 = 240;

/// Draws `request` as a QR code in SVG, dark modules on white.
///
/// White, not the app's dark background: camera decoders expect dark-on-
/// light, and an inverted code fails on many phones.
///
/// # Errors
///
/// [`WalletError::Qr`] if the URI does not fit in a QR code.
pub fn payment_qr_svg(request: &PaymentRequest, network: maya_address::Network) -> Result<String> {
    let code = payment_qr(request, network)?;
    Ok(code
        .render::<qrcode::render::svg::Color<'_>>()
        .min_dimensions(RECEIVE_QR_PIXELS, RECEIVE_QR_PIXELS)
        .dark_color(qrcode::render::svg::Color("#05070f"))
        .light_color(qrcode::render::svg::Color("#ffffff"))
        .quiet_zone(true)
        .build())
}

/// The QR code for `request`'s URI, at medium error correction (15%): room
/// for a scuffed screen or a glare spot without growing the code much.
fn payment_qr(request: &PaymentRequest, network: maya_address::Network) -> Result<qrcode::QrCode> {
    qrcode::QrCode::with_error_correction_level(request.to_uri(network)?, qrcode::EcLevel::M)
        .map_err(|e| WalletError::Qr(format!("cannot encode the request: {e}")))
}

/// Scans a QR image and parses it as a payment request.
///
/// # Errors
///
/// Propagates decode and parse failures.
pub fn scan_payment_request(png: &[u8]) -> Result<PaymentRequest> {
    PaymentRequest::parse(&decode_qr_png(png)?)
}

/// A transaction signed and ready to broadcast.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedTransfer {
    /// Hex-encoded transaction id.
    pub txid: String,
    /// Hex-encoded sender address.
    pub sender: String,
    /// Hex-encoded recipient address.
    pub recipient: String,
    /// Amount transferred, 256-bit (ADR-046), a decimal string in JSON.
    #[serde(with = "custom_l1_node::state::amount_serde")]
    pub amount: primitive_types::U256,
    /// Sender nonce used.
    pub nonce: u64,
    /// Fee attached, 256-bit, a decimal string in JSON.
    #[serde(with = "custom_l1_node::state::amount_serde")]
    pub fee: primitive_types::U256,
    /// The raw transaction, hex encoded, as a node accepts it.
    pub raw_hex: String,
}

/// Refuses any fee collector but the chain's own.
///
/// The wallet learns the collector from whatever node or gateway it is
/// pointed at. The real one is a derived address fixed in the node, which
/// nobody holds a key for, so a node that names another address is asking
/// for the fee to be paid to itself. Checked here rather than trusted.
///
/// # Errors
///
/// [`WalletError::Address`] if `collector` is malformed or is not the chain's
/// fee collector.
pub fn check_fee_collector(collector: &str) -> Result<()> {
    if decode_address(collector)? == custom_l1_node::state::fees::FEE_COLLECTOR {
        Ok(())
    } else {
        Err(WalletError::Address(format!(
            "{collector} is not this chain's fee collector; refusing to pay a fee to it"
        )))
    }
}

/// Serialized size of a transfer that carries a fee output, in bytes.
///
/// What a fee-market chain charges `base_fee` per byte for. Output encoding
/// does not depend on amounts or on which recipient, so a probe signed with
/// placeholder values has exactly the size of the real transfer.
///
/// # Errors
///
/// [`WalletError::Address`] for a malformed collector; signing failures.
pub fn transfer_size(
    signing_key: &HybridSigningKey,
    fee_recipient: &str,
    nonce: u64,
    chain: &ChainTag,
) -> Result<u64> {
    // A probe, never broadcast: it only measures the bytes a transfer occupies.
    let one = primitive_types::U256::one();
    let collector = decode_address(fee_recipient)?;
    let tx = transfer_tx(signing_key, fee_recipient, one, one, collector, nonce)?;
    let probe = finish_transfer(tx, signing_key, fee_recipient, one, one, nonce, chain)?;
    u64::try_from(probe.raw_hex.len() / 2).map_err(|_| WalletError::AmountOverflow)
}

/// Economy, Standard and Priority fees for a transfer of `size` bytes.
///
/// Economy is exactly `base_fee x size`: accepted now, refused if the base
/// fee rises before inclusion. Standard is twice that, the command-line
/// wallet's default; Priority is four times. The base fee is a per-byte rate
/// (u64, ADR-046); the product is widened to 256 bits before it is multiplied,
/// so no tier can wrap. These are the untipped floors; what a wallet offers is
/// [`offered_fee_tiers`].
///
/// # Errors
///
/// [`WalletError::AmountOverflow`] if a tier passes 2^256 - 1.
pub fn priced_fee_tiers(
    base_fee: primitive_types::U256,
    size: u64,
) -> Result<[primitive_types::U256; 3]> {
    let required = base_fee
        .checked_mul(primitive_types::U256::from(size))
        .ok_or(WalletError::AmountOverflow)?;
    let tier = |factor: u64| {
        required
            .checked_mul(primitive_types::U256::from(factor))
            .ok_or(WalletError::AmountOverflow)
    };
    Ok([required, tier(2)?, tier(4)?])
}

/// Width of the random tip every offered fee carries, in bits (hook X6,
/// `docs/wallet-fee-tip.md`).
///
/// Drawn as one `u32`, so a tip is below `2^32` base units: under
/// `4.3 x 10^-15` MAYA at 24 decimals (ADR-068). Adding a uniform value below
/// `2^32` makes the fee's low 32 bits uniform whatever the quote was. A later
/// keyed wallet signal can only hide in those bits if every launch-wallet fee
/// has carried random ones from block 1. The command-line wallet
/// (`l1_wallet::guard::FEE_TIP_BITS`) uses the same width; they must not drift.
pub const FEE_TIP_BITS: u32 = u32::BITS;

/// A uniformly random fee tip in `[0, 2^FEE_TIP_BITS)` base units, from OS entropy.
///
/// # Errors
///
/// [`WalletError::Entropy`] when the OS has no entropy to give. No fixed tip is
/// substituted: a constant would mark the transaction out from every other.
pub fn fee_tip() -> Result<primitive_types::U256> {
    // One u32: FEE_TIP_BITS is u32::BITS, so the draw and the bound agree.
    let mut bytes = [0u8; size_of::<u32>()];
    getrandom::fill(&mut bytes).map_err(|e| {
        WalletError::Entropy(format!("OS entropy unavailable for the fee tip: {e}"))
    })?;
    Ok(primitive_types::U256::from(u32::from_le_bytes(bytes)))
}

/// [`priced_fee_tiers`] with `tip` added to each tier: the fees the wallet
/// offers. One tip per quote, so the tiers keep their order and spacing.
///
/// # Errors
///
/// [`WalletError::AmountOverflow`] if a tier plus the tip passes 2^256 - 1.
pub fn tipped_fee_tiers(
    base_fee: primitive_types::U256,
    size: u64,
    tip: primitive_types::U256,
) -> Result<[primitive_types::U256; 3]> {
    let [economy, standard, priority] = priced_fee_tiers(base_fee, size)?;
    let add = |fee: primitive_types::U256| fee.checked_add(tip).ok_or(WalletError::AmountOverflow);
    Ok([add(economy)?, add(standard)?, add(priority)?])
}

/// The fee tiers a wallet offers for a transfer: [`tipped_fee_tiers`] with a
/// fresh [`fee_tip`].
///
/// # Errors
///
/// As [`tipped_fee_tiers`] and [`fee_tip`].
pub fn offered_fee_tiers(
    base_fee: primitive_types::U256,
    size: u64,
) -> Result<[primitive_types::U256; 3]> {
    tipped_fee_tiers(base_fee, size, fee_tip()?)
}

/// The unsigned transfer, with the signer's public keys already in place.
///
/// Those keys are part of the bytes [`Transaction::sign`] covers, so this is
/// exactly what a signature will commit to. The confirm screen reads it before
/// anything is signed.
///
/// # Errors
///
/// [`WalletError::Address`] for a malformed recipient;
/// [`WalletError::AmountOverflow`] if amount and fee overflow together.
pub(crate) fn transfer_tx(
    signing_key: &HybridSigningKey,
    recipient: &str,
    amount: primitive_types::U256,
    fee: primitive_types::U256,
    fee_recipient: [u8; 32],
    nonce: u64,
) -> Result<Transaction> {
    let recipient_bytes = decode_address(recipient)?;

    // Checked, because a wrapped total would sign a transaction the sender
    // never agreed to.
    amount.checked_add(fee).ok_or(WalletError::AmountOverflow)?;

    let mut outputs = vec![TxOutput {
        amount,
        recipient: recipient_bytes,
    }];
    if !fee.is_zero() {
        outputs.push(TxOutput {
            amount: fee,
            recipient: fee_recipient,
        });
    }

    let mut tx = Transaction::new(vec![], outputs, nonce);
    *tx.public_key = signing_key.public_key();
    Ok(tx)
}

/// Signs a transaction built by [`transfer_tx`].
///
/// Takes the built value rather than rebuilding it, so the transaction the
/// user reviewed is the one that gets signed.
///
/// # Errors
///
/// [`WalletError::Signing`] if the signer fails; [`WalletError::Address`] for
/// a malformed recipient.
pub(crate) fn finish_transfer(
    mut tx: Transaction,
    signing_key: &HybridSigningKey,
    recipient: &str,
    amount: primitive_types::U256,
    fee: primitive_types::U256,
    nonce: u64,
    chain: &ChainTag,
) -> Result<SignedTransfer> {
    tx.sign(signing_key, chain)
        .map_err(|e| WalletError::Signing(e.to_string()))?;

    Ok(SignedTransfer {
        txid: hex::encode(tx.txid()),
        // The sender's address, not the 1952-byte key it hashes from. A UI
        // field holding 3904 hex characters is not an address anybody can read
        // back to a counterparty.
        sender: hex::encode(tx.sender()),
        recipient: normalize_address(recipient)?,
        amount,
        nonce,
        fee,
        raw_hex: hex::encode(tx.to_bytes()),
    })
}

/// Address fees are paid to.
///
/// All zeros: an unspendable address, because no private key produces the
/// identity point as a public key. Fees are burned rather than paid to a miner,
/// since the chain has no coinbase mechanism to credit one.
pub const FEE_SINK: [u8; 32] = [0u8; 32];

/// Fee presets offered in the UI.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum FeeTier {
    /// Cheapest, slowest.
    Economy,
    /// Balanced default.
    Standard,
    /// Highest, for time-sensitive payments.
    Priority,
}

impl FeeTier {
    /// The fee this tier suggests, in base units.
    #[must_use]
    pub fn suggested_fee(self) -> primitive_types::U256 {
        primitive_types::U256::from(match self {
            Self::Economy => 1_u64,
            Self::Standard => 10,
            Self::Priority => 100,
        })
    }

    /// Every tier, for rendering a selector.
    #[must_use]
    pub fn all() -> [Self; 3] {
        [Self::Economy, Self::Standard, Self::Priority]
    }

    /// Display label.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Economy => "Economy",
            Self::Standard => "Standard",
            Self::Priority => "Priority",
        }
    }
}

/// `Option<U256>` as an optional decimal string, the wire form every wallet
/// front end reads exactly (a JSON number rounds past 2^53).
mod optional_amount {
    use primitive_types::U256;
    use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

    pub fn serialize<S: Serializer>(
        value: &Option<U256>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(amount) => serializer.serialize_some(&amount.to_string()),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<U256>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|text| {
                U256::from_dec_str(&text)
                    .map_err(|_| D::Error::custom("amount is not a base-10 U256"))
            })
            .transpose()
    }
}
