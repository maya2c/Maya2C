//! What the user approves: a v7 (suite-tagged) transfer, parsed from the bytes
//! the device is about to sign.
//!
//! # The device signs only what it can show
//!
//! The host sends the transaction's **signing bytes** (`suite_tx::signing_bytes`
//! in the node), and the device signs exactly those. So before a user is asked
//! anything, the bytes are parsed here and refused unless they are:
//!
//! - under the v7 signing domain and naming wire version 7 in the signed
//!   header (ADR-143), so they are a transaction and not some other message
//!   a host would like signed;
//! - for suite `0x10` with **this device's** public key, so a host cannot get
//!   a signature for a key the user did not choose, and the address on screen
//!   is the account that pays;
//! - a plain transfer with at most [`MAX_OUTPUTS`] outputs, all of which fit
//!   on the screen. A payload kind (a swap, a governance vote, …) is refused,
//!   not displayed as a transfer: the device cannot describe what it does;
//! - with no signed flag set (TX-7): a flag changes what a transfer means, and
//!   no flag is active, so a set one is refused rather than shown as a plain
//!   transfer. The signed expiry is shown.
//!
//! Everything here is `no_std`, allocation-free, and tested on the host.

use crate::suite::{PUBLIC_KEY_LEN, SUITE_ID};

/// The node's v7 signing domain (`crates/node/src/core/suite_tx.rs`).
pub const TX_DOMAIN_SUITE: &[u8] = b"custom-l1-node.tx.suite.v3";
/// Bytes of the genesis id every signature commits to (ADR-036).
pub const GENESIS_LEN: usize = 32;
/// The wire version the signed header names after the genesis (ADR-143).
pub const WIRE_VERSION_SUITE: u8 = 7;
/// Bytes of that header: wire version, then suite.
pub const SIGNED_HEADER_LEN: usize = 2;
/// Most outputs a reviewed transfer may have.
pub const MAX_OUTPUTS: usize = 4;
/// Most inputs a reviewed transfer may spend.
pub const MAX_INPUTS: usize = 32;

const INPUT_BYTES: usize = 36;
/// A 32-byte little-endian amount (ADR-046) and a 32-byte recipient.
const OUTPUT_BYTES: usize = 64;

/// One output, as the screen shows it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Output {
    /// Base units, 256-bit (ADR-046).
    pub amount: maya_amount::Amount,
    /// Recipient address.
    pub recipient: [u8; 32],
}

/// A transfer the user can approve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Review {
    /// The genesis id of the one chain this signature is valid on (ADR-036).
    /// Shown on screen: approving a testnet-looking transfer must never
    /// silently sign a mainnet one.
    pub genesis: [u8; GENESIS_LEN],
    /// The outputs; only the first `output_count` are meaningful.
    pub outputs: [Output; MAX_OUTPUTS],
    /// How many outputs there are.
    pub output_count: usize,
    /// How many inputs it spends.
    pub input_count: usize,
    /// The sender's nonce.
    pub nonce: u64,
    /// The last height the transfer may execute at; `0` is no expiry (TX-7).
    pub valid_until: u64,
}

/// Why the device will not show, and so will not sign, these bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReviewError {
    /// Not under the v7 signing domain.
    NotATransaction,
    /// Shorter than its own counts say.
    Truncated,
    /// More inputs or outputs than the device will show, or no outputs.
    TooMany,
    /// A suite other than `0x10`.
    WrongSuite(u8),
    /// A public key other than this device's.
    ForeignKey,
    /// Anything after the signed terms: a payload kind the device cannot
    /// describe.
    NotATransfer,
    /// A signed flag set (TX-7): no flag is active, and the device will not
    /// show a transfer whose meaning a flag would change.
    ReservedFlags(u8),
}

impl ReviewError {
    /// The status word a host sees: "incorrect data", distinct per cause in
    /// the low byte so a wallet can say which.
    #[must_use]
    pub const fn status_word(self) -> u16 {
        match self {
            Self::NotATransaction => 0x6A90,
            Self::Truncated => 0x6A91,
            Self::TooMany => 0x6A92,
            Self::WrongSuite(_) => 0x6A93,
            Self::ForeignKey => 0x6A94,
            Self::NotATransfer => 0x6A95,
            Self::ReservedFlags(_) => 0x6A96,
        }
    }
}

/// A cursor that refuses to read past the end.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ReviewError> {
        if self.0.len() < n {
            return Err(ReviewError::Truncated);
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn u64(&mut self) -> Result<u64, ReviewError> {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(bytes))
    }

    fn u32(&mut self) -> Result<u32, ReviewError> {
        let mut bytes = [0u8; 4];
        bytes.copy_from_slice(self.take(4)?);
        Ok(u32::from_le_bytes(bytes))
    }

    /// A count, bounded before anything it counts is read.
    fn count(&mut self, max: usize) -> Result<usize, ReviewError> {
        let count = self.u64()?;
        usize::try_from(count)
            .ok()
            .filter(|&c| c <= max)
            .ok_or(ReviewError::TooMany)
    }
}

/// Parses `signing_bytes` for review against `device_key`.
///
/// # Errors
///
/// A [`ReviewError`] for anything the device will not put on screen.
pub fn review(
    signing_bytes: &[u8],
    device_key: &[u8; PUBLIC_KEY_LEN],
) -> Result<Review, ReviewError> {
    let mut r = Reader(signing_bytes);
    if r.take(TX_DOMAIN_SUITE.len()).ok() != Some(TX_DOMAIN_SUITE) {
        return Err(ReviewError::NotATransaction);
    }
    let mut genesis = [0u8; GENESIS_LEN];
    genesis.copy_from_slice(r.take(GENESIS_LEN)?);
    // The signed header (ADR-143): a v7 frame, under the suite this device
    // signs with. The body names the suite again and is checked below too.
    let header = r.take(SIGNED_HEADER_LEN)?;
    if header[0] != WIRE_VERSION_SUITE {
        return Err(ReviewError::NotATransaction);
    }
    if header[1] != SUITE_ID {
        return Err(ReviewError::WrongSuite(header[1]));
    }

    let input_count = r.count(MAX_INPUTS)?;
    r.take(input_count * INPUT_BYTES)?;

    let output_count = r.count(MAX_OUTPUTS)?;
    if output_count == 0 {
        return Err(ReviewError::TooMany);
    }
    let mut outputs = [Output::default(); MAX_OUTPUTS];
    for output in outputs.iter_mut().take(output_count) {
        let raw = r.take(OUTPUT_BYTES)?;
        let mut amount = [0u8; 32];
        amount.copy_from_slice(&raw[..32]);
        output.amount = maya_amount::Amount::from_le_bytes(amount);
        output.recipient.copy_from_slice(&raw[32..]);
    }

    let suite = r.take(1)?[0];
    if suite != SUITE_ID {
        return Err(ReviewError::WrongSuite(suite));
    }
    if usize::try_from(r.u32()?).ok() != Some(PUBLIC_KEY_LEN) {
        return Err(ReviewError::ForeignKey);
    }
    if r.take(PUBLIC_KEY_LEN)? != device_key.as_slice() {
        return Err(ReviewError::ForeignKey);
    }
    let nonce = r.u64()?;
    // The signed terms after the nonce (TX-7): the expiry is shown, a set
    // flag is refused.
    let valid_until = r.u64()?;
    let flags = r.take(1)?[0];
    if flags != 0 {
        return Err(ReviewError::ReservedFlags(flags));
    }
    if !r.0.is_empty() {
        return Err(ReviewError::NotATransfer);
    }
    Ok(Review {
        genesis,
        outputs,
        output_count,
        input_count,
        nonce,
        valid_until,
    })
}
