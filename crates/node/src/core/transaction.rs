//! Transactions and their hybrid ML-DSA-65 + SLH-DSA-SHA2-128s authorization.
//!
//! ## The address is no longer the key
//!
//! Under ed25519 a 32-byte public key *was* the address: outputs named a key,
//! state was keyed by that same value, and a verifier recovered the key it
//! needed straight from the address it was checking. A hybrid public key is
//! 1984 bytes and cannot play that role.
//!
//! So an address is `blake3` over *both* keys (see
//! [`crate::crypto::hybrid::address_of`]) and stays 32 bytes, while the keys
//! themselves travel in the transaction. Two consequences follow, and both are
//! load-bearing:
//!
//! - [`Transaction::public_key`] is not redundant with the sender's address. It
//!   is the only place the keys appear, and [`Transaction::signing_bytes`]
//!   commits to both so neither signature can be re-presented under another
//!   key — including beside a different partner key from the other scheme.
//! - The sender's address is *derived*, never taken from the wire. A transaction
//!   that could name its own sender independently of the keys that signed it
//!   would let anyone spend from any account.
//!
//! ## Both signatures, always
//!
//! [`Transaction::verify`] passes only if the lattice proof *and* the
//! hash-based proof check out. There is no single-signature frame, no optional
//! second half, and no wire version that accepts one: a transaction with one
//! valid signature is exactly as rejected as a transaction with none.
//! [`crate::crypto::hybrid`] explains why that is worth 11 kilobytes.
//!
//! ## Suite-tagged transactions (wire version 7)
//!
//! ADR-007's envelope: one signature under the suite its id names, carried in
//! [`Transaction::suite_auth`], encoded by [`crate::core::suite_tx`].
//! [`Transaction::verify`] refuses every one, because it has no height; only
//! [`Transaction::verify_at`] at or past `SUITE_ENVELOPE_ACTIVATION_HEIGHT`
//! can accept one — `0` since ADR-013, so from genesis. The hybrid fields are
//! unused on such a frame.
//!
//! ## Multisig transactions (wire version 8)
//!
//! An m-of-n policy over the suite registry ([`crate::core::multisig_tx`]),
//! carried in [`Transaction::multisig`]. The sender is the policy's address,
//! so the account is the policy. Behind the same gate as version 7.

use crate::core::codec::ByteReader;
use crate::core::expiry;
use crate::core::multisig_tx::{self, MultisigAuth};
use crate::core::payload::TxKind;
use crate::core::suite_tx::{self, SuiteAuth};
use crate::crypto::hybrid::{
    HYBRID_PUBLIC_KEY_LEN, HYBRID_SIGNATURE_LENGTH, HybridPublicKey, HybridSignature,
    HybridSigningKey, HybridVerifyingKey,
};
use crate::crypto::keys::ADDRESS_LEN;
use crate::error::{NodeError, Result};
use maya_crypto_pq::suite::SuiteId;
use std::fmt;

/// Chain identifier: the genesis block id of the chain a transaction is valid on.
///
/// Every transaction signature commits to this tag so that a transaction signed
/// for one `Maya2C` chain cannot verify on another. This prevents cross-chain replay
/// attacks (the `EIP-155` equivalent for `Maya2C`).
///
/// See ADR-036.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ChainTag(pub [u8; 32]);

impl ChainTag {
    /// Creates a `ChainTag` from a genesis block id.
    #[must_use]
    pub const fn from_genesis(id: [u8; 32]) -> Self {
        Self(id)
    }

    /// Returns the tag as a byte slice.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for ChainTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(self.0))
    }
}

/// Domain separator for signatures. Prevents a signed transaction payload from ever being
/// reinterpreted as a signed message of some other kind.
///
/// Bumped to v4 with chain-bound signatures (ADR-036), and to v5 when the signed
/// header (wire version and suite, ADR-143) arrived, so no message under an
/// older layout can be read under this one on any genesis.
const TX_DOMAIN: &[u8] = b"custom-l1-node.tx.v5";

/// Domain separator for txid computation. Txids are chain-independent (used only
/// for deduplication within a chain). Signature verification is what prevents
/// replay: signatures commit to the chain tag, so a signature valid on one chain
/// fails verification on another. Multisig ids can collide across chains harmlessly
/// since verification, not the id, is what refuses the replay.
const TXID_DOMAIN: &[u8] = b"custom-l1-node.txid.v1";
/// Which authorization a txid's body belongs to, so bodies of different kinds
/// can never be read as one another.
const TXID_KIND_HYBRID: u8 = 0;
const TXID_KIND_SUITE: u8 = 7;
const TXID_KIND_MULTISIG: u8 = 8;

/// Wire format version for a plain transfer.
///
/// 5, not 3. Versions 3 and 4 carried one 1952-byte ML-DSA key and one
/// 3309-byte signature where this format carries a 1984-byte key pair and an
/// 11165-byte signature pair, so an old frame cannot be decoded, let alone
/// verified. They are rejected by name rather than by a length mismatch, so the
/// error says what actually happened.
const WIRE_VERSION: u8 = 5;

/// Wire format version for a transaction carrying a typed payload.
const WIRE_VERSION_PAYLOAD: u8 = 6;

/// Wire version reserved for a transaction carrying an access list, its
/// declared read and write set (ADR-155 §6, B17; the next free version after
/// the v4 umbrella's claims). Refused at decode, by name, until the gate that
/// defines its layout activates, so the number can never be taken by anything
/// else and no node reads such a frame as another version.
pub const WIRE_VERSION_ACCESS_LIST: u8 = 14;

/// Wire version reserved for the two-part annex frame (hook X20,
/// `spec/11-registry.md` R5): a part consensus reads, of typed items (R12),
/// and a part nodes may later drop without breaking verification. Refused at
/// decode, by name, as 14 is, until the activation
/// that defines its layout. 15 rather than the 9 first proposed: 9 is
/// claimed by ADR-086's account-authority frame.
pub const WIRE_VERSION_ANNEX: u8 = 15;

/// Largest encoded transaction any node will decode.
///
/// A transaction rides in a DAG-BFT batch (`MAX_BATCH_BYTES`, 4 MiB), so none
/// can usefully be bigger. It also has to hold the biggest legal payload: a full
/// `SettleBatch` of [`MAX_BATCH_CLOSURES`](super::payload::MAX_BATCH_CLOSURES)
/// closures is about 3.4 MB. One bound, named here, is what block decoding,
/// transaction decoding and mempool admission all refuse above.
pub const MAX_TX_BYTES: usize = 4 * 1024 * 1024;

/// Highest wire version predating hybrid signing.
///
/// Covers both the ed25519 era (1, 2) and the ML-DSA-only era (3, 4). They are
/// grouped because the reason to reject them is the same: the frame does not
/// carry two signatures, so nothing in it can satisfy the rule that both must
/// verify.
const LAST_SINGLE_SIGNATURE_WIRE_VERSION: u8 = 4;

/// Bit 0 of a transaction's signed `flags` byte, reserved for the claim window
/// (owner decision 2026-11-30, hook X5): a payment its sender can pull back
/// until the recipient first uses it. Nothing implements it yet, so a frame
/// setting it is refused by [`Transaction::check_signed_terms`] (TX-7).
pub const TX_FLAG_CLAIM_WINDOW: u8 = 0x01;

/// The flag bits an activation has turned on: none. A bit enters this mask
/// only in the binary that implements it, behind its activation height, so
/// every other bit stays a refusal on every node.
const TX_FLAGS_ACTIVE: u8 = 0;

/// The bytes every transaction signature covers (TX-6, ADR-143):
/// `domain ‖ chain_tag ‖ wire_version ‖ suite ‖ body`.
///
/// The version and suite are signed so a signature is bound to one version's
/// reading of the body. This is defence in depth: today v5/v6 and v7 already
/// differ by domain (`tx.v5` against `tx.suite.v3`) and v7's body puts
/// `suite ‖ pk_len` before the key, so no current pair collides without it.
/// The header makes separation hold by construction for a later version that
/// reuses a domain, instead of resting on layout alone.
pub(crate) fn signed_message(
    domain: &[u8],
    chain: &ChainTag,
    version: u8,
    suite: u8,
    body: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(domain.len() + 32 + 2 + body.len());
    buf.extend_from_slice(domain);
    buf.extend_from_slice(&chain.0);
    buf.push(version);
    buf.push(suite);
    buf.extend_from_slice(body);
    buf
}

/// Encoded size of the signed terms after the nonce: `valid_until_u64 || flags_u8` (TX-7).
const TERMS_LEN: usize = 9;

/// Encoded size of a [`TxInput`]: 32-byte hash plus a `u32` index.
const INPUT_SIZE: usize = 36;

/// Encoded size of a [`TxOutput`]: 32-byte `U256` amount plus a 32-byte address.
///
/// Unchanged by the move to ML-DSA, because outputs name an address rather than
/// a key. Only the sender's key grew.
const OUTPUT_SIZE: usize = 32 + ADDRESS_LEN;

/// Reference to the output of an earlier transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxInput {
    /// Identifier of the transaction being spent.
    pub prev_tx: [u8; 32],
    /// Index of the output within that transaction.
    pub index: u32,
}

/// A value assignment to a recipient address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxOutput {
    /// Amount transferred, in base units.
    pub amount: primitive_types::U256,
    /// Recipient's address, i.e. the hash of their ML-DSA-65 public key.
    pub recipient: [u8; ADDRESS_LEN],
}

/// A value transfer authorized by a hybrid ML-DSA-65 + SLH-DSA-SHA2-128s
/// signature.
///
/// The keys and signatures are boxed. Inlined they would make this struct
/// roughly 13.2 KB, and it is moved by value through the mempool, the gossip
/// decode path, and every block validation loop; a `Vec<Transaction>` of them
/// would be tens of megabytes of memmove before any work happened. The boxing
/// mattered at 5.3 KB and matters two and a half times more now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transaction {
    /// Outputs being consumed.
    pub inputs: Vec<TxInput>,
    /// Outputs being created.
    pub outputs: Vec<TxOutput>,
    /// Both signatures over [`Transaction::signing_bytes`], absent until
    /// signed. Present means both are present: there is no half-signed state.
    pub signature: Option<Box<HybridSignature>>,
    /// Public keys of the authorizing party, both schemes.
    ///
    /// Not derivable from the sender's address — the address is a hash — so the
    /// keys must be carried. [`Transaction::sender`] hashes them back down.
    pub public_key: Box<HybridPublicKey>,
    /// Replay-protection counter.
    pub nonce: u64,
    /// The last height this transaction may execute at; `0` means no expiry
    /// (TX-7). Signed, so a relayer cannot extend it, and it is what keeps a
    /// signed transaction from landing months after its signer gave up on it.
    pub valid_until: u64,
    /// Signed flags (TX-7). Must be `0`: [`TX_FLAG_CLAIM_WINDOW`] is reserved
    /// and no bit is active. Carried in every frame from genesis so that
    /// turning a bit on later is an activation, not a new wire format.
    pub flags: u8,
    /// What the transaction does. [`TxKind::Transfer`] adds nothing to the
    /// wire or signing encoding.
    pub kind: TxKind,
    /// A suite-tagged authorization (wire version 7), in place of the hybrid
    /// `public_key` / `signature`. `None` on every v5/v6 transaction.
    pub suite_auth: Option<Box<SuiteAuth>>,
    /// An m-of-n authorization (wire version 8), in place of both of the
    /// above. `None` on every other transaction.
    pub multisig: Option<Box<MultisigAuth>>,
}

impl Transaction {
    /// Builds an unsigned value transfer.
    #[must_use]
    pub fn new(inputs: Vec<TxInput>, outputs: Vec<TxOutput>, nonce: u64) -> Self {
        Self {
            inputs,
            outputs,
            signature: None,
            public_key: Box::new(HybridPublicKey::default()),
            nonce,
            valid_until: 0,
            flags: 0,
            kind: TxKind::Transfer,
            suite_auth: None,
            multisig: None,
        }
    }

    /// Builds an unsigned transaction carrying a typed payload.
    #[must_use]
    pub fn with_kind(kind: TxKind, nonce: u64) -> Self {
        Self {
            inputs: Vec::new(),
            outputs: Vec::new(),
            signature: None,
            public_key: Box::new(HybridPublicKey::default()),
            nonce,
            valid_until: 0,
            flags: 0,
            kind,
            suite_auth: None,
            multisig: None,
        }
    }

    /// The address that authorized this transaction.
    ///
    /// Derived from [`Transaction::public_key`] rather than carried separately.
    /// A transaction able to name a sender independently of the keys that
    /// signed it would authorize spending from an account it does not control,
    /// so there is deliberately no setter and no wire field.
    ///
    /// Hashes *both* keys. That is what forces an attacker who breaks one
    /// scheme to also hold the victim's key in the other: a forged half paired
    /// with a self-chosen partner key hashes to a different address, which owns
    /// nothing.
    #[must_use]
    pub fn sender(&self) -> [u8; ADDRESS_LEN] {
        if let Some(auth) = &self.multisig {
            return multisig_tx::multisig_address(auth.policy());
        }
        match &self.suite_auth {
            Some(auth) => crate::crypto::suites::suite_address(auth.suite, &auth.public_key),
            None => self.public_key.address(),
        }
    }

    /// Canonical byte encoding of transaction fields (IO, key, nonce, signed
    /// terms, kind).
    ///
    /// Excludes `signature` and domains. This is hashed in both `txid` and `signing_bytes`
    /// computations, so the two use the same payload but with different domain
    /// prefixes and signatures.
    #[must_use]
    pub(crate) fn body_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(
            16 + self.inputs.len() * INPUT_SIZE
                + self.outputs.len() * OUTPUT_SIZE
                + HYBRID_PUBLIC_KEY_LEN
                + 8
                + TERMS_LEN,
        );

        self.encode_io_into(&mut buf);

        // Both whole keys, not the address they hash to. Committing to the
        // address instead would let any preimage of that address — were one
        // ever found — carry the same signatures.
        //
        // Both signatures are computed over this same byte string, so each one
        // covers the *other* scheme's key. That mutual binding is what stops a
        // valid half being lifted out of one transaction and replayed beside a
        // partner key the attacker picked.
        self.public_key.encode_into(&mut buf);
        buf.extend_from_slice(&self.nonce.to_le_bytes());
        self.encode_terms_into(&mut buf);

        // Transfers append nothing here, so a transfer's signed bytes are a
        // strict prefix of any payload'd transaction's. The two can never
        // collide because a payload always contributes at least its tag byte.
        self.kind.encode_into(&mut buf);

        buf
    }

    /// The wire version [`Transaction::to_bytes`] writes.
    ///
    /// For v5 and v6 this is also the version the signed header names, so
    /// encoder and signer cannot differ. v7 and v8 do not call it: their
    /// encoders and signers write the module constants (`WIRE_VERSION_SUITE`,
    /// `WIRE_VERSION_MULTISIG`), and must keep doing so, because
    /// `sign_with_suite` signs a draft whose `suite_auth` is still `None`, when
    /// this function would return 5 or 6. `signed_header_tests.rs` pins the
    /// header of all four versions.
    #[must_use]
    pub fn wire_version(&self) -> u8 {
        if self.multisig.is_some() {
            multisig_tx::WIRE_VERSION_MULTISIG
        } else if self.suite_auth.is_some() {
            suite_tx::WIRE_VERSION_SUITE
        } else if self.kind.has_payload() {
            WIRE_VERSION_PAYLOAD
        } else {
            WIRE_VERSION
        }
    }

    /// Canonical byte encoding covered by the signature.
    ///
    /// Excludes `signature` itself — a signature cannot commit to its own value.
    /// The chain tag is written immediately after the domain, binding the
    /// signature to a specific chain and preventing cross-chain replay (ADR-036).
    ///
    /// Structure: `TX_DOMAIN || chain_tag || wire_version || 0x30 || body_bytes()`,
    /// the body ending `nonce || valid_until || flags || kind` (TX-3, TX-7)
    /// ([`signed_message`]; the suite of an untagged frame is the hybrid).
    #[must_use]
    pub fn signing_bytes(&self, chain: &ChainTag) -> Vec<u8> {
        if let Some(auth) = &self.multisig {
            return multisig_tx::signing_bytes(self, auth, chain);
        }
        if let Some(auth) = &self.suite_auth {
            return suite_tx::signing_bytes(self, auth, chain);
        }
        signed_message(
            TX_DOMAIN,
            chain,
            self.wire_version(),
            SuiteId::HybridMlDsa65SlhDsa128s.to_byte(),
            &self.body_bytes(),
        )
    }

    /// Signs the transaction under both schemes, adopting `signing_key`'s
    /// public keys as the authorizing party.
    ///
    /// The public keys are written before the payload is serialized, so both
    /// signatures commit to both keys that produced them. The signature commits
    /// to the chain tag, binding it to a specific chain and preventing replay.
    ///
    /// Costs roughly 105 ms, nearly all of it in the hash-based half. That is
    /// the wallet-side price of the guarantee; see [`crate::crypto::hybrid`].
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::SignatureVerification`] if the ML-DSA signer's
    /// rejection loop fails to terminate, which FIPS 204 permits an
    /// implementation to report and which no caller can recover from.
    pub fn sign(&mut self, signing_key: &HybridSigningKey, chain: &ChainTag) -> Result<()> {
        // Written through the existing box rather than replacing it: assigning
        // a fresh `Box::new` would allocate 1984 bytes on every signature.
        *self.public_key = signing_key.public_key();
        let signature = signing_key.sign(&self.signing_bytes(chain))?;
        self.signature = Some(Box::new(signature));
        Ok(())
    }

    /// Verifies both signatures against the payload and public keys.
    ///
    /// Both must pass. This is the chokepoint every authorization path in the
    /// node runs through today — block execution, mempool admission, RPC
    /// submission — so the both-or-nothing rule is stated once, here.
    ///
    /// The signature must commit to the provided chain tag, preventing replay
    /// across chains (ADR-036). A transaction signed for one chain will fail
    /// verification on another.
    ///
    /// It refuses every suite-tagged (v7) transaction, because it has no
    /// height to check activation against. [`Transaction::verify_at`] is the
    /// height-aware entry point; activating v7 means switching *every* caller
    /// of this function to it in one change (invariant 31), or mempool and
    /// block execution would disagree about the same transaction.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::MissingSignature`] when unsigned,
    /// [`NodeError::MalformedPublicKey`] when the lattice key is not a valid
    /// ML-DSA-65 encoding, [`NodeError::SignatureVerification`] when the
    /// lattice proof does not match, and
    /// [`NodeError::HashSignatureVerification`] when the hash-based proof does
    /// not, and [`NodeError::ReservedTxFlags`] for a set flag (TX-7).
    pub fn verify(&self, chain: &ChainTag) -> Result<()> {
        if self.suite_auth.is_some() || self.multisig.is_some() {
            // No height here, and suite-tagged and multisig transactions
            // verify only at or past their activation height: see `verify_at`.
            return Err(NodeError::SignatureSuite(
                "suite-tagged transactions verify only through verify_at".into(),
            ));
        }
        // No height here, so only the flags half of TX-7; `verify_at` adds
        // the expiry.
        self.check_flags()?;
        let signature = self
            .signature
            .as_deref()
            .ok_or(NodeError::MissingSignature)?;
        let verifying_key = HybridVerifyingKey::from_public_key(&self.public_key)?;

        verifying_key.verify(&self.signing_bytes(chain), signature)
    }

    /// Encodes the transaction for the wire, signature included.
    ///
    /// Distinct from [`Transaction::signing_bytes`], which deliberately omits
    /// the signature because a signature cannot commit to itself.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        if let Some(auth) = &self.multisig {
            return multisig_tx::encode(self, auth);
        }
        if let Some(auth) = &self.suite_auth {
            return suite_tx::encode(self, auth);
        }
        let mut buf = Vec::with_capacity(
            1 + 8
                + self.inputs.len() * INPUT_SIZE
                + 8
                + self.outputs.len() * OUTPUT_SIZE
                + HYBRID_PUBLIC_KEY_LEN
                + 9
                + TERMS_LEN
                + HYBRID_SIGNATURE_LENGTH,
        );

        buf.push(self.wire_version());
        self.encode_io_into(&mut buf);

        self.public_key.encode_into(&mut buf);
        buf.extend_from_slice(&self.nonce.to_le_bytes());
        self.encode_terms_into(&mut buf);

        // One presence flag for the pair. There is no frame that carries only
        // one signature, so there is no flag that could describe one.
        match &self.signature {
            Some(signature) => {
                buf.push(1);
                signature.encode_into(&mut buf);
            }
            None => buf.push(0),
        }

        // Trailing, so a transfer frame is a strict prefix of the layout and
        // both versions share one decoder up to this point.
        self.kind.encode_into(&mut buf);

        buf
    }

    /// Decodes a transaction received from a peer.
    ///
    /// Every field is bounds-checked and the frame must be consumed exactly, so
    /// hostile input yields an error rather than a panic.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::Decode`] for an unknown version, a pre-ML-DSA
    /// version, a truncated or over-long frame, an implausible collection
    /// count, or trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_TX_BYTES {
            return Err(NodeError::Decode(format!(
                "transaction of {} bytes exceeds the maximum {MAX_TX_BYTES}",
                bytes.len()
            )));
        }
        let mut reader = ByteReader::new(bytes);

        let version = reader.read_u8()?;
        if version <= LAST_SINGLE_SIGNATURE_WIRE_VERSION {
            return Err(NodeError::Decode(format!(
                "transaction wire version {version} predates hybrid signing and cannot be \
                 verified; it carries one signature where both an ML-DSA-65 and an \
                 SLH-DSA-SHA2-128s proof ({HYBRID_SIGNATURE_LENGTH} bytes together) are \
                 required"
            )));
        }
        if version == WIRE_VERSION_ACCESS_LIST {
            return Err(NodeError::Decode(format!(
                "transaction wire version {version} is reserved for access-list transactions and refused until its activation (ADR-155)"
            )));
        }
        if version == WIRE_VERSION_ANNEX {
            return Err(NodeError::Decode(format!(
                "transaction wire version {version} is reserved for the annex frame and refused until its activation (spec/11 R5)"
            )));
        }
        if version == suite_tx::WIRE_VERSION_SUITE {
            return suite_tx::decode(&mut reader);
        }
        if version == multisig_tx::WIRE_VERSION_MULTISIG {
            return multisig_tx::decode(&mut reader);
        }
        if version != WIRE_VERSION && version != WIRE_VERSION_PAYLOAD {
            return Err(NodeError::Decode(format!(
                "unsupported transaction wire version {version}"
            )));
        }

        let (inputs, outputs) = Self::decode_io(&mut reader)?;

        let public_key = Box::new(HybridPublicKey::decode(&mut reader)?);
        let nonce = reader.read_u64()?;
        let (valid_until, flags) = Self::decode_terms(&mut reader)?;

        let signature = match reader.read_u8()? {
            0 => None,
            1 => Some(Box::new(HybridSignature::decode(&mut reader)?)),
            other => {
                return Err(NodeError::Decode(format!(
                    "invalid signature presence flag {other}"
                )));
            }
        };

        // Transfer frames end here; a payload version must carry a payload. A
        // payload frame with no payload section would be a second encoding of a
        // transfer, so it is rejected rather than silently accepted.
        let kind = if version == WIRE_VERSION_PAYLOAD {
            TxKind::decode(&mut reader)?
        } else {
            TxKind::Transfer
        };

        reader.finish()?;

        Ok(Self {
            inputs,
            outputs,
            signature,
            public_key,
            nonce,
            valid_until,
            flags,
            kind,
            suite_auth: None,
            multisig: None,
        })
    }

    /// Appends `valid_until_le64 || flags`, the signed terms every frame
    /// carries right after its nonce, in its wire and its signed bytes alike
    /// (TX-7).
    pub(crate) fn encode_terms_into(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&self.valid_until.to_le_bytes());
        buf.push(self.flags);
    }

    /// Reads what [`Self::encode_terms_into`] wrote.
    ///
    /// Any flags value decodes: whether it is valid is a rule of the height
    /// it is judged at ([`Self::check_signed_terms`]), not of the bytes, so
    /// activating a bit later changes no decoder.
    pub(crate) fn decode_terms(reader: &mut ByteReader<'_>) -> Result<(u64, u8)> {
        Ok((reader.read_u64()?, reader.read_u8()?))
    }

    /// TX-7: refuses a transaction judged at `height` past its signed
    /// `valid_until` (`0` is no expiry), or setting a flag bit that no
    /// activation has turned on.
    ///
    /// Valid at `height == valid_until`, refused from `valid_until + 1`: the
    /// field names the last height, so a wallet that writes `tip + n` gives
    /// exactly `n` blocks. Every height-aware path runs it: `verify_at` (apply,
    /// mempool admission, block pre-checks), and the verified-signature cache
    /// before it answers from memory, because a cached signature says nothing
    /// about the height.
    ///
    /// # Errors
    ///
    /// [`NodeError::ReservedTxFlags`] or [`NodeError::SignedActionExpired`].
    pub fn check_signed_terms(&self, height: u64) -> Result<()> {
        self.check_flags()?;
        // STF-9 is the one expiry rule for every signed action; a transaction's
        // expiry is optional, so `Optional` can only ever report `Expired`.
        expiry::check(self.valid_until, height, expiry::Require::Optional).map_err(|_| {
            NodeError::SignedActionExpired {
                valid_until: self.valid_until,
                height,
            }
        })
    }

    /// The height-free half of [`Self::check_signed_terms`].
    fn check_flags(&self) -> Result<()> {
        if self.flags & !TX_FLAGS_ACTIVE != 0 {
            return Err(NodeError::ReservedTxFlags { flags: self.flags });
        }
        Ok(())
    }

    /// Appends the counted inputs and outputs, the section every wire and
    /// signing encoding shares.
    pub(crate) fn encode_io_into(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(&(self.inputs.len() as u64).to_le_bytes());
        for input in &self.inputs {
            buf.extend_from_slice(&input.prev_tx);
            buf.extend_from_slice(&input.index.to_le_bytes());
        }
        buf.extend_from_slice(&(self.outputs.len() as u64).to_le_bytes());
        for output in &self.outputs {
            crate::core::codec::put_amount(buf, &output.amount);
            buf.extend_from_slice(&output.recipient);
        }
    }

    /// Reads what [`Self::encode_io_into`] wrote.
    pub(crate) fn decode_io(reader: &mut ByteReader<'_>) -> Result<(Vec<TxInput>, Vec<TxOutput>)> {
        let input_count = reader.read_collection_len(INPUT_SIZE)?;
        let mut inputs = Vec::with_capacity(input_count);
        for _ in 0..input_count {
            inputs.push(TxInput {
                prev_tx: reader.read_array::<32>()?,
                index: reader.read_u32()?,
            });
        }

        let output_count = reader.read_collection_len(OUTPUT_SIZE)?;
        let mut outputs = Vec::with_capacity(output_count);
        for _ in 0..output_count {
            outputs.push(TxOutput {
                amount: reader.read_amount()?,
                recipient: reader.read_array::<ADDRESS_LEN>()?,
            });
        }
        Ok((inputs, outputs))
    }

    /// Transaction identifier: BLAKE3 over the transaction body and signatures.
    ///
    /// The txid is chain-independent: it is used only for deduplication within a
    /// chain, where uniqueness is all that matters. Replay prevention comes from
    /// signature verification: signatures commit to the chain tag (ADR-036), so a
    /// signature valid on one chain fails verification on another. Multisig txids
    /// can collide across chains harmlessly since verification, not the id, is what
    /// refuses the replay.
    ///
    /// Structure: `TXID_DOMAIN || kind || body || signatures`, where `kind`
    /// names the authorization, `body` is that kind's own fields, and the
    /// signatures are the suite or hybrid ones (multisig approvals are
    /// excluded). The body is the authorization's own — the multisig policy,
    /// the suite and its key — not the hybrid body: a multisig id hashes no
    /// signature, so without its policy two wallets paying the same outputs at
    /// the same nonce would share one id.
    ///
    /// Including the signatures makes the id commit to a specific authorization
    /// rather than merely to an intent. It is sound only because signing is
    /// deterministic in *both* schemes (see [`crate::crypto::hybrid`]), so one
    /// payload signed by one key pair always yields one id.
    #[must_use]
    pub fn txid(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(TXID_DOMAIN);
        if let Some(auth) = &self.multisig {
            hasher.update(&[TXID_KIND_MULTISIG]);
            hasher.update(&multisig_tx::body_bytes(self, auth));
        } else if let Some(auth) = &self.suite_auth {
            hasher.update(&[TXID_KIND_SUITE]);
            hasher.update(&suite_tx::body_bytes(self, auth));
        } else {
            hasher.update(&[TXID_KIND_HYBRID]);
            hasher.update(&self.body_bytes());
        }
        if let Some(signature) = self.suite_auth.as_ref().and_then(|a| a.signature.as_ref()) {
            hasher.update(signature);
        }
        // A multisig transaction's approvals are deliberately *not* hashed.
        // Any quorum of the policy authorizes the same spend, so hashing the
        // approvals would give one spend as many valid ids as it has quorums,
        // and anyone holding a spare approval could re-encode a broadcast
        // transaction under a new id, orphaning every child that spends it
        // by the old one. The signing bytes already commit to the policy and
        // everything the spend does.
        if let Some(signature) = &self.signature {
            hasher.update(&signature.lattice);
            hasher.update(&signature.hash_based);
        }
        *hasher.finalize().as_bytes()
    }
}
