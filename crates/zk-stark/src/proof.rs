//! Proving, verifying, and measuring what a proof is worth.

use p3_air::symbolic::{AirLayout, SymbolicAirBuilder};
use p3_air::{Air, BaseAir};
use p3_matrix::dense::RowMajorMatrix;
use p3_security::fri::FriRegime;
use p3_uni_stark::{
    ConjecturedSecurity, ProvenSecurity, QuotientAir, StarkSecurityParams, VerifierConstraintFolder,
};

use crate::ZkError;
use crate::config::{self, Challenge, Config, LOG_BLOWUP, NUM_QUERIES, QUERY_POW_BITS};
use crate::hash::F;

/// Every AIR this crate proves: usable by the prover, the verifier and the
/// symbolic analysis the security estimate needs.
pub trait StarkAir:
    BaseAir<F>
    + QuotientAir<Config>
    + Air<SymbolicAirBuilder<F>>
    + Air<SymbolicAirBuilder<F, Challenge>>
    + for<'a> Air<VerifierConstraintFolder<'a, Config>>
    + for<'a> Air<p3_air::DebugConstraintBuilder<'a, F>>
{
}

impl<A> StarkAir for A where
    A: BaseAir<F>
        + QuotientAir<Config>
        + Air<SymbolicAirBuilder<F>>
        + Air<SymbolicAirBuilder<F, Challenge>>
        + for<'a> Air<VerifierConstraintFolder<'a, Config>>
        + for<'a> Air<p3_air::DebugConstraintBuilder<'a, F>>
{
}

/// Envelope version of every proof this build writes: the first byte of
/// [`Proof::as_bytes`], before the Plonky3 encoding (P3, ADR-155).
///
/// A later circuit, field or hash gets a new version, so a verifier can tell
/// which one a proof claims from its bytes alone rather than by trying each
/// decoder. A version this build does not know is refused before decoding.
pub const PROOF_VERSION: u8 = 1;

/// The Plonky3 encoding inside a proof's envelope.
///
/// # Errors
///
/// [`ZkError::Malformed`] for an empty proof or an unknown version.
fn body(bytes: &[u8]) -> Result<&[u8], ZkError> {
    match bytes.split_first() {
        Some((&PROOF_VERSION, rest)) => Ok(rest),
        Some((other, _)) => Err(ZkError::Malformed(format!(
            "proof version {other}, expected {PROOF_VERSION}"
        ))),
        None => Err(ZkError::Malformed("empty proof, no version".into())),
    }
}

/// Decodes the Plonky3 proof inside an envelope, refusing trailing bytes:
/// `postcard::from_bytes` ignores what follows the value, which would let a
/// relayer append junk and make a second valid encoding of one proof.
///
/// # Errors
///
/// [`ZkError::Malformed`] as [`body`], for bytes that do not decode, or for
/// bytes left over after the proof.
fn decode_body(bytes: &[u8]) -> Result<p3_uni_stark::Proof<Config>, ZkError> {
    let (decoded, rest) =
        postcard::take_from_bytes(body(bytes)?).map_err(|e| ZkError::Malformed(e.to_string()))?;
    if !rest.is_empty() {
        return Err(ZkError::Malformed(format!(
            "{} trailing bytes after the proof",
            rest.len()
        )));
    }
    Ok(decoded)
}

/// A serialized proof: [`PROOF_VERSION`] then the Plonky3 encoding.
#[derive(Clone, PartialEq, Eq)]
pub struct Proof {
    bytes: Vec<u8>,
}

impl core::fmt::Debug for Proof {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Proof({} bytes)", self.bytes.len())
    }
}

impl Proof {
    /// The encoding.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Wraps bytes received from elsewhere; decoding happens in [`verify`].
    #[must_use]
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }
}

/// Proves that `trace` satisfies `air` with `public` values.
///
/// Callers check the witness natively *before* building a trace (every
/// statement in [`crate::pool`] and [`crate::gadgets`] does), because
/// Plonky3's prover asserts rather than reports an unsatisfied constraint.
///
/// # Errors
///
/// [`ZkError::Entropy`] if blinding randomness cannot be drawn.
pub fn prove<A: StarkAir>(
    air: &A,
    trace: RowMajorMatrix<F>,
    public: &[F],
) -> Result<Proof, ZkError> {
    let config = config::config()?;
    let proof = p3_uni_stark::prove(&config, air, trace, public);
    let bytes = postcard::to_extend(&proof, vec![PROOF_VERSION])
        .map_err(|e| ZkError::Malformed(e.to_string()))?;
    Ok(Proof { bytes })
}

/// Verifies `proof` against `air` and `public`.
///
/// # Errors
///
/// [`ZkError::Malformed`] if the bytes do not decode, [`ZkError::Rejected`]
/// if the proof does not verify.
pub fn verify<A: StarkAir>(air: &A, proof: &Proof, public: &[F]) -> Result<(), ZkError> {
    verify_bytes(air, &proof.bytes, public)
}

/// [`verify`] over a borrowed encoding, so a caller holding the bytes inside a
/// larger structure — a transaction — need not copy up to a megabyte first.
///
/// # Errors
///
/// As [`verify`].
pub fn verify_bytes<A: StarkAir>(air: &A, bytes: &[u8], public: &[F]) -> Result<(), ZkError> {
    let config = config::config()?;
    let decoded = decode_body(bytes)?;
    p3_uni_stark::verify(&config, air, &decoded, public)
        .map_err(|e| ZkError::Rejected(format!("{e:?}")))
}

/// Conjectured and proven security, in bits, of `air` proved over
/// `2^degree_bits` rows, from Plonky3's own estimator.
#[must_use]
pub fn security_bits<A: StarkAir>(air: &A, degree_bits: usize) -> (usize, usize) {
    let fri = FriRegime {
        log_blowup: LOG_BLOWUP,
        num_queries: NUM_QUERIES,
        log_final_poly_len: 0,
        max_log_arity: 1,
        commit_pow_bits: 0,
        query_pow_bits: QUERY_POW_BITS,
    };
    // The extension field has ~124 bits; Keccak-256 collision resistance is 128.
    let params = StarkSecurityParams::from_air::<F, Challenge, A>(
        fri,
        air,
        AirLayout::from_air::<F>(air),
        124,
        128,
        2,
    );
    let conjectured = ConjecturedSecurity::compute_from_params(&params, degree_bits).security_bits;
    let proven = ProvenSecurity::compute_from_proof(degree_bits, &params).security_bits();
    (conjectured, proven)
}

/// The number of rows a proof covers, `log2`, from its bytes.
///
/// # Errors
///
/// [`ZkError::Malformed`] if the bytes do not decode.
pub fn degree_bits(proof: &Proof) -> Result<usize, ZkError> {
    Ok(decode_body(&proof.bytes)?.degree_bits)
}
