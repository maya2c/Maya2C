//! The chain's verifiable random function: RFC 9381
//! `ECVRF-EDWARDS25519-SHA512-TAI`.
//!
//! A VRF is a keyed hash whose output nobody can predict without the secret key
//! and nobody can dispute once the proof is published. That combination is what
//! makes it usable as a randomness beacon: the holder cannot choose the output,
//! because there is exactly one valid output per (key, input), and everyone
//! else can check it.
//!
//! # This is a classical primitive on a post-quantum chain
//!
//! Stated first, because it is the most important thing about this crate and
//! the least visible from its API.
//!
//! `custom-l1-node` removed ed25519 from transaction authorization on purpose
//! and replaced it with ML-DSA-65 alongside SLH-DSA, so that "an adversary who
//! broke either scheme in isolation gets nothing". This crate reintroduces
//! curve25519 — not for authorization, but for randomness.
//!
//! There is no standardized, practical post-quantum VRF today. So this is a
//! considered trade-off rather than an oversight, and two things bound it:
//!
//! 1. **A break costs future unpredictability, not past outputs.** An adversary
//!    who recovers a VRF secret key can predict randomness from that moment on.
//!    Randomness already consumed by an already-committed block stays exactly
//!    as sound as it was.
//! 2. **Every key carries a [`VrfScheme`] tag from the first block.** A
//!    post-quantum VRF lands as a second scheme beside this one, exactly as
//!    SLH-DSA landed beside ML-DSA. Without the tag on day one, that migration
//!    would be a hard fork of every stored key — which is the mistake this
//!    exists to avoid, and it costs one byte.
//!
//! # Why this is a crate and not a module
//!
//! Not for the reason `ledger-math` and `dex` are crates: this one has a
//! dependency graph, so Kani cannot compile it and no proof harness is coming.
//!
//! It is a crate because the wallet, the CLI, and any external beacon operator
//! need to *produce* proofs without linking `RocksDB`, `libp2p`, and the SNARK
//! stack. A beacon that could only run inside a full node would be a beacon
//! nobody could operate.
//!
//! # What pins the implementation
//!
//! RFC 9381's own test vectors, in `tests/rfc9381_vectors.rs`. This is
//! consensus code and there is no second implementation on this chain to
//! disagree with it, so the check has to come from outside the repository or it
//! is a check against itself.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

// RUSTSEC-2026-0620: curve25519-dalek's AVX-512 backend computes some scalar
// multiplications wrongly, and 4.1.3 on nightly picks it at run time on an
// AVX-512 IFMA CPU. `.cargo/config.toml` passes this cfg, which pins dalek to
// its serial backend; an environment RUSTFLAGS replaces that file's flags, so
// a build that dropped it stops here instead of producing a binary whose
// curve arithmetic depends on the CPU. A second backend value defeats the pin
// too — dalek's build script only honours the cfg when it is the only value —
// so the known ones are refused here, and any other one by the shared build
// script (`crates/build-guard/dalek_backend_build.rs`). rustdoc is exempt
// here: it never receives rustflags and generates no code.
#[cfg(all(
    not(any(doc, doctest)),
    any(
        not(curve25519_dalek_backend = "serial"),
        curve25519_dalek_backend = "simd",
        curve25519_dalek_backend = "avx512",
        curve25519_dalek_backend = "unstable_avx512",
        curve25519_dalek_backend = "fiat",
    )
))]
compile_error!(
    "RUSTSEC-2026-0620: build with `--cfg curve25519_dalek_backend=\"serial\"` and no other curve25519_dalek_backend value. .cargo/config.toml sets it; an environment RUSTFLAGS or CARGO_ENCODED_RUSTFLAGS replaces that file's flags and must carry it (docs/build.md)"
);

pub mod ecvrf;
pub mod error;
pub mod keys;
pub mod scheme;

pub use ecvrf::{PROOF_LEN, VrfProof, proof_to_hash, prove, verify};
pub use error::VrfError;
pub use keys::{VrfPublicKey, VrfSecretKey};
pub use scheme::{OUTPUT_LEN, PUBLIC_KEY_LEN, SECRET_KEY_LEN, VrfScheme};
