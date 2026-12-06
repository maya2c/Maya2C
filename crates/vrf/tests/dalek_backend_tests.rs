//! RUSTSEC-2026-0620: the curve25519-dalek backend this crate is built on.
//!
//! curve25519-dalek's AVX-512 IFMA backend got some scalar multiplications
//! wrong (`F51x4Unreduced::negate_lazy` underflowed for limbs a little above
//! 2^55; dalek-cryptography/curve25519-dalek#934). 4.1.3 on nightly selected
//! that backend at run time on an AVX-512 IFMA CPU, so the same VRF key and
//! input could prove differently on two validators. `.cargo/config.toml` pins
//! dalek to its serial backend and `src/lib.rs` refuses to compile without it.
//!
//! The first test pins the pin. The others are known answers: they pass on any
//! correct backend, and exist to fail on a wrong one — on whatever CPU the test
//! happens to run.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::{Identity, IsIdentity, VartimeMultiscalarMul};

/// The three points from upstream's regression test
/// `vartime_multiscalar_mul_negate_lazy_regression` (issue #934), chosen so an
/// intermediate limb lands at 2^55 + 8 inside the vector backend.
const REGRESSION_POINTS: [&str; 3] = [
    "9fcf3efa6d9a76544361721c251451d40f9b8ddfb6e5fa7f2f259511cb593cdf",
    "bf3f1a1b1eeffe7b314612bc48d227fe6b4af13d7ee2e4abe3466ecda70ba0d0",
    "35d9a062e4f3baf9f2c050e43bd9acf67781133c5ce256e7f5abdc29419164de",
];

/// Their sum, compressed, as upstream's test states it.
const REGRESSION_SUM: &str = "3467c6aa0cee2f61068fdcbd788b52ca056af230f04c5c3ba057f2eaaeb96b97";

fn point(text: &str) -> EdwardsPoint {
    let bytes: [u8; 32] = hex::decode(text).unwrap().try_into().unwrap();
    CompressedEdwardsY(bytes)
        .decompress()
        .expect("a valid point")
}

fn regression_points() -> Vec<EdwardsPoint> {
    REGRESSION_POINTS.iter().map(|p| point(p)).collect()
}

#[test]
// Constant by design: the point is to state, at test time, what was compiled.
#[allow(clippy::assertions_on_constants)]
fn the_serial_backend_cfg_is_active() {
    // `src/lib.rs` would not have compiled otherwise; this states it where a
    // reader of the tests looks, and fails if the guard is ever weakened
    // while the flag is dropped.
    assert!(cfg!(curve25519_dalek_backend = "serial"));
    assert!(!cfg!(curve25519_dalek_backend = "simd"));
    assert!(!cfg!(curve25519_dalek_backend = "avx512"));
    assert!(!cfg!(curve25519_dalek_backend = "unstable_avx512"));
}

#[test]
fn the_regression_points_are_torsion_free_and_sum_to_the_upstream_value() {
    let points = regression_points();
    assert!(points.iter().all(EdwardsPoint::is_torsion_free));
    let sum = points
        .iter()
        .fold(EdwardsPoint::identity(), |acc, p| acc + p);
    assert_eq!(hex::encode(sum.compress().as_bytes()), REGRESSION_SUM);
}

#[test]
fn multiscalar_multiplication_on_the_regression_points_matches_upstream() {
    // The exact call upstream's regression test makes.
    let points = regression_points();
    let product = EdwardsPoint::vartime_multiscalar_mul([Scalar::ONE; 3], &points);
    assert_eq!(hex::encode(product.compress().as_bytes()), REGRESSION_SUM);
}

#[test]
fn every_scalar_multiplication_path_agrees_on_the_regression_points() {
    // Variable-base, double-base and multiscalar multiplication are separate
    // code paths in every backend; the base-point table is serial in all of
    // them. On a correct build they agree on s·P for each regression point,
    // and s·(k·B) also equals (s·k)·B through the table.
    let s = Scalar::from_bytes_mod_order([0x5a; 32]);
    for p in regression_points() {
        let variable = p * s;
        let double = EdwardsPoint::vartime_double_scalar_mul_basepoint(&s, &p, &Scalar::ZERO);
        let multi = EdwardsPoint::vartime_multiscalar_mul([s], [p]);
        assert_eq!(variable, double);
        assert_eq!(variable, multi);
        assert!(!variable.is_identity());
    }
    let k = Scalar::from_bytes_mod_order([0xa7; 32]);
    let kb = EdwardsPoint::mul_base(&k);
    assert_eq!(kb * s, EdwardsPoint::mul_base(&(s * k)));
}
