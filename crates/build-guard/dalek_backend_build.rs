//! Build script shared by maya-vrf, maya-mev and maya-custody-mpc
//! (`package.build` in each manifest points here). RUSTSEC-2026-0620.
//!
//! The `compile_error!` in each crate's `src/lib.rs` catches a missing
//! `--cfg curve25519_dalek_backend="serial"`, but a `cfg` predicate cannot say
//! "this value and no other". curve25519-dalek's build script can: it matches
//! `CARGO_CFG_CURVE25519_DALEK_BACKEND` as one exact string, and cargo joins
//! several values with commas, so `serial` plus any second value — even one
//! dalek has never heard of — falls through to its default, which on `x86_64` is
//! the `simd` backend that selects AVX-512 at run time. This script reads the
//! same variable the same way and refuses everything but exactly `serial`.

use std::env;

fn main() {
    // Cargo reruns a build script when the rustflags that produce the
    // CARGO_CFG_* variables change; on disk, only this file feeds it. The path
    // is relative to the package, and all three users live in `crates/`.
    println!("cargo::rerun-if-changed=../build-guard/dalek_backend_build.rs");
    let backend = env::var("CARGO_CFG_CURVE25519_DALEK_BACKEND").unwrap_or_default();
    assert!(
        backend == "serial",
        "RUSTSEC-2026-0620: curve25519_dalek_backend is {backend:?}, not exactly \"serial\". \
         Build with `--cfg curve25519_dalek_backend=\"serial\"` and no other value for that cfg. \
         .cargo/config.toml sets it; an environment RUSTFLAGS or CARGO_ENCODED_RUSTFLAGS replaces \
         that file's flags and must carry it (docs/build.md)"
    );
}
