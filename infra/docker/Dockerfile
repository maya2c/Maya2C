# syntax=docker/dockerfile:1
#
# Multi-stage build for custom-l1-node.
#
# Stage 0 installs the pinned nightly, stage 1 copies the workspace and checks
# its manifests, stage 2 compiles against musl on Alpine, and stage 3 is a
# minimal Alpine runtime holding only the binaries and a non-root user. The
# build context is the repository root (`.dockerignore` there keeps `target/`
# and `.git` out of it).
#
# A devnet image: it builds the default features, not the production build
# (see stage 2).
#
# ## On "static"
#
# Rust code targeting musl links statically by default. The complication is
# RocksDB: it is C++, so the binary also needs the C++ runtime. This build links
# libstdc++ and libgcc statically to produce a genuinely self-contained binary.
#
# If that link step fails on your toolchain — it is the fragile part of this
# build, and depends on the Alpine/LLVM versions in play — switch to the
# dynamic fallback documented at the bottom of this file. It produces a slightly
# larger image that is considerably more reliable.

# ---------------------------------------------------------------------------
# Stage 0: toolchain
# ---------------------------------------------------------------------------
# Not `FROM rust:*-alpine`: every official Rust image ships a stable toolchain,
# and this tree builds with the dated nightly in rust-toolchain.toml only
# (owner directive 2026-11-29). The old `rust:1-alpine` base floated, carried
# a stable compiler that never built anything (rust-toolchain.toml is copied
# into /build, so rustup fetched the pinned nightly on top of it), and moved
# the Alpine/LLVM versions under the static link without anyone choosing to.
#
# Alpine 3.24 is what `rust:1-alpine` was built on when this changed
# (2026-11-29), so the C++ side of the link sees the same versions. Pinned by
# digest: a tag can be re-pointed, a digest cannot.
FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS toolchain

# rustup itself, with no default toolchain. The SHA-256 values are the ones
# static.rust-lang.org publishes beside each rustup-init binary; the version
# and both hashes move together, which is why they are not build arguments.
ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:$PATH
RUN set -eux; \
    apk add --no-cache ca-certificates curl gcc musl-dev; \
    rustup_version=1.29.3; \
    case "$(apk --print-arch)" in \
        x86_64)  host=x86_64-unknown-linux-musl; \
                 sha=1552169aba2836777136ccff7a381e95c17233b5d8250cd5e10ae3cb971bfcfc ;; \
        aarch64) host=aarch64-unknown-linux-musl; \
                 sha=956deacdc27ab82ae7ac821d5d3e9e95e4795d476d17efe99743bb8531ca1031 ;; \
        *) echo "no pinned rustup-init for $(apk --print-arch)" >&2; exit 1 ;; \
    esac; \
    curl --proto '=https' --tlsv1.2 -sSfL -o /tmp/rustup-init \
        "https://static.rust-lang.org/rustup/archive/${rustup_version}/${host}/rustup-init"; \
    echo "${sha}  /tmp/rustup-init" | sha256sum -c -; \
    chmod +x /tmp/rustup-init; \
    /tmp/rustup-init -y --no-modify-path --profile minimal \
        --default-toolchain none --default-host "$host"; \
    rm /tmp/rustup-init

# The toolchain is whatever rust-toolchain.toml names, read from the file
# rather than restated here, so moving the pin needs no edit to this file.
# `rustup toolchain install` with no argument installs the file's toolchain.
WORKDIR /build
COPY rust-toolchain.toml ./
RUN rustup toolchain install && rustc --version && cargo --version

# ---------------------------------------------------------------------------
# Stage 1: sources
# ---------------------------------------------------------------------------
# The whole workspace. There is no shorter way: this is a virtual workspace and
# cargo loads every manifest named in `members` before it will plan a build of
# any one of them. The stub-source trick this file used before 2026-09-20
# depended on the binaries being `[[bin]]` targets of a root package, which
# they no longer are.
#
# One COPY per top-level directory that holds a member. `econ` was missing from
# 2026-09-26 (9cdbd681 made it a member) to 2026-11-29, so no image could be
# built in that time: cargo stopped at "failed to load manifest for workspace
# member /build/econ". The `cargo metadata` below is what catches the next one.
FROM toolchain AS sources

WORKDIR /build
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY .cargo/config.toml .cargo/config.toml
COPY crates crates
COPY bins bins
COPY apps apps
COPY econ econ
COPY hal hal
COPY sdks sdks
COPY sim sim
COPY xtask xtask

# Loads every member manifest and checks Cargo.lock against them, compiling
# nothing: a member this file does not copy, or a lock the sources disagree
# with, fails here in seconds rather than after the C++ build. It also fetches
# the crates into this layer, which the build below reuses.
# docker-toolchain.yml builds this stage on every pull request that touches
# the workspace's manifests.
RUN cargo metadata --locked --format-version 1 > /dev/null

# ---------------------------------------------------------------------------
# Stage 2: build
# ---------------------------------------------------------------------------
FROM sources AS builder

# build-base   : gcc/g++/make, and the static libstdc++.a we link against
# clang-dev    : libclang, required by bindgen inside librocksdb-sys
# linux-headers: kernel headers RocksDB includes
# Nothing here pulls OpenSSL: jsonrpsee and libp2p both use rustls.
RUN apk add --no-cache \
        build-base \
        clang-dev \
        llvm-dev \
        linux-headers \
        git

# bindgen locates libclang through this.
ENV LIBCLANG_PATH=/usr/lib

# Static C++ runtime, so the result does not need libstdc++ at runtime.
# An environment RUSTFLAGS replaces .cargo/config.toml's rustflags, so the
# curve25519-dalek serial-backend cfg from that file is repeated here; the
# build refuses to compile without it (RUSTSEC-2026-0620, docs/build.md).
ENV RUSTFLAGS="--cfg curve25519_dalek_backend=\"serial\" -C target-feature=+crt-static -C link-arg=-static-libstdc++ -C link-arg=-static-libgcc"

# `.cargo/config.toml` pins `jobs = 4` for a 32 GB developer machine whose
# commit limit a wider build exhausts. A build container should use what it
# has.
ENV CARGO_BUILD_JOBS=0

# The default features: a devnet node. The mainnet binary is built with
# `--no-default-features --features production` (`cargo xtask release-check`),
# and this file does not build it. `--locked`, so the image builds the
# dependency versions in Cargo.lock and not whatever resolves that day.
RUN cargo build --release --locked --bin maya2c-node --bin maya2c-genesis --bin maya2c-peerid \
    && strip target/release/maya2c-node target/release/maya2c-genesis target/release/maya2c-peerid

# Fail the build rather than ship a binary that will not start in the runtime
# stage, where no C++ runtime is installed.
RUN if ldd target/release/maya2c-node 2>&1 | grep -q "libstdc++"; then \
        echo "ERROR: maya2c-node still links libstdc++ dynamically" >&2; exit 1; \
    fi

# ---------------------------------------------------------------------------
# Stage 3: runtime
# ---------------------------------------------------------------------------
# The same digest-pinned Alpine as the toolchain stage. This is the image that
# ships, so "a tag can be re-pointed, a digest cannot" applies here most of
# all; it was the floating `alpine:3` until 2026-11-29.
FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS runtime

# ca-certificates for any future outbound TLS; busybox already supplies the
# wget used by the compose healthcheck.
RUN apk add --no-cache ca-certificates \
    && addgroup -S l1 \
    && adduser -S -G l1 -h /home/l1 l1 \
    && mkdir -p /data /config \
    && chown -R l1:l1 /data /config

COPY --from=builder /build/target/release/maya2c-node    /usr/local/bin/maya2c-node
COPY --from=builder /build/target/release/maya2c-genesis /usr/local/bin/maya2c-genesis
# Used by the seed identity init container and by operators pre-generating the
# PeerIds that cross-region bootnode multiaddrs are written against.
COPY --from=builder /build/target/release/maya2c-peerid  /usr/local/bin/maya2c-peerid

# Never run a network daemon as root.
USER l1

# State lives here; mount a volume so it survives container replacement.
VOLUME ["/data"]

# 8545 JSON-RPC, 8546 aggregator market/supply HTTP, 9600 Prometheus exporter,
# 30333 libp2p TCP.
#
# EXPOSE is documentation, not a firewall. 8545 is reached by cluster peers and
# through the rate-limited ingress in infra/k8s/base/ingress.yaml; the compose
# file publishes it on 127.0.0.1. 9600 publishes peer topology and mempool
# contents and is confined by the NetworkPolicy in infra/k8s/base/ingress.yaml.
EXPOSE 8545 8546 9600 30333

ENV L1_DATA_DIR=/data \
    L1_GENESIS=/config/genesis.json

ENTRYPOINT ["/usr/local/bin/maya2c-node"]
# The exporter is on by default because the container's health checks target
# /healthz, which it serves. The market endpoint is not: it is only useful once
# an operator supplies a feed, and its supply scan is the most expensive read
# the node offers.
CMD ["--genesis", "/config/genesis.json", \
     "--data-dir", "/data", \
     "--rpc-addr", "0.0.0.0:8545", \
     "--metrics-addr", "0.0.0.0:9600", \
     "--p2p-port", "30333"]

# ---------------------------------------------------------------------------
# Dynamic fallback
# ---------------------------------------------------------------------------
# If the static C++ link fails, make two changes:
#
#   1. In the builder stage:
#        ENV RUSTFLAGS="--cfg curve25519_dalek_backend=\"serial\""
#      and delete the `ldd` guard above.
#   2. In the runtime stage:
#        RUN apk add --no-cache ca-certificates libstdc++ libgcc
#
# The image grows by a few megabytes and gains a runtime dependency on
# libstdc++, but the build is far less sensitive to toolchain versions.
