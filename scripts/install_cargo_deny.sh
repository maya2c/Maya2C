#!/usr/bin/env bash
# Installs the cargo-deny release binary into ~/.cargo/bin, checked against a
# pinned SHA-256. Used by every job that ran EmbarkStudios/cargo-deny-action.
#
# Why not the action: it is a Docker action whose image is
# `FROM rust:1.85.0-alpine3.20`, so each cargo-deny job downloaded a stable
# Rust toolchain (owner directive 2026-11-29: nightly only, never stable).
# Inside that musl image rust-toolchain.toml then made rustup fetch
# nightly-2026-07-15 for x86_64-unknown-linux-musl as well, after printing
# "override toolchain ... is not installed": the line readers of a red advisory
# job took for the failure. Here cargo-deny runs on the runner, and the cargo
# it calls for `cargo metadata` is the pinned nightly the job installed.
#
# Same version and build as the action's image shipped (0.22.0, static musl),
# so the policy verdict does not change with this script. The checksum is the
# one the release publishes beside the archive; bump VERSION and SHA256
# together, from the release page, never from a fresh download.
# scripts/check_cargo_deny_pin.sh (security-audit.yml, scheduled) fails once a
# newer release has been out 30 days, because nothing else bumps this pin.
set -euo pipefail

VERSION=0.22.0
SHA256=98c56e6a408bfa5c3c60744b6015aaa6aa08f743fdeb88386d06fca035bb1786
NAME="cargo-deny-${VERSION}-x86_64-unknown-linux-musl"
URL="https://github.com/EmbarkStudios/cargo-deny/releases/download/${VERSION}/${NAME}.tar.gz"

if [ "$(uname -sm)" != "Linux x86_64" ]; then
  echo "install_cargo_deny: only the x86_64 Linux binary is pinned here ($(uname -sm))" >&2
  exit 1
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

curl --proto '=https' --tlsv1.2 -sSfL "$URL" -o "$work/cargo-deny.tar.gz"
echo "${SHA256}  $work/cargo-deny.tar.gz" | sha256sum -c -
tar -xzf "$work/cargo-deny.tar.gz" -C "$work"
install -d "$HOME/.cargo/bin"
install -m 755 "$work/$NAME/cargo-deny" "$HOME/.cargo/bin/cargo-deny"
"$HOME/.cargo/bin/cargo-deny" --version
