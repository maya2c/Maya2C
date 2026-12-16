#!/usr/bin/env bash
# One command from a fresh Mac or Linux machine to a maya-testnet-1 node:
#
#   curl -fsSL https://raw.githubusercontent.com/maya2c/Maya2C/master/scripts/join-testnet.sh | bash
#
# Written for people who are helping, not for engineers: every step says
# what it does in plain words, every failure says what to do next, and the
# same file is installed as `maya2c-validator` so the follow-up commands
# (status, apply, register, logs, update, uninstall) need no paths.
#
# What it does, and refuses to skip:
#   1. downloads the newest testnet release for this CPU and checks it
#      against the release's SHA256SUMS;
#   2. downloads genesis.json and checks it against the hash pinned below,
#      so a tampered site cannot point you at another chain;
#   3. makes a validator key (kept on this machine only, owner-only
#      permissions) unless one exists; registering it is a separate,
#      reviewed step (`maya2c-validator apply`);
#   4. installs a background service (systemd on Linux, launchd on macOS)
#      that joins through the public WebSocket bootnode, loads a snapshot,
#      follows the chain and restarts itself.
#
# Options (environment): MAYA_HOME (where keys and chain data live),
# MAYA_NO_SERVICE=1 to install without a service, MAYA_RPC_PORT (default 8545).
#
# Test-only overrides (CI and local devnets, never a real join): MAYA2C_OFFLINE=1
# drops the bootnode and snapshot endpoint, so the node starts from the genesis
# alone; MAYA2C_GENESIS_URL and MAYA2C_GENESIS_SHA256 point at another genesis
# (a file:// URL works); MAYA2C_BINARY_DIR installs binaries from a local build
# instead of the newest release.
#
# It never prints or sends a secret. Re-running it upgrades the binary and
# leaves the keys and the chain data alone.
#
# bash 3.2 compatible on purpose: that is the bash every Mac ships.
set -euo pipefail

REPO="maya2c/Maya2C"
SCRIPT_URL="https://raw.githubusercontent.com/$REPO/master/scripts/join-testnet.sh"
GENESIS_URL="${MAYA2C_GENESIS_URL:-https://maya2c.dev/testnet/genesis.json}"
GENESIS_SHA256="${MAYA2C_GENESIS_SHA256:-dd9bb356c94b7699e6e8d2595681faee48be435b02dc927677cbf833e55edd5d}"
BOOTNODE="/dns4/p2p.maya2c.dev/tcp/443/wss/p2p/12D3KooWJqH5AUQ1zPkMke18rcc8VHN2TWQ5XudGX3tP8zPLuyjB"
BOOTSTRAP="https://bootstrap.maya2c.dev/rpc"
BINARY_DIR="${MAYA2C_BINARY_DIR:-}"
# Empty means "no bootnode, no snapshot endpoint"; node_args then omits the flags.
if [ -n "${MAYA2C_OFFLINE:-}" ]; then BOOTNODE=""; BOOTSTRAP=""; fi
PUBLIC_RPC="https://rpc.maya2c.dev/rpc"
APPLY_URL="https://github.com/$REPO/issues/new?template=validator-application.yml"
RPC_PORT="${MAYA_RPC_PORT:-8545}"  # loopback only: the node's RPC is unauthenticated
PRUNE_DEPTH=3600       # one epoch: deep enough to accept the newest snapshot
SYNCED_WITHIN=5        # blocks behind the network that still count as "in sync"
MIN_BOND=1000000000    # the seed's --min-register-bond: smaller bonds never join
BIN_DIR=/usr/local/bin
HELPER="$BIN_DIR/maya2c-validator"
MAC_LABEL="dev.maya2c.node"
MAC_PLIST="/Library/LaunchDaemons/$MAC_LABEL.plist"

OS=$(uname -s)
case "$OS" in
  Linux)
    HOME_DIR="${MAYA_HOME:-/var/lib/maya2c}"
    LOG_FILE="" ;;                      # journald holds the log
  Darwin)
    HOME_DIR="${MAYA_HOME:-/Library/Application Support/Maya2C}"
    LOG_FILE="/Library/Logs/Maya2C/node.log" ;;  # shows up in Console.app
  *) printf 'maya2c: this script is for Mac and Linux. On Windows see https://maya2c.dev/guides/help-run/\n' >&2; exit 1 ;;
esac
KEY="$HOME_DIR/validator.key"
PASS="$HOME_DIR/validator.pass"   # ADR-049: unseals the key; back it up
PUB="$HOME_DIR/validator.pub"
WALLET="$HOME_DIR/wallet.key"
DATA="$HOME_DIR/data"

ok()   { printf '  \033[1;32m✔\033[0m %s\n' "$*"; }
say()  { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
note() { printf '    %s\n' "$*"; }
die()  { printf '\n\033[1;31m✘ %s\033[0m\n' "$1" >&2; [ -n "${2:-}" ] && printf '  What to do: %s\n' "$2" >&2; exit 1; }

SUDO=""; [ "$(id -u)" -eq 0 ] || SUDO="sudo"
# The account the Mac service runs as: the person who ran the installer,
# never root. Linux uses a dedicated system user instead.
RUN_USER="${SUDO_USER:-$(id -un)}"

sha256_of() {
  if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1
  else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

need() { command -v "$1" >/dev/null || die "this computer is missing '$1'" "${2:-install $1, then run this again}"; }

release_target() {
  case "$OS-$(uname -m)" in
    Linux-x86_64) echo x86_64-unknown-linux-gnu ;;
    Linux-aarch64|Linux-arm64) echo aarch64-unknown-linux-gnu ;;
    Darwin-*)
      # Under Rosetta, uname -m says x86_64 on an Apple-silicon Mac.
      if [ "$(sysctl -n hw.optional.arm64 2>/dev/null || echo 0)" = 1 ]; then
        echo aarch64-apple-darwin
      else
        echo x86_64-apple-darwin
      fi ;;
    *) die "there is no Maya2C build for this processor ($(uname -m)) yet" "ask in the Maya2C chat; this needs a new build" ;;
  esac
}

# The newest testnet release that has a build for this machine. Read from the
# releases feed, not api.github.com: the API allows 60 unauthenticated calls
# an hour per IP, and a shared or mobile IP (or a CI runner) runs out.
find_release() {
  local target=$1 tags tag
  tags=$(curl -fsSL "https://github.com/$REPO/releases.atom" \
    | grep -o 'releases/tag/node-[^"<]*testnet[^"<]*' | sed 's#releases/tag/##') \
    || die "could not reach GitHub to find the newest release" "check the internet connection and run the command again"
  for tag in $tags; do
    if curl -fsIL -o /dev/null "https://github.com/$REPO/releases/download/$tag/maya2c-$target.tar.gz"; then
      echo "$tag"; return
    fi
  done
  case "$target" in
    x86_64-apple-darwin) die "there is no build for Intel Macs in a release yet" "it arrives with the next release; tell Eric" ;;
    *) die "no testnet release has a build for $target yet" "tell Eric which computer this is" ;;
  esac
}

install_binaries() {
  local target tag base want have
  if [ -n "$BINARY_DIR" ]; then
    say "Step 1 of 4 — using the binaries in $BINARY_DIR (MAYA2C_BINARY_DIR, test only)"
    $SUDO mkdir -p "$BIN_DIR"
    $SUDO install -m 755 "$BINARY_DIR/maya2c-node" "$BINARY_DIR/l1-wallet" "$BIN_DIR/"
    ok "installed maya2c-node and l1-wallet in $BIN_DIR"
    return
  fi
  target=$(release_target)
  tag=$(find_release "$target")
  say "Step 1 of 4 — downloading Maya2C $tag"
  # Global, not local: the EXIT trap runs after this function has returned.
  work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
  base="https://github.com/$REPO/releases/download/$tag"
  curl -fsSL -o "$work/pkg.tar.gz" "$base/maya2c-$target.tar.gz" \
    || die "the download failed" "check the internet connection and run the same command again"
  curl -fsSL -o "$work/SHA256SUMS" "$base/SHA256SUMS"
  want=$(grep " maya2c-$target.tar.gz\$" "$work/SHA256SUMS" | cut -d' ' -f1)
  have=$(sha256_of "$work/pkg.tar.gz")
  [ -n "$want" ] && [ "$want" = "$have" ] \
    || die "the download does not match its published checksum, so it was NOT installed" "run the command again; if it repeats, tell Eric"
  ok "download verified"
  tar xzf "$work/pkg.tar.gz" -C "$work"
  $SUDO mkdir -p "$BIN_DIR"   # a fresh Apple-silicon Mac has no /usr/local/bin
  $SUDO install -m 755 "$work/maya2c-$target/maya2c-node" "$work/maya2c-$target/l1-wallet" "$BIN_DIR/"
  # curl sets no quarantine flag, so Gatekeeper never sees these files; clear
  # it anyway in case they arrived some other way.
  [ "$OS" = Darwin ] && $SUDO xattr -d com.apple.quarantine "$BIN_DIR/maya2c-node" "$BIN_DIR/l1-wallet" 2>/dev/null || true
  ok "installed maya2c-node and l1-wallet in $BIN_DIR"
}

install_genesis() {
  local tmp
  say "Step 2 of 4 — getting the network's starting block (genesis)"
  $SUDO mkdir -p "$HOME_DIR"
  tmp=$(mktemp)
  curl -fsSL -o "$tmp" "$GENESIS_URL" || die "could not download genesis" "check the internet connection and run the command again"
  [ "$(sha256_of "$tmp")" = "$GENESIS_SHA256" ] \
    || die "genesis does not match the published hash, so this would be the wrong network" "tell Eric; do not continue"
  $SUDO install -m 644 "$tmp" "$HOME_DIR/genesis.json"; rm -f "$tmp"
  ok "genesis verified"
}

# The passphrase that seals the key (ADR-049): 32 bytes from the kernel CSPRNG,
# as hex. umask 077 means the file is never readable by anyone else, even for
# an instant. Kept on reinstall; `uninstall` keeps it with the keys.
make_passphrase() {
  # A kept file may be a restored backup at 0755 (FAT/exFAT media); the node
  # refuses a passphrase file group or others can read, so reset the mode.
  if $SUDO test -f "$PASS"; then $SUDO chmod 600 "$PASS"; ok "kept your key's passphrase file"; return; fi
  $SUDO sh -c 'umask 077 && od -An -N32 -tx1 /dev/urandom | tr -d " \n" > "$1"' sh "$PASS" \
    || die "could not write the passphrase file" "check the disk has room, then run the installer again"
  $SUDO chmod 600 "$PASS"
  note "validator passphrase file: $PASS"
  note "Losing that file means losing your validator key. Back it up now, somewhere safe."
}

make_key() {
  say "Step 3 of 4 — your validator key"
  if $SUDO test -f "$KEY"; then
    $SUDO test -f "$PASS" || die "found a validator key but no passphrase file ($PASS)" "restore that file from your backup; the key cannot be opened without it"
    ok "kept your existing key"; return
  fi
  make_passphrase
  local pub
  pub=$($SUDO "$BIN_DIR/maya2c-node" --generate-validator-key "$KEY" --validator-passphrase-file "$PASS") \
    || die "making the validator key failed" "the node message is above; run the installer again"
  [ -n "$pub" ] || die "making the validator key gave no public key" "run the installer again"
  $SUDO chmod 600 "$KEY"
  printf '%s\n' "$pub" | $SUDO tee "$PUB" >/dev/null
  ok "made a new key. It never leaves this computer."
}

node_args() {
  # Paths are quoted: the run script word-splits this line, and macOS keeps
  # its data under "/Library/Application Support".
  printf '%s\n' --genesis "\"$HOME_DIR/genesis.json\"" --data-dir "\"$DATA\"" \
    --validator-key "\"$KEY\"" --rpc-addr "127.0.0.1:$RPC_PORT" \
    --prune-depth "$PRUNE_DEPTH"
  if [ -n "$BOOTNODE" ]; then printf '%s\n' --bootnode "$BOOTNODE"; fi
  if [ -n "$BOOTSTRAP" ]; then
    # --bootstrap-from loads a snapshot into an empty data dir only; the node
    # ignores it once a chain is there, so the service can always pass it.
    printf '%s\n' --bootstrap-from "$BOOTSTRAP" --catch-up-from "$BOOTSTRAP"
  fi
}

# B49: every service start (boot, crash restart, update) runs this wrapper, which
# takes a trusted block before the node starts. A flag written at install would
# go stale. Without a block the node still starts, and refuses only if it is
# behind the unbonding window. The wrapper's order: MAYA2C_TRUSTED_BLOCK from the
# environment (the operator's explorer block, which always wins); otherwise a
# block fetched from BOOTSTRAP_URLS. Two sources must agree on the block at the
# lower tip. One source is a convenience for our own nodes, and it is warned about.
write_run_script() {
  local script="$HOME_DIR/run-node.sh"
  # The node unseals its key from this file on every start (ADR-049). Only the
  # path goes in the script, never the passphrase.
  printf '#!/bin/sh\nBOOTSTRAP_URLS="%s %s"\nexport MAYA2C_VALIDATOR_PASSPHRASE_FILE="%s"\n' \
    "$BOOTSTRAP" "${MAYA2C_TRUSTED_SOURCE:-}" "$PASS" | $SUDO tee "$script" >/dev/null
  $SUDO tee -a "$script" >/dev/null <<'SCRIPT'
# Maya2C node start (B49). Generated by join-testnet.sh; rewritten on install.
rpc_post() { curl -fsS -m 10 -X POST "$1" -H 'content-type: application/json' -d "$2" 2>/dev/null; }
tip_of() { rpc_post "$1" '{"jsonrpc":"2.0","id":1,"method":"get_chain_info","params":[]}' \
  | sed -n 's/.*"height":\([0-9][0-9]*\).*/\1/p' | head -1; }
id_at() { rpc_post "$1" "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"get_block_by_height\",\"params\":[$2]}" \
  | sed -n 's/.*"id":"\([0-9a-f]\{64\}\)".*/\1/p' | head -1; }
warn() { echo "run-node: $*" >&2; }
trusted=""
if [ -n "${MAYA2C_TRUSTED_BLOCK:-}" ]; then
  if printf '%s' "$MAYA2C_TRUSTED_BLOCK" | grep -Eq '^[0-9]+:[0-9a-f]{64}$'; then
    trusted="--trusted-block $MAYA2C_TRUSTED_BLOCK"
    warn "trusted block from MAYA2C_TRUSTED_BLOCK (operator override)"
  else
    warn "MAYA2C_TRUSTED_BLOCK is not HEIGHT:HEX; ignored, fetching instead"
  fi
fi
if [ -z "$trusted" ]; then
  set -- $BOOTSTRAP_URLS
  if [ "$#" -ge 2 ]; then
    a=$1; b=$2
    ta=$(tip_of "$a"); tb=$(tip_of "$b")
    if [ -z "$ta" ] || [ -z "$tb" ]; then
      warn "trusted block: a source did not answer; starting without one"
    else
      if [ "$ta" -le "$tb" ]; then m=$ta; else m=$tb; fi
      ia=$(id_at "$a" "$m"); ib=$(id_at "$b" "$m")
      if [ -n "$ia" ] && [ "$ia" = "$ib" ]; then
        trusted="--trusted-block $m:$ia"
        warn "trusted block at $m: both sources agree"
      else
        warn "trusted block: the sources disagree at height $m (or one gave no block); starting without one"
      fi
    fi
  elif [ "$#" -eq 1 ]; then
    ta=$(tip_of "$1")
    if [ -n "$ta" ]; then
      ia=$(id_at "$1" "$ta")
      if [ -n "$ia" ]; then trusted="--trusted-block $ta:$ia"; fi
    fi
    warn "trusted block from a single source ($1). This is a convenience for our own nodes; an outside operator should set MAYA2C_TRUSTED_BLOCK from the explorer, or give two independent peers in MAYA2C_TRUSTED_SOURCE"
  fi
fi
if [ -z "$trusted" ]; then
  warn "no trusted block; starting without one (a node behind the window will refuse)"
fi
SCRIPT
  printf 'exec "%s/maya2c-node" %s $trusted\n' "$BIN_DIR" "$1" | $SUDO tee -a "$script" >/dev/null
  $SUDO chmod 755 "$script"
}

install_linux_service() {
  local args
  args=$(node_args | tr '\n' ' ')
  id maya2c >/dev/null 2>&1 || $SUDO useradd --system --home "$HOME_DIR" --shell /usr/sbin/nologin maya2c
  $SUDO chown -R maya2c: "$HOME_DIR"; $SUDO chmod 700 "$HOME_DIR"
  write_run_script "$args"
  $SUDO tee /etc/systemd/system/maya2c-node.service >/dev/null <<UNIT
[Unit]
Description=Maya2C node (maya-testnet-1)
After=network-online.target
Wants=network-online.target

[Service]
User=maya2c
ExecStart=$HOME_DIR/run-node.sh
Restart=always
RestartSec=5
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=$HOME_DIR

[Install]
WantedBy=multi-user.target
UNIT
  $SUDO systemctl daemon-reload
  $SUDO systemctl enable maya2c-node >/dev/null 2>&1
  $SUDO systemctl restart maya2c-node
}

install_mac_service() {
  $SUDO mkdir -p "$(dirname "$LOG_FILE")"; $SUDO touch "$LOG_FILE"
  $SUDO chown -R "$RUN_USER" "$HOME_DIR" "$(dirname "$LOG_FILE")"; $SUDO chmod 700 "$HOME_DIR"
  write_run_script "$(node_args | tr '\n' ' ')"
  # caffeinate -s keeps the Mac awake while it is plugged in, so the node does
  # not drop out when the screen locks. On battery the Mac may still sleep.
  $SUDO tee "$MAC_PLIST" >/dev/null <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$MAC_LABEL</string>
  <key>UserName</key><string>$RUN_USER</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/bin/caffeinate</string>
    <string>-s</string>
    <string>$HOME_DIR/run-node.sh</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>5</integer>
  <key>StandardOutPath</key><string>$LOG_FILE</string>
  <key>StandardErrorPath</key><string>$LOG_FILE</string>
</dict>
</plist>
PLIST
  $SUDO chmod 644 "$MAC_PLIST"
  $SUDO launchctl bootout "system/$MAC_LABEL" 2>/dev/null || true
  $SUDO launchctl bootstrap system "$MAC_PLIST" || die "macOS refused to start the service" "restart the Mac and run the command again"
}

install_helper() {
  local tmp self="${BASH_SOURCE[0]:-}"
  # Run from a file (a checkout, CI): install that file. Under `curl | bash`
  # there is no file, so fetch the published copy.
  if [ -n "$self" ] && [ -f "$self" ]; then
    $SUDO install -m 755 "$self" "$HELPER"; return
  fi
  tmp=$(mktemp)
  if curl -fsSL -o "$tmp" "$SCRIPT_URL"; then
    $SUDO install -m 755 "$tmp" "$HELPER"
  fi
  rm -f "$tmp"
}

cmd_install() {
  need curl; need tar
  printf '\n\033[1mMaya2C testnet node — installer\033[0m\n'
  if [ -n "${MAYA2C_OFFLINE:-}${MAYA2C_GENESIS_URL:-}${MAYA2C_BINARY_DIR:-}" ]; then
    note "TEST MODE: MAYA2C_OFFLINE / MAYA2C_GENESIS_URL / MAYA2C_BINARY_DIR is set. Not a real join."
  fi
  note "This installs a background program that helps run the Maya2C test network."
  note "Testnet coins have no value. You can remove everything with: maya2c-validator uninstall"
  [ -n "$SUDO" ] && note "Your computer password may be asked for. Nothing shows while you type it — that is normal."
  echo
  install_binaries
  install_genesis
  make_key
  say "Step 4 of 4 — starting the node in the background"
  if [ "$OS" = Darwin ]; then install_mac_service
  elif [ "${MAYA_NO_SERVICE:-}" != 1 ] && command -v systemctl >/dev/null; then install_linux_service
  else
    note "No systemd here. Start the node yourself with:"
    note "$BIN_DIR/maya2c-node $(node_args | tr '\n' ' ')"
  fi
  install_helper
  ok "running. It starts by itself whenever the computer starts."
  printf '\n\033[1;32mDone. Thank you for helping!\033[0m\n'
  note "Check on it any time:        maya2c-validator status"
  note "Become a validator (next):   maya2c-validator apply"
  note "The first start downloads the chain and can take up to an hour; 'status' shows the progress."
}

rpc() { # rpc <url> <method>: prints the raw JSON reply, or nothing
  curl -fsS -m 5 -X POST "$1" -H 'content-type: application/json' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":[]}" 2>/dev/null || true
}

height_at() { rpc "$1" get_tip_height | grep -o '"result":[0-9]*' | cut -d: -f2 || true; }

cmd_status() {
  local mine net
  printf '\n\033[1mMaya2C node status\033[0m\n'
  if pgrep -x maya2c-node >/dev/null; then ok "the node is running"; else
    die "the node is not running" "run: maya2c-validator restart   (then check again in a minute)"; fi
  mine=$(height_at "http://127.0.0.1:$RPC_PORT")
  net=$(height_at "$BOOTSTRAP")
  if [ -z "$mine" ]; then note "⏳ downloading the chain — the first start can take up to an hour"
  elif [ -n "$net" ] && [ $((net - mine)) -le "$SYNCED_WITHIN" ]; then ok "in sync: block $mine (network: $net)"
  else note "⏳ catching up: block $mine of ${net:-?}"
       note "  The first start can take up to an hour. Nothing to do but wait."; fi
  # A committee member has a numeric "validator" index; an observer has null.
  if rpc "http://127.0.0.1:$RPC_PORT" get_bft_status | grep -q '"validator":[0-9]'; then
    ok "validating: your node is in the committee and voting"
  else
    note "• following the chain (not in the validator committee yet — see: maya2c-validator apply)"
  fi
  note "your files: $HOME_DIR"
  if [ "$OS" = Darwin ]; then note "log: $LOG_FILE (or: maya2c-validator logs)"; else note "log: maya2c-validator logs"; fi
}

wallet() { $SUDO env L1_WALLET_KEYSTORE="$WALLET" MAYA2C_VALIDATOR_PASSPHRASE_FILE="$PASS" "$BIN_DIR/l1-wallet" --rpc-url "$PUBLIC_RPC" "$@"; }

cmd_apply() {
  local address
  $SUDO test -f "$PUB" || die "no validator key yet" "run the installer first"
  if ! $SUDO test -f "$WALLET"; then
    say "Making your wallet. Choose a password and write it down — it cannot be recovered."
    wallet generate >/dev/null
    $SUDO chmod 600 "$WALLET"
  fi
  address=$(wallet address | tail -1 | grep -o '[0-9a-f]\{64\}' || true)
  [ -n "$address" ] || die "could not read the wallet address" "run: maya2c-validator apply   again"
  { printf 'Maya2C validator application\n\nWallet address:\n%s\n\nValidator public key:\n' "$address"
    $SUDO cat "$PUB"; } > "$HOME/maya2c-application.txt"
  printf '\n\033[1mYour application is ready:\033[0m %s\n\n' "$HOME/maya2c-application.txt"
  note "It holds only PUBLIC information. Send it to Eric any way you like,"
  note "or open the application form and paste the two values in:"
  note "  $APPLY_URL"
  note "When Eric says you are approved and funded, run:"
  note "  maya2c-validator register <the amount Eric gives you>"
  [ "$OS" = Darwin ] && open -R "$HOME/maya2c-application.txt" 2>/dev/null || true
}

# Whether decimal $1 >= MIN_BOND. Compared as text, because a bond may exceed
# what bash arithmetic holds (u64 against a signed 64-bit shell).
bond_at_least_floor() {
  local b=${1#"${1%%[!0]*}"}   # strip leading zeros
  [ "${#b}" -gt "${#MIN_BOND}" ] && return 0
  [ "${#b}" -lt "${#MIN_BOND}" ] && return 1
  # Same length, no leading zeros: text order is numeric order.
  # shellcheck disable=SC2071
  [ "$b" = "$MIN_BOND" ] || [[ "$b" > "$MIN_BOND" ]]
}

cmd_register() {
  local bond=${1:-}
  case "$bond" in ''|*[!0-9]*) die "give the bond amount as a number" "e.g.  maya2c-validator register $MIN_BOND";; esac
  # The seed proposes no registration below its --min-register-bond: a
  # smaller bond is accepted by the wallet and then never joins (ADR-039).
  bond_at_least_floor "$bond"     || die "a bond below $MIN_BOND never joins the committee" "use the amount Eric gave you (at least $MIN_BOND)"
  $SUDO test -f "$WALLET" || die "no wallet yet" "run: maya2c-validator apply"
  say "Registering your validator (your wallet password is needed)"
  wallet register-validator --validator-key "$KEY" --bond "$bond"
  ok "registered. You join the committee at the next epoch (within about an hour)."
  note "Check with: maya2c-validator status"
}

cmd_logs() {
  if [ "$OS" = Darwin ]; then tail -n 50 -f "$LOG_FILE"; else journalctl -u maya2c-node -n 50 -f; fi
}

cmd_service() { # start | stop | restart
  if [ "$OS" = Darwin ]; then
    case "$1" in
      stop) $SUDO launchctl bootout "system/$MAC_LABEL" 2>/dev/null || true ;;
      *) $SUDO launchctl bootout "system/$MAC_LABEL" 2>/dev/null || true
         $SUDO launchctl bootstrap system "$MAC_PLIST" ;;
    esac
  else $SUDO systemctl "$1" maya2c-node; fi
  ok "$1: done"
}

cmd_uninstall() {
  say "Removing the Maya2C node"
  if [ "$OS" = Darwin ]; then
    $SUDO launchctl bootout "system/$MAC_LABEL" 2>/dev/null || true
    $SUDO rm -f "$MAC_PLIST"; $SUDO rm -rf "$(dirname "$LOG_FILE")"
  elif command -v systemctl >/dev/null; then
    $SUDO systemctl disable --now maya2c-node 2>/dev/null || true
    $SUDO rm -f /etc/systemd/system/maya2c-node.service; $SUDO systemctl daemon-reload
  fi
  $SUDO rm -rf "$DATA"
  $SUDO rm -f "$BIN_DIR/maya2c-node" "$BIN_DIR/l1-wallet" "$HELPER"
  ok "removed the program and the chain data"
  # Keys are never deleted silently: a lost validator key costs its seat.
  note "Your keys are kept in: $HOME_DIR"
  note "Delete that folder too only if you will never validate again."
}

usage() {
  cat <<USAGE
maya2c-validator — look after your Maya2C testnet node

  status            is it running, in sync, validating?
  apply             make your wallet and the application to send Eric
  register <bond>   after approval: register as a validator
  logs              watch what the node is doing (Ctrl+C to stop watching)
  restart | stop | start
  update            install the newest version (keeps keys and data)
  uninstall         remove it (keeps your keys)
USAGE
}

case "${1:-install}" in
  install)        cmd_install ;;
  # The newest installer, not this copy of it: an update may fix the installer.
  update)         curl -fsSL "$SCRIPT_URL" | bash ;;
  status)         cmd_status ;;
  apply)          cmd_apply ;;
  register)       cmd_register "${2:-}" ;;
  logs)           cmd_logs ;;
  start|stop|restart) cmd_service "$1" ;;
  uninstall)      cmd_uninstall ;;
  help|-h|--help) usage ;;
  *) usage; exit 1 ;;
esac
