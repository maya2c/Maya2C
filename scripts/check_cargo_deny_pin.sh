#!/usr/bin/env bash
# Fails once scripts/install_cargo_deny.sh has lagged a newer cargo-deny
# release for GRACE_DAYS (default 30); warns before that.
#
# Why it exists: Dependabot's github-actions updates used to bump
# EmbarkStudios/cargo-deny-action, and with it the cargo-deny in the action's
# image. Since 2026-11-29 the binary is pinned in a shell script, which nothing
# bumps, and an ageing cargo-deny eventually misreads a newer advisory-db
# format. The grace period makes a bump a decision taken within a month of a
# release rather than one never taken. Run by security-audit.yml on its
# schedule; needs `gh` with a token (GH_TOKEN) that can read public releases.
set -euo pipefail
GRACE_DAYS=${GRACE_DAYS:-30}
releases() {
  gh release list -R EmbarkStudios/cargo-deny --exclude-drafts --exclude-pre-releases \
    --limit 50 --json tagName,publishedAt --jq "$1"
}
pinned=$(sed -n 's/^VERSION=//p' scripts/install_cargo_deny.sh)
test -n "$pinned"
pinned_at=$(releases ".[] | select(.tagName == \"$pinned\") | .publishedAt")
if [ -z "$pinned_at" ]; then
  echo "::error file=scripts/install_cargo_deny.sh::cargo-deny $pinned is not among the last 50 releases"
  exit 1
fi
latest=$(releases 'sort_by(.publishedAt) | last | .tagName')
next=$(releases "[.[] | select(.publishedAt > \"$pinned_at\")] | sort_by(.publishedAt) | .[0] // empty | \"\(.tagName) \(.publishedAt)\"")
if [ -z "$next" ]; then
  echo "cargo-deny $pinned is the latest release"
  exit 0
fi
read -r next_tag next_at <<<"$next"
age_days=$(( ($(date -u +%s) - $(date -u -d "$next_at" +%s)) / 86400 ))
echo "cargo-deny pin $pinned; $next_tag came out $next_at, $age_days day(s) ago; latest is $latest"
if [ "$age_days" -ge "$GRACE_DAYS" ]; then
  echo "::error file=scripts/install_cargo_deny.sh::cargo-deny $pinned has been behind $next_tag for $age_days days. Bump VERSION and SHA256 together, from the release's .sha256 asset."
  exit 1
fi
echo "::warning file=scripts/install_cargo_deny.sh::cargo-deny $pinned is behind $latest; this fails once $next_tag is $GRACE_DAYS days old"
