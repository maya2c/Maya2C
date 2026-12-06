# Wallet fee tip: random low bits from block 1

A wallet rule, not a consensus rule. Hook X6 (owner decision 2026-11-30).

## The rule

When a launch wallet quotes a fee on a chain that charges fees, it adds a tip
drawn uniformly from `[0, 2^32)` base units, from OS entropy, on top of the
quote:

| Wallet | Quote | Fee offered | Code |
|---|---|---|---|
| Command line (`l1-wallet send`, and `maya2c-cli` notary, which shares it) | `2 × base_fee × size` | quote + tip | `bins/l1-wallet/src/guard.rs` `quote_fee`, `fee_tip` |
| Desktop wallet (Economy, Standard, Priority) | `1×`, `2×`, `4× base_fee × size` | each tier + one tip per quote | `apps/wallet-gui/core/src/wallet.rs` `FeeQuote::offered_fees` (over `payment.rs` `offered_fee_tiers`, `fee_tip`); shown by `fee_options` in `src-tauri/src/commands.rs` |
| Assistant transfer draft (`maya2c-mcp` `draft_transfer`, signed by the person's own wallet) | `base_fee × size` | quote + tip | `bins/maya2c-mcp/src/tools.rs` `drafted_fee` |
| Swap watcher (`htlc-watcher`: locks, claims, refunds and fee allowances, signed with the person's key) | `2 × base_fee × size` | quote + tip | `bins/htlc-watcher/src/submit.rs` `sign_with_fee` |

The width and the draw are defined once, in `hal/entropy/src/fee_tip.rs`
(`maya_entropy::fee_tip::FEE_TIP_BITS` and `fee_tip`); every builder above
uses that definition, so the width cannot differ between them.

- A fee the person types (`--fee`, or an edited fee field) is paid exactly as
  typed. Only a fee the wallet chose carries a tip.
- The tip counts against the wallet's fee cap (1 MAYA by default) like the rest
  of the fee, and an addition that would pass `2^256 − 1` is refused, never
  wrapped.
- If the OS has no entropy, the wallet refuses to quote. It never substitutes a
  fixed tip, because a constant would mark the transaction.

## What the chain does with it

Nothing new. A transaction pays its fee as outputs to `FEE_COLLECTOR`; anything
above `base_fee × size_bytes` is a tip (spec/04 FEE-5, FEE-7). The tip stays in
the collector for the epoch's reward pool. No node, mempool or validity rule
reads the low bits.

## Why the low bits, and why from block 1

Adding a uniform value below `2^32` makes the fee's low 32 bits uniform,
whatever the quote was. A later wallet feature can then place a keyed signal in
those bits (for example a silent alert to a person's guardians) that looks like
every other launch-wallet fee to anyone without the key. That only holds if
the bits have been random from the start: a signal that appears in a field
which used to be round is visible by its appearance alone. So the rule ships
in the launch wallets, before any such feature exists.

## Cost

At 24 decimals (ADR-068, `spec/tests/units.json`) the largest tip, `2^32 − 1`
base units, is under `4.3 × 10^-15` MAYA; the mean overpay is about `2^31`
base units. On a chain whose base fee is near its floor of one base unit per
byte, the tip can be most of the fee in base units while staying negligible in
value. One consequence: the desktop wallet refuses a fee larger than the
amount sent, so a transfer of fewer than about `2^32` base units can now be
refused where the untipped quote was not.

Two further consequences:

- The swap watcher's fee allowance to a counterparty new to a chain is
  priced with the largest tip, `2^32 − 1` base units, so whatever tip the
  counterparty's claim draws, the allowance covers it.
- Development networks fund each account with `10^18` base units
  (`maya2c-cli` `DEV_BALANCE`), raised from `10^9`, which could not pay one
  tipped fee on average.

## Not covered

- The SDKs (`sdks/*`) read fee information but build no fee outputs, so they
  have nothing to randomize. An SDK that starts building fees should apply
  this rule.
- Services that pay from operator accounts (faucet, pool service) keep exact
  fees. They are not personal wallets.
- `maya2c-mcp`'s `estimate_fee` reports the untipped minimum. It is an
  estimate that nothing signs; the draft the person signs carries the tip.
- The property is statistical. Tests show the tip exists, is bounded and
  varies (`bins/l1-wallet/src/guard.rs` tests, `bins/l1-wallet/tests/send_guard.rs`,
  `apps/wallet-gui/core/tests/fee_tip_tests.rs`, `bins/maya2c-mcp/tests/mcp_tasks.rs`,
  `bins/htlc-watcher/tests/fee_tip_tests.rs`, `hal/entropy/src/fee_tip.rs`);
  deniability itself is a property of the later signal's design and is not
  something a test here shows.
