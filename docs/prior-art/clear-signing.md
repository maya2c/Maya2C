# Prior art: Clear signing (intent standard + mandatory simulation)

**Search status:** partially searched 2026-09-26.

**Who else does something similar.** Bybit's loss came from blind signing ([NCC Group](https://www.nccgroup.com/research/in-depth-technical-analysis-of-the-bybit-hack/)). From knowledge, **not searched**: Ledger's clear-signing initiatives, ERC-7730, and wallet transaction simulation (e.g. Blockaid).

**How Maya2C differs.** `crates/clear-sign` (2026-09-26): an intent standard and a pre-sign review that trusts only the simulation; 220 synthesized drainer cases flagged. Wallet integration and simulation are not built, so nothing is user-facing.

**What may be said publicly.** nothing may be claimed.

## Display digest in the annex (hook X20), searched 2026-12-07

Annex item type 3 `display_digest` is reserved (`spec/11-registry.md` R12; ADR-178 in PR #760, not merged on 2026-12-07). It would carry a hash of what the wallet showed, plus a renderer id. Consensus never reads it; a guardian's second device could compare it and cancel through the vault delay. The rest of the annex is in [erasable-annex.md](erasable-annex.md).

**Queries:** "Cosmos SDK SIGN_MODE_TEXTUAL removed v0.55 deprecated"; "ERC-7730 clear signing descriptor; Stacks post-conditions transaction".

| Project | What it does | Source |
|---|---|---|
| Cosmos SDK `SIGN_MODE_TEXTUAL` (ADR-050) | Users signed a rendered text form of the transaction. Shipped in v0.50 and removed in v0.55 (2026-07-27); the enum value is reserved. | [v0.55 upgrade guide](https://docs.cosmos.network/sdk/latest/upgrade/v0.55), [ADR-050 (archived)](https://docs.cosmos.network/sdk/latest/reference/architecture/adr-050-sign-mode-textual) |
| ERC-7730 | JSON descriptors tell a wallet how to show calldata; a presentation layer that does not change what is signed. | [Ledger ERC-7730 reference](https://developers.ledger.com/docs/clear-signing/reference/specifications) |
| Stacks post-conditions | Signed assertions about asset transfers; the transaction aborts if they fail. Wallets show them in readable form. | [Stacks post-conditions](https://docs.stacks.co/post-conditions/overview) |

Difference, as designed: the digest is signed but never read by consensus or re-rendered by validators, unlike Cosmos textual signing, and it only drives a cancel through the existing vault delay. Not built. Nothing may be claimed.

**forbidden**: "first", "only", "unprecedented", "world's first", "no blind signing", "blind signing solved".
