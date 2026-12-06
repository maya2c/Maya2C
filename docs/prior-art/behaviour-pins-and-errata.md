# Prior art: Behaviour pins (a test-vector set that can only grow) and an errata ledger

**Search status:** searched 2026-12-07 (WebSearch, 4 queries; sources cited below).

Feature: hook X13. Registry rows on master: feature bit 53 `ERRATA_ADMISSION` and `up:` kind `e` (erratum), both reserved (`spec/11-registry.md` R4, R7). Tooling: PR #759 (`cargo xtask vectors-root`, a mountain range over the conformance vectors with a count, and `cargo xtask height-literal-lint`), open and not merged on 2026-12-07.

**Queries:** "Certificate Transparency consistency proof append-only log RFC 9162"; "Bitcoin BIP30 exception blocks hardcoded consensus special case"; "Solana feature gate activation feature id account on chain"; "blockchain upgrade must not remove conformance test vectors append-only consensus test suite commitment".

## Who else does something similar

| Project | What it does | Source |
|---|---|---|
| Certificate Transparency (RFC 9162) | Logs are append-only Merkle trees; a consistency proof shows a newer tree contains an older one unchanged. | [RFC 9162](https://www.rfc-editor.org/rfc/rfc9162.xml) |
| Solana feature gates | Each rule change is an on-chain account keyed by a feature id; the runtime records the activation slot. The account does not carry the reason for the change. | [solana-program/feature-gate](https://github.com/solana-program/feature-gate), [activation schedule](https://github.com/solana-labs/solana/wiki/Feature-Gate-Activation-Schedule/9c861cf6cacaa4d9029ec8f054b8d51ea542a71e) |
| Bitcoin BIP30 exceptions | Two mainnet blocks (91,842 and 91,880) are hard-coded exceptions. A November 2026 conformance issue found that an implementation could exempt the wrong block and still pass the whole suite; PR #121 adds vectors for them. | [bitcoin-consensus-spec #115](https://github.com/coreyphillips/bitcoin-consensus-spec/issues/115), [PR #121](https://github.com/coreyphillips/bitcoin-consensus-spec/pull/121) |
| bitcoin-consensus-spec | An executable specification with a conformance suite any implementation can run; vectors are regenerated for each new version. | [repository](https://github.com/coreyphillips/bitcoin-consensus-spec) |

Also named in an internal search on 2026-11-30 and not re-checked in this run: Go checksum database (append-only log), Flyclient (on-chain MMR).

The search for an upgrade rule that refuses an upgrade unless the committed vector set only grew found no matching system.

## What Maya2C has (checked on master `9ce5f6add`, 2026-12-07)

- On master: the erratum record kind and feature bit are reserved and refused. No vector root is committed anywhere.
- In PR #759: the vector root and count are computed by xtask from `spec/tests`, and the height-literal lint found 0 bare height comparisons in consensus code before it was made blocking.
- Not built: the admission rule that refuses a non-extending vector root, and the erratum record.

## How the Maya2C version differs

- Append-only logs and on-chain rule switches exist. The combination proposed here is an upgrade admission rule that refuses a shrinking vector set, plus a rule that every height-specific exception is an on-chain erratum citing a reproducing vector.

**Verdict: partial prior art (Certificate Transparency, Solana feature gates). The admission rule was not found. Wording may describe it as "a new combination of known parts", and only once the admission rule is built and tested.**

Allowed, once built and tested: "upgrades must extend the published test-vector log, as Certificate Transparency logs must extend themselves; a new combination of known parts."

**forbidden**: "first", "only", "unprecedented", "world's first", "bug-free", "cannot have consensus bugs".
