# Prior art: Checkpoints that name the rules they were made under

**Search status:** searched 2026-12-07 (WebSearch, 4 queries; sources cited below).

Feature: hook X12. Design: PR #737 (attestation digest v2 carries a `rules_digest`, CON-23/24, ADR-160) and PR #759 (computing the digest from the published spec and a constants table, spec/12, ADR-174). Both open and not merged on 2026-12-07.

**Queries:** "CometBFT header consensus_hash app_hash version field"; "Algorand block header CurrentProtocol upgrade spec commit URL"; "Substrate runtime code stored in state :code key forkless upgrade"; "consensus rules hash computed from specification and constants independent client verify protocol identity digest".

## Who else does something similar

| Project | What it does | Source |
|---|---|---|
| CometBFT | Every header carries a `version` (block and app version) and a `consensus_hash`, the hash of the consensus parameters for that block. | [CometBFT data structures](https://github.com/cometbft/cometbft/blob/main/spec/core/data_structures.md) |
| Algorand | The block header field `proto` (CurrentProtocol) is a URL naming a commit of the `algorandfoundation/specs` repository; upgrades are voted through `nextproto`. | [Algorand blocks](https://dev.algorand.co/concepts/transactions/blocks/), [go-algorand v3.21.0 notes](https://github.com/algorand/go-algorand/releases/tag/v3.21.0-stable) |
| Substrate / Polkadot SDK | The runtime itself is stored in state under `:code`, so the state root commits to the exact rules in force. | [Substrate runtime upgrades](https://docs.substrate.io/maintain/runtime-upgrades/) |

Also named in an internal search on 2026-11-30 and not re-checked in this run: Tezos (protocol hash), Ethereum (fork version mixed into the signing domain).

The search for a rules identity computed from a published specification and a constants table, which an independent client can recompute without the code or a git commit, found no matching deployed system.

## What Maya2C has (checked on master `9ce5f6add`, 2026-12-07)

- On master: nothing of this hook. The attestation digest is v1 and names no rules.
- In PR #737: validators sign `chain ‖ epoch ‖ height ‖ block ‖ rules_digest`; a checkpoint is one digest, and a quorum under other rules is reported, never followed. The state root is not added, because the block id already binds the header's state root.
- In PR #759: `cargo xtask rules-digest` computes the digest from `spec/` read from the git tree and from `spec/constants.toml`, without building the node; a second implementation in TypeScript must agree on Linux and Windows.

## How the Maya2C version differs

- Naming the rules in a signed statement is not new (CometBFT, Algorand, Substrate).
- The narrow difference: the identity is a hash of the published specification and a constants table, so a client author can recompute it from documents alone.

**Verdict: similar exists for the core idea. The spec-recomputable digest was not found. Wording may describe it as "a new combination of known parts", and nothing more.**

Allowed, once PRs #737 and #759 are merged and their tests are recorded: "each checkpoint names the rules it was made under, as a hash anyone can recompute from the published specification; a new combination of known parts (CometBFT, Algorand and Substrate also commit to their rules)."

**forbidden**: "first", "only", "unprecedented", "world's first", "first chain to sign its rules".
