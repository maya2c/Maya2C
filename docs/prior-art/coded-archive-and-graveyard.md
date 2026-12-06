# Prior art: Coded archive and graveyard (removal markers and an erasure-coded history root)

**Search status:** searched 2026-12-07 (WebSearch, 5 queries; sources cited below).

Feature: hook X22. Registry rows on master: state layer 22 `Graveyard` and feature bit 62 `GRAVEYARD`, reserved (`spec/11-registry.md` R2, R4), and the R13 promise that no record leaves the state except under a rule published at genesis or into the graveyard. Design: ADR-179 in PR #760, open and not merged on 2026-12-07.

**Queries:** "Ethereum historical_summaries Capella block roots accumulator proof"; "secure fountain architecture blockchain erasure coded history storage 2019 Kadhe"; "Grin MMR spent outputs leaf set pruning commitment"; "Celestia erasure coding pruning window Polkadot availability erasure coded chunks retention"; "blockchain state expiry tombstone removed accounts commitment Ethereum EIP state expiry resurrection".

## Who else does something similar

| Project | What it does | Source |
|---|---|---|
| Grin | Each header commits to an MMR over every output ever created, spent or not; a leaf set marks the unspent ones, and spent data can be pruned. | [Grin state and pruning](https://docs.grin.mw/wiki/chain-state/state-and-pruning/) |
| Ethereum `historical_summaries` (Capella) | The beacon state keeps an accumulator of past block and state roots, so old blocks can be proven against current state. | [consensus-specs PR #3165](https://github.com/ethereum/consensus-specs/pull/3165) |
| Ethereum state expiry, EIP-7736 (proposal) | An expired leaf leaves a "keepsake" so a later resurrection can be verified. | [ethresear.ch, state expiry](https://ethresear.ch/t/state-expiry-in-protocol-vs-out-of-protocol/23258) |
| SeF, Secure Fountain architecture (2019) | Full nodes store fountain-coded blocks instead of the full chain, and recover it from enough honest peers. Research. | [arXiv 1906.12140](https://arxiv.org/pdf/1906.12140) |
| Polkadot and Celestia | Erasure-code block data for availability; Polkadot validators keep their chunks for up to 24 hours. | [Polkadot wiki](https://wiki.polkadot.com/learn/learn-parachains-protocol/), [Celestia docs](https://docs.celestia.org/learn/celestia-101/data-availability/) |

## What Maya2C has (checked on master `9ce5f6add`, 2026-12-07)

- On master: the layer and feature bit are reserved. The layer folds into the state root only when it holds records, so the genesis root is unchanged.
- Not built: the removal leaf, the per-epoch history shard root, and the coding parameters.

## How the Maya2C version differs

- The graveyard is an internal consistency rule; removal markers exist elsewhere (Grin's TXO set, EIP-7736 keepsakes). It is not a differentiator.
- The proposed difference is the coded archive: a permanent per-epoch shard root in consensus, where Polkadot and Celestia keep coded data only briefly and SeF is research.

**Verdict: partial prior art. The graveyard is not claimable as new. The permanent shard root may be described as "a new combination of known parts", once built and tested with cross-host vectors.**

Allowed, once built: "every record that leaves the state leaves a permanent marker, and each epoch's history is committed in erasure-coded form; a new combination of known parts."

**forbidden**: "first", "only", "unprecedented", "world's first", "nothing is ever deleted", "permanent storage guaranteed".
