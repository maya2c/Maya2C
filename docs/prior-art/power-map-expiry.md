# Prior art: Power map with compulsory expiry (every special authority in one layer, with an end height)

**Search status:** searched 2026-12-07 (WebSearch, 4 queries; sources cited below).

Feature: hook X16. Registry rows on master: state layer 24 `Powers` with prefix `pw:` and feature bit 57 `POWER_MAP`, reserved (`spec/11-registry.md` R2-R4).

**Queries:** "Cosmos SDK x/authz grant expiration field"; "L2BEAT permissions admin keys upgradeability section security council"; "Arbitrum security council election term 12 months cohorts"; "on-chain registry of all privileged roles proof of completeness admin powers expiry blockchain".

## Who else does something similar

| Project | What it does | Source |
|---|---|---|
| Cosmos SDK `x/authz` | A grant may carry an expiration; expired grants are pruned from state. | [x/authz](https://github.com/cosmos/cosmos-sdk/tree/main/x/authz) |
| L2BEAT permissions sections | Lists, for each rollup, which actors can upgrade or pause which contracts and with what delay. The map is compiled by reviewers, off chain. | [L2BEAT permissions spec](https://docs.l2beat.com/l2b_specs/permissions.html), [glossary](https://l2beat.com/glossary) |
| Arbitrum Security Council | Twelve members in two cohorts with fixed terms; the constitution now sets one cohort election every 12 months. | [ArbitrumDAO constitution](https://docs.arbitrum.foundation/dao-constitution) |
| ERC-8083 (proposal) and Molecule roles | A role grant carries an expiry timestamp, after which it is inactive. | [SOAC thread](https://ethereum-magicians.org/t/introducing-soac-security-operation-and-access-control-framework/28859), [Molecule roles](https://docs.molecule.xyz/technical-deep-dive/roles-and-permissions) |

Also named in an internal search on 2026-11-30 and not re-checked in this run: Substrate origins.

The search found published role tables (written claims), but no on-chain proof that a list of powers is complete.

## What Maya2C has (checked on master `9ce5f6add`, 2026-12-07)

- On master: layer 24 and feature bit 57 are reserved and refused by the decoder that reads each. The `pw:` prefix is reserved only: no record is written under it, so nothing reads it yet. The layer folds into the state root only when it holds records, so reserving it changes no root.
- Not built: any record in the layer, or an expiry field in an authority record.

## How the Maya2C version differs

- Expiring grants and terms exist (Cosmos, Arbitrum, ERC-8083). The proposed difference: all special authorities sit in one sparse-tree layer, so a proof against the state root shows the full list, each entry with an end height.

**Verdict: partial prior art. The completeness proof was not found. Wording may describe it as "a new combination of known parts" only once the layer holds records and its tests are recorded.**

Allowed, once built: "every special authority is a record with an end height in one state layer, so anyone can prove the complete list; a new combination of known parts."

**forbidden**: "first", "only", "unprecedented", "world's first", "no admin keys", "trustless governance".
