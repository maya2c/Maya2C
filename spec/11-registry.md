# 11. Reserved numbers and genesis reservations — v0.1.0

One table for every number space that a frame, a record or a state key draws
from. Before genesis a reserved value is free; after genesis, adding one costs
a fork. So every value a planned feature will need is fixed here, once, and
every decoder refuses it until the activation that defines it
([ADR-156](../docs/adr/ADR-156-genesis-reservations.md)).

`crates/node/tests/reservation_table_tests.rs` parses the tables below. Each
table is introduced by a `registry:` comment that names it to the parser, and
its rows must cover the whole number space, each value exactly once.

## Status words

| Status | Meaning | What the live decoder must do |
|---|---|---|
| `live` | Defined by code on master. | Accept it (or, for a flag, know it). |
| `pending` | Defined by an open PR that has not reached master. | Refuse it until that PR lands and flips the row to `live`. |
| `claimed` | Held by an accepted or proposed ADR for a feature built later. | Refuse it. |
| `reserved` | Held by this registry for a genesis hook (ADR-156). | Refuse it. |
| `released` | Was claimed, and the claim was withdrawn in writing. | Refuse it. It may be assigned again, through this file only. |
| `retired` | Was live before a format change and is now refused by name. | Refuse it, with its own error. |
| `never` | Never assigned, by design. | Refuse it. |
| `unassigned` | Free. | Refuse it. |

## Rules

- **REG-1** Every value in these tables whose status is not `live` is refused by the decoder that reads it: an unknown payload tag, state-layer tag, feature bit, wire version or upgrade-record kind is an error, never a default or a skip. A PR that makes a value `live` changes its row in the same commit, and the test then requires the decoder to accept it. *(external vectors: crates/node/tests/reservation_table_tests.rs)*
- **REG-2** A number in these tables is held by one row only. A new feature takes a number by adding or changing a row here before its code uses the number; two branches that need the same space resolve it here, not in the decoder. *(external vectors: crates/node/tests/reservation_table_tests.rs)*
- **REG-3** Every domain string named in this file (state-layer fold domains and signing domains) is distinct from every other. *(external vectors: crates/node/tests/reservation_table_tests.rs)*
- **REG-4** A reserved state-key prefix is neither a prefix of, nor prefixed by, any live or claimed prefix. *(external vectors: crates/node/tests/reservation_table_tests.rs)*
- **REG-5** A new upgrade-record kind byte under `up:` is added to the schedule reader's dispatch in the same binary that first writes it. The reader refuses an unknown kind, so a record written by a newer binary halts an older one at that height and never decodes as a different kind. *(external vectors: crates/node/tests/reservation_table_tests.rs)*

## R1. Transaction payload tags (`TxKind`)

The byte after the outputs in a wire-version-6 frame (`core/payload.rs`,
`TxKind::decode`). A plain transfer has no payload section, so tag 0 is never
used.

<!-- registry:txkind -->
| Tag | Name | Status | Owner |
|---|---|---|---|
| 0 | none (a transfer has no payload section) | never | — |
| 1-53 | as `core/payload.rs` (`TAG_OPEN` … `TAG_MINING_SHARE`) | live | — |
| 54 | `Account` | claimed | ADR-086, ADR-107 |
| 55-68 | token, NFT, name and scheduled-payment families | claimed | ADR-135 |
| 69 | `ProveCanary` | reserved | hook X1 |
| 70 | `RedeemKillTicket` | reserved | hook X4 |
| 71 | `IslandSettle` | reserved | hook X10 |
| 72 | `ProveBreach` | reserved | hook X14 |
| 73 | `VoiceBond` | reserved | hook X15 (evidence kind 2) |
| 74 | `Rekey` | reserved | owner decision 2026-11-30: a reservation on paper, no design |
| 75-255 | — | unassigned | — |

## R2. State layers (`StateLayer`)

The layer tag (`state/proof.rs`, `StateLayer::from_tag`) and the BLAKE3
derive-key domain the layer folds under. A layer folds only when it holds
records (ROOT-5), so a reserved layer moves no root until something writes it.

<!-- registry:layer -->
| Tag | Name | Status | Domain | Prefix | Owner |
|---|---|---|---|---|---|
| 0 | — | never | — | — | — |
| 1 | `Channels` | live | `maya-flash state root v1` | — | — |
| 2 | `Trading` | live | `maya-dex state root v1` | — | — |
| 3 | `Oracle` | live | `maya-oracle state root v1` | — | — |
| 4 | `Governance` | live | `maya-governance state root v1` | — | — |
| 5 | `Shielded` | live | `maya shielded state root v1` | — | — |
| 6 | `Sealed` | live | `maya sealed mempool state root v1` | — | — |
| 7 | `Contracts` | live | `maya contracts state root v1` | — | — |
| 8 | `Nullifiers` | live | `maya nullifiers state root v1` | — | — |
| 9 | `Identity` | live | `maya identity state root v1` | — | — |
| 10 | `Rwa` | live | `maya rwa state root v1` | — | — |
| 11 | `Htlc` | live | `maya htlc-l state root v1` | — | — |
| 12 | `Stateless` | live | `maya stateless state root v1` | — | — |
| 13 | `ThreatIntel` | live | `maya threat-intel state root v1` | — | — |
| 14 | `Iot` | live | `maya iot anchor state root v1` | — | — |
| 15 | `Staking` | live | `maya staking state root v1` | — | — |
| 16 | `Vault` | live | `maya vault state root v1` | — | — |
| 17 | `UpgradeSchedule` | live | `maya upgrade-schedule state root v1` | — | — |
| 18 | `AccountAuthority` | claimed | — | `ka:` | ADR-086, ADR-135 |
| 19 | `Nft` | claimed | — | `n:` | ADR-135 |
| 20 | `Names` | claimed | — | `nm:` | ADR-135 |
| 21 | `Scheduled` | claimed | — | `sp:` | ADR-135 |
| 22 | `Graveyard` | reserved | `maya graveyard state root v1` | — | hook X22 |
| 23 | `ShadowRoot` | reserved | `maya shadow-root state root v1` | — | hook X2 |
| 24 | `Powers` | reserved | `maya powers state root v1` | `pw:` | hook X16 |
| 25 | `PromiseBond` | reserved | `maya promise-bond state root v1` | `pb:` | hook X14 |
| 26 | `DelegationFlow` | reserved | `maya delegation-flow state root v1` | — | hook X19 |
| 27-255 | — | unassigned | — | — | — |

A reserved layer whose prefix is `—` takes its prefix through its own ADR,
checked against REG-4 then. Its position in `LAYER_ORDER` is fixed by the PR
that makes it live.

## R3. State-key prefixes

Live prefixes are read from the code by the test (`committed_prefixes` and
`LOCAL_ONLY_PREFIXES`); this table lists the prefixes held for later
features, so a reservation can be checked against them. A sub-prefix under a
live prefix (for example `k:opt:` under `k:`) belongs to that prefix's layer
and is not listed. ADR-131 to ADR-134 are options on PR #472, not on master.

<!-- registry:prefix -->
| Prefix | Use | Status | Owner |
|---|---|---|---|
| `ka:` | account authority (with `ka:s:`, `ka:w:`) | claimed | ADR-086, ADR-135 |
| `n:` | NFT records | claimed | ADR-135 |
| `nm:` | name records | claimed | ADR-135 |
| `sp:` | scheduled payments | claimed | ADR-135 |
| `cj:` | compute jobs | claimed | ADR-129 |
| `ag:` | agent registry | claimed | ADR-130 |
| `rent:` | state pricing option | claimed | ADR-131 (PR #472) |
| `st:` | storage market option | claimed | ADR-133 (PR #472) |
| `ac:` | appchains option | claimed | ADR-134 (PR #472) |
| `x:` | bridge layer | claimed | ADR-065, ADR-120 |
| `pw:` | power map | reserved | hook X16 |
| `pb:` | promise bond | reserved | hook X14 |

## R4. Feature bits (`FeatureSet`)

Bit positions in an upgrade entry's feature set (`upgrade.rs`). The set is
64 bits on master and 128 bits once the versioned upgrade record lands, so the
table covers 0-127; the test checks the bits the compiled type can hold.

<!-- registry:feature -->
| Bit | Name | Status | Owner |
|---|---|---|---|
| 0 | `DVP` | live | — |
| 1 | `IOT` | live | — |
| 2 | `THREAT_INTEL` | live | — |
| 3 | `STATELESS` | live | — |
| 4 | `WORK_CLAIM` | live | — |
| 5 | `HTLC_LATTICE` | live | — |
| 6 | `ZKML` | live | — |
| 7 | `RWA_STRICT` | live | — |
| 8 | `SHIELDED` | claimed | ADR-087 |
| 9 | `ACCOUNT_AUTHORITY` | claimed | ADR-086, ADR-107 |
| 10 | `STEALTH` | claimed | ADR-102 |
| 11-15 | — | released | ADR-135 |
| 16 | `LIQUID_STAKING` | claimed | ADR-108 |
| 17 | — | released | ADR-135 |
| 18-23 | shielded assets, treasury spend, pull oracle, vote delegation, contract timers, PQ VRF | claimed | ADR-110 to ADR-115 |
| 24-31 | multisig diversity, compressed state, data carrier, cross-chain token, lanes, cross-chain messaging, blobs, fair order | claimed | ADR-117 to ADR-124 |
| 32-36 | chain-proof commitment, VRF verify, threshold decrypt, compute jobs, agent registry | claimed | ADR-125 to ADR-130 |
| 37-40 | state pricing, stake duties, storage market, appchains (options) | claimed | ADR-131 to ADR-134 (PR #472) |
| 41-46 | `ASSET_MINT`, `NFT`, `NAMES`, `SPONSORED_FEES`, `ACCOUNT_POLICY`, `SCHEDULED_PAYMENTS` | claimed | ADR-135 |
| 47 | `CANARY_SUNSET` | reserved | hook X1 |
| 48 | `SHADOW_ROOT` | reserved | hook X2 |
| 49 | `KILL_TICKET` | reserved | hook X4 |
| 50 | `CLAIM_WINDOW` | reserved | hook X5 |
| 51 | `ISLAND` | reserved | hook X10 |
| 52 | `WITNESS_PROOF` | reserved | hook X11 |
| 53 | `ERRATA_ADMISSION` | reserved | hook X13 |
| 54 | `PROMISE_BOND` | reserved | hook X14 |
| 55 | `EVIDENCE_TRANSITION` | reserved | hook X15 |
| 56 | `SINGLE_VOICE` | reserved | hook X15 |
| 57 | `POWER_MAP` | reserved | hook X16 |
| 58 | `SUCCESSOR` | reserved | hook X17 |
| 59 | `DELEGATION` | reserved | hook X19 |
| 60 | `ANNEX` | reserved | hook X20 |
| 61 | `BEACON` | reserved | hook X21 |
| 62 | `GRAVEYARD` | reserved | hook X22 |
| 63-127 | — | unassigned | — |

## R5. Transaction wire versions

The first byte of a transaction frame (`core/transaction.rs`,
`Transaction::from_bytes`).

<!-- registry:wire -->
| Version | Frame | Status | Owner |
|---|---|---|---|
| 0-4 | single-signature frames before hybrid signing | retired | — |
| 5 | hybrid transfer | live | — |
| 6 | hybrid transfer with payload | live | — |
| 7 | suite-tagged | live | — |
| 8 | multisig | live | — |
| 9 | account authority | claimed | ADR-086 |
| 10 | stealth | claimed | ADR-102 |
| 11 | — | released | ADR-135 |
| 12 | multisig v2 | claimed | ADR-117 |
| 13 | sponsored fees | claimed | ADR-135 |
| 14 | access list | pending | ADR-155 (#705) |
| 15 | annex frame | reserved | hook X20 |
| 16-255 | — | unassigned | — |

## R6. Transaction id kinds

The byte after the txid domain that names the authorization
(`Transaction::txid`). It is hashed, never decoded, so the test does not
read this table; a new frame takes the kind equal to its wire version.

<!-- registry:txid -->
| Kind | Authorization | Status | Owner |
|---|---|---|---|
| 0 | hybrid (wire 5 and 6) | live | — |
| 1-6 | — | never | — |
| 7 | suite-tagged | live | — |
| 8 | multisig | live | — |
| 9 | account authority | claimed | ADR-086 |
| 10-12 | — | unassigned | — |
| 13 | sponsored fees | claimed | ADR-135 |
| 14 | access list | pending | ADR-155 (#705) |
| 15 | annex frame | reserved | hook X20 |
| 16-255 | — | unassigned | — |

## R7. Upgrade-record kinds (`up:`)

The byte after `up:` in an upgrade-schedule key (`state/upgrades.rs`). The
reader refuses an unknown kind (REG-5).

<!-- registry:upkind -->
| Kind | Record | Status | Owner |
|---|---|---|---|
| `v` | version entry | live | ADR-082 |
| `s` | suite sunset | live | ADR-082 |
| `e` | erratum | reserved | hook X13 |
| `x` | successor | reserved | hook X17 |

Every other byte is unassigned.

## R8. Account authorization kinds

The authorization-kind byte in the account record. It lands with ADR-155
(#696), where 0 is the key kind; that PR adds its row check to the test.

<!-- registry:auth -->
| Kind | Meaning | Status | Owner |
|---|---|---|---|
| 0 | key | pending | ADR-155 (#696) |
| 1 | smart policy | reserved | ADR-107 |
| 2 | leased agent | reserved | hook X4 |
| 3 | delegated | reserved | hook X19 |
| 4 | island-capped | reserved | hook X10 |
| 5-255 | — | unassigned | — |

## R9. Evidence kinds

A leading kind byte in the consensus evidence frame, cut in the same format
round as the four-byte validator index.

<!-- registry:evidence -->
| Kind | Meaning | Status | Owner |
|---|---|---|---|
| 0 | consensus equivocation | pending | ADR-155 |
| 1 | invalid state transition | reserved | hook X15 |
| 2 | account single voice | reserved | hook X15 |
| 3-255 | — | unassigned | — |

## R10. Hash ids

The high nibble of the block header's version byte (CON-16, ADR-143). The
`HashId` type lands with #705; that PR adds its row check to the test.

<!-- registry:hashid -->
| Id | Function | Status | Owner |
|---|---|---|---|
| 0 | BLAKE3 | pending | ADR-143 (#705) |
| 1 | SHA3-256 | reserved | hook X2 |
| 2-15 | — | unassigned | — |

## R11. Signing and derivation domains

Every byte string a key signs or derives under is prefixed by a domain, and a
wallet signs no raw bytes: a "sign message" feature signs only under a domain
listed here. The live rows are copied from the code (file named in Owner) so
that a reserved string can be checked against them (REG-3).

<!-- registry:domain -->
| Domain | Use | Status | Owner |
|---|---|---|---|
| `custom-l1-node.tx.v4` | hybrid transaction signing | live | `core/transaction.rs` |
| `custom-l1-node.tx.suite.v2` | suite-tagged transaction signing | live | `core/suite_tx.rs` |
| `custom-l1-node.tx.multisig.v2` | multisig transaction signing | live | `core/multisig_tx.rs` |
| `custom-l1-node.txid.v1` | transaction id | live | `core/transaction.rs` |
| `custom-l1-node.address.v2` | address derivation | live | `crypto/keys.rs` |
| `custom-l1-node.address.v3` | address derivation | live | `crypto/hybrid.rs` |
| `custom-l1-node.hybrid-seed.ml-dsa-65.v1` | hybrid seed, lattice half | live | `crypto-pq/src/suite/hybrid.rs` |
| `custom-l1-node.hybrid-seed.slh-dsa-sha2-128s.v1` | hybrid seed, hash-based half | live | `crypto-pq/src/suite/hybrid.rs` |
| `maya2c.slh-dsa-sha2-128s.seed.v1` | SLH-DSA seed | live | `crypto-pq/src/sig.rs` |
| `maya2c validator v1` | validator signing context | live | `crypto-pq/src/suite/validator.rs` |
| `maya2c.agility.rotate.v1` | suite migration | live | `crypto-pq/src/agility/migration.rs` |
| `maya2c.agility.commit-recovery.v1` | suite migration | live | `crypto-pq/src/agility/migration.rs` |
| `maya2c.agility.vault-claim.v1` | suite migration | live | `crypto-pq/src/agility/migration.rs` |
| `maya2c.agility.transfer.v1` | suite migration | live | `crypto-pq/src/agility/migration.rs` |
| `maya sealed envelope aad v1` | sealed envelope AAD | live | `core/sealed_payload.rs` |
| `maya2c.successor-claim.v1` | ownership claim on a successor chain | reserved | hook X17 |
| `maya2c.kill-ticket.v1` | pre-signed revocation of an agent's authority | reserved | hook X4 |
| `maya2c.island-batch.v1` | offline payment batch | reserved | hook X10 |
| `maya2c.beacon-checkpoint.v1` | compact signed checkpoint | reserved | hooks X8, X21 |

## R12. Annex item types

Typed items in the consensus part of the annex frame (wire 15). An item whose
type is not `live` is refused until its feature bit is active. The frame
itself is reserved (R5); nothing decodes these yet.

<!-- registry:annex -->
| Type | Item | Status | Owner |
|---|---|---|---|
| 0 | — | never | — |
| 1 | `valid_until` | reserved | hook X20 |
| 2 | claim flag | reserved | hook X5 |
| 3 | `display_digest` | reserved | hook X20 |
| 4 | `effects_digest` | reserved | hook X20 |
| 5 | mandate reference | reserved | hook X19 |
| 6-255 | — | unassigned | — |

## R13. Promises

Promises the chain keeps against its own governance (owner decision
2026-11-30, hook X9). The first five are mechanical: each is an admission
check that refuses a scheduled upgrade entry, a governable parameter change
or a council action that would break it. The checks land with the
constitution module; until then these rules are listed gaps.

- **CNS-1** On a value-bearing chain, an upgrade entry naming a feature bit outside the compiled mainnet allow-list is refused when it is scheduled. A chain id that is not value-bearing may schedule any implemented bit.
- **CNS-2** No suite whose signatures are classical-only is ever added to the suites allowed for accounts or for consensus keys.
- **CNS-3** At least two signature families stay allowed for accounts at every height; an entry or sunset that would leave fewer is refused.
- **CNS-4** No governable parameter change raises issuance above the compiled emission schedule.
- **CNS-5** Every council power carries an expiry height, and an action at or after it is refused.

The rest are written promises. No admission check can see what code does,
only what an entry names, so these are held by pinned vectors that only grow,
by certificates that name the rules they were made under, and in the open:

- No balance is reduced except by a fee, or a bond or lock its owner posted under a published rule.
- No record leaves the state except under a rule published at genesis, or into the permanent graveyard.
- Delegated keys never govern.
- An account proof against any finalized root stays verifiable.
