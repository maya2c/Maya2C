# 11. Reserved numbers and genesis reservations — v0.1.0

One table for every number space that a frame, a record or a state key draws
from. Before genesis a reserved value is free; after genesis, adding one costs
a fork. So every value a planned feature will need is fixed here, once, and
every decoder refuses it until the activation that defines it
([ADR-156](../docs/adr/ADR-156-genesis-reservations.md)). Feature bits (R4)
are the one exception: a non-live bit is never executed, but an upgrade-schedule
entry that names it is admitted, and a node that does not implement the bit
halts at the entry's activation height (REG-1).

`crates/node/tests/reservation_table_tests.rs` parses the tables below. Each
table is introduced by a `registry:` comment that names it to the parser, and
its rows must cover the whole number space, each value exactly once.

**Status of the hook numbers: confirmed by the owner on 2026-12-05** (DECISIONS.md).
The rows marked `reserved` for a hook moved from the first draft allocation to
the next free values after ADR-086 and ADR-135 (ADR-156, "Deviations"). Other
PRs may now build on them. The released values (feature bits 11-17, wire and
txid 11) are not reused before genesis: reuse is where old branches and old
ADRs collide silently.

## Status words

| Status | Meaning | What the live decoder must do |
|---|---|---|
| `live` | Defined by code on master and accepted. | Accept it (or, for a flag, know it). |
| `dormant` | Defined by code on master and refused by name until its activation. | Refuse it, with its own error, until the activation flips the row to `live`. |
| `pending` | Defined by an open PR that has not reached master. | Refuse it until that PR lands and flips the row to `live` or `dormant` (the row says which). |
| `claimed` | Held by an accepted or proposed ADR for a feature built later. | Refuse it. |
| `reserved` | Held by this registry for a genesis hook (ADR-156). | Refuse it. |
| `released` | Was claimed, and the claim was withdrawn in writing. | Refuse it. It may be assigned again, through this file only. |
| `retired` | Was live before a format change and is now refused by name. | Refuse it, with its own error. |
| `never` | Never assigned, by design. | Refuse it. |
| `unassigned` | Free. | Refuse it. |

For a feature bit (R4), "refuse it" means the bit is never executed and
`FeatureSet::is_known` reports it unknown. It does not make the schedule entry
naming it invalid: that entry is admitted and stored (CON-14), and the node
halts at its activation height (CON-15).

## Rules

- **REG-1** Every value in these tables whose status is not `live` is refused by the decoder that reads it: an unknown payload tag, state-layer tag, wire version or upgrade-record kind is an error, never a default or a skip. Feature bits (R4) are carved out: a bit that is not `live` is never executed and `FeatureSet::is_known` reports only `live` bits, but an upgrade-schedule entry naming a non-live bit is unsupported, not invalid. It is admitted and stored (CON-14), and a binary that does not implement the bit halts at the entry's activation height (CON-15; ADR-082, amendment 2026-11-12). Refusing that entry would fork the binary at the governance vote instead of at the activation. A PR that makes a value `live` changes its row in the same commit, and the test then requires the decoder to accept it. *(external vectors: crates/node/tests/reservation_table_tests.rs)*
- **REG-2** A number in these tables is held by one row only. A new feature takes a number by adding or changing a row here before its code uses the number; two branches that need the same space resolve it here, not in the decoder. *(external vectors: crates/node/tests/reservation_table_tests.rs)*
- **REG-3** Every domain string named in this file (state-layer fold domains, signing and derivation domains) is distinct from every other, and none is a byte prefix of another. The domain table matches the domain literals in the node, crypto-pq, signer and dag-bft sources (R11). *(external vectors: crates/node/tests/reservation_table_tests.rs)*
- **REG-4** A reserved state-key prefix is neither a prefix of, nor prefixed by, any live or claimed prefix. *(external vectors: crates/node/tests/reservation_table_tests.rs)*
- **REG-5** A new upgrade-record kind byte under `up:` is added to the schedule reader's dispatch in the same binary that first writes it. The reader refuses an unknown kind, so a record written by a newer binary halts an older one at that height and never decodes as a different kind. *(external vectors: crates/node/tests/reservation_table_tests.rs)*

## R1. Transaction payload tags (`TxKind`)

The first byte of a transaction's payload section (`core/payload.rs`,
`TxKind::decode`). In a wire-version-6 frame the payload section is the last
field, after the inputs, outputs, public key, nonce and signature. In the v7
(suite-tagged) and v8 (multisig) frames it follows a `has_payload` byte set to
1. A plain transfer has no payload section (v5, or `has_payload` 0), so tag 0
is never used.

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

A non-live bit is never executed, but an upgrade-schedule entry naming it is
admitted, not refused: the node halts at that entry's activation height
(REG-1 carve-out, CON-14, CON-15).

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
| 11-17 | — | released | ADR-135 |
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

ADR-108 names `LIQUID_STAKING = 1 << 16`, but ADR-135 supersedes the bit and
wire sections of ADR-103 to ADR-109 and releases bits 11-17. Liquid staking
takes a bit through this file when it is built.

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
| 14 | access list | dormant | ADR-155 (#705) |
| 15 | annex frame | reserved | hook X20; refused by name (`WIRE_VERSION_ANNEX`, #705) |
| 16-255 | — | unassigned | — |

#705 defines wire 14 only to refuse it by name until access lists activate,
so the row is `dormant`, not `live`; the activation that enables the frame
flips it to `live`. Wire 15 has a name in the code (`WIRE_VERSION_ANNEX`)
and its own refusal, but no layout, so it stays `reserved`: the annex was
first proposed as wire 9, which ADR-086 already claims.

## R6. Transaction id kinds

The byte after the txid domain that names the authorization
(`Transaction::txid`). It is hashed, never decoded, so the test does not
read this table; a new frame takes the kind equal to its wire version, so
each row follows the R5 row of the same number.

<!-- registry:txid -->
| Kind | Authorization | Status | Owner |
|---|---|---|---|
| 0 | hybrid (wire 5 and 6) | live | — |
| 1-6 | — | never | — |
| 7 | suite-tagged | live | — |
| 8 | multisig | live | — |
| 9 | account authority | claimed | ADR-086 |
| 10 | stealth | claimed | ADR-102 |
| 11 | — | released | ADR-135 |
| 12 | multisig v2 | claimed | ADR-117 |
| 13 | sponsored fees | claimed | ADR-135 |
| 14 | access list | dormant | ADR-155 (#705) |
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

The authorization-kind byte in the account record, byte 40 of the 41-byte
record (ADR-155). Every account is authorized by its key, which is kind 0, so
kind 0 is `live`; `Account::decode` accepts 0 and refuses every other kind,
and the test checks that against this table.

<!-- registry:auth -->
| Kind | Meaning | Status | Owner |
|---|---|---|---|
| 0 | key | live | byte added by ADR-155 (#696) |
| 1 | smart policy | reserved | ADR-107 |
| 2 | leased agent | reserved | hook X4 |
| 3 | delegated | reserved | hook X19 |
| 4 | island-capped | reserved | hook X10 |
| 5-255 | — | unassigned | — |

## R9. Evidence kinds

A leading kind byte in the consensus evidence frame, cut in the same format
round as the four-byte validator index (ADR-155). Equivocation is the only
evidence the frame carries, which is kind 0, so kind 0 is `live`;
`StakingAction::decode` accepts 0 and refuses every other kind, and the test
checks that against this table.

<!-- registry:evidence -->
| Kind | Meaning | Status | Owner |
|---|---|---|---|
| 0 | consensus equivocation | live | byte added by ADR-155 |
| 1 | invalid state transition | reserved | hook X15 |
| 2 | account single voice | reserved | hook X15 |
| 3-255 | — | unassigned | — |

Kind 1 activates under feature bit 55 (`EVIDENCE_TRANSITION`) and kind 2
under bit 56 (`SINGLE_VOICE`), both in R4. Until a binary defines a kind's
body, its decoder refuses it whatever the feature set says.

### Single-voice key kinds

The kind of key a single-voice bond (`VoiceBond`, payload tag 73) commits
to, and so the kind of signature an evidence kind 2 body is checked against.
Nothing on master reads this byte: no bond record, frame or decoder exists,
and the whole space is paper until the activation that defines `VoiceBond`
flips a row. It is fixed now so that a hash-based voice key, whose fault is
signing two statements under one one-time leaf and which needs no key
extraction from the signature, has a number before any other use takes the
space.

<!-- registry:voicekey -->
| Kind | Key | Status | Owner |
|---|---|---|---|
| 0 | the account's own signing key (a live suite, R14) | reserved | hook X15 |
| 1 | hash-based single-voice root: a Merkle root over one-time hash-based keys | reserved | hook X15 |
| 2-255 | — | unassigned | — |

## R10. Hash ids

The high nibble of the block header's version byte (CON-16, ADR-143). On
master the header carries no hash id and every hash is BLAKE3, which is id 0,
so id 0 is `live`. The `HashId` type lands with ADR-143 (#573), which
accepts 0 and refuses the rest; the test holds `HashId::from_byte` to these
rows. It lives in `core/hash_id.rs` (#705), with id 1 named as
`RESERVED_SHA3_256`, so the code that defines a second hash imports it
without editing the block layout.

<!-- registry:hashid -->
| Id | Function | Status | Owner |
|---|---|---|---|
| 0 | BLAKE3 | live | id field added by ADR-143 (#573) |
| 1 | SHA3-256 | reserved | hook X2 |
| 2-15 | — | unassigned | — |

## R11. Signing and derivation domains

Every byte string a key signs, a hash derives under, or a key is derived
under starts with a domain. A wallet signs no raw bytes: a "sign message"
feature signs only under a domain listed here. The state-layer fold domains
are in R2; this table holds every other one.

**What the test checks.** It scans `crates/node/src`, `crates/crypto-pq/src`,
`crates/signer/src`, `crates/dag-bft/src`, the Rust SDKs (`sdks/sdk-ffi/src`,
`sdks/sdk-wasm/src`, `sdks/rust/src`) and the wallets (`bins/l1-wallet/src`,
`apps/wallet-gui/src-tauri/src`), outside `//` comment lines, for every
string literal that begins `maya` or `custom-l1-node` and ends in a version
(`v<n>`, optionally followed by `:`, or by a `\0` terminator that is not part
of the listed name). That set must equal the `live` rows here plus the `live`
rows of R2, so a domain added to that code without a row, or a row whose
domain left the code, fails. A `reserved` domain must not appear in that code
yet. Across R2 and R11, no two domains are equal and no domain is a byte
prefix of another (REG-3). Domains in code outside those trees (the
TypeScript SDK, the light client) are not scanned and are not listed.

<!-- registry:domain -->
| Domain | Use | Status | Owner |
|---|---|---|---|
| `custom-l1-node.tx.v5` | hybrid transaction signing | live | `node/core/transaction.rs` (ADR-143) |
| `custom-l1-node.tx.suite.v3` | suite-tagged transaction signing | live | `node/core/suite_tx.rs` (ADR-143) |
| `custom-l1-node.tx.multisig.v3` | multisig transaction signing | live | `node/core/multisig_tx.rs` (ADR-143) |
| `custom-l1-node.txid.v1` | transaction id | live | `node/core/transaction.rs` |
| `custom-l1-node tx leaf v1` | block transaction leaf | live | `node/core/block.rs` |
| `custom-l1-node header id v1` | block id | live | `node/core/block.rs` |
| `custom-l1-node genesis chain id v2` | genesis chain id | live | `node/genesis.rs` |
| `custom-l1-node 2026-08-31 dag pow seed v1` | proof-of-work seed | live | `node/core/block.rs` |
| `custom-l1-node 2026-08-31 dag epoch seed v1` | proof-of-work dataset | live | `node/crypto/dag/mod.rs` |
| `custom-l1-node 2026-08-31 dag cache item v1` | proof-of-work dataset | live | `node/crypto/dag/mod.rs` |
| `custom-l1-node 2026-08-31 dag dataset item v1` | proof-of-work dataset | live | `node/crypto/dag/mod.rs` |
| `custom-l1-node 2026-08-31 dag hashimoto mix v1` | proof-of-work mix | live | `node/crypto/dag/mod.rs` |
| `custom-l1-node 2026-08-27 argonblake salt v1` | proof-of-work hash | live | `node/crypto/argon_blake.rs` |
| `custom-l1-node 2026-08-27 argonblake squeeze v1` | proof-of-work hash | live | `node/crypto/argon_blake.rs` |
| `maya lattice pow coefficients v1` | proof-of-work hash | live | `node/crypto/lattice/mod.rs` |
| `custom-l1-node.address.v2` | address derivation | live | `node/crypto/keys.rs` |
| `custom-l1-node.address.v3` | address derivation | live | `node/crypto/hybrid.rs` |
| `custom-l1-node.hybrid-seed.ml-dsa-65.v1` | hybrid seed, lattice half | live | `crypto-pq/suite/hybrid.rs`, `node/crypto/hybrid.rs` |
| `custom-l1-node.hybrid-seed.slh-dsa-sha2-128s.v1` | hybrid seed, hash-based half | live | `crypto-pq/suite/hybrid.rs`, `node/crypto/hybrid.rs` |
| `maya2c.slh-dsa-sha2-128s.seed.v1` | SLH-DSA seed | live | `crypto-pq/sig.rs` |
| `maya2c 2026-09-21 suite 0x01 ed25519 seed v1` | suite seed | live | `crypto-pq/suite/ed25519.rs` |
| `maya2c 2026-09-21 suite 0x10 ml-dsa-65 xi v1` | suite seed | live | `crypto-pq/suite/ml_dsa.rs` |
| `maya2c 2026-09-21 suite 0x11 ml-dsa-87 xi v1` | suite seed | live | `crypto-pq/suite/ml_dsa.rs` |
| `maya2c 2026-09-21 suite 0x20 slh-dsa-sha2-128s seeds v1` | suite seed | live | `crypto-pq/suite/slh_dsa.rs` |
| `maya2c 2026-09-21 suite 0x21 slh-dsa-shake-256f seeds v1` | suite seed | live | `crypto-pq/suite/slh_dsa.rs` |
| `maya2c 2026-09-21 suite-tagged account address v1` | suite-tagged address | live | `crypto-pq/suite/mod.rs` |
| `maya2c 2026-09-21 multisig account address v1` | multisig address | live | `node/core/multisig_tx.rs` |
| `maya2c.crypto-pq.multisig-policy.v1` | multisig policy | live | `crypto-pq/multisig.rs` |
| `maya2c validator v1` | validator signing context | live | `crypto-pq/suite/validator.rs` |
| `maya2c validator id v1` | validator id | live | `node/state/staking.rs` |
| `maya2c/staking/possession/v1` | validator key possession signing | live | `node/core/staking_payload.rs` |
| `maya2c block attestation v1` | block attestation signing | live | `signer/service.rs` |
| `maya2c block attestation digest v1` | block attestation digest | live | `node/consensus/bft/attest.rs` |
| `maya2c dag-bft vote chain v1` | BFT vote chain | live | `node/consensus/bft/auth.rs` |
| `maya2c/dag-bft/vote/v1` | BFT vote signing | live | `dag-bft/auth.rs` |
| `maya2c/dag-bft/vertex/v2` | BFT vertex id, parents and batch inline | retired | replaced by v3 (ADR-155) |
| `maya2c/dag-bft/vertex/v3` | BFT vertex id over the parents and batch roots | live | `dag-bft/vertex.rs` |
| `maya2c dag-bft vertex parents v1` | BFT vertex parents root | live | `dag-bft/vertex.rs` |
| `maya2c dag-bft vertex batch v1` | BFT vertex batch root | live | `dag-bft/vertex.rs` |
| `maya2c/work-block/v1` | work block id | live | `dag-bft/nakamoto.rs` |
| `maya2c signer handshake v1` | remote signer channel | live | `signer/channel.rs` |
| `maya2c/security-council/v2` | council action signing | live | `node/core/council_payload.rs` |
| `maya2c.agility.rotate.v1` | suite migration | live | `crypto-pq/agility/migration.rs` |
| `maya2c.agility.commit-recovery.v1` | suite migration | live | `crypto-pq/agility/migration.rs` |
| `maya2c.agility.vault-claim.v1` | suite migration | live | `crypto-pq/agility/migration.rs` |
| `maya2c.agility.transfer.v1` | suite migration | live | `crypto-pq/agility/migration.rs` |
| `maya2c 2026-09-21 agility key commitment v1` | suite migration key commitment | live | `crypto-pq/agility/migration.rs` |
| `maya2c genesis bft committee v1` | genesis id component | live | `node/genesis.rs` |
| `maya2c genesis min delegation v1` | genesis id component | live | `node/genesis.rs` |
| `maya2c genesis pow limit v1` | genesis id component | live | `node/genesis.rs` |
| `maya2c genesis protocol upgrades v1` | genesis id component | live | `node/genesis.rs` |
| `maya2c genesis shielded activation v1` | genesis id component | live | `node/genesis.rs` |
| `maya2c genesis stake-weighted committee v1` | genesis id component | live | `node/genesis.rs` |
| `maya2c genesis suite deprecations v1` | genesis id component | live | `node/genesis.rs` |
| `maya batch identifier v1` | batch id | live | `node/core/batch.rs` |
| `maya aux record leaf v1` | state leaf | live | `node/state/db.rs` |
| `maya nullifier leaf v1` | state leaf | live | `node/state/commitments.rs` |
| `maya shielded pool state v2` | shielded pool state | live | `node/state/shielded.rs` |
| `maya sealed envelope aad v1` | sealed envelope AAD | live | `node/core/sealed_payload.rs` |
| `maya sealed envelope id v1` | sealed envelope id | live | `node/core/sealed_payload.rs` |
| `maya snapshot chunk v1` | snapshot chunk | live | `node/state_pruner/snapshot.rs` |
| `maya.verified_cache.v1` | verified-signature cache key | live | `node/state/verified.rs` |
| `maya2c preview key v1` | block preview cache key | live | `node/state/preview.rs` |
| `maya-dex asset id v1` | asset id | live | `node/state/asset.rs` |
| `maya-dex asset leaf v1` | state leaf | live | `node/state/asset.rs` |
| `maya-dex lp share asset v1` | LP share asset id | live | `node/state/dex.rs` |
| `maya-dex order id v1` | order id | live | `node/state/dex.rs` |
| `maya-dex order leaf v1` | state leaf | live | `node/state/dex.rs` |
| `maya-dex pair id v1` | pair id | live | `node/state/dex.rs` |
| `maya-dex pool leaf v1` | state leaf | live | `node/state/dex.rs` |
| `maya-dex swap intent id v1` | swap intent id | live | `node/state/dex.rs` |
| `maya-flash.channel-state.v2` | channel state signing | live | `node/core/payload.rs` |
| `maya-flash channel id v1` | channel id | live | `node/core/payload.rs` |
| `maya-flash channel leaf v1` | state leaf | live | `node/state/channel.rs` |
| `maya-flash revocation commitment v1` | channel revocation | live | `node/core/payload.rs` |
| `maya-governance parameters leaf v2` | state leaf | live | `node/governance/record.rs` |
| `maya-governance proposal id v1` | proposal id | live | `node/governance/mod.rs` |
| `maya-governance proposal leaf v2` | state leaf | live | `node/governance/record.rs` |
| `maya-oracle.feed-observation.v1` | oracle observation signing | live | `node/oracle/feed.rs` |
| `maya-oracle.registry-rotation.v1` | oracle registry rotation signing | live | `node/oracle/registry.rs` |
| `maya-oracle feed id v1` | feed id | live | `node/oracle/feed.rs` |
| `maya-oracle feed leaf v1` | state leaf | live | `node/oracle/feed.rs` |
| `maya-oracle registry leaf v1` | state leaf | live | `node/oracle/registry.rs` |
| `maya-oracle beacon genesis v1` | randomness beacon | live | `node/oracle/beacon.rs` |
| `maya-oracle beacon fold v1` | randomness beacon | live | `node/oracle/beacon.rs` |
| `maya-oracle beacon leaf v1` | randomness beacon | live | `node/oracle/beacon.rs` |
| `maya-oracle beacon fallback v1` | randomness beacon | live | `node/oracle/beacon.rs` |
| `maya-vm contract id v1` | contract id | live | `node/core/payload.rs` |
| `maya-rwa-asset-v1:` | RWA asset key | live | `node/state/rwa.rs` |
| `maya-iso20022-virtual-account-v1:` | ISO 20022 virtual account | live | `node/iso20022_bridge.rs` |
| `maya2c htlc-l lock id v1` | HTLC lock id | live | `node/state/htlc.rs` |
| `maya2c mining seen v1` | spent mining share key | live | `node/state/mining.rs` |
| `maya2c mining share v1` | mining share | live | `node/state/mining.rs` |
| `maya2c threat evidence id v1` | threat evidence id | live | `node/state/threat.rs` |
| `maya2c p2p network v1` | P2P handshake prologue | live | `node/network/node/build.rs` |
| `maya2c p2p pq identity v1` | P2P peer identity | live | `crypto-pq/peer_auth.rs` |
| `maya2c p2p pq identity seed v1` | P2P peer identity seed | live | `crypto-pq/peer_auth.rs` |
| `maya2c 2026-11-24 p2p pq peer auth v1` | P2P peer authentication | live | `crypto-pq/peer_auth.rs` |
| `maya2c 2026-01-01 p2p ml-kem-768 session keys v1` | P2P session keys | live | `node/network/pq/handshake.rs` |
| `maya2c 2026-10-18 p2p ml-kem-1024 session keys v1` | P2P session keys | live | `node/network/pq/handshake.rs` |
| `maya2c 2026-09-01 p2p ml-kem-768 + hqc-192 dual session keys v1` | P2P session keys | live | `node/network/pq/dual.rs` |
| `maya2c.p2p.mlkem768.transcript.v1` | P2P handshake transcript | live | `node/network/pq/handshake.rs` |
| `maya2c.p2p.mlkem1024.transcript.v1` | P2P handshake transcript | live | `node/network/pq/handshake.rs` |
| `maya2c.p2p.dualkem.mlkem768.hqc192.transcript.v1` | P2P handshake transcript | live | `node/network/pq/dual.rs` |
| `maya2c.dualkem.v1` | dual KEM combiner | live | `crypto-pq/kem_suite/dual.rs` |
| `maya2c.sdk-ffi.signed-message.v1` | wallet message signing (signed with a `\0` terminator) | live | `sdks/sdk-ffi/src/lib.rs` |
| `maya2c.successor-claim.v1` | ownership claim on a successor chain | reserved | hook X17; format R15 (ADR-161) |
| `maya2c.kill-ticket.v1` | pre-signed revocation of an agent's authority | reserved | hook X4 |
| `maya2c.island-batch.v1` | offline payment batch | reserved | hook X10 |
| `maya2c.beacon-checkpoint.v1` | beacon frame v1, hash-only checkpoint (spec/07 BCN-1..BCN-8, ADR-173; reference in `spec-ref/beacon.rs`, outside the scanned trees) | reserved | hooks X8, X21 |

**Address tags.** The keyless protocol addresses (spec/03 STF-11, ADR-157)
are ASCII tags zero-padded to 32 bytes, not domains: `maya2c/mining/reserve/v1`,
`maya2c/fee/collector/v1` and `maya2c/promise/bond/v1` (the fee sink is 32 zero
bytes). The code writes them as byte arrays, so the scan above does not see
them. No domain may take one of these strings.

## R11a. Transaction flag bits

The signed `flags` byte that every transaction frame carries after
`valid_until` (TX-7, ADR-143). A set bit whose row is not `live` makes the
transaction invalid at every height (`ReservedTxFlags`); a bit turns `live`
only in the binary that implements it, at its feature bit's activation.

<!-- registry:txflag -->
| Bit | Flag | Status | Owner |
|---|---|---|---|
| 0 | claim window (`TX_FLAG_CLAIM_WINDOW`) | reserved | hook X5, activates with feature bit 50 `CLAIM_WINDOW` |
| 1-7 | — | unassigned | — |

## R12. Annex item types

Typed items in the consensus part of the annex frame (wire 15). An item whose
type is not `live` is refused until its feature bit is active. The frame
itself is reserved (R5); nothing decodes these yet.

Types 1 and 2 are `never`: TX-7 puts the expiry (`valid_until`) and the claim
flag (R11a bit 0) in the signed body of every transaction frame, so an annex
that carried them as well could disagree with the body. The body is the one
place each lives.

<!-- registry:annex -->
| Type | Item | Status | Owner |
|---|---|---|---|
| 0 | — | never | — |
| 1 | `valid_until` | never | superseded by TX-7 (ADR-143): the signed body carries it |
| 2 | claim flag | never | superseded by TX-7 (ADR-143): R11a bit 0 |
| 3 | `display_digest` | reserved | hook X20 |
| 4 | `effects_digest` | reserved | hook X20 |
| 5 | mandate reference | reserved | hook X19 |
| 6-255 | — | unassigned | — |

## R12a. Header extension record entries

The roots the header's extension root (CON-1, ADR-155 §4) will commit to.
The header carries one 32-byte root, inside the bytes the block id and the
proof of work cover; the record behind it is versioned, and the activation
that first defines it fixes its layout. This table fixes now which entry
names which root, so two features cannot both claim the first entry. No row
is `live`: the header decoder refuses every non-zero extension root
(`ExtensionRootNotZero`), so nothing reads the record yet.

<!-- registry:extension -->
| Entry | Root | Status | Owner |
|---|---|---|---|
| 0 | — | never | — |
| 1 | snapshot root | reserved | hook X12 |
| 2 | witness-proof root | reserved | hook X11 |
| 3 | history shard root | reserved | hook X22 |
| 4 | ordered-set root | claimed | ADR-053, ADR-155 |
| 5 | body chunk root | claimed | ADR-155 |
| 6 | certificate root | claimed | ADR-155 |
| 7-255 | — | unassigned | — |

## R13. Promises

Promises the chain keeps against its own governance (owner decision
2026-11-30, hook X9). The first five are mechanical: each is an admission
check that refuses a scheduled upgrade entry, a governable parameter change
or a council action that would break it.

**Planned rules, not yet rule lines.** They take the rule form
(`- **CNS-n**`), and with it a place in `cargo xtask spec-coverage`, in the
same PR as the constitution module that checks them and their vectors. Kept
out of that form until then, they do not count as consensus gaps, and the
launch gate's "no consensus rule without vectors" check stays green.

- CNS-1 (planned): On a value-bearing chain, an upgrade entry naming a feature bit outside the compiled mainnet allow-list is refused when it is scheduled. A chain id that is not value-bearing may schedule any implemented bit.
- CNS-2 (planned): No suite whose signatures are classical-only is ever added to the suites allowed for accounts or for consensus keys.
- CNS-3 (planned): At least two signature families stay allowed for accounts at every height; an entry or sunset that would leave fewer is refused.
- CNS-4 (planned): No governable parameter change raises issuance above the compiled emission schedule.
- CNS-5 (planned): Every council power carries an expiry height, and an action at or after it is refused.

The rest are written promises. No admission check can see what code does,
only what an entry names, so these are held by pinned vectors that only grow,
by certificates that name the rules they were made under, and in the open:

- No balance is reduced except by a fee, or a bond or lock its owner posted under a published rule.
- No record leaves the state except under a rule published at genesis, or into the permanent graveyard.
- Delegated keys never govern.
- An account proof against any finalized root stays verifiable.

## R14. Signature suites and KEM ids

The `SuiteId` byte in a suite-tagged frame (`crates/crypto-pq/src/suite/mod.rs`)
and the `KemId` byte of a key-encapsulation suite (`crates/crypto-pq/src/kem_suite/mod.rs`)
are permanent wire format (invariant 29): an unknown byte is a decode error, and a
new suite is a code change with NIST known-answer vectors, never a governance act.
The two are separate namespaces, so `0x31` in each means different things. The test
reads both tables: each must cover `0x00..=0xff` once, a suite byte must decode
(`SuiteId::try_from`) exactly when its row is `live`, and the `KemId` variants must
be exactly the `live` KEM rows, so a byte added to the code without a row fails.

<!-- registry:suite -->
| Id | Suite | Status | Owner |
|---|---|---|---|
| 0x00 | — | never | — |
| 0x01 | Ed25519 (devnet and legacy only) | live | — |
| 0x02-0x0f | — | unassigned | — |
| 0x10 | ML-DSA-65 | live | — |
| 0x11 | ML-DSA-87 | live | — |
| 0x12-0x1f | — | unassigned | — |
| 0x20 | SLH-DSA-SHA2-128s | live | — |
| 0x21 | SLH-DSA-SHAKE-256f | live | — |
| 0x22-0x2f | — | unassigned | — |
| 0x30 | hybrid ML-DSA-65 + SLH-DSA-SHA2-128s | live | — |
| 0x31 | Fortress: ML-DSA-87 + SLH-DSA-SHA2-256s (NIST category 5) | reserved | owner decision 2026-12-05; built after genesis |
| 0x32-0xff | — | unassigned | — |

<!-- registry:kem -->
| Id | KEM | Status | Owner |
|---|---|---|---|
| 0x00 | — | never | — |
| 0x01 | ML-KEM-768 | live | — |
| 0x02 | ML-KEM-1024 | live | — |
| 0x03-0x10 | — | unassigned | — |
| 0x11 | HQC-128 (draft standard) | live | — |
| 0x12 | — | unassigned | — |
| 0x13 | HQC-256 (draft standard) | live | — |
| 0x14-0x20 | — | unassigned | — |
| 0x21 | X-Wing: ML-KEM-768 + X25519 | live | — |
| 0x22-0x30 | — | unassigned | — |
| 0x31 | dual ML-KEM-768 + HQC-128 | live | ADR-009 |
| 0x32 | dual ML-KEM-1024 + HQC-256 | live | ADR-009 |
| 0x33-0xff | — | unassigned | — |

## R15. Successor claim (hook X17)

A successor claim is a holder's signed statement, made with the key that
controls an account, that names one finalized state of this chain and the
chain that may honour the claim next. With an account proof against the named
root, it shows a successor chain, or anyone else, who controlled what, from
paper, after this network has stopped. This chain never reads one: the domain
stays `reserved` in R11, no node code signs or verifies under it, and a claim
is never a transaction (SCL-3). The format is fixed before genesis so that the
wallets released at launch write claims that every later reader parses the
same way ([ADR-161](../docs/adr/ADR-161-successor-claim.md)).

The signed bytes, 193 of them, integers little-endian as in spec/01:

```
offset  len  field
     0   25  domain              "maya2c.successor-claim.v1" (ASCII, no length, no terminator)
    25   32  chain_tag           TX-5: the genesis id of the chain whose state is claimed
    57    8  finalized_height    u64 LE
    65   32  state_root          the state root of the finalized block at finalized_height
    97   32  address             the account claimed
   129   32  successor_id        the successor chain's 32-byte name, or 32 zero bytes
   161   32  new_key_commitment  32 bytes whose meaning the successor defines
```

- **SCL-1** The signed bytes of a version-1 successor claim are exactly the 193 bytes laid out above, beginning with the 25 ASCII bytes `maya2c.successor-claim.v1`. Bytes of any other length, or with any other leading domain, are not a version-1 claim and are refused.
- **SCL-2** A claim is `(suite, public_key, claim bytes, signature)`. It is valid when, checked in this order and refused by the name of the first that fails: `suite`, the suite byte names a suite that is `live` in R14 and allowed on mainnet (Ed25519, `0x01`, never is; a suite's sunset, which depends on state, is SCL-4 (c)); `length` and `domain`, the bytes satisfy SCL-1; `address`, the claimed address is an account the key controls, which is the suite-tagged address `BLAKE3-derive-key("maya2c 2026-09-21 suite-tagged account address v1", suite ‖ public_key)` for any suite and, for suite `0x30` alone, also TX-2's untagged address `BLAKE3("custom-l1-node.address.v3" ‖ public_key)`; `signature`, the signature verifies over the claim bytes under that suite exactly as the suite signs a transaction (ML-DSA with the empty context and deterministic signing, the hybrid lattice half first, CRY-2).
- **SCL-3** No decoder of this chain accepts a claim's bytes, and no signature over them is a signature over anything this chain verifies. The first byte, `0x6d`, is no wire version (R5) and no payload tag (R1), and the domain is distinct from, and prefix-free with, every domain in R2 and R11 (REG-3), the domains under which this chain signs and verifies. *(external vectors: crates/node/tests/signing_domain_tests.rs)*
- **SCL-4** A claim valid under SCL-2 proves control of a key. A successor honours it as a claim on an account's value only when all of these hold. (a) **One snapshot:** the successor names one finalized root of this chain for every claim it honours (its genesis document's predecessor record, hook X17), and reads every account's value from that root alone; a claim naming another root proves control of the key and nothing about value, so one coin is never honoured twice through two roots. (b) **Key-only authority:** read with an account proof against that snapshot root, the account has no vault policy under `q:v:<address>` (ADR-030), its authorization kind is 0 (R8), it has no account-authority record under `ka:` (ADR-086), and it is not a multisig account; any of these means the key alone did not move the account's value on this chain, so it does not move it on the successor. (c) **No sunset suite:** the claim's suite has no sunset in this chain's upgrade schedule or genesis (R7 `up:s`, ADR-082) at or below the snapshot height, whatever height the claim names, because from its sunset a suite's keys are assumed broken and a claim under one could be forged; a successor also refuses a suite its own genesis declares broken. No code of this chain applies SCL-4: it binds whoever honours claims, and is checked against this chain's state, not against the claim bytes.

What the fields mean, and what a claim does not do:

- *One state.* `chain_tag`, `finalized_height` and `state_root` name one
  state of one chain. Whoever checks a claim checks that the root is the
  state root of a block this chain's validators certified final at that
  height (R13: an account proof against any finalized root stays
  verifiable). The claim proves control of the key at that state. What the
  account is worth on a successor is read from the successor's one snapshot
  root, not from the root the claim names (SCL-4 a): a holder who claims at
  one height and pays someone at the next has not kept the payment.
- *One successor.* `successor_id` is the name a successor chain publishes
  for itself before it accepts claims: the BLAKE3 hash of its genesis
  document. A claim made for one successor is no claim on another. Thirty-two
  zero bytes make a proof of control that names no successor.
- *The new key.* `new_key_commitment` is 32 bytes whose meaning the
  successor's genesis defines, for example the address that receives the
  account's value there. In a proof of control (zero `successor_id`) it
  carries a challenge chosen by whoever asked for the proof, so the proof
  does not convince a second verifier who chose a different challenge.
- *No expiry.* A claim is meant to outlive this network, so it carries no
  height of this chain after which it fails; the signed-action expiry that
  transactions and council actions carry does not apply to it. A signed
  claim cannot be withdrawn: a successor that honours claims decides which
  of several claims for one address it accepts, and that rule is the
  successor's.
- *Single-key accounts.* Version 1 covers accounts that their key alone
  controls. A multisig account (wire 8) has an address derived from its
  policy, which no key's address matches, so SCL-2 refuses any claim to one.
  A vault account (ADR-030) is an ordinary key account whose owner set a
  policy under `q:v:`; its key passes SCL-2, but the vault exists so that a
  stolen key cannot move value at once, and a claim must not be the way
  round that, so SCL-4 (b) refuses it. The same holds for any account
  authority other than the key (R8 kinds 1-4, `ka:`). A later domain version
  takes such accounts; adding one is a registry row, not a fork, because
  this chain never reads a claim.
- *Wallets.* Signing a claim is shown as its own act, naming the chain,
  the height, the account and the successor, and never through a generic
  "sign message" path: a claim with a non-zero `successor_id` is what a
  successor may honour as the owner's choice of key there.

Vectors: `spec/tests/successor_claims.json`, three accepted claims (suite
`0x11`; suite `0x30` under its untagged and its suite-tagged address) and
sixteen refusals, four of which fail two checks at once so that the refusal
order is pinned between each pair of neighbouring checks. They cover SCL-1
to SCL-3; SCL-4 reads this chain's state and has no vectors. They are
produced by `crates/crypto-pq/tests/successor_claim_tests.rs`
(`MAYA_SPEC_BLESS=1`) through the suite registry's own signing and
verification. Who checks what:

- layout, addresses and refusal order: `crates/spec-ref` and
  `spec/verifier-ts`, each from this text;
- `0x30` signatures: also the node's own hybrid, a separate implementation
  over the same backends (`crates/node/tests/signing_domain_tests.rs`, which
  also checks that no node decoder accepts a claim);
- `0x11` and `0x30` signatures through OpenSSL: `spec/verifier-ts` on a
  Node with ML-DSA and SLH-DSA in `node:crypto` (CI runs Node 26 and sets
  `MAYA_SCL_REQUIRE_PQ=1`, which fails the run if any signature goes
  unchecked). `crates/spec-ref` does not check signatures.
