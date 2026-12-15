# Re-genesis checklist (pre-mainnet testnet, then mainnet)

One checklist for both: the testnet re-genesis rehearses the exact steps of
the mainnet genesis. Steps marked **APPROVED** need Eric's written
`APPROVED: <step>` first (CLAUDE.md order 6). Nothing here is run by Claude
against a live server on its own.

## 0. What this genesis carries that the old testnet did not

| Item | Why it needs a fresh chain | Evidence it works |
|---|---|---|
| `bft.mining` (ADR-044), funded keyless reserve | mining has never run on the live testnet | `cargo xtask mining-localnet` |
| No security council on mainnet (ADR-050 amendment 2026-12-06) | a mainnet genesis must carry no `security_council`; a test chain may still carry one | `cargo xtask genesis-check` (`a_security_council_section_is_refused`); the ceremony refuses council flags on `maya-mainnet` |
| wasmtime 48.0.11 (from 48.0.10, 2026-12-05, RUSTSEC-2026-0633..0648) | consensus-VM bump, a hard fork; gas must match the golden vectors recorded on 48.0.8 | `crates/vm/tests/gas_golden_tests.rs`, `compiler_pin_tests.rs`, vm tests |
| `memory_init_cow(false)` (ADR-034 amendment 2026-11-23) | gas changes for every contract with a data segment (was host-dependent: Linux and Windows disagreed). Testnet validators upgrade together or the network is re-genesised; a mixed testnet splits on calls whose gas limit falls in the old gap | `a_data_segment_costs_the_same_gas_on_every_host_and_tier`, `gas_golden_tests.rs` |
| Consensus signatures cover their slot, `domain ‖ epoch ‖ round ‖ author ‖ digest` (CT-05, ADR-033 amendments 2026-11-24 and 2026-11-30, spec CON-21) | every vertex, vote and attestation signature changes bytes; old and new binaries reject each other's votes. Validators and their remote signers upgrade together, or the testnet re-genesises. A remote signer's protection file and interchange format change too (records carry their epoch, format `5-maya2c-3`): an old file is refused at startup, so each signer starts a new protection file with the new genesis | `slot_label_tests.rs`, `epoch_tests.rs`, `remote_signer_tests.rs`, `a_signature_fills_only_the_slot_it_was_made_for` |
| Suite byte on validator and council keys (NEW-2, ADR-153, spec CRY-7) | `RegisterValidator`, the `k:key:` record, council record v2 and council approvals change layout; the genesis state root of any chain with validators or a council changes | `a_registration_names_its_key_suite_and_only_a_validator_suite_decodes`, `every_member_key_carries_a_council_suite` |
| Staking record v3, stake added in an epoch earns from the next | state format change | PR for `fix/reward-sniping` |
| ML-DSA-87 validator keys (ADR-051 option 3) | key type is fixed in genesis | built (feat/validator-mldsa87, spec CRY-4); every key must be regenerated with the new binary |
| 20% per-operator cap, 7+ validators | policy | `cargo xtask genesis-check FILE` |
| `--trusted-block` required (production build) | bootstrap safety | #188 |
| Multisig spends need exactly `m` approvals (#196) | a block that used to be valid (spare approvals) is now refused | `multisig_tests`; live history not checked (step 1.4) |
| Transaction size 4 MiB (`MAX_TX_BYTES`), blob lengths via `read_byte_len`, vertex payload cap = `MAX_TX_BYTES` (#196, #201) | block/vertex/snapshot/undo decoding changes; mixed versions disagree on a large vertex | `wire` tests, `bft_node_tests` |
| SettleDvp gated off, `dvp_activation` (ADR-061) | DvP was a stub the seller could not consent to | `features.toml` stub |
| Channels in the undo journal (#196) | reorg across a channel op | undo tests |
| Audit fixes (#200): identity revocation index, vault selection, preview key, `import_headers` refusals, DEX escrow `checked_sub` | selection and acceptance rules | `reports/sessions/2026-10-26-audit-findings.md` |
| **Undecided, would also need this genesis:** ADR-062 (sparse accounts tree, per-key staking), ADR-063 (header version byte, timestamp bound), DEX dust rule (H-1), governance quorum denominator (H-2), retarget window (audit 7) | each changes consensus bytes | audit report; Eric decides |

## 1. Before anything (no approval needed)

1. `cargo xtask genesis-check <genesis.json>` passes on the candidate file. It enforces
   (`xtask/src/genesis_check.rs`, the full list is in `deploy/genesis/mainnet/README.md`):
   no premine (only the keyless reserve is funded); `protocol_upgrades` empty; no
   `security_council` section; timestamp
   within 365 days old and 90 days ahead; tail above zero; reserve exactly the lifetime
   emission; at least 7 validators; `anchor_timeout_ms` at least 500; staking floors set
   (1,000 coins self-bond, 1 coin delegation); every bond equal to `min_self_bond`; no
   operator above 20%; shielded pool off; stake-weighted; proof of work; fee floor 10^6;
   stake above zero. It does **not** read `suite_deprecations`: check that by hand.
   Also confirm `maya-mainnet` is registered in `Network::for_chain_id`
   (`crates/address/src/lib.rs`), so the chain has a Bech32m text form.
2. `cargo xtask release-check` passes.
3. `cargo xtask go-no-go`: every FAIL is either fixed or listed as waived in
   DECISIONS.md (2026-10-25).
4. **Multisig history (not checked yet):** scan the live chain for a multisig
   spend carrying more approvals than its policy's `m`. #196 makes such a block
   invalid; it does not matter on a re-genesised chain, but it matters if anyone
   ever replays or imports the old history.
5. The chain-id is new. A reused id with new rules makes two chains look the
   same to a wallet.

## 2. Keys (Eric present; Claude never holds a key)

Every key below is generated on an **offline machine** booted for the purpose
(`docs/runbooks/genesis-ceremony.md`, "Every key is made on an offline
machine"; ADR-183), never on a development or agent host, and never on a
machine that is online while the key exists.

1. One validator key per validator: `maya2c-node --generate-validator-key PATH
   --validator-passphrase-file F` on the offline machine. Sealed from creation;
   the passphrase file lives off the repo drive. On Linux or macOS it must be
   mode 0600 (`umask 077` or `chmod 600`) on a filesystem that keeps Unix
   permissions, not FAT, exFAT or NTFS removable media: the node and the
   ceremony tool refuse a passphrase file group or others can read. On Windows
   its access list must grant only the account that runs the node, SYSTEM and
   Administrators, on NTFS (`icacls <file> /inheritance:r /grant:r
   "<account>:F"`); FAT and exFAT hold no access list and are refused
   (`validator-start-guards.md`, "Passphrase file access (Windows)"). The
   sealed file is then carried to the host that will run the validator.
2. No council keys for mainnet (ADR-050 amendment 2026-12-06): mainnet launches
   with no council. A test chain that wants one makes its keys with
   `genesis-ceremony council key --label L --passphrase-file F --dice-entropy -`
   on the offline machine and copies only `*.council.public` into the council
   folder (`docs/runbooks/genesis-ceremony.md`).
3. Back up each sealed key and its passphrase in two places before genesis.

## 3. Assemble (Eric runs; output is public except `*.secret`)

```
genesis-ceremony --chain-id <ID> --supply 0 \
  --validators validators.txt --mining mining.json --mining-reserve <UNITS> \
  --min-self-bond <UNITS> --min-delegation <UNITS> \
  --timestamp <UNIX> --out-dir out
```

No `--difficulty-bits`: with a DAG-BFT committee the ceremony writes difficulty 0 whatever it is
given. No council flags: on `maya-mainnet` the ceremony refuses them (ADR-050 amendment 2026-12-06).
`--timestamp` must be within 365 days before and 90 days after the moment `genesis-check` runs,
or the check refuses it. Rehearse all of this first with `cargo xtask ceremony-rehearsal`
(throwaway keys, seven local validators; `reports/sessions/2026-11-08-ceremony-dry-run.md`).

**Address text (ADR-081), in the same change as the signed genesis:** register `maya-mainnet` in
`Network::for_chain_id` (`crates/address/src/lib.rs`) and remove the `#[ignore]` on
`mainnet_chain_id_has_a_prefix`. Until then a `maya-mainnet` node serves hex only and no
`address_text`; the rehearsal's address check fails on purpose to keep the step visible.

`--supply 0` is the mainnet path (ADR-044, Eric 2026-11-07): no premine; genesis holds only the
keyless mining reserve and the disclosed minimum validator bonds (7 x min-self-bond = 7,000 coins at 1,000 each; DECISIONS 2026-11-08). The ceremony
refuses any other supply on `maya-mainnet`, and writes no root key and no treasury. Amounts are base
units, 24 decimals (ADR-068): one coin is 10^24. **The chain's total supply is
`--mining-reserve` + the sum of the bonds**, and nothing else. `--mining-reserve` is the
lifetime emission (`deploy/genesis/mainnet/README.md`), not cap - supply - bonds. Every bond is
exactly `--min-self-bond`, which is 1,000 coins (`1000000000000000000000000000` base units; the genesis-check floor). `validators.txt` lines are `label key operator bond`.
Check the printed `total supply` line before signing: it must equal the reserve plus
(validators × min-self-bond). Then `cargo xtask genesis-check out/genesis.json`, commit the
file, and have Eric sign it (`genesis/<chain>.json.sig`). **APPROVED: sign genesis.**

## 4. Start (testnet) **APPROVED: re-genesis**

1. Stop the old validators by PID and install path, never by image name.
2. Archive the old data dir; do not delete it until the new chain is past 2
   epochs.
3. Start the Oracle validators first, then the PC's (`start-pc-validators.ps1`;
   the wipe guard refuses a wipe while the epoch is unknown).
4. Pass `--trusted-block HEIGHT:HEX` for every bootstrap, taken from a node you
   run. A production build refuses to bootstrap without it.
5. Watch `get_bft_status` on each node: epoch advances, committee size is the
   genesis size, nobody is `follower`.

## 5. Host layout and what it survives (be exact in public)

BFT needs more than 2/3 of stake online. A host's failure halts the chain when
that host holds one third or more of the stake. With **three** hosts one of them
always holds at least a third, so any single host outage halts the chain until
it returns. It resumes without a fork. Surviving any single host needs **four**
hosts, each under one third of stake. State which one this launch is.

## 6. Rollback

Until mainnet carries real value, rollback is "start the archived data dir on
the old binary". After that there is no rollback; a bad genesis is a new
chain-id.

## Pre-audit LOW-7 and INFO-8 (2026-10-29)

- **Fee floor:** the protocol minimum `MIN_BASE_FEE_FLOOR` is 1 base unit. At 24 decimals that
  is 10^6 times cheaper per byte than 1 unit was at 18. The mainnet genesis sets
  `bft.fees.min_base_fee` to at least `1000000` (the 18-decimal equivalent of 1 unit); the
  constant stays 1 so test genesis files keep working.
- **Supply:** there is no protocol-wide cap. Total supply is exactly what genesis allocates:
  `--mining-reserve` + bonds (`--supply 0`: no premine; genesis holds only the keyless mining
  reserve and the disclosed minimum validator bonds, 7 x min-self-bond = 7,000 coins), printed as `total supply` before
  signing. The four
  halving eras issue 19,687,500 coins in total; the tail then pays forever (ADR-068), so the
  reserve holds the lifetime emission (about 1.23 × 10^17 coins) and the total is far above
  21M by design. Check both printed lines before `APPROVED: sign genesis`.
- Tail (DECISIONS 2026-10-29): `tail_epoch_reward` = 1% of 21M coins a year divided by
  epochs per year at the mainnet epoch length, in base units (10^24 per coin). That 1% holds
  only at one block a second: issuance is 23.96 coins × epochs per year, so it is 210,000
  coins a year at 1 s per block and 105,000 at 2 s (see `deploy/genesis/mainnet/README.md`).
  Owner-accepted 2026-11-07 at about 1.07% a year (1 s blocks); the rate follows block speed
  and can be retuned later by a protocol upgrade at an activation height.
  At 3,600-block epochs and about one block a second (8,766 epochs a year):
  `tail_epoch_reward = 23956194387405886379192334` (about 23.96 coins an epoch). If the
  mainnet `round_interval_ms` changes the block rate, recompute it. Genesis `validate` refuses a
  tail whose per-share rounds to zero (S-027), so a refusal at signing means recompute.
- **Remote signer database (HIGH-4 review):** votes are now bound to the chain, so a signer's
  slashing-protection database must be per chain. Start mainnet with a fresh signer database;
  reusing a testnet one makes the signer refuse mainnet votes as conflicts (safe, but no votes).
