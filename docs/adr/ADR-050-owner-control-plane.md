# ADR-050: The owner's control plane — kill switches without a backdoor

**Status:** Accepted, 2026-10-18 (Eric): a 2-of-3 council at mainnet genesis. **Amended 2026-12-06 (Eric): no council at mainnet** — see the amendment at the end; Layer 2 below no longer describes the mainnet genesis.

## Context

Eric asked for "built-in mechanisms where you and me have full access, including kill switches and every enterprise-grade security feature to have full control".

A public chain has two very different things that could be called "control":

1. **Control of what we run.** Our nodes, the websites, the RPC, the faucet, the release pipeline, and the accounts behind them (GitHub, Cloudflare, Netlify). Full control here is good and expected.
2. **Control of the chain itself.** Freezing or moving other people's coins, or rewriting history. A hidden master key that can do this is a **backdoor**. It would be:
   - the most valuable target for every attacker, and a stolen Cloudflare token already showed (2026-10-06) that our accounts are attacked;
   - a reason for exchanges, investors and users to refuse the chain;
   - a legal liability for whoever holds it.

So the answer is: **full, strong control over layer 1, and over layer 2 only bounded, visible, multi-signature emergency brakes, never a master key.**

**What exists today** (`crates/node/src/state/council.rs`, `core/council_payload.rs`, `genesis.rs` `CouncilGenesis`):

- **A security council at genesis:** ML-DSA-65 member keys and a strict-majority threshold.
- **Its one power:**
  - It pauses **one module** for at most `max_pause_blocks`, or ends a pause early.
  - The modules are Channels, Dex, Shielded, Oracle, Governance, Vm, Sealed, Identity, Rwa, Htlc, ThreatIntel, Iot and Vault.
  - It **cannot** move funds, mint or rewrite blocks.
- **The automatic circuit breaker** (`invariant_guard`) halts a module after an invariant anomaly.
- **The live testnet genesis has no `security_council`,** so today nobody can pause anything.

## Decision (proposed)

### Layer 1 — operator control (ours, full)

| Control | Mechanism | State |
|---|---|---|
| Stop or start our validators | Watchdog scripts; stop by PID and install path only (never by image name) | exists |
| Validator keys | Sealed at rest (ADR-049); remote signer option (ADR-033) | PR #131 |
| RPC and faucet abuse | Per-IP limiter, 429 | exists |
| Site integrity | Hourly integrity watcher, strict CSP | exists |
| Releases | SHA256SUMS, SBOM, signed provenance | PR #130 |
| Accounts | Hardware security keys (FIDO2) on GitHub, Cloudflare, Netlify, email; scoped short-lived API tokens; no long-lived tokens on disk | **Eric** |
| Disk at rest | BitLocker on C: and D:, recovery key on paper | **Eric** |

### Layer 2 — protocol emergency brake (bounded, visible, multi-signature)

- *(Superseded 2026-12-06: mainnet launches with no council; see the amendment below.)* **Mainnet genesis includes a `security_council`** of 3 ML-DSA-65 keys with threshold 2, each held on a different device and each generated on a dedicated offline machine (amended 2026-12-06 by ADR-183; which devices hold them is not recorded in the repository).

  No single stolen device can pause anything, and losing one device locks nobody out.
- **Bounded pause.** `max_pause_blocks` is 6 hours of blocks (value set 2026-10-19, see below; the block count is computed at the ceremony). A pause is an on-chain, public transaction; it expires on its own, and renewing it needs a fresh 2-of-3.
- **Nothing more.** No freeze of balances, no forced transfers, no history rewrite, no fee or emission change. Those go through on-chain governance later, with a timelock, and are out of this ADR.
- **The chain-wide halt** stays what it is in every BFT chain: honest validators stop signing. With the foundation set on one PC (ADR-047), that is our own watchdog.

### Claude's access

Claude works through the repository, pull requests and commands that Eric's sessions approve. **Claude never holds a council key, a validator key, a wallet key, a passphrase or an account token,** and does not deploy to mainnet without `APPROVED:`. That keeps every irreversible power with a person who can be held to it.

> **Amended 2026-11-02 (Eric approved ADR-077 D1):** once the Sentinel Recovery Network is built and activated, **tainted** balances may be frozen, only under a bicameral validator-and-holder vote with caps, a challenge window and a timelock, never by this council. Until SRN activates, this ADR's "no freeze of balances" stands in full.

## Consequences

- Investors and users can be told exactly what the project can and cannot do to their funds, in one sentence that is true.
- An attacker who steals one device or one account still cannot pause the chain or touch funds.
- The council keys must be generated in the genesis ceremony (gate 5), never by Claude.

## Decisions needed from Eric

1. Council size and threshold: 2-of-3 as proposed, or 3-of-5 with trusted people.
2. `max_pause_blocks`, the longest single pause.
3. Where the third, offline key lives.
4. Whether the testnet gets a council now, which needs a re-genesis and resets the 7-day soak, or only mainnet does.

## Decision recorded (2026-10-18)

Eric chose **2 of 3**, on separate devices with one offline backup. (Amended 2026-12-06: the device list was removed; keys are generated offline per ADR-183.)

Still to settle before the genesis ceremony:
- `max_pause_blocks`;
- where the offline key lives;
- whether the testnet gets a council (that needs a re-genesis, so not before the 7-day run ends).

## Review finding, 2026-10-19: council approvals are not bound to a chain

`CouncilAction::signing_message` (`crates/node/src/core/council_payload.rs`) signs the domain, the action and the council nonce, but no chain id or genesis hash. A member key used on two chains (testnet and mainnet) makes two approvals at nonce `n` on one a valid action at nonce `n` on the other. A pause stays bounded by `max_pause_blocks`, so the harm is limited, but it is still a replay.

**Resolved 2026-10-19 (Eric: "all decisions are approved, take the best recommended").** The signed message is now `maya2c/security-council/v2 ‖ chain tag ‖ action ‖ nonce`, where the chain tag is the genesis block id (ADR-036). The domain moved to `v2` so no earlier approval can be read as a new one. `council approve` and `council combine` take `--genesis`. Covered by `approvals_signed_for_another_chain_are_refused` (`crates/node/tests/council_pause_tests.rs`) and `approvals_for_another_chain_do_not_combine` (ceremony). No live chain had a council, so no state changes.

**Settings decided the same day, by the same approval:** `max_pause_blocks` is 6 hours of blocks, computed from the mainnet block time at the ceremony. The third council key is kept offline, as the sealed file plus a paper copy of its passphrase in two places, never on a networked machine.

## Decision recorded (2026-11-02, owner: "approve all, recommended options")

- `max_pause_blocks`: 6 hours of blocks, as above. The recommended value; no change.
- Offline council key location: owner-held offline hardware, location not published. The key stays offline and is never on a networked machine.

## Amendment 2026-12-06 (Eric): no council at mainnet

**Decision.** `maya-mainnet` launches with no `security_council`. Nobody holds a key that can pause a module, resume one, or stage a suite sunset. Layer 1 (operator control) is unchanged, and the automatic circuit breaker (`invariant_guard`) stays: it halts a module after an invariant anomaly without any person's key.

**Why.**

- The section "What exists today" undercounts the council's powers. Besides Pause and Resume, `CouncilKind` has `SunsetSuites` (`crates/node/src/core/council_payload.rs`), which stages suite sunsets through `stage_council_sunset` (`crates/node/src/state/council.rs`); schedule entries are permanent (`crates/node/src/state/upgrades.rs`). That is more than "one power, a bounded pause".
- Council keys are one signature family (ML-DSA-65 only, `COUNCIL_SUITES`): a break of that one family would forge every council action, including the permanent ones. An emergency authority should not be weaker than the two-family signatures it is meant to protect (ADR-180).
- The genesis rule accepts any strict majority, including 1 of 1.

**How it is enforced.**

- `genesis-ceremony` refuses `--council`, `--council-threshold` and `--council-max-pause-blocks` on a value-bearing chain id (`check_council_policy`, test `a_council_on_mainnet_is_refused_and_a_testnet_may_keep_one`). Before this amendment it refused to assemble such a chain *without* `--council`.
- `cargo xtask genesis-check` refuses a genesis with a `security_council` section (test `a_security_council_section_is_refused`). `null` reads as absent, as the node reads it.
- `cargo xtask ceremony-rehearsal` and `cargo xtask proving` build their genesis without a council, so they keep matching mainnet's shape.

**What does not change.** The node's council code stays: a genesis without a council has no council record, and every council action is refused (`crates/node/src/state/council.rs`). Test chains may still carry a council. Node consensus rules are unchanged, so no spec change or conformance vector is needed; the mainnet genesis bytes change only in that the section is absent.

**Adding a council later** takes its own ADR and a protocol upgrade at a written activation height, and should first answer the points above (two-family keys, no permanent schedule entries, a threshold floor above 1).

The runbooks (`docs/runbooks/genesis-ceremony.md`, `docs/runbooks/regenesis-checklist.md`), `deploy/genesis/mainnet/README.md` and `infra/README.md` no longer tell anyone to make council keys for mainnet.
