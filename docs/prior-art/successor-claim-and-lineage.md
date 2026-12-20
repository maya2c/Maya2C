# Prior art: Successor claim and chain lineage

**Search status:** searched 2026-12-07 (WebSearch, 4 queries; sources cited below).

Feature: hook X17. Registry rows on master: signing domain `maya2c.successor-claim.v1`, `up:` kind `x` (successor) and feature bit 58 `SUCCESSOR`, all reserved (`spec/11-registry.md` R4, R7, R11). Design: PR #739 (the claim's bytes, SCL-1..4, ADR-161), open and not merged on 2026-12-07.

**Queries:** "Mina hard fork Berkeley fork config previous state hash genesis ledger"; "Celo L1 halt block migration L2 final block"; "StarkEx escape hatch forced withdrawal freeze proof of balance"; "Paradigm PACTs 2026 chain migration claim".

## Who else does something similar

| Project | What it does | Source |
|---|---|---|
| Mina hard forks | The fork config names the previous chain's last state hash, length and slot; the new genesis state stores that hash as its previous state hash, so the new genesis commits to its predecessor. | [Mina PR #20100](https://github.com/MinaProtocol/mina/pull/20100), [mina-indexer #135](https://github.com/o1-labs/mina-indexer/issues/135) |
| Celo L1 to L2 (March 2025) | The L1 halted at a set block (31,056,499) and its state was migrated to the L2, which started at the next height. | [Celo deployments](https://docs.celo.org/operate/specification/deployments) |
| StarkEx escape hatch | If the operator ignores a forced withdrawal, anyone can freeze the contract; owners then prove their balance with a Merkle path against the frozen root and withdraw. | [StarkEx escape docs](https://docs.starkware.co/starkex/perpetual/escaping-from-a-frozen-app-smart-contract.html) |
| Paradigm PACTs (May 2026) | Holders of dormant bitcoin create a dated proof of address control off chain (salt, BIP-322 proof, OpenTimestamps) for a possible future reclaim. | [The Block](https://www.theblock.co/news/ecosystems/2026-05-01-paradigm-researcher-timestamp-escape-hatch-satoshi-era-bitcoin-quantum-399738) |

## What Maya2C has (checked on master `9ce5f6add`, 2026-12-07)

- On master: the `up:` kind `x` and feature bit 58 are reserved and refused by the decoder that reads each. The signing domain is reserved only: nothing signs or checks under it yet.
- In PR #739: the 193 signed bytes of a claim (`domain ‖ chain_tag ‖ finalized_height ‖ state_root ‖ address ‖ successor_id ‖ new_key_commitment`), vectors, and a test that every node decoder refuses a claim. No node code signs or verifies one.
- Not built: a predecessor field in the genesis document, or any successor record.

## How the Maya2C version differs

- A genesis that commits to its predecessor exists (Mina), and so do halt-and-migrate (Celo) and proof-of-balance exits (StarkEx).
- The narrow difference: the claim format is fixed at genesis, asks nothing of any other chain, and binds a finalized state root, so a holder's proof of ownership stays checkable after the network ends.

**Verdict: the lineage half exists (Mina, Celo) and is never claimable as new. The genesis-defined claim format may be described as "a new combination of known parts", once PR #739 is merged.**

Allowed, once merged: "the format for proving ownership to a successor chain is fixed before genesis; a new combination of known parts (Mina, StarkEx and PACTs do related things)."

**forbidden**: "first", "only", "unprecedented", "world's first", "exit", "guaranteed migration", "airdrop".
