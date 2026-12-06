# Prior art: Promise bond (a keyless reserve that pays for proof of a broken protocol promise)

**Search status:** searched 2026-12-07 (WebSearch, 3 queries; sources cited below).

Feature: hook X14. Registry rows on master: TxKind 72 `ProveBreach`, state layer 25 `PromiseBond` with prefix `pb:`, feature bit 54 `PROMISE_BOND`, all reserved (`spec/11-registry.md` R1-R4). The promises themselves are R13 in the same file. No reserve amount is decided.

**Queries:** "Ethereum whistleblower reward slashing proposer slashing reward"; "Peter Todd SHA1 collision bounty bitcoin script"; "protocol bug bounty paid automatically on-chain proof of invariant violation reserve contract breach".

## Who else does something similar

| Project | What it does | Source |
|---|---|---|
| Ethereum consensus layer | Slashing reports pay a whistleblower reward (paid in practice to the proposer). It covers validator faults only. | [eth2book, slashing](https://eth2book.info/latest/part2/incentives/slashing/) |
| Peter Todd's hash-collision bounties (2013) | Coins locked in scripts that anyone holding two different inputs with the same hash can spend. The SHA-1 bounty was claimed in 2017. | [bitcoin-dev post](https://gnusha.org/pi/bitcoindev/20130913060758.GC4242@savin/), [CoinDesk](https://www.coindesk.com/markets/2017/02/25/who-broke-the-sha1-algorithm-and-what-does-it-mean-for-bitcoin) |
| "Sealed" (NEAR, demonstration) | A bounty pool on an account with no access keys commits to invariants and a verifier; the first valid break of each invariant is paid automatically. Verification runs in a TEE. It covers a protocol's contracts, not the chain's base layer. | [dev.to write-up](https://dev.to/edycutjong/i-asked-3-llms-to-triage-bug-bounty-exploits-so-i-built-a-contract-that-runs-them-instead-38i6) |

Also named in an internal search on 2026-11-30 and not re-checked in this run: OpenZeppelin `Bounty.sol`, rollup fraud-proof rewards, the BitMEX canary proposal.

## What Maya2C has (checked on master `9ce5f6add`, 2026-12-07)

- On master: TxKind 72, layer 25 and feature bit 54 are reserved and refused by the decoder that reads each. The `pb:` prefix is reserved only: no record is written under it, so nothing reads it yet. No reserve address exists in the genesis allocations, and no proof kind is defined.

## How the Maya2C version differs

- Automatic payment for a checkable proof exists (collision bounties, contract bounty pools). The proposed difference is the subject: the chain's own published promises (R13), with a breach recorded under a prefix that cannot be deleted.
- It pays for proof of a breach. It does not prevent one.

**Verdict: partial prior art (collision bounties, slashing rewards, a contract-level automatic bounty). Wording may describe it as "a new combination of known parts" only after a proof kind is built, tested and activated.**

Allowed, once built and activated: "a reserve set at genesis pays whoever proves the chain broke one of its published promises; a new combination of known parts."

**forbidden**: "first", "only", "unprecedented", "world's first", "guaranteed", "cannot break its promises", "insured".
