# Prior art: Delegation tree and authorization class (root versus delegated authority)

**Search status:** searched 2026-12-07 (WebSearch, 3 queries; sources cited below).

Feature: hook X19. Registry rows on master: account authorization kind 3 (delegated), state layer 26 `DelegationFlow`, feature bit 59 `DELEGATION` and annex item type 5 (mandate reference), all reserved, and the R13 promise "delegated keys never govern" (`spec/11-registry.md` R2, R4, R8, R12, R13). Design: ADR-177 in PR #760 (a proposed ADR-130 amendment), open and not merged on 2026-12-07.

**Queries:** "ERC-7710 smart contract delegation caveats redelegation"; "UCAN delegation chain attenuation capabilities spec"; "Kite AI user agent session three-layer identity delegation spending limits chain".

## Who else does something similar

| Project | What it does | Source |
|---|---|---|
| ERC-7710 and the MetaMask delegation framework | Delegations with caveat enforcers; a redelegation inherits its parent's caveats and can only add restrictions. Enforced by contracts. | [ERC-7710](https://eips.ethereum.org/EIPS/eip-7710), [MetaMask delegation](https://docs.metamask.io/smart-accounts-kit/development/concepts/delegation/overview/) |
| UCAN | Each delegation in a chain must restate or attenuate its capabilities, within its parent's time bounds. Off chain. | [UCAN specification](https://ucan.xyz/specification/) |
| Kite (agent payments L1) | A user (root authority), agent (delegated authority) and session (ephemeral authority) hierarchy, with spending rules bound to the delegation. | [Kite whitepaper](https://gokite.ai/kite-whitepaper) |

Also named in an internal search on 2026-11-30 and not re-checked in this run: macaroons, Biscuit, contract mandate registries, Google AP2 mandates, ERC-7265 circuit breakers.

## What Maya2C has (checked on master `9ce5f6add`, 2026-12-07)

- On master: auth kind 3, layer 26 and feature bit 59 are reserved and refused by the decoder that reads each. Annex item type 5 is reserved only: no annex frame exists, so no decoder reads it yet. No delegation record or depth limit exists in node code.

## How the Maya2C version differs

- Attenuating delegation chains exist (UCAN, ERC-7710), and a root versus delegated hierarchy exists on a payments chain (Kite).
- The proposed difference is limited to two points. First, whether an owner key or a delegated key signed a transaction can be decided from committed state: the frame names the session record that signed, and that record's `parent` and `depth` fields say which, with depth capped by a compiled `MAX_DELEGATION_DEPTH` of 4 (ADR-177). The account's auth kind does not carry this, because one account holds owner keys and delegated keys at once. Second, a compiled rule lets a delegated key sign `Transfer` and nothing else, which keeps it off every governance, council and upgrade path.
- It limits delegated authority. It does not identify or limit AI: a person can run a bot with a root key.

**Verdict: similar exists (Kite for the hierarchy, UCAN and ERC-7710 for attenuation). No novelty wording, including "new combination", until the hook is built and a fresh search shows how Kite enforces its classes.**

**forbidden**: "first", "only", "unprecedented", "world's first", "new combination", "AI-safe", "limits AI", "controls AI agents".
