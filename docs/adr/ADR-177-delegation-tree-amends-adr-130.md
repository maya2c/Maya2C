# ADR-177: Delegated authority traces to its owner (hook X19), a proposed amendment to ADR-130

- **Status:** proposed, 2026-12-06, **awaiting the owner's decision** on the `purpose_hash` field (below). Paper: no node code reads anything below, and nothing in it is needed before genesis. The numbers are rows in [spec/11-registry.md](../../spec/11-registry.md), refused by their decoders today (REG-1).
- **Decision owner:** Eric. Hook X19 was accepted on 2026-11-30; its `purpose_hash` changes a sentence of ADR-130 ("the chain … reads no mandate") and so needs his explicit decision before ADR-130 or ADR-107 is built with it.
- **Amends:** [ADR-130](ADR-130-agent-registry-and-agent-payments.md) (agent registry) and, for the session record layout, ADR-107 (session keys). Both are proposed and post-genesis.
- **Related:** ADR-156 (the registry), ADR-175 (hook X4, kill ticket and lease), ADR-155 (the account auth-kind byte), ADR-082; spec/11 R13 (the written promise "delegated keys never govern"); invariants 25 and 31.

## Context

Hook X19: every payment made by a delegated key traces back to one owner's
key through a chain of delegations, each of which can only narrow what the
one below it may do; and a delegated key never takes part in governance.

ADR-107 already gives an account session keys with a scope (recipients, a
per-transfer maximum, an expiry height) and a daily limit, and ADR-130 names
an agent as a session key plus a registry record. Neither lets a session key
create a narrower session key of its own, and neither records why a key was
given authority.

At genesis on 2026-12-06 there is no session record in node code, so the
fields X19 adds have no record to sit in and no layout to freeze. Its genesis
part is numbers and one written promise, and both already exist in spec/11.

## Decision

**X19 holds these values in spec/11 and nothing else at genesis:**

| Space | Value | Registry row |
|---|---|---|
| Account auth kind | 3 delegated | R8 |
| State layer | 26 `DelegationFlow`, domain `maya delegation-flow state root v1` | R2 |
| Feature bit | 59 `DELEGATION` | R4 |
| Annex item type | 5 mandate reference (wire 15, ADR-178) | R12 |
| Written promise | "Delegated keys never govern." | R13 |

A reserved layer folds only when it holds records (ROOT-5), so layer 26
moves no root until something writes it. Its key prefix is not chosen here;
the PR that makes it live takes one through R3, checked against REG-4.

### The fields the building ADR adds to the session record

When ADR-107's `ka:s:` session record is built, it gains, all empty for a
key the owner adds directly:

- `parent`: the session key that created this one, or none for a key the
  owner's own key added;
- `depth: u8`: 0 for an owner-added key, parent's depth + 1 otherwise,
  refused above a compiled `MAX_DELEGATION_DEPTH` of 4;
- `spent_cumulative`: what this key and every key below it have paid out,
  so one budget is shared down the tree instead of each child getting a
  fresh copy;
- `purpose_hash: [u8; 32]`: see the decision below.

Rules the building ADR keeps:

- **Narrowing only.** A child's recipients are a subset of its parent's, its
  per-transfer maximum and expiry are no larger, and its spending counts
  against every ancestor's budget.
- **Delegated keys never govern.** A delegated key, at any depth, signs
  `Transfer` and nothing else: no governance vote, no council action, no
  upgrade, no key change above itself. ADR-107 already says this of session
  keys; X19 makes it a written promise in R13, and the building PR adds the
  test below.
- **Flow counters count value leaving the tree.** Per-epoch counters in
  layer 26 count fees and value paid to recipients outside the owner's own
  accounts. Self-transfers do not move them, so a delegated key cannot trip
  a breaker on its owner by shuffling funds. A breaker raises a surcharge
  before it ever refuses.
- **The class is decidable from the chain.** Whether an owner key or a
  delegated key authorized a transaction follows from committed state alone:
  the frame names the session record that signed, and that record's `parent`
  and `depth` say whether it is owner-added or delegated. No one has to infer
  it from behaviour. The account's auth kind cannot answer this: it is one
  byte per account, and one account holds owner keys and delegated keys at
  once.
- **Auth kinds do not combine.** R8 kinds are mutually exclusive per account;
  they are not flags. The delegation fields above are per key and live in
  the session record, so an account with ADR-107 session keys (kind 1) can
  hold a delegation tree, and ADR-175's per-key leases apply at every level
  of it, without any second kind. What kind 3 denotes at account level (for
  example, an account whose whole authority is delegated from another
  account), or whether it stays unused, is an open question for the building
  ADR; a kind never assigned stays reserved and is never reused.

### The question for the owner: `purpose_hash`

ADR-130 decided that "the chain stores the registry and enforces the
limits; it reads no agent card, no mandate and no receipt", and rejected
mandates as chain objects because ADR-107's scope already is the mandate.

`purpose_hash` is 32 bytes in the session record: the hash of an off-chain
statement of why the owner gave this key authority (for example, "pay
hosting invoices for this project"). The chain stores it and never
interprets it. A counterparty or auditor can then check that a payment was
made under a stated purpose without trusting the agent's own account of it.

- **Option A (recommended): store it, never read it.** ADR-130's rule
  becomes "the chain reads no mandate; it stores the hash of one, as it
  stores `card_hash`". This is the class ADR-130 already accepts for
  `card_hash` and `endpoint_hash`: a hash on chain, the document off chain,
  no rule that looks inside it. Cost: 32 bytes per session record. Mandates
  stay one system: the scope is what the chain enforces, the hash is what
  the owner said.
- **Option B: leave ADR-130 as it is.** The delegation tree (`parent`,
  `depth`, `spent_cumulative`) is built without `purpose_hash`, and the
  stated purpose lives only in off-chain documents. Nothing at genesis
  depends on the choice, and adding the field later is a new record layout
  under an upgrade, not a fork of anything frozen.

Either way, nothing before genesis changes. The choice is wanted before
ADR-107's session record is built, because that is when the layout is fixed.

## Activation path

1. Eric's decision on `purpose_hash` is recorded in DECISIONS.md, and
   ADR-130 is amended (or this section is withdrawn).
2. ADR-107 (feature bit 45 `ACCOUNT_POLICY`) is built with the session
   record including the fields above. The building PR writes spec rules and
   vectors and flips layer 26 (and auth kind 3, if it gives that kind an
   account-level meaning) to `dormant`.
3. A release whose compiled mainnet allow-list includes bit 59, then an
   ADR-082 scheduled upgrade, flips the rows to `live`.

## Tests

At genesis: the SP2 rows. `reservation_table_tests.rs` checks that auth
kind 3 is refused by `Account::decode`, that layer 26 is refused by
`StateLayer::from_tag`, that bit 59 is unknown to `FeatureSet`, and that the
layer's domain is distinct and prefix-free (REG-3).

When built: `a_delegated_key_cannot_sign_a_vote_a_council_action_or_an_upgrade`,
`a_child_scope_wider_than_its_parent_is_refused`,
`depth_above_max_delegation_depth_is_refused`,
`a_child_spend_counts_against_every_ancestor_budget`,
`self_transfers_do_not_move_the_flow_counters`,
`revoking_a_parent_stops_every_descendant` (with ADR-175's ticket).

## Consequences

- Nothing changes at genesis.
- Wording: this limits **delegated authority**, never "AI". A person can run
  a program with an owner key, and nothing here can see that.
- With ADR-175, revocation and leases apply at every level: stopping one key
  stops everything it delegated.

## Alternatives considered

- **Unbounded depth.** A budget check walks every ancestor; a compiled
  depth keeps the walk bounded and the cost known. Rejected.
- **Separate budgets per child.** A key that can mint children with fresh
  budgets has no budget. Rejected.
- **A mandate as a signed chain object** (ADR-130's rejected alternative).
  Still rejected: Option A stores a hash, not an object the node evaluates.
