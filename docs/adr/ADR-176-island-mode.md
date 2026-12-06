# ADR-176: Island mode, capped offline payments, held as numbers at genesis and built after it

- **Status:** proposed, 2026-12-06. Paper: no node code reads, signs or decodes anything below. The numbers are rows in [spec/11-registry.md](../../spec/11-registry.md), refused by their decoders today (REG-1).
- **Decision owner:** Eric, owner decision 2026-11-30 (hook X10, accepted). The outline and the open questions below are for the ADR that builds the feature; nothing in them binds before that ADR is accepted.
- **Related:** ADR-156 (the registry), ADR-155 (the account auth-kind byte), ADR-086 (account authority), ADR-030 (vault accounts), ADR-173 (beacon frame, hooks X8 and X21; PR #758), ADR-082 (scheduled upgrades); spec/11 R13 (the written promise on balances); invariants 25 and 32.

## Context

Hook X10: when a region loses its internet connection, people there should
still be able to pay each other small amounts, and those payments should
settle on the chain when the connection returns.

An offline payment cannot be checked against the chain when it is made, so a
payer could sign two payments that together spend more than they have. Every
offline-payment design answers that the same way in some form: the payer's
offline spending is bounded in advance, and a receiver's risk is bounded by
that limit. Here the limit is an amount the owner locks on chain before going
offline.

What must exist at genesis so that this can be added later without a fork:
a payload tag for settling a batch, an account auth kind held in case the
building ADR needs one (see "Auth kinds do not combine" below), a feature
bit, and a signing domain for the offline payments themselves. None of these needs a field in any
genesis record; the allowance lives in its own record, created when the
owner opts in.

## Decision

**X10 holds these values in spec/11 and nothing else at genesis:**

| Space | Value | Registry row |
|---|---|---|
| Payload tag | 71 `IslandSettle` | R1 |
| Account auth kind | 4 island-capped | R8 |
| Feature bit | 51 `ISLAND` | R4 |
| Signing domain | `maya2c.island-batch.v1` | R11 |

Each is refused by its decoder until an activation defines it, held to the
table by `crates/node/tests/reservation_table_tests.rs`. No wallet signs
anything under the domain until its byte layout is written in spec with
vectors.

### Outline for the ADR that builds it

- **Opt in by locking.** An owner moves an amount into an island allowance:
  a lock posted by its owner under a published rule, which is one of the
  cases spec/11 R13's balance promise allows. The allowance is its own
  record, and the apply path reads that record to keep the locked part from
  being spent online while the allowance stands.
- **Auth kinds do not combine.** R8 is one byte per account, so an account
  has exactly one kind. If opting in set the kind to 4, an account with
  ADR-107 session keys (kind 1) could not opt in. The building ADR either
  reads the allowance from its own record and leaves kind 4 unused, or
  defines kind 4 so that it does not exclude another kind; a kind never
  assigned stays reserved and is never reused.
- **Offline payments are signed statements, not transactions.** Each is
  signed under `maya2c.island-batch.v1` by the account's key and names the
  chain tag, the payer, the allowance it draws on (its id or opening
  height), the payee, the amount and a per-payer sequence number. Binding
  the allowance means a statement from a closed allowance cannot settle
  against a later one. Two statements with one sequence number under one
  allowance are an equivocation, provable from the two signatures alone.
  The domain is named for the batches statements settle in; what is signed
  under it is the single statement.
- **Settlement is a transaction anyone sends.** `IslandSettle` carries a
  batch of statements. The apply path checks each signature and records the
  statements against the allowance; it does not pay as each batch arrives.
  Payouts become final when the settlement window closes, computed from
  every statement settled in the window, in an order fixed by the statements
  themselves (by sequence number or pro rata, open question 4) and never
  beyond the allowance. Because a later batch cannot claw back an earlier
  payout, paying at window close is what makes "who submits first does not
  decide who is paid" true: a well-connected receiver cannot jump the queue.
- **Bounded window.** An allowance has a settlement window counted in
  blocks. When it closes, the recorded statements are paid, the unspent
  remainder returns to the owner, and later statements are refused. Heights, never clock time: an offline device
  knows the last height it saw, and the window is long enough to cover a
  realistic outage.
- **Receivers carry bounded risk, and know it.** A wallet shows a receiver
  the payer's allowance and the sum of statements it has itself seen. It
  cannot see statements the payer gave to others. This is said plainly in
  the wallet, never presented as a guaranteed payment.
- **Not a privacy feature and not a second ledger.** Statements settle in
  the clear, under the ordinary account rules.

### Open questions for the building ADR

1. What a payer who equivocates loses: nothing beyond the allowance (the
   receivers share the shortfall), or a bond on top that compensates them.
   A bond is economics and needs the owner's decision.
2. Whether the allowance cap is a compiled maximum, a governed parameter,
   or the owner's choice alone.
3. How a receiver offline for the whole window is protected, if at all.
4. Whether settlement order is by sequence number or pro rata when the
   allowance is short.
5. Whether the beacon frame (ADR-173) lets an offline wallet learn a recent
   height and so tighten the window.

## Activation path

1. The building PR writes spec rules, the statement and batch layouts with
   vectors, and the tests below, and flips tag 71, the domain and (if it
   assigns it) auth kind 4 from `reserved` to `dormant` in the same commit.
2. A release whose compiled mainnet allow-list includes bit 51, then an
   ADR-082 scheduled upgrade under the compiled leads, flips the rows to
   `live`.

## Tests

At genesis: the SP2 rows. `reservation_table_tests.rs` checks that tag 71 and
auth kind 4 are refused, that bit 51 is unknown to `FeatureSet`, and that the
domain is distinct, prefix-free (REG-3) and absent from node code.

When built: `settlement_never_pays_beyond_the_allowance`,
`two_statements_with_one_sequence_number_are_provable_equivocation`,
`settlement_order_does_not_depend_on_who_submits_first`,
`nothing_is_paid_before_the_window_closes`,
`a_statement_bound_to_a_closed_allowance_does_not_settle_against_a_new_one`,
`a_statement_after_the_window_is_refused_and_the_remainder_returns`,
`the_locked_amount_is_not_spendable_online_while_the_allowance_stands`,
`a_statement_for_another_chain_tag_is_refused`.

## Consequences

- Nothing changes at genesis: no frame, record, root or genesis id moves.
- The design inherits the offline-payment trade-off that no protocol
  removes: a receiver who accepts an offline payment trusts the payer up to
  the allowance. The chain bounds the loss; it does not prevent it.
- Wording: "capped offline payments that settle later". Not "works without
  the internet" in general, and not "instant".

## Alternatives considered

- **A per-account cap field in the account record now.** ADR-155 keeps the
  record at 41 bytes and uses the kind byte as the extension point.
  Rejected for the same reason as in ADR-175.
- **Trusted hardware that prevents double signing.** Used by several
  offline-payment schemes. It moves trust to a chip vendor and is outside
  what a node can check. Not chosen as the base rule; a wallet may add it.
- **No settlement rule: payments signed offline are ordinary transactions
  sent later.** Then a payer can spend the same balance online before the
  receivers reconnect, and the receivers' risk is unbounded. Rejected.
