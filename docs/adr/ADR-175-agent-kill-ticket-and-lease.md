# ADR-175: Agent kill ticket and lease, held as numbers at genesis and built after it

- **Status:** proposed, 2026-12-06. Paper: no node code reads, signs or decodes anything below. The numbers are rows in [spec/11-registry.md](../../spec/11-registry.md), refused by their decoders today (REG-1).
- **Decision owner:** Eric, owner decision 2026-11-30 (hook X4, accepted). The design outline below is a technical default for the ADR that builds the feature; nothing in it binds before that ADR is accepted.
- **Related:** ADR-156 (the registry), ADR-107 (session keys and limits), ADR-130 (agent registry), ADR-086 (account authority), ADR-155 (the account auth-kind byte), ADR-082 (scheduled upgrades), ADR-177 (hook X19, delegated authority); invariants 25, 31 and 32.

## Context

Hook X4 asks for two safety rails on a key that acts for its owner, such as
a program paying for services:

1. **A kill ticket.** The owner signs, in advance and while calm, a
   revocation of a delegated key. Anyone holding the ticket can broadcast it,
   so an owner who has lost their device, or is asleep while the agent
   misbehaves, can still have the key stopped by a friend, a guardian or a
   monitoring service.
2. **A lease.** A delegated key's authority ends at a height unless the
   owner renews it, so a key nobody watches stops on its own.

The genesis question was what has to be fixed before block 0 for these to be
added later without a fork. Read against master on 2026-12-06:

- No session record exists in node code. ADR-107's `ka:s:` session scope and
  ADR-130's `ag:` agent record are proposals for after genesis. A lease field
  therefore has no record to sit in at genesis, and there is no layout to
  freeze.
- The account record is 41 bytes with an auth-kind byte at offset 40
  (ADR-155). A new way of authorizing an account is a new kind, defined by a
  scheduled upgrade, not a new record layout.

So the genesis part of X4 is numbers only, and those numbers are held.

## Decision

**X4 holds these values in spec/11 and nothing else at genesis:**

| Space | Value | Registry row |
|---|---|---|
| Payload tag | 70 `RedeemKillTicket` | R1 |
| Account auth kind | 2 leased agent | R8 |
| Feature bit | 49 `KILL_TICKET` | R4 |
| Signing domain | `maya2c.kill-ticket.v1` | R11 |

Every one of them is refused by its decoder until an activation defines it,
and `crates/node/tests/reservation_table_tests.rs` holds the decoders to the
table. No wallet signs anything under the domain until its byte layout is
written in spec with vectors.

### Outline for the ADR that builds it

These constraints are written down now so that the later design starts from
them; the exact bytes, limits and errors belong to that ADR.

- **A ticket only narrows authority.** A redeemed ticket deletes one session
  key record (and, if ADR-130 is live, sets that agent's `revoked_at`). It
  never adds a key, moves value or changes a limit. A leaked ticket can at
  worst stop a key early; it cannot spend.
- **Signed by the authority above the key.** The account's own key (or,
  under ADR-177, the delegating key one level up) signs the ticket. A key
  cannot sign its own ticket in a way that keeps itself alive.
- **Bound to one chain and one key instance.** The signed bytes start with
  the domain, then the chain tag (TX-5), the account, the hash of the key it
  revokes, and the height at which that key's session record was created
  (or a per-account key-generation counter; the building ADR picks one).
  A key that is revoked and later re-added gets a new session record, so
  every ticket issued for its earlier instance no longer matches and is
  refused. A ticket may also carry an expiry height. Redeeming it twice, or
  after the key is already gone, is refused and costs the redeemer's fee
  only.
- **The redeemer pays.** `RedeemKillTicket` is an ordinary transaction from
  any account, carrying the ticket. The fee comes from the redeemer, so an
  owner who is offline needs no funded hot key to stop an agent.
- **A lease is a height, renewed by the owner, and it belongs to the key.**
  A leased key acts only while the height is below `lease_until`, a field of
  that key's `ka:s:` session record (ADR-107), under the `ka:` layer that
  ADR-086 and ADR-135 claim, not in the 41-byte account record. Whether a
  transaction was signed by a leased key is read from the session record the
  frame names, not from the account's auth kind. Renewal is an owner-signed
  account-authority action; a delegated key cannot renew itself. A compiled
  maximum lease length bounds how far one renewal reaches.
- **Auth kinds do not combine.** R8 is one byte per account, so an account
  has exactly one kind; kinds are not flags. An account with session keys
  under ADR-107 (kind 1, smart policy) can still have leased keys, because
  the lease is per key, not per account. Kind 2 is therefore not needed to
  mark a leased key. What kind 2 denotes at account level (for example, an
  agent account whose own key is leased from a controlling account), or
  whether it stays unused, is an open question for the building ADR; a kind
  that is never assigned stays reserved and is never reused.
- **No clock.** Lease and ticket deadlines are block heights, compared with
  the height of the block being applied, as invariant 9 already does for
  oracle freshness. Consensus code reads no wall-clock time.
- **Not a blacklist.** A ticket acts on one key of one account, and only
  because that account's owner signed it. No party can revoke a key on an
  account it does not control, and nothing here lets the chain refuse an
  address.

## Activation path

1. The building PR writes the spec rules, the ticket's byte layout with
   vectors, and the tests below; it flips tag 70, the domain and, if it
   gives kind 2 an account-level meaning, auth kind 2 from `reserved` to
   `dormant` (refused by name) in the same commit.
2. It depends on ADR-107 (session keys, feature bit 45 `ACCOUNT_POLICY`) and
   on ADR-086's account-authority frame (bit 9). A ticket has nothing to
   revoke before session keys exist.
3. A release whose compiled mainnet allow-list includes bit 49, then an
   ADR-082 scheduled upgrade under the compiled leads, flips the rows to
   `live`.

## Tests

At genesis: the SP2 rows. `reservation_table_tests.rs` checks that tag 70 and
auth kind 2 are refused by `TxKind` decode and `Account::decode`, that bit 49
is unknown to `FeatureSet`, and that the domain is distinct from and
prefix-free with every other (REG-3) and absent from node code.

When built (named now so the building PR starts from them):
`a_ticket_cannot_add_a_key_or_move_value`,
`a_ticket_signed_by_the_revoked_key_itself_is_refused`,
`a_ticket_for_another_chain_tag_is_refused`,
`a_ticket_redeemed_twice_is_refused_and_charges_only_the_fee`,
`a_ticket_for_a_revoked_then_readded_key_is_refused`,
`a_ticket_past_its_expiry_height_is_refused` (if expiry is adopted),
`a_leased_key_is_refused_at_lease_until_and_accepted_one_block_before`,
`a_delegated_key_cannot_renew_its_own_lease`.

## Consequences

- Nothing changes at genesis: no frame, record, root or genesis id moves.
- The feature waits for session keys (ADR-107), which are themselves
  post-genesis. That ordering is deliberate: a revocation path for keys that
  do not exist would be untested code on the consensus path.
- Wording: this limits delegated keys, whoever runs them. It is not a control
  on "AI"; a person can run a program with a full key, and nothing here sees
  that.

## Alternatives considered

- **A lease field in the account record now.** ADR-155 fixed the record at
  41 bytes with the kind byte as its extension point. Adding a field to every
  account for a feature few accounts use would cost every leaf eight bytes
  forever. Rejected.
- **Revocation only by the owner, no ticket.** It already exists in ADR-107
  (`RevokeSessionKey`) and is kept. It fails in exactly the case X4 is for:
  the owner is not there to sign.
- **A council or guardian power to stop any agent.** A power over keys the
  holder does not own. Rejected; it is outside the guardian boundary this
  chain keeps.
