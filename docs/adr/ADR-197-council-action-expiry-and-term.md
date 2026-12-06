# ADR-197: Security-council action expiry, a council term, and resume after the trip window

**Status:** Proposed, 2026-12-06. Consensus-critical: needs the two-reviewer pass.
**Date:** 2026-12-06
**Related:** [ADR-050](ADR-050-owner-control-plane.md), [ADR-082](ADR-082-genesis-committed-upgrade-levers.md), [ADR-153] (council suite bytes), spec/03 STF-9 and CNL-1, CNL-4, CNL-6 to CNL-9, spec/11 R11 and R13 (CNS-5); invariant 34

## Context

Three owner decisions of 2026-11-30 and one hook bear on the security council:

- **Decision 7.** A signed council action must not land months after it was
  signed. Until now a council approval had no age: a quorum's signatures over
  a pause, a sunset or a rotation verified as long as the nonce they named was
  current, and anyone who held the public approvals could carry them.
- **Decisions 19 (option B) and 20.** No council action lifts an automatic
  breaker trip in force; a council resume is refused while the height is below
  `tripped_at + BREAKER_BLOCKS`, and after that it may end the remainder.
  PR #627 as first written refused every resume while the trip's record held,
  and that record keeps a council pause the trip absorbed (CNL-6, CNL-7), so a
  council could not end its own pause early once it overlapped a trip.
- **Hook X16, with Eric's answer.** The council's powers expire: a term of at
  least 2 x 2,592,000 blocks, renewable only by governance.

None of these is free to add after genesis. The action's signed bytes, the
council record and the genesis council are formats; the domain string is
frozen with them.

## Decision

1. **Every council action carries `expires_at: u64` inside its signed bytes.**
   The wire form is `kind nonce:u64 expires_at:u64 n:u64 approvals`, and every
   approval signs `domain ‖ chain tag ‖ member-set digest ‖ kind ‖ nonce ‖
   expires_at`. Apply calls the shared helper `core::expiry::check` (STF-9)
   with `Require::NonZero { max_ahead: MAX_COUNCIL_ACTION_TTL_BLOCKS }`:
   zero, a passed height, or one more than 86,400 blocks ahead is refused, and
   a refused action spends no nonce (CNL-8).
2. **The domain moves to `maya2c/security-council/v4`.** v3 named a layout
   without the expiry; one domain must never cover two signed layouts, so v3 is
   retired in spec/11 R11 and verifies nothing. The known answers in
   `council_payload.rs` were recomputed by a separate model (Python, `blake3`),
   which first reproduced the v3 answers it replaces.
3. **The council record carries `expires_at_height`,** after the nonce. The
   record versions become 4 (base) and 5 (base plus the later fields); 2 and 3
   are retired and no longer decode. A rotation carries the term over. Known
   answers recomputed by the same model.
4. **Every council action at or after `expires_at_height` is refused,** before
   its expiry, nonce or approvals are read (CNL-9).
5. **The genesis council names its term,** with no default:
   `CouncilGenesis.expires_at_height` from `MIN_COUNCIL_TERM_BLOCKS` =
   2 x `MIN_UPGRADE_LEAD_BLOCKS` = 5,184,000 to `MAX_COUNCIL_TERM_BLOCKS` =
   `MAX_SCHEDULE_HORIZON_BLOCKS` = 31,536,000. It reaches the genesis id through
   the seeded council record and the state root; no separate commitment line.
   The ceremony takes it as `--council-expires-at-height`.
6. **Only a governance vote renews the term.** A proposal may carry a council
   term: the byte after its parameter changes, which was the upgrade flag,
   becomes a section mask (bit 0 the schedule entry, bit 1 the council term,
   then `expires_at_height:u64`); 0 and 1 keep their old meaning, so every
   earlier encoding is unchanged, and any other bit does not decode. It is
   checked at proposal (from `executable_from`) and at execution (from the
   executing height): a council must exist, the new end must be within the
   term bounds from that height, and it must not be below the end in force.
   A failure at execution expires the proposal, as a stale schedule entry
   does. Executing it changes only `expires_at_height`.
7. **A council resume is refused only inside the trip's own window.** While
   an automatic trip's record holds at `h`, a resume is refused if
   `h < tripped_at + BREAKER_BLOCKS`; from that height it ends what remains,
   which can only be a council pause the trip absorbed (CNL-6).

## Why these choices

- **One day for the action TTL (86,400 blocks).** Long enough for a quorum of
  members on their own offline devices to sign and combine; short enough that
  a leaked or withheld approval is a day's exposure. It matches the renewal
  cooldown and the rotation lead, the other council clocks.
- **A ceiling on the term.** Without one, a genesis or a vote could name
  `u64::MAX` and the expiry would be nominal. One year is the horizon the
  schedule already allows for any entry. This ceiling is not in the owner's
  answer; it is a technical default and is listed for Eric's review.
- **Renewal never shortens.** Letting a vote cut the council's term short
  would turn the council's emergency powers into a governance lever; ADR-082
  keeps the two apart (the council cannot pause Governance, CNL-2). A vote that
  wants a different council waits for the term or schedules a rotation through
  the council itself.
- **A section mask, not a new payload kind.** Payload tags are a reserved
  space (spec/11 R1); a proposal is already the governance carrier, and the
  mask keeps every existing encoding byte-identical.
- **No `pw:` layer yet.** The power map (hook X16's state layer) stays a
  reserved tag and prefix in spec/11; routing every authority check through it
  before genesis is not required for the expiry to bind.

## What this does not do

- **It does not bound the age of a signature.** STF-9's horizon limits the
  window left when an action lands. A quorum can still sign for a far
  `expires_at` and hold the action; it then lands only within the last 86,400
  blocks before that height, and only if no council action advanced the nonce
  meanwhile. Bounding the age needs a recent-block anchor (height and hash) in
  the signed bytes and a canonical hash lookup on the apply path, which does
  not exist. Recorded as a gap under spec/03 and as an open question.
- **It does not stop a renewed council from being the genesis council.** The
  founder clause (genesis composition not renewable as-is) is an owner
  decision not yet taken.

## Consequences

- Every council tool signs an expiry: `genesis-ceremony council approve
  --expires-at H` (required), and `combine` rebuilds the action from the
  signed message, so all members must sign the same `H`.
- Approvals made with the v3 domain no longer verify. Nothing is deployed, so
  no live approval is invalidated.
- The council record's genesis bytes change, and with them the genesis state
  root of every chain with a council.

## Tests

- `crates/node/tests/council_expiry_tests.rs`: the action lands at its expiry
  height and not after; zero and too-far expiries are refused; a re-labelled
  expiry breaks every approval; a v3 approval is refused; the council acts at
  `TERM - 1` and not at `TERM`; genesis bounds; the term changes the genesis
  root; a governance vote renews the term and the council acts again; a
  renewal out of bounds, shortening, or on a chain without a council is
  refused at proposal; the section mask round-trips and refuses unknown bits.
- `state::council` unit tests:
  `a_council_resume_ends_its_absorbed_pause_only_after_the_trip_window`, and
  the record round-trip and known answers for versions 4 and 5.
- `core::council_payload` unit tests: the expiry is signed; known answers for
  the v4 signing messages.
