# ADR-040: Stake-weighted DAG-BFT committees

**Status:** Accepted (2026-10-04).
- **Part 1, the engine:** merged in #59. It changes no running behaviour.
- **Part 2, the node wiring:** approved by Eric on 2026-10-04, active from
  a new genesis (option 2 below). The genesis ceremony turns it on for
  every value-bearing chain. maya-testnet-1 stays on equal weights with
  `--min-register-bond`.

**Date:** 2026-10-04

## Context

ADR-039 left mainnet gate 10 open: **committee capture**.

- Staking (ADR-028) chooses the committee by stake.
- The engine then gives every member one vote.
- A seat costs `min_self_bond`.

So registrations that never come online can take more than a third of the
*seats*, and stop every quorum. Against four honest validators two such
seats are enough. A halted chain never reaches the epoch boundary that would
jail them.

The textbook answer, and what stake-weighted BFT systems do, is to count
votes by stake. An attacker then needs a third of the *stake*, which means
buying it.

## Decision

### Part 1: the engine counts weight (built)

`maya_dag_bft::Committee` carries one weight per member:
- `Committee::weighted(weights)`.
- `Committee::new(n)` is `n` equal weights.

Every threshold is measured in weight. With W the total weight:
- f = ⌊(W − 1)/3⌋.
- Quorum is W − f. This is ADR-039's rule, measured in weight.
- Validity is f + 1.

| Check | Was | Now |
|---|---|---|
| Votes certify a vertex | count ≥ q | weight of voters ≥ q |
| A vertex's parents | count ≥ q, in `is_well_formed` | weight of the parents' authors ≥ q, checked where the DAG can name them (`Validator::has_parent_quorum`): on a proposal, and on every certificate before it enters the DAG |
| A round is complete | certificates ≥ q | weight of the round's authors ≥ q |
| An anchor commits | linking vertices ≥ f + 1 | their authors' weight ≥ f + 1 |
| A committee of one certifies alone | q ≤ 1 | the node's own weight is a quorum |

Weights are integers and sums are `u128`. A zero weight is mapped to one
inside the engine. Part 2 must hand every node the same snapshot, and the
mapping then gives every node the same committee. Nothing here is a float or depends
on iteration order, so every node computes the same thresholds (Standing
Order 4). A zero weight counts as one, so every member can be heard.

**Leaders stay round-robin over members.** An absent member still costs one
anchor timeout (1 s) per turn until the epoch boundary jails it. That costs
throughput, not safety or liveness. Leader election by stake would remove
the cost, but it also changes which validator orders which transactions, and
it does not belong in the same change.

With equal weights every threshold is exactly what it was, and honest
operation is unchanged by Part 1. The node still builds
`Committee::new(size)`. Two checks did become stricter, and only a faulty
sender notices either one:
- A vertex's parents count by *distinct author in the previous round*,
  resolved through the DAG. Two parents by one author, or a parent from
  another round, no longer add up to a quorum. Before, the count was of
  digests.
- The cheap check before any signature is verified is now a head-count
  floor: the fewest members whose weight can reach a quorum. With equal
  weights that floor is the old n − f.

At or below the garbage-collection horizon a certificate's parents are
gone, so they cannot be weighed. There only the floor applies, which is the
exemption `Dag::missing_parents` already makes. Without that exemption, a
late certificate at the horizon would be refused for ever and a rejoining
node would stall. Both reviews found this, and it is fixed.

### Part 2: the node supplies stake as weight (built 2026-10-04)

Weights must be identical on every node for a whole epoch. Live stake is
not: `bond_more`, `delegate`, `unbond` and equivocation slashing all change
a validator's total in the middle of an epoch. Two nodes, one restarted
before a delegation and one after, would read different weights and accept
different certificates.

The weights must therefore be a **snapshot taken at the epoch boundary**,
stored in state beside the committee (`k:cmt:<epoch>`). That snapshot is a
new state record (invariant 25). It changes the state root from the first
boundary that writes it. So a chain adopts it in one of two ways:

1. **At an activation height** written into each chain's configuration.
   Before it, equal weights and no record; from it, the snapshot. Nodes
   replaying history reproduce old roots. This is more code, and keeps
   maya-testnet-1 and its soak running.
2. **At genesis** of a new chain, mainnet included. This is less code. For
   maya-testnet-1 it means a re-genesis, which restarts the gate-3 soak.

Recommendation: (2) for mainnet, whose genesis has not happened, and leave
maya-testnet-1 on equal weights with `--min-register-bond` (ADR-039
option 3) until it is next re-genesised for another reason. Part 2 also
needs the ADR-038 checkpoint quorum (`attest.rs`, `quorum_of`) to count
weight. It currently builds `Committee::new(size)` too.

## What this does not fix

- **Recovery from a halt** (ADR-039). If more than a third of the *stake* is
  offline, the chain still stops, as BFT must. It still has no way back
  short of operators restarting it. That is a separate design.
- **A sybil with real stake.** Weighting prices a seat at its stake. Whoever
  holds a third of the stake can still stop the chain. That is the
  intended security assumption, not a gap.

## Evidence

- `cargo test -p maya-dag-bft`:
  - lib 16 passed, including
    `a_seat_bought_at_the_minimum_bond_cannot_block_a_quorum` and
    `weighted_quorums_always_overlap_in_more_than_the_faulty_weight`
    (64 committees of pseudo-random stakes).
  - `--test modes_sim` 10 passed, including
    `three_cheap_absent_seats_cannot_stop_the_bonded_validator` (three of
    four seats crashed, and the bonded validator commits alone) and
    `honest_stake_split_in_half_still_halts_rather_than_forks`.
- `cargo check --workspace --all-targets`: clean.
- Reviewed by the rust-reviewer and security-reviewer agents (2026-10-04).
  - Both found the GC-horizon refusal (HIGH and MEDIUM), which is fixed.
  - Also fixed: the `BTreeSet` allocation in `weight_of` (now a flat
    bitmap), a panic on an oversized committee (`weighted` now returns
    `Option`), and the dropped cheap pre-verification parent check (now the
    head-count floor).
  - `a_certificate_at_the_collection_horizon_is_accepted_without_its_parents`
    (`tests/auth_and_restart.rs`) pins the horizon fix. With the exemption
    removed, it fails ("a horizon certificate was refused").
- `cargo nextest run -p custom-l1-node -p maya-dag-bft -p maya-link-sim -p maya2c-node`:
  1064 tests run: 1064 passed (1 slow), 2 skipped, 86.585 s.

## Part 2 as built

- **Genesis.** `bft.staking.stake_weighted`, which defaults to off and is
  hashed into the genesis id when on. The ceremony sets it for
  `maya-mainnet`.
- **Weights.** Epoch 0's weights are written at genesis under
  `k:cmw:<epoch>`, inside the staking layer, so under the state root. Each
  epoch boundary freezes the new committee's stakes (self bond plus
  delegations) only if the previous epoch had weights, so a chain never
  gains the record unless its genesis asked for it. Weights are pruned
  with the committee records.
- **Engine.** The driver builds `Committee::weighted` from the epoch's
  record, at boot and at every epoch switch.
- **Checkpoints (ADR-038).** These count stake too
  (`Checkpoint::verify`, `Collector::add`, and
  `catchup::fetch` with weights). A catching-up node imports blocks on the
  checkpoint quorum alone. Counted in heads, that quorum would let cheap
  seats attest a chain of their own making. Both take `weights` as an
  argument with no default, so a caller cannot forget it.
- **One snapshot.** The committee's keys come from the epoch's frozen
  committee record (`committee_ids`), the same snapshot as its weights. A
  mid-epoch tombstone shrinks `active`, but it changes neither the keys nor
  the weights the engine runs until the next boundary.
- **Followers.** `follow_loop` re-reads the committee and weights on every
  round (`BftDriver::staked_committee`), so it checks each checkpoint
  against the current epoch, not the one it started in.

Evidence (`crates/node/tests/bft_staking_tests.rs`, 6 passed):
- `absent_cheap_seats_halt_a_one_seat_one_vote_chain`: the control. Three
  absent 1,000-bond seats beside four 10,000-bond validators stop the chain.
- `absent_cheap_seats_cannot_halt_a_stake_weighted_chain`: the same attack
  against a weighted genesis. The chain keeps producing, and epoch 1's
  recorded weights are exactly the seven stakes.
- `stake_weighting_is_part_of_the_genesis_id`.
- `a_weighted_node_restarts_after_a_mid_epoch_tombstone_and_keeps_weights`:
  the review's HIGH (keys from `active`, weights frozen at the boundary).
  - Without the fix, it fails with "committee weights do not match the
    committee".
  - It also crosses three more boundaries and checks that the weights are
    still recorded.
- `attest::tests::cheap_seats_make_a_head_quorum_but_never_a_stake_quorum`
  covers the checkpoint quorum. Three cheap signers make a quorum by heads
  but not by stake, and weights of the wrong length are an error.
- The ceremony's `only_a_value_bearing_chain_is_stake_weighted` covers the
  launch configuration.

Accepted for v1, from the security review:
- **Tombstones.** A validator tombstoned mid-epoch keeps its frozen weight
  until the boundary. Its key can still sign for the rest of that epoch.
  Zeroing its weight mid-epoch would change the quorum under an epoch in
  flight, which is the bug fixed above.
- **Boundary timing.** Stake moved in the block before a boundary is
  weighted for the next epoch. Unbonding delays already stop stake from
  leaving and returning within one epoch. Weighting by the minimum of two
  epochs' stake is a candidate hardening, not built.
- **Zero stake.** A zero stake counts as weight 1, the engine's floor.

Still open (gate 10): recovery from a halt caused by more than a third of
the stake going offline.

## Amendment 2026-11-24: no operator holds more than a fifth of the vote (CON-06)

Eric 2026-11-24: cap consensus weight per operator at 20%, below the third that could stop
finality; stake above the cap still earns. Before this the 20% cap was a genesis check
(`cargo xtask genesis-check`) only, and `BondMore` or `Delegate` could move any share of the
weight onto one operator after launch.

`stake_weights` now ends in `state::weight_cap::cap_operator_weights`: weights are summed per
operator (the `operator` address the stake pays out to, so one operator running several keys
is one operator), and the heaviest are cut by integer water-filling to the level `c` at
which each holds at most 20% of the new total (STK-16 gives the arithmetic). A cut
operator's keys are scaled alike. Integer math only, `BTreeMap` order, ties by address.
Rewards are paid on stake by `maya-staking` and never read these weights, so excess stake
still earns in full; it just cannot dominate a vote.

The cap is a property of every epoch's weights, whatever path the stake took. It needs at
least five operators (five times 20% is all of it); with fewer, no weights can satisfy it and
they are left as stakes. A value-bearing genesis seats at least seven validators
(ADR-028 amendment 2026-11-24) bonded by at least five distinct operator addresses, which
the node checks on load (`check_committee`, STK-17; seven seats under one operator are
refused), and genesis-check holds each operator to 20% at launch. Later, the cap holds
while five or more operators sit.
With equal bonds, as at mainnet launch, the cap moves nothing.

What it guarantees, exactly: no single operator *address* holds more than 20% of an epoch's
weight. What it costs, measured with the STK-16 arithmetic (review of PR #704, 2026-11-24):
water-filling hands a cut operator's excess to every other address in proportion, so once
there are five or more addresses the weight an attacker can reach depends on how many
addresses it runs, not on how much stake it holds. Addresses cost one minimum bond each.

| Committee (one key per address at the minimum bond `m`, except one honest address large enough to be cut) | Attacker's share of the weight |
|---|---|
| 1 honest large address (> 2.75 m), 6 honest, attacker 5: level 2.75 m of 13.75 m | 36.4%: above 1/3, can stop finality |
| 1 honest large address (> 9.25 m), 6 honest, attacker 31: level 9.25 m of 46.25 m | 67.0%: above 2/3, can break safety |
| 1 honest large address (> m), attacker 4: level m of 5 m | 80% |

Without the cap the same attacker needs more than 1/3 (or 2/3) of the total stake. So, as
built, the cap lowers the cost of an attack by many small addresses against a committee
with one large honest operator. Its arithmetic is exact at every stake size (256-bit
intermediate, `the_cap_holds_at_the_full_u64_range`); the trade-off above is a property of
the design, not of rounding. Eric decided the second threshold on 2026-11-24 (third
round): a quorum needs `W − f` of the capped weight *and* two thirds of the seats by count.
That is the amendment below. It is not the raw-stake threshold this paragraph first
proposed, and it does not change the rows above (see "What the seat threshold does not
change" below).

Tests (`crates/node/src/state/weight_cap.rs`): `equal_bonds_are_left_exactly_as_they_are`,
`a_whale_is_cut_to_a_fifth_of_the_new_total_and_nobody_else_moves`,
`one_operator_running_many_keys_is_capped_as_one`,
`below_five_operators_no_cap_is_satisfiable_so_none_is_applied`,
`the_cap_holds_at_the_full_u64_range` (weights at the u64 ceiling, where `w × c` passes
2^128), and the 2,000-committee sweep `no_operator_ever_holds_more_than_the_cap` over every
bit width from 1 to 64.

## Amendment 2026-11-24 (third round): a quorum is two thirds of the stake and two thirds of the seats

Eric 2026-11-24, third round: "consensus needs BOTH 2/3 of stake weight AND 2/3 of validator
count (defeats splitting stake over many addresses; the 20% cap stays)." Built in
`maya_dag_bft::Committee` and stated as CON-20 (`spec/05-consensus.md`).

### The rule

With `W` the committee's total weight (the capped stake weights on a stake-weighted chain,
all 1 otherwise), `n` its members, `f_W = ⌊(W − 1)/3⌋` and `f_n = ⌊(n − 1)/3⌋`:

| Threshold | Before | Now |
|---|---|---|
| Quorum (`Committee::is_quorum`) | weight ≥ `W − f_W` | weight ≥ `W − f_W` **and** members ≥ `n − f_n` |
| Validity (`Committee::is_validity`) | weight ≥ `f_W + 1` | weight ≥ `f_W + 1` **and** members ≥ `f_n + 1` |
| Head-count floor (`min_quorum_size`) | fewest heaviest members reaching `W − f_W` | the larger of that and `n − f_n` |

Every place that counts a quorum already went through `Committee`, so one change reaches all
of them, and they cannot disagree:

- the engine: votes certify a vertex, a round is complete, a vertex's parents suffice
  (`validator.rs`), a certificate is well formed (`vertex.rs`), an anchor commits (`commit.rs`,
  now `is_validity`);
- the node: the driver builds `Committee::weighted` from the epoch's record (`driver.rs`),
  certificate replay checks each certificate's votes through it (`certsync.rs`), and finality
  checkpoints count through it (`attest.rs`, `has_quorum`, used by `Checkpoint::verify` and
  `Collector::add`, and so by catch-up);
- the light client verifies checkpoints with the node's `Checkpoint::verify` (ADR-089);
- the spec reference (`maya-spec-ref`, `dual_quorum`, `dual_validity`) and the TypeScript
  verifier (`spec/verifier-ts/verify.ts`) recompute CON-20 from the spec text, and
  `consensus_conformance.rs` replays the same vectors against `Committee`.

With equal weights `W = n` and `f_W = f_n`, so both thresholds are the same number and an
equal-weight chain behaves exactly as before.

Integer arithmetic only (`u128` sums of `u64` weights, `usize` counts), no floats, no map
iteration: `tally` walks the member list once with a flat bitmap.

### Why it is still safe: quorum intersection in two measures

Let `Q1` and `Q2` be quorums of one committee.

- By weight: `w(Q1 ∩ Q2) ≥ w(Q1) + w(Q2) − W ≥ 2(W − f_W) − W = W − 2f_W ≥ f_W + 1`, since
  `W ≥ 3f_W + 1`. This is ADR-039's argument in weight, unchanged.
- By seats: `|Q1 ∩ Q2| ≥ 2(n − f_n) − n = n − 2f_n ≥ f_n + 1`, since `n ≥ 3f_n + 1`.

So two quorums share more than `f_W` of the weight *and* more than `f_n` of the seats. If the
faulty members hold at most `f_W` of the weight, the shared weight cannot all be faulty; if
they hold at most `f_n` of the seats, the shared seats cannot all be faulty. Either way the
two quorums share an honest member, who never signs two vertices for one slot or two blocks
at one height. Safety therefore holds under the **weaker** of the two assumptions: an
adversary must exceed a third of the weight *and* a third of the seats to make two
conflicting certificates or checkpoints. Before this amendment it had to exceed a third of
the weight only.

The commit rule keeps its argument. An anchor committed directly has validity support in the
next round; any later anchor's parents are a quorum of that round. Weight alone gives
`(W − f_W) + (f_W + 1) > W`, so the two sets share an author and the later anchor has a path
to the committed one. The seat dimension only adds a second such overlap. Requiring validity
in both measures means the support contains an honest member under either assumption, the
same "some of it honest" the weight rule gave.

Liveness: a quorum forms when the honest, online members hold at least `W − f_W` of the weight
and `n − f_n` of the seats, that is when the faulty or absent side holds at most a third by
*each* measure.

### What it guarantees

Stated with its cost, after the dual-quorum review of 2026-11-25 (issue 2), which showed the
first wording ("stake on a few addresses finalizes nothing alone") held only for a committee
that does not grow.

- **To finalize alone a party needs two thirds of the weight and two thirds of the voters.**
  Weight alone, however concentrated, is never enough: one party holding 80% of the weight on
  four addresses of ten, each at the 20% cap, has a weight quorum and four of the seven seats a
  quorum needs, so no certificate, no checkpoint, no light-client update.
- **Seats are priced and rate-limited.** Each seat costs at least `min_self_bond` while the
  committee has free seats, and more than the smallest seated stake once it is full. Seats
  join at most `entry_limit` per epoch (STK-23), and a seat counts only once it is in the
  committee, so a party that adds seats to its stake must keep them online through each
  boundary while it builds up to two thirds. Measured on the example above with eleven
  minimum-bond seats on eleven fresh payout addresses: without STK-23 all eleven are seated at
  the next boundary, 15 of 21 seats and 811 of the 675 weight needed, an attacker-only quorum
  (the review's computation, not rerun here); with it, after 6 epochs, at 19 seats, every attacker seat online
  throughout (`cheap_seats_added_to_capped_stake_reach_no_quorum_in_one_epoch`, measured
  2026-11-25). At the 3,600-block testnet epoch and one block a second that is six hours.
  This is a delay with a visible, on-chain build-up, not a prohibition.
- **Seats bought without stake finalize nothing alone.** Unchanged from part 1: cheap seats are
  heads without weight.
- **A seat that never comes online is jailed before it can stop finality** (STK-23, from seven
  seats up): seats that join in one epoch hold at most half of `f_n`, and the boundary that
  follows jails and slashes the absent ones (STK-11).
- **A held tombstone has no say** (third round 5): weight 0 is no voter, so it spends no seat
  fault and its signature never stands in for a voter's.
- **Normal finality is unaffected.** Equal weights give the same thresholds as before; the
  committee with a member absent still commits while the absent side is within a third by
  seats and by weight.

### The price, measured: absent seats past a third halt a weighted chain again

ADR-040 part 1 made the bonded validators a quorum by stake whatever the cheap seats did. The
seat threshold takes that back. Registrations that never come online, holding more than a
third of the *seats*, now stop every quorum on a stake-weighted chain too, as they did on the
one-seat-one-vote chain ADR-039 described. The chain halts; it does not fork (both tests
below assert that the nodes still agree). A halted chain reaches no epoch boundary, so the
downtime jail that would remove the seats does not run.

| Committee | Before (weight only) | Dual, as first built | Dual + STK-23 |
|---|---|---|---|
| 4 online at 10,000, 3 absent at 1,000 registered in one epoch | goes on: 40,000 of 43,000 | halts: 4 seats of 7 | goes on: one joins per epoch, 4 of 5 |
| 4 online at 10,000, 1 absent at 1,000 (5 seats, `n − f_n` = 4) | goes on | goes on | goes on |
| 1 bonded at 10^9, 3 absent at 1,000 (sim, fixed committee) | goes on | halts | halts if seated; above the four-seat floor STK-23 seats one newcomer per epoch, and only a refill below the floor seats more |
| 3 bonded at 10^9, 1 absent at 1,000 (sim) | goes on | goes on | goes on |

What bounds it: seats are the top `max_validators` eligible validators by stake (ADR-028), so
once the committee is full a seat costs more than the smallest seated stake, not the minimum
bond; and every seat costs at least `min_self_bond`.

**STK-23, the entry limit (dual-quorum review 2026-11-25, issue 1).** The review showed the
table's first row is a deliberate, cheap and permanent halt, not only an accident: at the
genesis size, seven online at 10,000 and four registrations at the minimum that never run give
`n` = 11, `n − f_n` = 8 and seven answering seats. Nothing is committed, so the epoch never
ends, `punish_downtime` never jails them, the bonds are never slashed, and a `--trusted-block`
restart keeps the same committee. At most `entry_limit(seated) = max(MIN_COMMITTEE − seated,
max(1, ⌊f_n(seated) ÷ 2⌋))` validators that were not in the ending committee now join at a
boundary (`maya_staking::entry_limit`, `Staking::next_committee`; `seated` counts seats per
operator since the 2026-11-28 amendment below). From seven seats up the
newcomers of one epoch hold at most half of `f_n`, so absent ones cannot stop finality, and the
boundary after their first epoch jails and slashes them while the next one joins. Both rows
above that halted (equal weight and stake weighted, four online and three absent) now go on
through two boundaries (`absent_cheap_seats_join_one_per_epoch_so_*`).

**What STK-23 does not close, for Eric before genesis.** A patient attacker runs its seats
honestly until it holds more than `f_n`, then goes dark. The limit makes that take several
epochs of service (from a seven-seat genesis, four epochs:
`a_patient_attacker_needs_several_epochs_of_service_to_hold_a_third`), but each seat still
costs only `min_self_bond` while seats are free, and the halt is still permanent because a
halted chain reaches no boundary. Under weight only, the same halt needed a third of the
weight. Options, with evidence:

| Option | Closes the patient halt? | Keeps decision 3? | Evidence |
|---|---|---|---|
| (a) entry limit (built, STK-23) | delays it (4 epochs from 7 seats) | yes | `committee_entry.rs` |
| (b) only seats with capped weight ≥ a floor (e.g. `W ÷ 3n`) count toward `n − f_n` | raises the cost to about an eighth of the honest weight at equal honest stakes, not a third | partly: the floor moves with `W`, so a heavy party can push many small honest seats under it and hold every counted seat | arithmetic below |
| (c) count seats per operator (the cap's grouping) | no | yes | the operator is the payout address the registrant names; the tests above use a fresh address per seat and the weight cap treats each as a separate operator |
| raise `min_self_bond` or a seat floor at election | in proportion to the price | yes | economics, not built |
| weight-only quorum (part 1), decision 3 reversed | yes, back to a third of the weight | no | ADR-040 part 1 |

Arithmetic for (b): with `h` honest seats at stake `H` and `k ≥ h/2` absent seats at weight `x`,
the floor `x ≥ (hH + kx) ÷ 3(h + k)` gives `x ≥ H/4`, so the halt costs `k·x ≈ hH/8`. The same
floor at `W ÷ n` restores a third of the weight but then the example of the first guarantee
fails: the capped addresses are the only seats above the average and hold every counted seat.
A seat count can only veto stake if small seats count, and if small seats count, small seats
can halt. That trade is the owner's to make; this amendment builds (a) and does not choose
between the rest.

### What the seat threshold does not change

The rows of the CON-06 table above are attacks by many minimum-bond addresses. Such an
attacker holds at least as large a share of the seats as of the weight (its addresses are at
the minimum bond, and water-filling lifts every uncut address alike), so the seat threshold
does not stop it: 31 addresses of 38 are 81.6% of the seats. Against that attack the cost
remains the number of seats, as the table states. The seat threshold closes the opposite
case, stake concentrated on few seats past the per-address cap.

### Interaction with the held tombstone

Third-round decision 5 gives a tombstoned validator held in its seat to keep the four-seat
floor (STK-14) zero consensus weight. The first build of this amendment wrote the opposite into
CON-20 ("a weight of 0 counts as 1") and still counted the held seat as a full seat, so at the
floor (`n` = 4, `f_n` = 1) the proven equivocator used up the one seat fault and any single
honest outage halted the chain (review 2026-11-25, issue 3). Now zero consensus weight means
no say by either measure: `Committee::weighted` keeps a 0 as 0, `n` is the number of voters
(members of positive weight, `Committee::voters`), a zero-weight member adds nothing to a
tally's weight or seats, and a committee whose weights are all 0 is refused. The member keeps
its index and its leader slot. This matches the decision-5 lane (#707, `voters`/`voters_in`,
STK-22), which sets the held tombstone's weight to 0 in `stake_weights`; the two PRs use the
same names so they merge as one rule. CON-20, `maya-spec-ref`, `verify.ts` and the vectors
`quorum-zero-weight-seat-is-no-voter`, `quorum-voters-around-a-zero-weight-seat`,
`quorum-zero-weight-seat-spends-no-seat-fault`, `validity-zero-weight-seat-is-no-second-voter`
and `quorum-committee-of-zero-weights-refused` changed together; the vector
`quorum-zero-weight-counts-as-one` is gone.

### Evidence

Red first: with the seat check absent, `cargo test -p maya-dag-bft --lib` gave
`FAILED. 19 passed; 5 failed` on the new tests, and with only the seat check removed from
`is_quorum` (a mutation, restored), `FAILED. 22 passed; 2 failed`
(`neither_stake_alone_nor_seats_alone_make_a_quorum`,
`stake_split_over_a_few_capped_addresses_cannot_finalize_alone`).

Tests:
- `crates/dag-bft/src/vertex.rs`: `neither_stake_alone_nor_seats_alone_make_a_quorum`,
  `stake_split_over_a_few_capped_addresses_cannot_finalize_alone`,
  `dual_quorums_overlap_in_more_than_the_faulty_weight_and_the_faulty_seats`,
  `validity_needs_more_than_the_faulty_weight_and_the_faulty_seats`,
  `equal_weights_make_the_two_quorums_one`,
  `the_head_count_floor_is_n_minus_f_for_equal_weights` (updated);
- `crates/dag-bft/tests/property_tests.rs`: both property tests now check the seat
  thresholds too;
- `crates/dag-bft/tests/modes_sim.rs`: `stake_on_a_few_heavy_seats_cannot_commit_alone`,
  `a_bonded_majority_of_seats_goes_on_without_an_absent_cheap_seat`, and
  `three_absent_seats_of_four_halt_even_the_bonded_validator_but_never_fork` (was
  `three_cheap_absent_seats_cannot_stop_the_bonded_validator`);
- `crates/node/src/consensus/bft/attest.rs`:
  `stake_on_a_few_seats_never_finalizes_without_two_thirds_of_the_seats`;
- `crates/node/tests/bft_staking_tests.rs`:
  `absent_cheap_seats_past_a_third_of_the_seats_halt_a_weighted_chain_too` (was
  `absent_cheap_seats_cannot_halt_a_stake_weighted_chain`) and
  `an_absent_cheap_seat_within_a_third_of_the_seats_cannot_halt_a_weighted_chain`;
  `a_node_catches_up_by_checkpoints_across_a_boundary_that_shrinks_the_committee` now
  shrinks five seats to four (one absent seat), because the three absent seats of seven it
  used before halt the chain before the boundary under this rule (it failed at
  "no second boundary" until changed);
- `crates/light-client/tests/finality_tests.rs`: `stake_on_a_few_seats_is_never_a_checkpoint_quorum`;
- CON-20 vectors in `spec/tests/consensus.json` (22 cases after the review fixes), replayed by
  `crates/node/tests/consensus_conformance.rs` and `spec/verifier-ts/verify.ts`.

Review fixes (2026-11-25), red first against the pre-fix sources (`cargo test -p maya-dag-bft
--lib vertex`: `FAILED. 15 passed; 2 failed`; `cargo test -p maya-staking --test
committee_entry`: `FAILED. 2 passed; 4 failed`, the unlimited election seating 40 of 47 in
one epoch), then green with the fix:
- `crates/dag-bft/src/vertex.rs`: `a_zero_weight_seat_is_seated_but_never_counted`,
  `a_committee_with_no_weight_is_refused`; `crates/dag-bft/tests/property_tests.rs`:
  `zero_weight_seats_change_neither_threshold`;
- `crates/staking/tests/committee_entry.rs` (STK-23):
  `absent_minimum_bond_seats_never_pass_a_third_of_the_committee` (the review's seven plus
  four), `the_entry_limit_keeps_half_the_seat_faults_for_honest_ones`,
  `a_committee_below_the_floor_refills_past_the_limit`, `a_first_committee_is_not_limited`,
  `a_richer_newcomer_displaces_at_most_the_limit_from_a_full_committee`,
  `a_patient_attacker_needs_several_epochs_of_service_to_hold_a_third` (the residual,
  measured);
- `crates/node/tests/bft_staking_tests.rs`: `absent_cheap_seats_join_one_per_epoch_so_an_equal_weight_chain_goes_on`
  and `absent_cheap_seats_join_one_per_epoch_so_a_weighted_chain_goes_on` (the two halting
  tests, now asserting finality through two boundaries), and
  `cheap_seats_added_to_capped_stake_reach_no_quorum_in_one_epoch` (issue 2, measured);
- CON-20 vectors for zero-weight seats, STK-23 in `spec/06-staking.md`.

Consensus-visible: certificates and checkpoints that were valid under weight alone may now be
refused, and committee elections admit newcomers at the STK-23 rate. This is a re-freeze change
and needs a re-genesis.

## Amendment 2026-11-28: one seat per operator in the seat measure (seat rule (c), STK-24)

Eric 2026-11-28 chose option (c) of the table above: in the seats leg an operator counts as at
most `N` seats however many validators it registers, with the operator identity the 20% weight
cap and `cargo xtask genesis-check` already use. A held tombstone votes with weight zero and
counts as zero seats (third round 5).

### The rule

`N` = `maya_staking::MAX_SEATS_PER_OPERATOR` = 1, a compiled constant. No parameter machinery
governs a consensus value of this kind (invariant 34 covers the upgrade schedule only), so a
change is a re-freeze. One, because it is the only value under which one operator never holds
more than the single seat fault of the smallest committee the floor keeps (four other operators
and it: `n` = 5, `f_n` = 1), and because the seat measure then counts operators, the identity
the weight measure caps: to stop finality a party needs more than a third of the operators as
well as of the weight.

At the boundary that elects a committee (and at genesis for epoch 0), walking the committee in
committee order, a member holds a seat when its weight is positive and fewer than `N` earlier
members with the same operator hold one (STK-24, `maya_staking::operator_seats`). The seats are
frozen with the weights in `k:cmw:<epoch>` (`state::committee_votes::CommitteeVotes`: per
member, eight bytes of weight and one of seat) and `Committee::seated` counts `n` over them
(CON-20). The driver, certificate replay, finality checkpoints, catch-up and the light client
all build their committee from that one record, so they count the same seats.

**Why the seat is a fixed member.** The tempting reading, "an operator's signers count as
`min(its validators among them, N)`", breaks the overlap the safety argument needs. Take honest
operator H with validators h1 and h2, honest A and C, and a faulty, heavy B (weights 1, 1, 1, 1
and 10; four operators, so the weight cap does not bind): `W` = 14 and `W − f_W` = 10, `n` = 4
operators and `n − f_n` = 3. `{h1, a, b}` and `{h2, c, b}` both carry 12 of the weight and three
operators, so both are quorums, and they share only b. B holds more than a third of the weight
but one seat of four, within `f_n`, which is exactly the case the seat measure exists for, yet
it gets two certificates for one slot. Counting over a fixed subset of members (h1 holds H's
seat, h2 holds none) keeps the measure a sum over members, and the ADR-039 argument goes
through unchanged: `|Q1 ∩ Q2 ∩ seats| ≥ 2(n − f_n) − n = n − 2f_n ≥ f_n + 1`. The price is
liveness: an operator's seat is the one validator that holds it, not whichever of its
validators is online.

STK-23 counts its `seated` argument in the same seats, because the faults the dual quorum
tolerates are counted there: one operator running ten of thirteen validators gives four seats
and room for one newcomer, not the two thirteen seats would allow
(`validators_of_one_operator_count_as_one_seat_for_the_entry_limit`). STK-17 and
`genesis-check` refuse a mainnet genesis whose bonds hold fewer than seven seats, and both
compare operators as decoded addresses: `genesis-check` grouped the 20% cap by the raw string,
so one address spelled `ab…`, `0xAB…` and `AB…` was three operators there and one on the chain.

### What it closes and what it does not

- **Closed for a party that names one address.** Its absent minimum-bond validators are one
  absent seat: four honest operators and three absent validators of a fifth go on (five seats,
  `f_n` = 1) where they halted counted per validator (seven seats, three absent,
  `absent_validators_of_one_operator_cannot_halt_a_weighted_chain`, at genesis, where STK-23
  does not apply). Cheap validators added under the capped operators of a split-stake party add
  no seat: four capped addresses with eleven cheap validators under them hold 4 of 10 seats, not
  15 of 21 (`cheap_validators_under_capped_operators_add_no_seat`, and the five-node chain
  `cheap_validators_under_capped_operators_cannot_finalize_alone`). Absent validators without
  a seat still hold leader slots, so each costs an anchor timeout per turn until the boundary
  jails it: the chain slows, it does not stop.
- **Not closed for a party that names a fresh address per validator.** The operator is the
  payout address the registrant chooses (the table above said so for option (c), and it still
  holds): such a party is as many operators here as for the weight cap. Its seats cost
  `min_self_bond` each and join at the STK-23 rate, and the patient halt of the table above (a
  third of the seats after four epochs from a seven-seat genesis) is unchanged. *Corrected
  2026-11-29 (below): unchanged only where every honest operator runs one validator; where
  honest operators run several, rule (c) counts each once and the attack needs fewer bonds.*
  Closing it needs an identity the registrant cannot multiply, which no rule here has.
- **The price for one-operator networks.** A committee whose validators share an operator has
  one seat, which every quorum needs (`a_single_operator_committee_stops_without_its_seat_holder`).
  The stagenet generator (`infra/stagenet/gen.sh`) and the attacknet controller's lab genesis
  (`bins/attacknet-controller/src/lab.rs`) bond every validator from one address and are
  stake-weighted, and `xtask attacknet` does the same when run weighted: under this rule each
  has one seat, and stopping its first validator stops the network. They are not changed
  here. *Superseded 2026-11-29: the seat floor gives such a committee its first four voters
  as seats (`a_single_operator_committee_goes_on_without_one_validator`).*

### The 2026-11-28 commit this amendment replaces in part

The commit `2b2496f2` (review fix round, written by an agent on the wrong model and held for
this review) was checked line by line:

- **Kept:** a held tombstone weighs 0 on the chain (`uncapped_weights`, with the all-zero
  fallback), and `cap_operator_weights` counts only weight as an operator, so a zero member no
  longer drags the water-filling level to 0 and flattens every voter (`[9000, 5000, 3000, 0]`
  became `[1, 1, 1, 0]`; tests kept). The `seated` wording of STK-23 (members of the ending
  committee whatever their rank) is kept, with its test rewritten for the rule in force.
- **Reverted:** dropping the `max(1, …)` term of `entry_limit`. Without it no newcomer joins a
  committee of four to six seats, ever: a seven-seat chain that jails one validator never
  regrows, a jailed validator never returns (the commit changed
  `a_validator_that_misses_its_rounds_is_slashed_and_sits_out` to assert exactly that), and,
  with seats counted per operator, a chain of four to six operators could never admit another.
  That trades a two-boundary halt by a patient attacker under fresh addresses for a permanent
  freeze reached by ordinary outages, and nobody decided it. The two-boundary path is disclosed
  in STK-23 instead (`two_seats_that_serve_one_boundary_each_can_reach_past_a_third_of_six`
  measures it). For Eric: keep the growth term (this amendment) or accept the freeze.

### Evidence (2026-11-28)

Tests that pin the rule, with what the per-validator count (the rule before this amendment)
gives in the same test, so each states the failure it guards against:

- `crates/dag-bft/src/vertex.rs`: `absent_validators_of_one_operator_are_one_absent_seat`,
  `cheap_validators_under_capped_operators_add_no_seat`,
  `exactly_two_thirds_of_either_measure_is_short_by_one`,
  `a_single_operator_committee_has_one_seat`,
  `seated_refuses_what_would_make_a_threshold_vacuous`,
  `every_voter_seated_is_the_weighted_committee`,
  `quorums_over_a_seat_subset_overlap_in_more_than_the_faulty_seats`;
  `crates/dag-bft/tests/property_tests.rs`: `seat_subset_thresholds_are_safe_and_live`;
- `crates/staking/src/seats.rs`: `the_first_voters_of_an_operator_hold_its_seats_in_committee_order`,
  `a_cap_larger_than_any_operator_seats_every_voter`,
  `one_operator_is_one_seat_however_many_validators_it_runs`;
  `crates/staking/tests/committee_entry.rs`:
  `validators_of_one_operator_count_as_one_seat_for_the_entry_limit` (its body uses only the
  old API; with `MAX_SEATS_PER_OPERATOR` mutated to `usize::MAX`, one seat per validator as
  before, it fails),
  `a_patient_attacker_under_one_address_holds_one_seat`,
  `two_seats_that_serve_one_boundary_each_can_reach_past_a_third_of_six`,
  `seated_counts_the_ending_committee_whatever_its_rank`;
- `crates/node/src/state/committee_votes.rs`: the record's round trip and refusals, one seat
  per operator from the chain's own state, a single-operator committee, a tombstone's seat
  passing to its operator's next voter;
- `crates/node/src/consensus/bft/attest.rs`:
  `cheap_validators_under_the_partys_operators_never_make_its_checkpoint`;
- `crates/light-client/tests/finality_tests.rs`: `a_rotated_committee_counts_the_seats_its_record_names`,
  `votes_with_no_seat_are_refused_at_the_rotation_and_in_an_anchor`;
- `crates/node/tests/bft_staking_tests.rs` (real chains):
  `absent_validators_of_one_operator_cannot_halt_a_weighted_chain`,
  `cheap_validators_under_capped_operators_cannot_finalize_alone`,
  `a_single_operator_committee_stops_without_its_seat_holder`, and the seat checks added to
  `the_loader_refuses_a_committee_outside_its_bounds`;
- `xtask/src/genesis_check.rs`: `one_operator_spelled_three_ways_is_one_operator`,
  `ten_validators_of_five_operators_are_five_seats`,
  `an_operator_the_node_cannot_decode_is_refused`;
- vectors: CON-20 cases now carry each member's seat (35 cases), STK-24 has 8, in
  `spec/tests/consensus.json`, replayed by `consensus_conformance.rs` and `verify.ts`.

## Amendment 2026-11-29: the seat floor, and what rule (c) costs (dual-quorum review of `1cc9e157`)

The adversarial review of `1cc9e157` raised three findings. Each was checked against the code
and reproduced as a test before anything changed. Two were bugs that rule (c) brought in. The
third is a claim of the 2026-11-28 amendment that was true only in one case.

### Finding 1 (high): four validators of one operator admitted three newcomers at once

STK-23's `seated` had become a count of operators, and the refill term `MIN_COMMITTEE − seated`
changed unit with it. A committee whose eligible members shared fewer than four operators
therefore admitted `4 − operators` newcomers at one boundary, however many validators it held.
Take four validators of one operator, the shape `cargo xtask localnet`, `bft-devnet` and the
stagenet bond. Add three minimum-bond registrations under fresh addresses that never come
online. On `1cc9e157` the first boundary gave `7 members, 4 seats, 1 honest, seat quorum 3`
(`a_committee_of_one_operator_admits_one_newcomer_and_goes_on_without_it`, red:
`epoch 0: 3 absent newcomers`). On an equal-weight chain the same three are three of seven
validators, past `f` = 2. Either way nothing after that boundary is finalized, so the boundary
that would jail them never comes.

### Finding 2 (high): the floors count validators, and the dual quorum counts seats

S-033's keep (STK-11), the STK-13 exit hold and the STK-14 tombstone hold all count eligible
validators. With one seat per operator, ordinary exits and downtime jailing took a valid
committee to four or more validators but one to three seats, so `f_n` = 0: the state S-033 was
written to prevent. Measured on `1cc9e157` against seven operators, one of them running four of
ten validators:
- six whole-bond exits all start and leave `left: 1, right: 4`, one seat where four were
  expected (`whole_bond_exits_down_to_one_operator_still_leave_four_seats`, red);
- jailing at most `f_n` per epoch (so every boundary is still reached) at mainnet bonds gives
  the trace `[(7, 5, 8), (5, 4, 7), (4, 3, 6)]` (seats before, seats after, members after) and
  fails at `3 seats of 6 members` (`downtime_jailing_never_leaves_fewer_than_four_seats`, red).
  A first version of that probe at 10,000 bonds passed on the old code. The validators jailed
  first came back after their two-epoch term before the third boundary. At mainnet bonds,
  exactly `min_self_bond`, the downtime slash leaves a jailed validator ineligible for good.

### The fix: the seat floor (STK-24)

While fewer than `MIN_COMMITTEE` = 4 voters hold seats, further voters do: every operator's
second voter in committee order, then every one's third, and so on, until four hold seats or
every voter does (`maya_staking::operator_seats`, its reference in `maya-spec-ref` and
`verify.ts`). With `N` = 1 a committee then holds `max(operators, min(4, voters))` seats.
- **Four eligible validators are four seats.** Every floor that counts validators (S-033,
  CON-07) now keeps one seat fault, and the three voters beside a held tombstone (STK-14) are
  three seats.
- **STK-23's one argument counts the right units again.** `seat_count` of the staying members is
  `max(operators, min(4, members))`. So `entry_limit` refills by members below four (the CON-07
  unit), admits one newcomer from four members while fewer than seven operators remain, and
  `max(1, ⌊f_n(operators) ÷ 2⌋)` from seven operators. The review's proposed
  `entry_limit(seats, members)` gives the same numbers. One newcomer that never comes online is
  then within `f_n` of every committee of four or more eligible validators.
- **From four operators up the floor adds nothing.** Rule (c) holds exactly there, and every test
  and vector of the 2026-11-28 amendment with four or more operators is unchanged.
- **Single-operator networks** (stagenet, attacknet: one operator, seven validators) hold
  their first four voters as seats and go on with one of them offline.
- **Equal-weight chains** are unchanged in the engine, where every member holds a seat.
  STK-23 counts their seats the same way since 2026-11-28. That admits no more newcomers than
  counting validators did, and fewer where operators run several validators: forty validators of
  four operators admit one newcomer per boundary, where counted per validator they admitted six.
  Making that exact would need the staking crate to know the chain's weighting, a change to the
  staking record. Equal-weight chains carry no value (`genesis-check`), so the slower growth stays.

**Why round by round, not the heaviest voters first.** Mainnet bonds are exactly
`min_self_bond`, so committee order then follows validator ids, and an id is a hash a
registrant can grind. Seating the next voters in committee order would give every extra seat to
whoever ground the lowest ids: in a committee of two operators, three validators of one
address with ground ids would hold three of the four seats. Round by round, no operator holds
a third seat while another operator's second voter holds none.

**Not built:**
- *Every floor counted in operators* (the review's first suggestion). It keeps rule (c) pure,
  but the staking crate cannot tell a weighted chain from an equal-weight one, so exits on
  small equal-weight test networks would wait for nothing. It also does nothing for a genesis
  of fewer than four operators: the stagenet would still be one seat, halted by one fresh
  registration that never comes online.
- *Every voter a seat while fewer than four operators hold voters* (the review's simpler
  alternative). It has the same liveness, but an operator with many validators then holds as
  many seats. It also makes STK-23's argument unsafe: three operators of ten validators each
  would count thirty seats and admit four newcomers into a committee that then counts seven
  seats, `f_n` = 2.

**What the floor costs (for Eric):**
1. Below four operators an operator's second voter takes a floor seat, so two validators
   under one address can hold two of the four seats and stop finality by going dark: the
   two-boundary residual of STK-23, now also open to one address in that regime. Rule (c)
   alone left such a committee `f_n` = 0, where any one seat stopped it.
2. In a committee of two operators where one has a single voter and the other three or more,
   the other holds three of the four seats, a seat quorum. With two thirds of the weight (STK-16's cap does not bind below
   five operators) it finalizes alone, which one seat per operator never allowed (vector
   `seats-floor-two-operators-one-with-a-single-voter`).
3. S-033 counts validators, so an attacker holding many validators satisfies the floor while
   honest operators are jailed, at most `f_n` per boundary while the chain still finalizes,
   down to fewer than four operators, where items 1 and 2 apply. Under rule (c) alone the same
   path ended at `f_n` = 0. Counting S-033's floor in operators as well would close it; that is
   an option below, not built.

### Finding 3 (medium): rule (c) makes the fresh-address patient attack cheaper

Rule (c) counts an honest operator once however many validators it runs. An attacker that names
a fresh address per validator still holds one seat per validator. So wherever honest operators
run more than one validator, the patient attack (seats kept online until they pass `f_n`, then
dark) needs fewer bonds. Measured (`honest_operators_running_several_validators_make_the_patient_attack_cheaper`):
seven honest operators with three validators each are seven seats, and the attacker passes `f_n`
after four boundaries with four minimum bonds (`4 of 11 seats`). Counted per validator the same
committee is 21 seats: STK-23 gives the attacker `15 of 36` after four boundaries, and no fewer
than 11 bonds can pass `f_n`. The 2026-11-28 amendment's "the patient halt … is unchanged" holds
only where every honest operator runs one validator. It is corrected above, in DECISIONS.md and
in STK-24. Rule (c) does not close review findings 1 and 2 of 2026-11-25 for an attacker that
uses fresh addresses, and no document here says it does. Operator spoofing is no other route:
the node registers with the signed sender as operator (`staking_exec.rs`), so fresh addresses
are the only way to multiply seats, at `min_self_bond` each and the STK-23 rate.

**Options for Eric (none built):**

| Option | What it changes | What it costs |
|---|---|---|
| per-operator cap `N` > 1 | an honest operator running several validators keeps up to `N` seats, so the fresh-address attack needs more bonds; a flood under one address stays bounded at `N` | `N` = 1 was chosen so one operator never holds more than the one seat fault of a five-seat committee; `N` = 2 gives that up |
| a seat price: a seat bond above `min_self_bond`, or a stake floor at election | each fresh-address seat costs more | economics; a floor that moves with `W` lets a heavy party push small honest seats out (option (b) of the 2026-11-25 table) |
| newcomer probation: no seat (and optionally weight 0) in a validator's first committee epoch | STK-23's never-online guarantee at every committee size, since an absent newcomer is jailed before it ever holds a seat | a new consensus rule; a newcomer's first epoch adds no fault tolerance |
| S-033's floor counted in operators too | downtime jailing cannot take a committee below four operators, which closes cost 3 above | down validators the floor keeps stay seated and unpaid |
| keep the seat floor or drop it | dropping it restores rule (c) exactly below four operators | findings 1 and 2 come back: `f_n` = 0 below four operators, a permanent halt for one absent newcomer |

### Evidence (2026-11-29)

Red first, on the `1cc9e157` sources with the new tests (`cargo test -p maya-staking --test
committee_entry --test committee_exits -- --nocapture`, then `--no-fail-fast --test
committee_exits`):
- `committee_entry`: `FAILED. 11 passed; 1 failed`, with
  `seat floor, one operator: epoch 0: 7 members, 4 seats, 1 honest, seat quorum 3` and
  `epoch 0: 3 absent newcomers`;
- `committee_exits`: `FAILED. 6 passed; 2 failed`, with `left: 1` / `right: 4` and
  `epoch 2: 3 seats of 6 members (trace [(7, 5, 8), (5, 4, 7), (4, 3, 6)])`.

Green with the seat floor (`cargo test -p maya-staking --no-fail-fast`): `ok. 11 passed` (lib),
`ok. 12 passed` (`committee_entry`), `ok. 8 passed` (`committee_exits`), `ok. 6 passed`,
`ok. 14 passed`. Measured: `seat floor, one operator: epoch 0: 5 members, 4 seats, 3 honest,
seat quorum 3`. Jailing: `[(7, 5, 8), (5, 4, 7), (4, 4, 6), (4, 4, 5), (4, 4, 4), …]`. Patient
attack: `per operator 4 of 11 seats after 4 epochs; per validator 15 of 36 after 4 epochs, at
least 11 bonds`.

Tests:
- `crates/staking/src/seats.rs`: `the_seat_floor_seats_further_voters_until_four_hold_seats`,
  and `the_seat_floor_on_every_small_committee`, which checks every committee of up to six
  members over up to four operators, with one and two seats per operator, against the count
  `max(rule (c), min(4, voters))` and the round order;
- `crates/staking/tests/committee_entry.rs` and `committee_exits.rs`: the four tests named
  above;
- `crates/node/src/state/committee_votes.rs`: `a_committee_of_one_operator_holds_four_seats`
  (was `a_committee_of_one_operator_has_one_seat`) and
  `an_absent_newcomer_beside_one_operator_cannot_stop_a_quorum`;
- `crates/node/tests/bft_staking_tests.rs`, with the node's capped weights and the engine's
  quorum checked before every boundary: `absent_newcomers_beside_one_operator_never_stop_a_quorum`,
  `exits_down_to_one_operator_leave_a_live_committee`,
  `downtime_jailing_leaves_a_committee_that_survives_one_seat_offline`. On real chains:
  `absent_cheap_seats_join_one_per_epoch_beside_a_one_operator_equal_weight_genesis` and
  `…_weighted_genesis` (new; the absent seats now register from three funded fresh addresses
  in all four variants), and `a_single_operator_committee_goes_on_without_one_validator` (was
  `a_single_operator_committee_stops_without_its_seat_holder`);
- `crates/dag-bft/src/vertex.rs`: `a_single_operator_committee_has_one_seat` is now
  `one_seat_of_four_voters_is_in_every_quorum_and_every_support`, the same engine arithmetic
  over a seat subset the node no longer freezes for four voters;
- vectors: STK-24 has 15 cases (seven for the floor), CON-20's two one-seat cases are renamed
  `quorum-one-seat-of-four-voters-*`. `spec-vectors` changed only `consensus.json` and
  `-- --check` exits 0. `node spec/verifier-ts/verify.ts` gives `"consensus":50` cases,
  `0 mismatches`; with its floor mutated to 1 it gives `7 mismatches`.

Consensus-visible: the seats frozen in `k:cmw` change for every committee whose voters span
fewer than four operators. This is part of the same re-freeze.

## Amendment 2026-12-06: refill slots only for proven-live newcomers (owner decision 2026-11-30 #22), and the seat waiver of a one-operator launch

### What decision 22 says, and which slots it touches

Decision 22: STK-23's refill lets never-online newcomers fill seats; refill only from candidates
with proven liveness ("they attested through the last epoch"). `entry_limit(seated)` has two
terms, and the decision is read as touching only one of them:

- the **growth slots**, `growth_limit(seated) = max(1, ⌊⌊(seated − 1) ÷ 3⌋ ÷ 2⌋)`: half the seat
  faults the committee tolerates. From seven seats up the fault budget covers a growth newcomer
  that never comes online; below seven the `max(1, …)` term is the price already disclosed in
  STK-23. These stay open to any newcomer, or the committee could never grow at all.
- the **refill slots**, what `MIN_COMMITTEE − seated` adds past the growth term when the
  committee holds fewer than four seats. The fault budget covers none of them: this is the term
  that once let three never-online newcomers hold three of four seats. Decision 22 closes these
  to newcomers without proven liveness.

### Why no newcomer can prove liveness today, and what the chain does about it

Only members of the ending committee sign checkpoint attestations (ADR-038), and a member of the
ending committee is never a newcomer to the next one. Anchor participation (STK-11) is counted
from headers, again only for members. So no consensus-visible record shows that a validator
outside the committee is online, and under the decision's own definition no newcomer is proven
live. The node therefore passes an empty liveness set (`staking_exec.rs`,
`Participation::proven_live = Some(∅)`), and the refill slots stay empty: on the chain at most
`growth_limit(seated)` newcomers join per boundary. A committee below four seats regains one seat
per boundary instead of all at once. This is the strict form, in force from genesis, following
the decisions file's rule "strict at genesis, relax later by schedule": a later liveness source
admits more newcomers than today, so adding it loosens the rule, and loosening needs its own
activation height but no fight over value already at risk.

### The liveness source: open, two candidates (owner question)

| Candidate | How it proves liveness | What it costs |
|---|---|---|
| **probation seat** (recommended) | a newcomer serves its first committee epoch with weight 0 and no seat, like a held tombstone (STK-22); its anchor participation, already counted from headers, decides at the next boundary whether it is proven live | no new transaction kind, signing domain or state prefix; a new committee rule and vectors. Open sub-question: whether a probationer leads anchor slots. If it does, a dark probationer costs its anchor slots every epoch it is held; if it does not, its liveness has to be judged on something other than anchor slots (for example, its votes) |
| **signed liveness action** | a newcomer signs a recent block id in a transaction; a fresh signature is the proof | a registry number (transaction kind), a signing domain, and a record of recent block ids in state for the check; proves that a key signed, not that a node is following the chain |

Either one fills the set `staking_exec.rs` passes today as empty; the staking crate's gate
(`maya_staking::admit`) already takes any set. Neither is built.

### The seat waiver of a disclosed one-operator launch (STK-17, STK-25)

Merging #704 (decision 3: the operator floor binds at the format-freeze height; before it, one
operator may run the chain if the genesis names it) into this PR met STK-17's seven-seat rule: a
stake-weighted value-bearing genesis needs its bonds' operators to hold seven seats, and the seat
floor gives one operator four. The disclosed one-operator genesis that decision 3 allows was
refused ("operators hold 4"), and two tests went red
(`genesis-ceremony` `a_one_operator_launch_names_its_operator_and_its_freeze_height`, `xtask`
`one_disclosed_operator_passes_and_an_undisclosed_one_fails_the_cap`). The seven seats are now
waived in exactly the case the operator floor is: before the freeze height, one distinct operator
bonded, and `single_operator` naming it (`launch_phase::one_operator_launch`). Seats under one
party protect nothing against that party, and requiring seven would only make the genesis invent
operators, which decision 3 refuses. The seven validators (C5) still bind. The node checks the
seats after the operator floor, so an undisclosed one-operator genesis is told to name its
operator. `xtask genesis-check` applies the same waiver.

### Evidence (2026-12-06)

- `crates/staking/tests/committee_liveness.rs`: the gate for any set, plus
  `the_cap_limits_how_many_unproven_newcomers_join_not_where_they_rank` and
  `an_unproven_newcomer_ranked_first_still_leaves_the_refill_slot_to_a_live_one`.
- `crates/node/tests/bft_staking_tests.rs`: `a_never_online_newcomer_takes_no_refill_slot_on_the_chain`
  (a one-seat chain and three absent registrants: one joins, not three) and
  `a_disclosed_one_operator_weighted_launch_is_not_refused_for_its_seats`.
- `crates/node/src/genesis/launch_phase.rs`:
  `the_one_operator_launch_holds_before_the_freeze_height_and_ends_at_it` (accepted at `F − 1`,
  not at `F`).
- Vectors: STK-23's `committee_entry` cases in `spec/tests/consensus.json`, replayed by the node
  (`consensus_conformance.rs`, against `maya_staking::admit` with the node's arguments) and by
  `spec/verifier-ts/verify.ts`.

Consensus-visible: the next committee changes at every boundary whose staying members hold fewer
than three seats and that has more than one newcomer outranking the rest. Part of the same
re-freeze.
