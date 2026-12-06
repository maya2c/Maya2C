# ADR-028: Staking — bonded committees, slot-counted liveness, evidence-based slashing

**Status:** Accepted
**Date:** 2026-09-27
**Implements:** ADR-016 launch blocker 2; Master Prompt 4 §9

## Context

ADR-027 put DAG-BFT in the node with a fixed genesis committee. Master Prompt 4
§9 asks for registration with a minimum post-quantum bond, active-set
selection, delegation, epoch rewards, and slashing with on-chain evidence for
double-signing and downtime, tested with 1,000 validators under Byzantine
faults. Master Prompt 18 asks for concentration metrics each epoch.

## Decision

### Rules in a dependency-free crate

`crates/staking` (`maya-staking`) is a pure state machine, like
`ledger-math`, `dex`, `governance` and `fee-market`: every operation returns
the balance movements (`Effect::Debit | Credit | Burn`) for the node to apply,
or refuses and changes nothing. No dependencies, so Kani can compile it
(`src/proofs.rs`). Conservation — `debits + reward pools == held + credits +
burns` — is checked after every one of the scenario test's steps.

| rule | value (devnet defaults; mainnet from Master Prompt 18) |
|---|---|
| minimum self bond | 1,000 |
| committee | top `max_validators` (100) eligible by total stake, ties by id |
| unbonding delay | 7 epochs; funds stay slashable while waiting |
| double sign | 50 % of self bond, delegations and unbonding funds; tombstoned, id retired forever |
| downtime | < 50 % of led slots committed → 1 % slashed, jailed 2 epochs |
| rewards | pro rata by stake; commission first, then self bond and delegators pro rata; dust burned |

Equal-weight voting among members: the committee is chosen by stake, but each
member holds one vote in the engine. Stake-weighted quorums would need a
weighted `Committee` in `maya-dag-bft`; recorded here as the known gap between
"chosen by stake" and "weighted by stake".

### Liveness from headers, not from a new field

Participation must be something every node computes identically and a
replaying node can check. The block header already carries the seal (ADR-027:
epoch and anchor round), and the leader of an even round is
`committee[(round / 2) mod n]`. So the per-block staking pass counts, for each
block, the slot it filled and every slot skipped since the previous block. A
skipped slot is one its leader's anchor never committed. No header change, no
unsigned system transaction, and the counts are a function of the chain.

Counting uses the epoch's committee as recorded (`k:cmt:<epoch>`), not the
live `active` list: a tombstone mid-epoch removes a validator from `active`
but not from the leader schedule the engine is running.

### Evidence is the gossip it came from

`StakingAction::ReportEquivocation` carries two `Propose` frames exactly as
gossiped. *(Superseded by ADR-155 item 1: it now carries two signed vertex
headers, spec CON-18; whole frames are refused at decode. See the amendment
below.)* The state machine decodes them, loads the named epoch's committee and
keys, and re-verifies both ML-DSA signatures. Anyone may submit. Committees are
kept for the unbonding window, which is exactly how long evidence can still
reach an offender's funds.

### Registration proves key possession

A registration carries the validator key's signature over the sender's
address. Without it anyone could register someone else's key.

### State

One record `k:state` (the whole staking state), `k:key:<id>` per validator,
`k:cmt:<epoch>` per epoch, folded as state layer 15 ("maya staking state root
v1") between IoT and Stateless. Present only when genesis configures staking,
so no existing root moves. Held value is in the conservation equation; burns
credit the fee sink (supply conserved, circulation falls).

### Epochs and the engine

Every `epoch_blocks` blocks the pass ends the epoch. After inserting that
block, each node's driver reads the new committee from state and replaces its
engine; a key outside the new committee runs as an observer. Every node does
this after the same block. An epoch that would leave no eligible validator
keeps the previous committee — the chain halting forever is worse than a
committee governance must then repair.

## What this does not do

- **No reward source.** Pools are passed as zero until the fee market is on
  (ADR-016 blocker 3).
- **Equal-weight votes** among a stake-chosen committee (above).
- **One record** for the whole state: linear rewrite per change. Fine at
  1,000 validators; revisit before 10,000.

## Evidence

- `crates/staking/tests/scenario.rs` — 1,000 validators, 30 epochs, random
  joins, delegations, unbonds, refused operations, double-signs and downtime;
  conservation and committee rules after every step.
- `crates/node/tests/bft_staking_tests.rs` — five real chains: a registration
  joins the committee at the boundary (largest stake first) on every node;
  evidence tombstones a genesis validator and burns half its bond; the chain
  keeps finalizing with each new committee.

## Addendum 2026-10-26: stake added in an epoch earns from the next

**Reward eligibility.** Self bond and delegations added during epoch E
(`register`, `bond_more`, `delegate`) are held in `pending_self` /
`pending_delegations` and earn nothing for E. `end_epoch` pays on the earned
stake only, then clears the pending maps, so that stake earns from E+1.
`unbond` and `undelegate` take pending stake first. `slash` cuts pending at
the same rate as earned stake. Committee ranking and vote weight still use
total stake, including pending.

**Record version 2 -> 3.** The staking record now encodes the two pending
maps. This is a hard fork of the state encoding. Version 2 records are refused,
not migrated. It rides the pre-mainnet re-genesis: any network still on
version 2 (the testnet included) is re-genesised with this binary, not
upgraded in place. Genesis clears pending after the bond
registrations, so genesis bonds earn from epoch 0.

## Amendment 2026-11-24: every double-sign is slashable, every penalty is in the genesis id, and a mainnet starts with seven seats

Eric 2026-11-24 (the recommended options of the 11-24 audit decisions, each to be
presented as a guarantee).

**CON-05: an attestation double-sign costs what a proposal double-sign costs.** A block
attestation (ADR-038) signs `(epoch, height, block)`; two of them by one committee member
for two blocks at one height are what two conflicting checkpoints are made of. Before
this, the node saw such a pair and could only report it: the on-chain verifier accepted
two `Propose` frames and nothing else. `ReportEquivocation` now also accepts two
attestation frames. No wire change: an attestation frame starts with `0xA7`, which no
engine frame does, so the evidence names its own kind and a pair of one kind can never be
read as the other. The pair must name one epoch, one height, one committee index and two
blocks, and both signatures must verify against that index of the epoch's frozen
committee. The validator is then slashed `double_sign_slash_bps` and tombstoned, exactly as
for proposals (STK-15). Keeping the pair as a file the operator can submit is the node-local
part, in the consensus hardening PR (#686).

**Written staking rules (ceiling rows S1, S2, S4, S9, S13).** `unbonding_epochs`,
`double_sign_slash_bps`, `downtime_slash_bps`, `downtime_threshold_bps`, `jail_epochs` and
`max_commission_bps` came from `Params::DEVNET` whatever the genesis said, and none reached
the genesis id. `bft.staking.rules` now names all six, each required, no unknown field, and
folds them into the id (`"maya2c genesis staking rules v1"`, STK-18). A genesis without the
section keeps its id and the compiled values, so every test and testnet genesis is
unchanged. The ceremony writes the section on every value-bearing chain, as literals
(`LAUNCH_STAKING_RULES`), so a later change to the devnet defaults cannot move a mainnet;
today they equal the values the node has always run, and a ceremony test pins that.
`cargo xtask genesis-check` and the node both refuse a value-bearing genesis without them,
and `genesis-check` also refuses any value other than `LAUNCH_STAKING_RULES` (review of
PR #704): the node bounds them only loosely (`Params::is_valid`), so a hand-written mainnet
genesis with a zero slash or a one-epoch evidence window would otherwise pass the launch gate.

**C4 and C5: committee bounds the node enforces itself.** A genesis naming more validators
than `max_validators` is refused on every chain. A value-bearing genesis (chain id
containing `mainnet`, the ceremony's rule) is refused with fewer than seven validators
(`MIN_VALUE_BEARING_VALIDATORS`; seven seats survive two faults) or without a staking
section and its written rules. The ceremony's `MIN_LAUNCH_VALIDATORS` is now that same
constant, so the tool and the node cannot disagree. STK-17.

Tests: `an_attestation_double_sign_is_slashed_at_the_proposal_rate`,
`the_staking_rules_are_part_of_the_genesis_id_and_are_the_rules_run`,
`the_loader_refuses_a_committee_outside_its_bounds` (`crates/node/tests/bft_staking_tests.rs`);
`unwritten_staking_rules_fail`, `staking_rules_other_than_the_launch_values_fail`
(`xtask/src/genesis_check.rs`);
`mainnet_needs_seven_validators_a_testnet_does_not`,
`the_launch_rules_are_the_values_the_node_has_always_run`
(`bins/genesis-ceremony/src/committee.rs`).

Open, raised with Eric (not covered by the 2026-11-24 decisions): whether
`unbonding_epochs = 7` (seven 3,600-block epochs, about seven hours at one block a second)
is the evidence window mainnet wants. Committee records are pruned after
`unbonding_epochs + 1` epochs (`staking_exec.rs`), after which proposal and attestation
evidence is refused ("no committee on record"), so a validator can double-sign, unbond and
be beyond reach about eight hours later, and a checkpoint older than that has no slashable
stake behind it. Cosmos Hub unbonds over 21 days; Ethereum's withdrawal delay is about 27
hours or more. Changing it is one line each in `LAUNCH_STAKING_RULES`, the `genesis-check`
copy and `xtask/src/proving.rs`, before genesis.

## Amendment 2026-11-24 (third round): evidence is admissible for exactly the unbonding period

Eric 2026-11-24, third round, decision 4: double-sign evidence stays valid for the whole
unbonding period. Before this the window was a side effect of pruning: evidence was
refused once its committee record was gone, `unbonding_epochs + 1` epochs later, and in
the last of those epochs the stake that left in the offence epoch had already been
released, so the evidence still landed but no longer reached it.

**The rule (STK-21).** Evidence of an offence in epoch `e` is admissible in epochs
`e ..= e + unbonding_epochs − 1` and refused outside them (`EvidenceOutsideWindow`), a
future epoch included. It is checked in the staking state machine itself
(`Staking::report_double_sign`), the one path the node takes. **The guarantee:** stake
that backed epoch `e` and starts unbonding in epoch `e` or later is released at the
boundary into `e + unbonding_epochs` or later, after every transaction of that boundary
block (`stage_block` runs transactions before `settle_staking`). Evidence filed in any
admissible epoch therefore reaches every such stake, unbonding funds and delegations
included: unbonding does not escape evidence filed in time.

**Retention.** Everything verification reads outlives the window. `k:cmt:<epoch>` is
kept one epoch past it (deleted at the boundary into `epoch + unbonding_epochs + 1`, as
before, so no state root moves on that account). `k:key:<id>` is never deleted.
Evidence carries its own signed frames (vertices, or attestations naming their block
hash) and reads no header or body, so block pruning (invariant 27) removes nothing it
needs. A validator whose funds are still unbonding keeps its record (`end_epoch`), so it
is never `UnknownValidator` inside the window.

**Not changed: the length.** `unbonding_epochs` stays 7 in `LAUNCH_STAKING_RULES`, the
`genesis-check` copy and `xtask/src/proving.rs` (7 × 3,600 blocks; at one block a second,
seven hours). The decision ties the evidence window to the unbonding period; it names no
new period, and a new period is an economics decision. The window now moves with it: one
value in those three places, before genesis, changes both.

Tests: `evidence_filed_in_the_last_epoch_of_the_unbonding_period_reaches_the_unbonded_funds`,
`evidence_older_than_the_unbonding_period_is_refused`,
`evidence_naming_an_epoch_not_yet_reached_is_refused` (`crates/staking/tests/offender_unbond.rs`);
`evidence_reaches_an_unbonded_validator_until_the_unbonding_period_ends`
(`crates/node/tests/bft_staking_tests.rs`, five real chains, a two-epoch period).

## Amendment 2026-11-30: evidence is two signed headers (ADR-155)

`ReportEquivocation` no longer carries two gossiped `Propose` frames. Two
full-batch proposals made a report larger than the transaction cap, so the
offence could not be filed. Each half is now a signed vertex header, `0x01 ‖
epoch ‖ round ‖ author_u32 ‖ timestamp_ms ‖ parents_root ‖ batch_root ‖
sig_len ‖ sig`, at most 101 bytes plus the largest validator signature; the
vertex digest the signature covers is computed from the header alone. The
state machine still loads the named epoch's committee and keys and re-verifies
both signatures. Layout and bounds: spec CON-18; decision: ADR-155 item 1.

## Amendment 2026-12-06: a launch unbonds over 833 epochs (owner decision 23)

Owner decision 2026-11-30 #23 answers the open question above: a value-bearing launch
writes `unbonding_epochs = 833`. Of the two candidates (505 and 833) it is the longer
evidence window. Since the third-round amendment that window is the unbonding period
itself (STK-21), and shortening it later is a safe upgrade, while lengthening it after
stake has left is not. At 3,600-block epochs and one block a second that is 2,998,800
blocks, about 34.7 days (arithmetic, not a measurement).

**One constant, not three copies.** `maya_staking::LAUNCH_UNBONDING_EPOCHS` holds the value.
The ceremony's `LAUNCH_STAKING_RULES` reads it through
`custom_l1_node::genesis::StakingRules::LAUNCH_UNBONDING_EPOCHS`. `xtask genesis-check`
reads it directly (xtask already links `maya-staking` for the seat rule). `xtask/src/proving.rs`
now serializes genesis-check's `LAUNCH_STAKING_RULES` instead of restating six literals. So
the rehearsal, the gate and the ceremony cannot drift apart. `Params::DEVNET` keeps 7,
because devnets and tests need unbonding to finish.

**The light client's trusted period** follows from the same value:
`TrustPolicy::for_unbonding(unbonding_epochs, epoch_blocks)` trusts `unbonding_epochs − 1`
epochs of blocks, the window the node's rejoin guard uses (`rejoin::fresh_epochs`), and
`TrustPolicy::launch(epoch_blocks)` applies it at the launch constant (832 × 3,600 blocks).
`genesis-check`'s launch-window rule now uses the genesis's own period less one epoch,
matching the node's time window since the third-round amendment (it used 7 whole epochs).

**What the node does not do.** The node still accepts any `unbonding_epochs` in
`1 ..= 2³²` (STK-18). Mainnet is held to 833 by the launch gate, not by consensus, as every
other launch staking value is. The longer period also keeps 834 `k:cmt:`/`k:cmw:` committee
records in state instead of 8 (retention is `unbonding_epochs + 1` epochs). That count is
arithmetic; their size at mainnet committee sizes is not measured.

Tests: `decision_23_evidence_of_epoch_1_lands_at_epoch_833_and_not_at_834`
(`crates/staking/tests/offender_unbond.rs`);
`decision_23_the_launch_unbonding_period_is_833_epochs_and_valid` (`crates/staking/src/params.rs`);
`staking_rules_other_than_the_launch_values_fail`, which now refuses 505, 7 and 834, and
`a_launch_past_the_unbonding_window_of_the_genesis_timestamp_is_refused` (`xtask/src/genesis_check.rs`);
`decision_23_a_launch_unbonds_over_833_epochs` (`bins/genesis-ceremony/src/committee.rs`);
`decision_23_the_launch_trusted_period_is_one_epoch_short_of_833`
(`crates/light-client/tests/finality_tests.rs`).
