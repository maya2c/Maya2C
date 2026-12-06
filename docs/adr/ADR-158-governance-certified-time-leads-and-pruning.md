# ADR-158: Governance windows in certified time, leads measured where they bind, and settled-proposal pruning

- **Status:** accepted, 2026-12-01. Lands before genesis with the re-freeze, on PR #500.
- **Decision owner:** Eric, owner decisions 2026-11-30 #15, #16(a)(b) and #17. The storage-fee amount and the prune window length below are proposed values that still need his sign-off.
- **Related:** PR #733 (the window constants, which this ADR does not set), ADR-082 (upgrade levers, the governance and council leads, the settlement index amendment of 2026-11-13), ADR-027 (DAG-BFT), ADR-063 (median time past), invariant 34, spec/03 GOV-1..GOV-6.

## Context

PR #500 sets the governance floors for the canonical 1 s block: a two-hour vote (`MIN_VOTING_BLOCKS` 7,200), a four-hour exit window (`MIN_TIMELOCK_BLOCKS` 14,400). Three problems were left:

1. **Windows counted in blocks shrink when blocks come faster.** A vote is two hours only while blocks come at one a second. At the block rate a loaded network can reach, the same 7,200 blocks closed in about 80 minutes. The windows exist so that people who disagree have time to notice and to leave. A window that gets shorter under load protects them least when it matters most.
2. **The end-to-end response was slow because of how the leads were measured.** A council suite sunset needed its *announcement* to be `COUNCIL_SUNSET_LEAD_BLOCKS` (41.6 days) away, and then the migration window (30 days) on top: 71.6 days in total, although the lead already contains the migration window. A governance upgrade had to clear `MIN_UPGRADE_LEAD_BLOCKS` from the proposal's `expires_after`, so the grace period was added to every activation: 47.6 days at the floors with the 17.4-day grace this ADR was written against, and 31.4 days with the 100,000-block grace PR #733 keeps (2026-12-05). Measuring from `executable_from` removes the grace from the sum whatever its length.
3. **Settled proposals were never deleted.** Every `g:prop:` record and every ballot stayed under the state root forever, and nothing charged for the bytes.

## Decision

### 1. Two bounds per window (decision 15)

Each window (the vote, the timelock and the grace) has a **height bound** and a **certified-time bound**, and it is over only once **both** have passed (GOV-1).

- **Certified time** is the block header's timestamp in seconds. Under DAG-BFT, `consensus::bft::builder` sets it to the median proposal time of the committed sub-DAG's certified vertices, clamped never to run behind the parent. It is read from signed vertices, so every node derives the same value. The median is taken over every certificate in the committed sub-DAG, several per author across rounds, not over distinct authors: f faulty authors can move it anywhere inside the range of honest vertex times, but not outside it, as long as honest certificates are a majority of the sub-DAG. The block id covers the header, and the checkpoint signs the block id, so a node catching up checks the same timestamp. No local clock is read anywhere.
- **The time bound** is the opening block's certified time plus the window length at `NOMINAL_SECONDS_PER_BLOCK` = 1. At the canonical rate the two bounds coincide.
- **Why both, and not time alone.** If blocks come faster than one a second, the height arrives first and the time holds the window open. That is the fix. If the chain halts and restarts, or runs slowly, the time arrives first and the height holds the window open. With time alone, a chain that halted for a day would restart with every window already over. With both, a window is never shorter than either reading of it. Under proof-of-work, where a miner chooses the timestamp within ADR-063's median rule, a forward-dated timestamp shortens the time bound: at worst it collapses a window to its height bound, and it can never take it below that.
- **Indexing.** The height index (`g:due:`, ADR-082 amendment 2026-11-13) is unchanged. When a proposal comes due by height and its time bound has not passed, the end-of-block pass files it under `g:tdue:<time u64 BE><id>`. The first block whose certified time reaches that key settles it. A proposal holds at most one time key, and only while its height has passed and its time has not, so the pass still costs what is due. The in-crate test `the_indexed_pass_matches_the_full_scan_when_blocks_are_fast_or_slow` checks that this settles exactly what visiting every proposal every block settles, at two blocks a second and at one block every two seconds.
- **The vote-then-sell guard gets a time half (GOV-2).** A vote already requires the voter's lock to reach `executable_from`. When blocks come fast, that height arrives before the execution's certified time, and the voter could withdraw and sell before the decision binds. A vote therefore raises `LockRecord.hold_until` to the proposal's `executable_at`, and an unlock is refused until both the height and the certified time are reached.
- **Selection and import agree.** `StateDB::stage_block` takes the time from the header for every apply path. The BFT builder selects transactions with the timestamp it will seal, so a vote or an unlock near a bound is kept or dropped the same way on both paths. A context built without a header has time 0, and then no window reads as over: this errs long, never short.

### 2. Each lead is measured where it binds (decision 16(a)(b))

- **(a) The council lead runs to the sunset height (GOV-3).** Every sunset height in a council `SunsetSuites` action must be at least `COUNCIL_SUNSET_LEAD_BLOCKS` after the block that executes it, and the announcement may be the next block. The lead is still derived as the vault's longest delay plus the migration window (H3), so a vault frozen by the announcement can still finish its withdrawal and migrate before the sunset. End to end this takes 41.6 days instead of 71.6.
- **(b) The governance lead runs from `executable_from` (GOV-4), and never from before the pass is public.** At proposal and at execution, the activation must clear `MIN_UPGRADE_LEAD_BLOCKS` from `executable_from`, the first height the decision can bind. The block that closes the vote checks it again from its own height, and a pass that fails expires there; at execution the activation must also lie after the executing block. Together: activation ≥ max(`executable_from`, close height) + lead. At one block a second or slower the close comes before `executable_from` and the second check never binds. When blocks come faster, the time bound holds the close back, and with a long vote it can fall after `executable_from` (once the block rate exceeds 1 + T/V): counted from `executable_from` alone, an activation one block after the predicted execution would then have left operators about r·T blocks, hours rather than 30 days, after the result became public. A proposal executed later than `executable_from` only because its certified time had not yet come does not expire for that alone. At the floors this takes 30 days plus six hours instead of 47.6 days.
- **Not in this ADR:** decision 16(c), the emergency path that may only sunset a broken suite. It is a separate change.

### 3. A storage fee, and pruning behind an activation (decision 17)

- **Fee (GOV-5).** Opening a proposal debits `PROPOSAL_STORAGE_FEE` besides the deposit and credits it to the fee sink. Supply is unchanged and circulation falls. Settling or cancelling returns the deposit and never the fee. The fee is compiled, not governed, so no vote can make proposing free. **Proposed amount: one coin**, a tenth of the default deposit. It is an economics amount and needs the owner's sign-off before genesis.
- **Pruning (GOV-6).** A proposal that settles or is cancelled at height `h` is filed under `g:prune:<h + SETTLED_PROPOSAL_PRUNE_BLOCKS><id>`, from genesis. From the governance prune activation height, the end-of-block pass deletes each due proposal's ballots, then its record and its key. It deletes at most `MAX_PRUNED_RECORDS_PER_BLOCK` (256) records per block, in key order. A proposal with more ballots than the budget allows is finished by later blocks.
  - **Window, proposed:** 2,592,000 blocks, 30 days at 1 block/s.
  - **Activation:** `GOVERNANCE_PRUNE_ACTIVATION_HEIGHT = u64::MAX`, so pruning is dark. The decision is to activate it at the format-freeze height. Wiring it to the genesis format-freeze field is one line in `Chain::context_at`, and it waits for that field to reach master. The measurement of `apply_block` at 100k and 1M governance records comes first, and it is MISSING.
  - **Why the index is written from genesis:** when pruning activates, every proposal settled since block 0 is already on the schedule, and no scan of history is needed.
  - **What pruning removes:** the records leave the state root under a rule published at genesis. The blocks that carried every proposal and vote stay in history.
  - **The written promise it meets:** spec/11 R13, "No record leaves the state except under a rule published at genesis, or into the permanent graveyard." GOV-6 is that published rule; the graveyard (hook X22) is reserved and is not needed for it.

## Format changes (pre-genesis; nothing deployed reads the old forms)

| Record | Before | After |
|---|---|---|
| `g:prop:` `ProposalRecord` schedule | 4 heights | 4 heights then 4 certified times (`opened_at`, `voting_closes_at`, `executable_at`, `expires_at`) |
| `g:lock:` `LockRecord` | amount ‖ unlock_height (40 B) | amount ‖ unlock_height ‖ hold_until (48 B) |
| `g:tdue:<time BE><id>` | — | new, empty value |
| `g:prune:<height BE><id>` | — | new, empty value |
| proposal leaf domain | `maya-governance proposal leaf v2` | `maya-governance proposal leaf v3`; v2 retired in spec/11 |

No devnet or testnet state written before this change decodes under it: `g:lock:` and `g:prop:` records fail decode in the conservation guard. The launch regenesis (DECISIONS.md) is what makes that acceptable.

The spec vectors do not populate the governance layer (spec/03 Gaps), so no vector changes.

## Consequences

- Governance windows now depend on header timestamps. Under DAG-BFT those are certified. Under proof-of-work they are bounded only from below (ADR-063), so a forward-dated timestamp can collapse a window to its height bound, never below it: no window is shorter than it was before this ADR.
- Operators always have the full upgrade lead from the block that made the passed vote public. A proposal executed late within its time-gated window is not expired for that alone; one whose vote closed so late that the lead no longer fits expires at the close, with its deposit returned.
- A queued proposal can wait inside its grace (the height bound) while certified time catches up. It expires only once both the height and the time bound of the grace have passed.
- The end-of-block pass settles at most `MAX_SETTLED_PER_BLOCK` (128) index keys per block, height index first and then the certified-time index, in key order. The time index has no per-key cap and a header time can jump many seconds, so this is what bounds the pass. A key past the budget is settled by the next block: late, never early. Because the state stays `Voting` until that pass runs, a proposer cannot cancel once the vote's window is over in both bounds.
- Pruning, the fee amount and the prune window are not final until the owner signs off on the amounts and the freeze-height measurement exists.
