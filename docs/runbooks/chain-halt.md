# Runbook: Chain halt (liveness failure)

**Symptom.** `ProductionStalled` fires: no block imported for 150 s.

**Check.** Is it this node (see fell-behind) or everyone? Check two independent explorers or operators.

**Act.** If network-wide: coordinated restart from an agreed height and state root (docs/runbooks/coordinated-restart.md).

**Rehearsal.** rehearsed: `crates/node/tests/coordinated_restart_rehearsal.rs`

## DAG-BFT: the committee itself cannot form a quorum

**Symptom.** Every honest node is up and connected, rounds stop advancing,
and `get_bft_status` shows the same `committed_round` everywhere. Usually
one or more committee members have stopped answering for good. Under
equal-weight voting that can be cheap registrations that never came online
(ADR-039).

**Why a restart does not help.** Each node rebuilds the same committee from
the same state, so the same absent members still hold their seats.
Downtime is judged only at an epoch boundary, and a halted chain never
reaches one.

**Act, today.**
1. Confirm, through at least two operators, the last block every honest
   node holds and its state root.
2. Find the absent members: compare the committee
   (`get_bft_status`.`committee`, and the epoch's `k:cmt:` record) with the
   validators actually connected.
3. There is no supported way yet to remove them in place. The recovery is a
   new genesis that carries the balances forward, which is a re-genesis.
   On a testnet, announce it and re-genesis. On mainnet this is gate 10:
   stake-weighted voting (ADR-040) makes the halt need a third of the
   *stake*, and a recovery path is still to be designed.

**Prevent.** On a testnet run by one operator, start the validator with
`--min-register-bond` above what the faucet can fund (ADR-039 option 3).

## The only validator's host restarted

**Seen 2026-10-04.** Windows Update restarted the testnet PC at 12:59:20 to
install an Insider build (`MoUsoCoreWorker.exe`, User32 event 1074 in
`C:\Windows.old\…\System.evtx`). The upgrade took until 15:38. The
watchdog and logon script brought the stack back by 15:44:28. There were
no blocks for 2 h 45 min.

**Check.** Run the block-gap scan against the local node: look for the
largest timestamp gap between consecutive heights. Read the System event
log, or the previous OS's log after an upgrade, for event 1074 at the gap's
start.

**Prevent.** One validator on a desktop halts with every OS update. Until
the seed moves to an always-on server, the owner pauses Windows Update or
sets active hours on that PC. Claude does not change OS update settings.

## A validator far behind, or with its data gone (ADR-043)

**Symptom.** At restart: `the peer holds no checkpoint of epoch N, which it
keeps for 8 epochs`. Or the data directory is lost.

**Fix.**
1. **Before moving anything**, write down the last epoch this validator
   signed in: the highest `epoch-N` directory under its `bft/`. Step 2 moves
   that directory away, and with it the only local record.
2. Make sure the old process is dead and the key runs nowhere else. A
   restored backup or a second instance with the same key is exactly how a
   validator double-signs.
3. Ask at least **two** live peers you do not control through the same
   machine for `get_bft_status`. Both must report an epoch at least **2 above**
   the one from step 1. One peer can lie; an equal or adjacent epoch could
   reuse rounds this key already signed. If either check fails, stop.
4. Move `state`, `bft`, `snapshots` and `archive` aside. Never delete them,
   and keep the validator key.
5. Start the node with `--bootstrap-from <peer> --catch-up-from <peer>
   --prune-depth 3600`. Pass `--catch-up-from` once per live peer; the node
   picks the one with the highest tip. Only after step 3 passed, add
   `--i-know-this-validator-never-signed`: a committee validator with no
   `bft/` on a recent chain is otherwise refused (audit L-2).

Never delete `bft/`: it is the safety log that stops a restarted validator
signing a round twice. Every `--catch-up-from` list should include at least
one validator that is building, not following: a follower can only serve
checkpoints at or below its own tip, and a list of followers alone recovers
slowly or not at all.

The validator was jailed for its downtime. It rejoins the committee by
itself after `jail_epochs` (2). Until then the committee is one seat
smaller, so do not restart another validator in that window.

## More than a third of the stake gone for good

No BFT protocol can finalise without a quorum. If validators holding more
than a third of the weight have lost their keys or will not return, the
chain stays halted. The way out is a social decision, published before it
is acted on: a new genesis that carries over the last finalised state root
and a committee without the missing seats, signed off by the remaining
validators and announced. The owner decides it; Claude prepares the state
export and the announcement, and nothing more.

## A node reports `halted` after seeing conflicting quorums (ADR-184)

`get_bft_status` says `"halted": true` and the log has a line starting
`bft: HALTED:`. The node saw two quorums of the committee sign conflicting
history (two certificates for one DAG slot, or a checkpoint naming another
block than its own) and stopped on purpose: it proposes, votes, attests and
imports nothing, and keeps serving reads. Restarting does not change that.

1. Do not clear it to "get the chain moving". Two valid quorums mean more than
   a third of the committee's keys signed both sides, or a safety bug. Treat
   it as a key compromise (`key-compromise.md`) until shown otherwise.
2. The evidence is in `<data-dir>/bft/`: `halt.json` (reason, one line,
   evidence file name) and `halt-evidence-*.bin`. Copy both off the host
   before anything else.
3. Other nodes that verify the evidence halt too. A node whose block is the
   one a quorum checkpoint named does not halt on that checkpoint; that is
   expected. A node behind the checkpoint (a follower, a slow builder) halts
   when it builds or imports that height, so halts can arrive minutes apart.
   A follower whose certificate-replay rescue found the conflict halts at
   once, with `catch-up: certificate replay ... failed` just before the
   `HALTED` line.
4. Read the reason in `halt.json`. If the evidence is a **checkpoint** (the
   detail says "a quorum checkpoint ... names block ..., not this node's"),
   this node's own history differs from what a quorum finalized. That is
   either the attack or a determinism bug on this node; either way its
   blocks from that height on are not the network's. Clearing the flag is not
   enough: stop the node, move its state directory aside (keep it for the
   investigation), and resync from a peer that did not halt. Open
   determinism-split issues now surface here as a halt of the minority node,
   not as a silent private chain.
5. Only after the cause is understood, and the committee keys are safe or
   replaced, the operator runs `maya2c-node --data-dir <dir> --clear-halt`
   and restarts. Evidence files are kept. If the conflicting certificate is
   still in circulation the node halts again.
6. A halted node gossips its evidence every minute. Peers that verify it halt
   too; that is the mechanism working, not a second incident.
