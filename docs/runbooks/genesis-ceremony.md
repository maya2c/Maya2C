# Runbook: genesis ceremony (mainnet gate 5)

`bins/genesis-ceremony`. One coordinator, N participants on their own
machines. No secret key ever leaves the machine it was made on.

## Every key is made on an offline machine (ADR-183)

Not on a daily-use computer, and never on a machine that runs AI agents,
auto-updating tools or build jobs: anything with network access at the moment
a key exists can copy it, and a root or council key cannot be reissued.

- Boot a dedicated machine from a freshly written live USB of a Linux
  distribution, with the release binaries copied on a second USB stick whose
  sha256 you checked against the published release on another machine.
- Disconnect it: network cable out, Wi-Fi and Bluetooth off (`rfkill block
  all`), then `sudo ip link set <name> down` for every interface but `lo`.
  `ip -br link` should show only `lo` as `UP`.
- The tool checks this. On Linux `contribute`, `council key` and a
  single-party run that makes keys refuse while any non-loopback interface in
  `/sys/class/net` is up. On any other platform it cannot check and refuses
  unless you pass `--i-am-offline-confirmed`, which you pass only after
  disconnecting by hand. The flag is printed on the output as an operator
  confirmation, not as a check that passed.
- Add dice: `--dice-entropy -`, then type at least 100 rolls of a real d6
  (digits 1-6, spaces allowed, empty line to finish). They are hashed together
  with fresh OS randomness for every key, so a bad OS random source or a
  careless transcript alone cannot weaken the key. Only a hash of the
  transcript is printed (`dice entropy … transcript hash …`); note it. Burn or
  shred the paper the rolls were written on once the key is backed up.
- Afterwards carry only the `.public` file (and the sealed or secret file to
  its backup media) off the machine, then power it off. A live USB keeps
  nothing.

## Each participant, on the offline machine

1. `genesis-ceremony contribute --label <name> --out-dir <fresh dir>
   --dice-entropy -`: makes a root key and keeps the secret local. Send the
   `<name>.public` file and note the `commitment` and the dice transcript hash
   the tool prints.
2. `maya2c-node --generate-validator-key <path>`: on the offline machine too,
   sealed with `--validator-passphrase-file`. Move the sealed file to the
   validator host afterwards; send the public key it prints, and nothing else.
3. `l1-wallet --keystore <path> generate`: the operator address that will hold
   the bond. Send the address.

## Each council member, on an offline machine (ADR-050, ADR-183)

Every council key is generated on an offline machine prepared as above, one
member at a time, never on a computer used for daily work or for development.
Each member then keeps their sealed key on their own media. Every approval
names its chain (`--genesis`), so approvals for one chain never count on
another (ADR-050). Still, give each chain its own keys.

- Put a long random passphrase in a file on another drive than the key, and a
  paper copy somewhere safe. Never type it on a command line.
- `genesis-ceremony council key --label <label> --passphrase-file <file>
  --out-dir <fresh dir> --dice-entropy -`: writes `<label>.council.sealed`
  (keep it) and `<label>.council.public` (send it). Note the `commitment` and
  the dice transcript hash it prints.

## Coordinator

4. Collect every `*.public` into one directory. Write `validators.txt`, one
   `label key operator bond` line per validator; at least 4 lines for a
   value-bearing chain id.
5. ```
   genesis-ceremony assemble --chain-id <id> --supply <units> \
       --contributions <dir> --validators validators.txt \
       --timestamp <launch unix time> --out-dir coord        --council <dir of *.council.public> --council-threshold 2        --council-max-pause-blocks <Eric's number>        --council-expires-at-height <Eric's number, 5184000 to 31536000>
   ```
   A value-bearing chain id refuses to assemble without `--council`, and the
   tool refuses a council directory that holds a `.council.sealed` file.
   Each member checks the commitment beside their label on the sheet.
6. Publish `validators.txt`, the `*.public` files and the exact command line.

## Everyone checks

7. Each participant re-runs step 5 on their own machine from the published
   inputs. Their `genesis.json` must be **byte-identical** to the
   coordinator's (compare sha256), and the commitment beside their label must
   be the one they noted in step 1. Any difference stops the launch.
7a. The genesis id must differ from every testnet genesis ever published
   (`docs/site/authored/testnet.mdx` and the release notes). A match means a
   testnet signature would be valid on mainnet: stop.
7b. Pin it. Add the genesis id, lower-case hex, to `MAINNET_GENESIS` in
   `apps/wallet-gui/core/src/networks.rs`, merge, and tag the release from
   that commit. Until then the wallet shows no network as MAINNET and
   refuses to sign for a node that claims to be one. Publish the
   fingerprint (first and last eight hex characters) wherever the network is
   announced, so people can compare it with what their wallet shows.

## Launch

8. Pin the timestamp to the launch time. Whether nodes wait for it before
   block 1 is NOT VERIFIED: the one rehearsal with a future timestamp also had
   the connection bug below, so the two were not separated. Rehearse it
   once more before mainnet.
9. Each operator starts `maya2c-node --genesis genesis.json --validator-key
   <path> --bootnode <each other operator's p2p address>`. Starting at the
   same moment is fine. Before 2026-10-10 it was not: simultaneous dials
   collided and nodes could sit with no peers (fixed in the network layer:
   explicit dials use a fresh source port).

## Rehearsal record

2026-10-10, chain id `maya-rehearsal-2`, four participants on one machine
(this is a rehearsal of the procedure, not of independent custody):

- 4 contributions and 4 validator keys; operators bonded 10^9 each, 60-block
  epochs.
- Coordinator and independent assembly: `genesis.json` byte-identical (sha256
  `f5be0306193dd976…`). All four commitments on the sheet matched the ones
  printed at contribution. That genesis had a timestamp 2.6 h ahead. Its
  launch built no block, cause not isolated (step 8). A re-assembly with a past timestamp, launched
  below, was byte-identical between coordinator and verifier too.
- Launch, before the fix: two simultaneous starts stayed at height 0 with
  zero connections for 90 s. A third, with connection errors now logged,
  showed 20 failed dials (`Handshake failed: input error`, `os error 10048`)
  before redials got through.
- After the fix, three simultaneous-start trials: every node at height ≥ 3 in
  4 s, 0 failed connections.

## Using the brake (ADR-050)

A pause needs two of the three council devices. Nonce: the council's current
nonce (0 for the first action; it goes up by one after every action, and by
one more when a rotation takes over, with no action). The council cannot
pause or resume `governance`: the tool refuses it before anyone signs, as the
chain does. A council pause of a module cannot be renewed until
`COUNCIL_RENEWAL_COOLDOWN_BLOCKS` (86,400) after the council's last pause of
that module ended, and a resume ends it at the resume's height. The council
acts only before its term (`--council-expires-at-height` at assembly) ends;
after that every action is refused until a governance vote renews the term
(CNL-9).

1. On each of two member devices:
   `genesis-ceremony council approve --key <label>.council.sealed
   --passphrase-file <file> --council <dir of the three .public files> --genesis genesis.json
   --nonce <n> --expires-at <h> --pause <module> --blocks <n>` (or
   `--resume <module>`). `<h>` is the last height the action may land at;
   every member signs the same one, and the chain refuses the action after
   it and while it is more than a day of blocks
   (`MAX_COUNCIL_ACTION_TTL_BLOCKS`, 86,400) ahead.
   It writes `<label>.approval`: a signature, no secret. Modules are named as
   in `invariant_guard::Module`: `dex`, `vm`, `oracle`, and so on.
2. On any machine: `genesis-ceremony council combine --council <dir> --genesis genesis.json
   a.approval b.approval`. It checks every signature and refuses one approval,
   a repeat, a forgery or two approvals for different actions. It writes
   `council-action.hex`.
3. From any funded wallet: `l1-wallet council-action --action
   council-action.hex`. The wallet only pays the fee; the chain checks the
   approvals.

### Rotating the council's keys (ADR-082 amendment)

1. Each new member makes a key (`council key`) on its own device and sends
   only the `.council.public` file. They go in one directory, `NEW_DIR`;
   member order is label order.
2. Each new member, on its own device: `genesis-ceremony council accept
   --key <label>.council.sealed --passphrase-file <file> --genesis
   genesis.json --rotate NEW_DIR --threshold <t> --activation <h>`. It writes
   `<label>.acceptance`. The activation must lie at least
   `COUNCIL_ROTATION_LEAD_BLOCKS` (86,400) after the block that will carry
   the rotation.
3. Each approving member of the council in force: `council approve ...
   --nonce <n> --expires-at <h> --rotate NEW_DIR --threshold <t>
   --activation <h> *.acceptance`. It prints every new member's label and key commitment and
   signs nothing. Compare each commitment with the new members' own sheet
   entries, then re-run with `--confirm`.
4. `council combine` and `l1-wallet council-action` as for a pause.
5. From the activation height, `NEW_DIR` is the council: pass it as
   `--council` to `approve` and `combine`. Approvals sign the member set, so
   one made with the old directory is refused, and the nonce is one more
   than after the rotation's own action.

Rehearsed 2026-10-19 with the tool on one machine: three keys, a genesis with
the 2-of-3 council, two approvals, combine (13,292-character action), wrong
passphrase refused, one approval refused, sealed key in the council
directory refused. The on-chain effect is covered by
`crates/node/tests/council_pause_tests.rs`. Submitting a combined file to a
live node is NOT VERIFIED yet: the testnet has no council (ADR-050 question 4).
