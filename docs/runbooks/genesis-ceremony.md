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
2. The validator key, on the offline machine too. On a mainnet chain id,
   create it inside the signer: `maya2c-signer init --keystore <path>
   --passphrase-file <file>`. Move the sealed keystore to the validator host
   afterwards, where the signer runs under its own OS account; send the public
   key it prints, and nothing else. A mainnet node refuses `--validator-key`
   (ADR-181), so a key made with `maya2c-node --generate-validator-key` cannot
   sign on mainnet. A testnet or rehearsal chain may still use
   `--generate-validator-key`, sealed with `--validator-passphrase-file`.
3. `l1-wallet --keystore <path> generate`: the operator address that will hold
   the bond. Send the address.

## Each council member, on an offline machine (test chains only; ADR-050, ADR-183)

**Mainnet has no council** (ADR-050 amendment 2026-12-06). Do not make council
keys for `maya-mainnet`: the tool refuses every council flag on a
value-bearing chain id, and `cargo xtask genesis-check` refuses a genesis with
a `security_council` section. This section applies to a test chain that
carries a council.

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
   `label key operator bond` line per validator; at least 7 lines for a
   value-bearing chain id (ADR-047 amendment 2026-11-16). A value-bearing
   assemble refuses to run without `--validators`, and on mainnet `--supply`
   must be 0 (ADR-044).
5. ```
   genesis-ceremony assemble --chain-id <id> --supply <units> \
       --contributions <dir> --validators validators.txt \
       --timestamp <launch unix time> --out-dir coord
   ```
   A value-bearing chain id refuses `--council`, `--council-threshold` and
   `--council-max-pause-blocks`. A test chain may add them; the tool then
   refuses a council directory that holds a `.council.sealed` file.
   Each participant checks the commitment beside their label on the sheet.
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
9. Each operator prepares the channel between node and signer, then starts
   both (ADR-033, ADR-181; `xtask/src/ceremony_rehearsal.rs` has the full
   flag list):
   - The signer's channel identity is a second keystore:
     `maya2c-signer init --keystore <identity path> --passphrase-file <file>`.
     Ignore the key this prints: it is the keystore's validator-type
     (ML-DSA-87) key, not the channel key.
   - The signer channel key, the value for `--signer-pin`, is printed by
     `maya2c-signer identity --identity-keystore <identity path>
     --passphrase-file <file>` (ML-DSA-65). A node pinned to anything else
     stops at its first handshake.
   - The node's channel key, the value for the signer's `--allow-node`, is
     printed by `maya2c-node --generate-signer-identity <node identity path>`.
   - As the signer's own OS account (not the node's), `maya2c-signer serve
     --keystore <key from step 2> --identity-keystore
     <identity path> --allow-node <node channel key> --protection <file>
     --passphrase-file <file> --listen 127.0.0.1:<port>`, then
     `maya2c-node --genesis genesis.json --remote-signer <signer address>
     --signer-pin <signer channel key> --validator-pubkey <key from step 2>
     --signer-identity <node identity path> --bootnode <each other
     operator's p2p address>`. On a testnet, `--validator-key <path>` in place of the
   four signer flags still works. Starting at the same moment is fine. Before 2026-10-10 it was not: simultaneous dials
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

## Using the brake (ADR-050; test chains with a council only)

Mainnet has no council, so this procedure does not apply to it. On a test
chain with a 2-of-3 council, a pause needs two of the three council devices. Nonce: the council's current
nonce (0 for the first action; it goes up by one after every action).

1. On each of two member devices:
   `genesis-ceremony council approve --key <label>.council.sealed
   --passphrase-file <file> --council <dir of the three .public files> --genesis genesis.json
   --nonce <n> --pause <module> --blocks <n>` (or `--resume <module>`).
   It writes `<label>.approval`: a signature, no secret. Modules are named as
   in `invariant_guard::Module`: `dex`, `vm`, `oracle`, and so on.
2. On any machine: `genesis-ceremony council combine --council <dir> --genesis genesis.json
   a.approval b.approval`. It checks every signature and refuses one approval,
   a repeat, a forgery or two approvals for different actions. It writes
   `council-action.hex`.
3. From any funded wallet: `l1-wallet council-action --action
   council-action.hex`. The wallet only pays the fee; the chain checks the
   approvals.

Rehearsed 2026-10-19 with the tool on one machine: three keys, a genesis with
the 2-of-3 council, two approvals, combine (13,292-character action), wrong
passphrase refused, one approval refused, sealed key in the council
directory refused. The on-chain effect is covered by
`crates/node/tests/council_pause_tests.rs`. Submitting a combined file to a
live node is NOT VERIFIED yet: the testnet has no council (ADR-050 question 4).
