# ADR-181: The contract VM has an activation height, and mainnet launches with it off

**Status:** Proposed (2026-12-06). Pre-genesis: the height is a genesis
parameter, so the choice is made once, at block zero.
**Date:** 2026-12-06

## Context

Deploy and call were live from block 0 on every network: no gate existed
(`state/settlement.rs` dispatched `DeployContract` and `CallContract` straight
into `StateDB::deploy_contract` and `StateDB::call_contract`). Contract code
runs in wasmtime inside the validator's own process. In that process a
validator started with `--validator-key` also holds its ML-DSA-87 signing key;
`--remote-signer` (ADR-033) moves the key into `maya2c-signer`, but it was
optional in every build.

So one sandbox escape in the engine or in a host function, triggered by a
deployment anyone can pay for, reaches the key of every validator that
executes the block, all at once. A stolen validator key signs equivocations
that slash its bond, and enough of them stop finality. No reviewed
activation height for the VM is written down.

The two halves of the risk differ in how they can be fixed:

- **Whether contracts run at block 0 is one-way.** Turning the VM on later is
  an ordinary upgrade. Turning it off once contracts hold value breaks every
  one of them, so a chain that launches with it on keeps it on.
- **Where the key lives is node-local.** It needs no consensus change and can
  tighten in any release.

## Decision

- **A genesis parameter, `vm_activation_height`,** the pattern ADR-037 set for
  the shielded pool. `BlockContext` carries `vm_activation`; the chain sets it
  in every context it builds (`Chain::context_at`) from
  `ChainConfig::vm_activation`, which `GenesisConfig::chain_config` takes from
  the genesis. Below the height a deployment or call fails its block with
  `NodeError::VmInactive`, checked in `apply_kind_for` before any contract
  work: no module is scanned, compiled or run and no gas is counted, so block
  selection passes the transaction over for free (GAS-9). Revealed sealed
  actions go through the same dispatch, and fail as a no-op.
- **Absent means block zero,** unlike the shielded field (which fails closed
  on absence, P4). The running testnet's genesis names no VM height and has
  contracts; reading absence as "never" would make its history invalid. An
  absent field leaves the genesis id unchanged; a present one is folded into
  it (domain `maya2c genesis vm activation v1`), so two operators who disagree
  about whether contracts run disagree about block zero.
- **A value-bearing genesis is held to `u64::MAX` (`VM_NEVER`) three times
  instead:** the genesis ceremony writes it for any chain id containing
  "mainnet"; `cargo xtask genesis-check` refuses a genesis whose field is not
  exactly `u64::MAX`, absent included; and the node refuses at start to serve
  a value-bearing chain whose genesis lets the VM run (`check_vm_guard`). A
  reviewed mainnet height is a deliberate code change to all three, never a
  flag. The node and the ceremony use one rule for "value-bearing": any chain
  id containing "mainnet", case and spaces ignored.
- **A mainnet node refuses `--validator-key`, in every build.** Once the
  genesis is read, and before the state opens or the key file is read,
  `maya2c-node` serving a value-bearing chain id given `--validator-key` stops
  and tells the operator to use `--remote-signer` (`check_signer_source`,
  called with the VM guard through `check_chain_start`). An observer (neither
  flag) still starts. The refusal is keyed to the chain id, not to the
  `production` build feature: the published release binaries are production
  builds, and testnet validators start them with `--validator-key`
  (`scripts/join-testnet.sh`, the testnet VM installer). A testnet holds no
  value and keeps its key-file path; a mainnet start never loads one.
- **`maya2c-signer` ships in the release archives** beside `maya2c-node`
  (`release-binaries.yml`), so the one signing path mainnet allows comes with
  the binaries an operator downloads. That holds for validators named in the
  genesis; a validator joining after genesis has no supported path yet (see
  Consequences). `maya2c-signer identity` prints the signer's channel key, the
  value a node passes as `--signer-pin`. `maya2c-signer init` prints the
  keystore's ML-DSA-87 validator-type key, which is the right value for
  `--validator-pubkey` and the genesis but never matches the ML-DSA-65 key
  the channel presents; since the keystore moved to ML-DSA-87 (commit
  d4938396) no command printed the channel key, and the rehearsal and
  `cargo xtask localnet --remote-signer` pinned the wrong one.

Enabling the VM on mainnet later is a protocol upgrade: a binary that appends
a feature bit for it (bits are append-only, ADR-082) and a schedule entry at a
height written down once a security review of the engine and its host
functions has been recorded. This ADR does not add that bit; the
chain has nothing to enable until that height exists. Today no feature
schedule can move the VM height: `BlockContext::with_features` leaves it
alone (pinned by
`vm_sandbox_escape_key_theft_a_full_feature_schedule_does_not_enable_the_vm`).

## Consequences

- Mainnet launches with no contracts. Anything planned on contracts at launch
  (tokens, NFTs, games) waits for that recorded review, a written height and
  the upgrade.
- Every genesis that names no VM height, every existing test and the testnet
  run as before: the compiled default is zero.
- A mainnet operator must run `maya2c-signer`. A node given a mainnet
  genesis and `--validator-key` refuses to start, with the fix in the
  message. `cargo xtask ceremony-rehearsal` is written to run its seven
  production validators the mainnet way, each through its own
  `maya2c-signer`; that version of the rehearsal has not been run yet
  (the 2026-11-08 record is of the earlier key-file version).
- Testnet validators that upgrade to a release carrying this change keep
  starting with `--validator-key`: the refusal reads the chain id, and
  `maya-testnet-1` is not value-bearing.
- `cargo xtask proving` sets the VM off in its genesis as mainnet has it
  (`proving::as_mainnet`), so the proving chain does not run contracts that
  mainnet refuses.
- The remote signer moves the key out of the node process, not off the
  machine: a sandbox escape followed by a local privilege escalation still
  reaches it. The finding's register entry asks that a remote signer count
  only when it runs under a separate OS account (or separate hardware).
  **Decided:** a mainnet signer runs under its own OS account, and the
  validator runbooks require it. The node does not check it: over its TCP
  channel it cannot see which account the signer runs as, so the rule is an
  operator requirement, not a start guard. This narrows the key-theft path, it
  does not close it; on mainnet the sandbox half is closed by the VM being
  off, and what remains is the network and RPC stack's own memory-disclosure
  surface.
- **Open: a validator added to mainnet after genesis cannot both register
  and sign.** `l1-wallet register-validator` signs its proof of possession
  with a node key file (`bins/l1-wallet/src/staking.rs`). `maya2c-signer`
  keeps its key in its own keystore format, has no command to import a node
  key file, and its service signs only vertices, votes and attestations, never
  a proof of possession. So a key registered from a key file cannot sign on
  mainnet, and a key made inside the signer cannot be registered. Validators
  in the genesis are unaffected (they need no registration transaction). This
  blocks the post-genesis expansion ADR-047 plans (the four-machine layout in
  `docs/runbooks/foundation-validators.md`, which now says so). **Decided:**
  the signer signs the join. A follow-up adds a signer request type for the
  proof of possession, served by `maya2c-signer` under its own OS account, so
  the key never leaves the signer; an `l1-wallet` path reading the signer
  keystore and a key-import command were rejected because both move key
  material between tools. It must land before the first post-genesis mainnet
  validator.
- Mempool admission does not check the gate yet. A contract transaction sent
  to a mainnet node waits in the pool and is passed over by every block, and a
  signed deployment still has its module's shape scanned at admission
  (`admit_deploy_shape`: a parse, no compile, no execution). Both pools are
  built without the genesis (`Mempool::new` in the node builder and in
  `maya2c-node`), so refusing there needs the height plumbed into them. That is
  node policy, not consensus, and can ship in any release before the VM's
  attack surface at admission matters; it is left to a follow-up.

Spec: VMA-1 in `spec/10-vm-gas.md`. Tests:
`crates/node/tests/vm_activation_tests.rs`, the guard tests in
`bins/maya2c-node/src/main.rs`, `bins/genesis-ceremony/src/main.rs` and
`xtask/src/genesis_check.rs`.
