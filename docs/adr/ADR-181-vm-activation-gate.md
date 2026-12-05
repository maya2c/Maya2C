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
that slash its bond, and enough of them stop finality. The VM has had no
external review.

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
  flag.
- **A production node refuses `--validator-key`.** A `--features production`
  build of `maya2c-node` stops before reading the key file and tells the
  operator to use `--remote-signer`. An observer (neither flag) still starts.
  Devnet and testnet builds keep the key-file path.

Enabling the VM on mainnet later is a protocol upgrade: a binary that appends
a feature bit for it (bits are append-only, ADR-082) and a schedule entry at a
height written down after the review. This ADR does not add that bit; the
chain has nothing to enable until the review exists.

## Consequences

- Mainnet launches with no contracts. Anything planned on contracts at launch
  (tokens, NFTs, games) waits for the review and the upgrade.
- Every genesis that names no VM height, every existing test and the testnet
  run as before: the compiled default is zero.
- A mainnet operator must run `maya2c-signer`. A production binary given
  `--validator-key` refuses to start, with the fix in the message.
  `cargo xtask ceremony-rehearsal` runs its seven production validators the
  mainnet way, each through its own `maya2c-signer`, so the one signing path
  mainnet allows is rehearsed end to end.
- Open: the published release binaries are production builds, and
  `scripts/join-testnet.sh` starts them with `--validator-key`. A testnet
  validator that upgrades to a release carrying this change stops at start
  until that script moves to `maya2c-signer` (which the release does not yet
  ship) or the refusal is keyed to the chain id rather than the build feature.
  That choice is left to review; it is not made here.
- `cargo xtask proving` sets the VM off in its genesis as mainnet has it
  (`proving::as_mainnet`), so the proving chain does not run contracts that
  mainnet refuses.
- The remote signer moves the key out of the node process, not off the
  machine: a sandbox escape followed by a local privilege escalation still
  reaches it. Running the signer on separate hardware is an operator choice
  this ADR does not enforce.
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
