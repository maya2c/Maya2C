# ADR-199: Zero-downtime suite retirement — recovery keys, rotation, and a bounded sweep

- **Status:** proposed, 2026-12-15. Lands before genesis with the re-freeze; needs two human reviewers (consensus).
- **Decision owner:** Eric (genesis finish list; continuity over halts).
- **Related:** ADR-007 (signature suites), ADR-082 (genesis-committed upgrade levers: the sunset schedule), ADR-013 (suite envelope live at genesis), ADR-030 (vault accounts), spec RET-1 to RET-6 and WIN-2, invariants 24, 25, 28, 31.

## Context

ADR-082 lets the genesis or a scheduled upgrade retire a signature suite: from
its sunset height a signature in that suite no longer verifies
(`crypto::suites::check_admissible`). That is the right reaction to a broken
scheme, and on its own it leaves every account still keyed in that suite
frozen forever.

`maya_crypto_pq::agility::migration` already holds the rules for getting out:
register the hash of an upgraded key while the old key is trusted
(`commit_recovery`), switch to it (`rotate`), and after the sunset move each
remaining balance a bounded number of accounts at a time (`sweep_step`) into a
vault entry only the registered key can open (`claim_vault`). It is tested with
1,000,000 accounts. Nothing in the node called it: `MigrationState` is an
in-memory model over a `BTreeMap` of every account, which a node cannot hold,
and the node's accounts do not record which suite their key is in (an address
is a hash of `suite ‖ key`).

## Decision

Run the same rules over the node's persisted state, under a new committed
layer, from genesis.

1. **Payload `TxKind::Retirement`, tag 75** (spec/11 R1). Three actions:
   commit a recovery key, rotate, claim. A recovery key is a suite byte and a
   32-byte commitment: the address the upgraded key controls. A hash reveals
   nothing about the key and survives any break of the scheme it will later
   sign in; keeping it 32 bytes is what lets a later suite byte carry it in
   the same format.
2. **Layer `SuiteRetirement`, tag 27, prefix `sr:`** (invariant 25):
   `sr:a:<address>` registrations, `sr:v:<address>` vault entries, `sr:c` the
   sweep cursor. A registration records the signer's suite, read from the
   transaction that registered it; that is how the sweep knows which accounts
   a sunset concerns without a per-account suite field.
3. **Replacement is frozen once the signer suite is deprecated.** The agility
   model lets a deprecated key re-register. The node does not: a deprecated
   suite is suspect, and a key that may be broken must not redirect the vault
   to its attacker. A first registration and re-stating the same key remain
   allowed until the sunset.
4. **The sweep** runs once per block after every transaction and the
   end-of-block passes, before the invariant guard. It examines at most
   `SWEEP_BUDGET_PER_BLOCK` = 256 registered accounts after the cursor, in key
   order, and moves each non-zero balance whose signer suite is at sunset into
   the account's vault entry. 1,000,000 registered accounts take 3,907 blocks,
   inside the 259,200-block emergency window. The walk reads committed keys, so
   it does not depend on transaction order inside the block. With no suite at
   sunset it reads and writes nothing, so genesis roots are unchanged.
5. **Claim** succeeds only when the sender's address and suite equal the
   registered key and that suite is active. The balance goes to the sender.
   A key of the retired suite cannot sign at all after the sunset, and any
   other key does not match the commitment.
6. **Never halted, never sealed.** A breaker that could stop retirement would
   turn a cryptographic break into a chain halt (`Module::of` is `None`). The
   action needs the suite its transaction was signed in, which a sealed
   envelope's `(sender, nonce, kind)` does not carry, so a sealed one is refused.
7. **Conservation.** `sr:v:` balances are native coin held by the protocol and
   the conservation guard folds them like vault withdrawals.

## Consequences

- No new signing or derivation domain. The commitment is the existing
  suite address (`SUITE_ADDRESS_DOMAIN`) or the hybrid address.
- An account that registered nothing stays frozen after its suite's sunset, as
  before. Recovery without a registration needs a proof of knowledge of the
  wallet seed. That is not built, and this ADR does not open a path that trusts
  the broken key.
- After a sunset the sweep keeps walking forever, 256 reads per block, so a
  payment sent later to a retired address is still moved to the vault.
- A fresh recovery key holds no coin, so where fees are charged the claim's fee
  must reach the new address first (any transfer does).
- Multisig accounts (v8) register nothing here; their policy is their own
  recovery.

## Not done here

- A Kani or property proof that the sweep conserves value. The conservation
  guard checks it on every block, and the tests exercise it.
- An equivalence test running `MigrationState` and the node side by side on the
  same random history.
