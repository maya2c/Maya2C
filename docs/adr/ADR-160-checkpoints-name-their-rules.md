# ADR-160: Checkpoints name the rules they were made under

- **Status:** accepted, 2026-12-05. Lands before genesis with the re-freeze.
- **Decision owner:** Eric, 2026-11-30 (hook X12 accepted; technical default: the rules digest goes in the attestation, the state root does not).
- **Related:** ADR-033 (remote signer), ADR-038 (attested checkpoints), ADR-082 (upgrade schedule and the halt rule), ADR-089 (finality light client), spec CON-21, CON-23, CON-24.

## Context

A checkpoint (ADR-038) is a quorum of the epoch committee's signatures on `(chain, epoch, height, block)`. It names the block, and through the block id it names the state: the id is a hash of the header, and the header holds `state_root` (CON-2). It did not name the rules. A validator built with patched constants signed exactly the statement an honest one signed, so its signature counted toward the same quorum, and a light client could not tell which rules a checkpoint stood for. A rule change was visible only to someone who read the upgrade schedule out of state, which a phone does not hold.

Prior art: the idea that a block or a certificate commits to the protocol it was made under is established. Substrate keeps the runtime in state, Tezos commits a protocol hash, Algorand headers name a spec commit, CometBFT headers carry a consensus-parameters hash, and Ethereum mixes the fork version into its signing domain. What this ADR adds is narrow: the digest is meant to be recomputable from the published spec and a constants table, without the code (that tool is separate work).

## Decision

1. **The attestation digest gains the rules digest** (CON-23):
   `BLAKE3-derive-key("maya2c block attestation digest v2", chain_tag ‖ epoch ‖ height ‖ block_id ‖ rules_digest)`.
   Context v1 is retired and never reused. The signed bytes around it (CON-21's `domain ‖ epoch ‖ height ‖ validator ‖ digest`) do not change, so the remote signer, which signs the 32-byte digest, needs no change and its once-per-height record now also refuses the same block under other rules.
2. **The frame carries the digest explicitly**: `0xA7 ‖ epoch ‖ height ‖ block ‖ rules_digest ‖ validator ‖ signature` (32 bytes longer). A mismatch then reads as "validator 3 signed under rules X", not as a signature that fails.
3. **A checkpoint is one digest** (CON-24). `Checkpoint` has one `rules_digest`; every signature is verified against it, so a mixed set is refused whatever its count. The collector groups attestations by `(epoch, height, block, rules_digest)`, so attestations under different rules never add up to one quorum. A validator that signs two statements at one height, another block or the same block under another digest, is equivocating.
4. **A full node refuses to import on a checkpoint whose digest is not the one it runs at that height** (catch-up and certificate replay). It cannot judge blocks a quorum vouched for under other rules, so it stops, as it would at an unsupported version (ADR-082).
5. **The light client reports the digest** of the last checkpoint it accepted. Whether to follow a chain whose rules changed is the wallet's decision; that they changed is now in the certificate.
6. **No state root and no snapshot root in the attestation.** The block id already binds the state root, so a copy would add 32 bytes per frame and a second thing for the signer to check. A future snapshot root belongs in the header extension record, not here.

## Which digest is in force

The digest at a height is a property of the chain, not of the binary that happens to run. A binary released later signs the genesis digest for every height before a scheduled upgrade changes it; otherwise a rolling upgrade would split every quorum until the last validator upgraded. Upgrade entries do not carry a digest yet. Until they do, `consensus::rules::rules_digest_at` returns `RULES_DIGEST_GENESIS` for every height. When entries carry one, it reads the schedule, and a scheduled digest this binary does not know halts it like an unsupported version: one mechanism, not two.

`RULES_DIGEST_GENESIS` is **unset (all zero)** in this change. It must be a source-level value, never a hash of the binary, so that two honest builds on different hosts sign the same bytes. It is produced by `cargo xtask rules-digest` from `spec/` and a constants table, and pinned by a test on every host CI runs; that tool and the release check that refuses a zero digest are separate work. A zero digest is still signed and compared, so everything in this ADR works today, but it names no rules until then.

## Consequences

- Every attestation frame is 32 bytes longer, and the checkpoint RPC gains a `rules_digest` field. Old frames do not decode, which is intended: the format changes before genesis.
- A validator running different constants loses its attestations, not its liveness: it still proposes and votes in the DAG. Its operator sees a notice naming the digests; peers see one naming the validator, once the attestation verifies.
- If more than a third of the committee runs other rules, no checkpoint forms under either digest. That is a stall, and it is the honest outcome: there is no rule set a quorum agreed on.

## Tests

- `crates/node/tests/rules_digest_tests.rs`: a validator under patched rules does not count and is named; a checkpoint with mixed digests is refused; a full node refuses a checkpoint under other rules; the RPC form carries the digest; a frame without it is refused.
- `crates/node/src/consensus/bft/attest.rs`: the CON-23 signed-bytes vector (computed independently with Python `blake3`), collector grouping, equivocation under two digests.
- `crates/light-client/tests/finality_tests.rs`: the client reports the digest and refuses a mixed checkpoint.
- `crates/node/tests/remote_signer_tests.rs`: the remote signer refuses the same block at one height under another digest.
- Vectors: `attestation_signed_bytes` in `spec/tests/consensus.json`, two cases differing only in the rules digest, replayed by the node and by `spec/verifier-ts`.
