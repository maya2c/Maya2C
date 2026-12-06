# ADR-174: Rules identity — spec bundle, constants table, rules digest and vector log

- **Status:** proposed, 2026-12-06. Tooling and spec text; no node behaviour changes.
- **Decision owner:** owner decision 2026-11-30 (hooks X7, X12 and X13 accepted); the
  technical choices below are Claude's defaults, open to review.
- **Related:** ADR-155 (upgrade record, CON-14), ADR-160 (checkpoints name their rules,
  CON-23/24), ADR-156 (genesis reservations), spec/12 RID-1 to RID-5.

## Context

A checkpoint now names the rules it was made under (ADR-160) and an upgrade entry
carries a rules digest (CON-14, on #700). Neither says where the digest comes from:
ADR-160 pins a label that is all zero until "the L1.8 tooling" exists, and CON-14
defines the outer form, `BLAKE3("maya2c rules digest v1" ‖ constants_digest ‖
spec_bundle_digest)`, and leaves both inner digests to that tooling.

The requirement from the hooks is narrow and strict:

- **Recomputable by a stranger** from the published spec, with no access to the
  code, the build or a particular host (X12's whole point).
- **Host-independent:** two honest builds must sign the same 32 bytes, or finality
  stalls. A Windows checkout rewriting line endings must not move it.
- **Bound to what runs:** a label nobody checks against the compiled constants names
  nothing.
- **The yardstick is committed too** (X13): the conformance vectors as a log with a
  root and a count, so the genesis document and each upgrade say which tests the
  rules were held to.

## Decision

1. **Spec bundle from the git tree of one commit** (RID-1). Every file under
   `spec/`, the bytes git stores, sorted by path bytes, length-prefixed. Reading
   blobs rather than files makes `core.autocrlf`, `.gitattributes` changes and
   uncommitted edits irrelevant by construction. Everything under `spec/` is in,
   prose included: an interpretation of which files are "normative" would be one
   more thing two implementers could disagree on.
2. **A constants table in the spec** (RID-2): `spec/constants.toml`, 213 rows of
   `path`, `type`, `value` for the consensus constants the node compiles as plain
   unsigned integers, with a node integration test holding every row equal to the
   compiled value and every listed constant to a row. Values are canonical decimal
   strings so the digest is over text, not over a type system. The digest is over the
   parsed, sorted rows, so it is defined independently of the TOML layout (the
   bundle covers the file bytes as well).
3. **The rules digest is CON-14's form** (RID-3), computed by `cargo xtask
   rules-digest` without building the node. `--pin-line` prints the
   `RULES_DIGEST_GENESIS` declaration; `release-check` refuses a production build
   whose compiled digest differs from the one computed at HEAD, and fails closed
   while the node declares none.
4. **The vector log is a mountain range** (RID-4) over one leaf per vector, reusing
   `crates/history-compactor` (a new `Compactor::append_hash`), with a canonical
   JSON form that two languages agree on: sorted keys, `JSON.stringify` string
   escaping, integers within ±(2^53 − 1) only. Leaves name their file, so moving a
   vector is a change. The genesis log is in path order; a later extension rule
   (bit 53) appends to it.
5. **A height-literal lint** (RID-5). X13 wants zero bare height branches at
   genesis, and the count on the tree was unknown, so the lint was run first:
   0 findings in CI on 2026-12-06 (a plain `git grep` over the same trees agrees:
   only 0 and 1 are compared with a height). CI therefore runs it with `--check`.
   The command alone stays report-only; `--max N` is a ratchet if a finding is
   ever accepted on purpose.
6. **A second implementation** in TypeScript (`spec/verifier-ts/rules_identity.ts`),
   written from the spec text, and a CI workflow (`rules-digest.yml`) that runs both
   on Linux and Windows and requires the four outputs to agree. Golden values on
   fixed inputs are pinned in both.

## Consequences

- **Every edit under `spec/` moves the rules digest**, including a typo fix. Before
  the format freeze that costs nothing (the genesis value is pinned at the freeze).
  After genesis the node pins the digest of the commit its release was cut from, and
  a later digest enters through an upgrade entry (CON-14), never by editing the
  genesis pin.
- **A PR that changes a listed constant must update the table** in the same commit
  or `constants_table_tests` fails. That is the purpose. Open PRs that change
  `HEADER_LEN` (#705), `SUPPORTED_PROTOCOL_VERSION` (#700) and others will need a
  row edit when they merge after this.
- **What the digest does not cover:** a consensus constant missing from both the
  table and the test, and logic that changes without a constant. Re-execution
  (invariant 24) remains the check on behaviour.
- **Left out of the table, on purpose:** node-local values (caches, sync windows,
  retention), constants computed by a function or loop, the numbers spec/11 already
  pins with its own test, and the agility windows and council lead that item T1 is
  changing (they join when T1 lands).
- **Domain strings** (`maya2c spec bundle v1`, `maya2c constants digest v1`,
  `maya2c conformance vector v1`, `maya2c rules digest v1`) live in xtask and the TS
  verifier, outside the trees spec/11 R11 scans, so they get no R11 row; none is a
  prefix of an R11 domain or of each other. A node that later derives the digest
  itself adds the rows in that change.

## Alternatives considered

- **Hash the working tree** with line endings normalised: rejected, normalisation
  rules are themselves a thing two hosts can disagree on, and an uncommitted edit
  would silently enter the digest.
- **Hash the binary or the compiled constants:** rejected by X12's risk note. Two
  honest builds differ in bytes, and a stranger cannot recompute it from the spec.
- **A constants digest from rustc metadata:** needs the node build and a toolchain
  version, which an independent client does not have.
- **Order vectors by hash:** gives a canonical set but no append-only log, which is
  what X13's extension rule needs.
