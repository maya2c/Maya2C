# 12. Rules identity — v0.1.0

What "the rules" are, as bytes a stranger can recompute: the digest a
checkpoint names (CON-23), an upgrade entry carries (CON-14) and the genesis
document commits to, and the log of conformance vectors those rules were
tested against (hooks X7, X12, X13; [ADR-174](../docs/adr/ADR-174-rules-identity.md)).

Every value here is computed from the published spec and nothing else: no
binary, no build host, no git history beyond the one commit named. BLAKE3 is
the only primitive. Two implementations exist, written apart:
`cargo xtask rules-digest` (Rust, `xtask/src/rules_digest.rs` and
`vectors_root.rs`) and `node spec/verifier-ts/rules_identity.ts`
(TypeScript, its own BLAKE3). CI runs both on Linux and on Windows and
requires the four results to agree.

Notation: `‖` is concatenation, `len(x)` is the byte length of `x` as a u64
little-endian, strings are their UTF-8 bytes, and `BLAKE3` is the plain
256-bit hash (not a keyed or derived mode).

## Rules

- **RID-1** The **spec bundle** of a commit is every file under `spec/` in
  that commit's git tree, with the bytes git stores for it, and nothing from
  any working tree: a checkout's line-ending conversion or an uncommitted edit
  is not part of it. A submodule or other non-file entry makes the bundle
  undefined. With the files sorted by the bytes of their repository path
  (`spec/…`, `/`-separated), `spec_bundle_digest = BLAKE3("maya2c spec bundle
  v1" ‖ n ‖ for each file: len(path) ‖ path ‖ len(bytes) ‖ bytes)`, `n` the
  file count as a u64 little-endian. *(external vectors: xtask/src/rules_digest.rs)*
- **RID-2** The **constants table** is `spec/constants.toml` in the bundle:
  `format = 1` and one `[[constant]]` row per consensus constant, each with
  exactly `path` (the Rust path the node's crate graph reaches it by),
  `type` (one of `u8`, `u16`, `u32`, `u64`, `usize`, `u128`) and `value`
  (canonical decimal: digits only, no leading zero unless the value is 0,
  within the type's range; `usize` is 64 bits). Every value is a
  double-quoted string without escapes. A table with a duplicate path, an
  unknown field, another format or a non-canonical value is invalid. With the
  rows sorted by the bytes of `path`, `constants_digest = BLAKE3("maya2c
  constants digest v1" ‖ n ‖ for each row: len(path) ‖ path ‖ len(type) ‖
  type ‖ len(value) ‖ value)`. Every row equals the constant the node
  compiles, and every constant the node's test lists has a row
  (`crates/node/tests/constants_table_tests.rs`); a release whose table and
  code disagree fails CI. *(external vectors: crates/node/tests/constants_table_tests.rs)*
- **RID-3** `rules_digest = BLAKE3("maya2c rules digest v1" ‖ constants_digest
  ‖ spec_bundle_digest)`: the 22 ASCII bytes of the domain, then the two
  32-byte digests of one commit (RID-1, RID-2). This is the value CON-14
  names. The node's `RULES_DIGEST_GENESIS` equals the rules digest of the
  commit its release is built from; `cargo xtask release-check` refuses a
  production build otherwise, and while the node declares none. *(external vectors: xtask/src/rules_digest.rs)*
- **RID-4** The **conformance-vector log** of a commit: take every file of the
  bundle whose path starts `spec/tests/` and ends `.json`, sorted by path
  bytes. Its root must be a JSON object. If any of its members holds an
  array, each element of each such array is one vector, the members in the
  order of their key bytes and the elements in array order; otherwise the
  whole root is one vector. A vector's canonical form has no whitespace,
  object keys sorted by their UTF-8 bytes, strings escaped exactly as
  ECMAScript `JSON.stringify` escapes them (`\"`, `\\`, `\b`, `\f`, `\n`,
  `\r`, `\t`, other code points below U+0020 as lowercase `\u00xx`, every
  other character literal), and numbers written as integers without
  fraction or exponent within ±(2^53 − 1), `-0` excluded; a vector with any
  other number has no canonical form and makes the log undefined. Each
  vector's leaf is `BLAKE3("maya2c conformance vector v1" ‖ len(path) ‖ path
  ‖ len(json) ‖ json)`. The log is the history compactor's mountain range
  over the leaves in that order: interior node `BLAKE3(0x01 ‖ left ‖ right)`,
  peaks merged as a binary counter carries, and `vectors_root = BLAKE3(0x02
  ‖ vectors_len as u64 LE ‖ peaks, tallest first)`. With no vectors,
  `vectors_len` is 0 and `vectors_root` is 32 zero bytes. *(external vectors: xtask/src/vectors_root.rs)*
- **RID-5** A consensus rule that changes at a height names that height
  through the upgrade schedule, a genesis value or a constant in the table
  (RID-2), never through an integer literal other than 0 or 1 compared with
  a height or taken as a height's modulus. `cargo xtask height-literal-lint`
  reports every such literal in the consensus source trees it lists. It is
  **report-only** today: the count on the tree is what it prints, and it
  becomes blocking (`--check`) once that count is zero. *(external vectors: xtask/src/height_lint.rs)*

## What these values do not cover

- The rules digest names the rules a binary **declares**. RID-2's test
  binds the table to the compiled constants the test lists; a consensus
  constant missing from both, or logic changed without a constant, moves no
  digest. Re-execution (invariant 24) is what catches a node that computes a
  different state.
- The bundle is every file under `spec/`, prose included. An edit that
  changes no rule still changes the digest. That is deliberate (the digest
  names published text, not an interpretation of it), and it is why a node
  pins the digest of the commit its release was cut from, not of the
  repository's head.
- Order after genesis: RID-4 orders the genesis log. The rule that a later
  log must extend the previous one (feature bit 53, `ERRATA_ADMISSION`,
  spec/11 R4) appends new leaves after these; it is not built here.
