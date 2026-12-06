# 12. Rules identity — v0.1.0

What "the rules" are, as bytes a stranger can recompute: the digest a
checkpoint names (CON-23), an upgrade entry carries (CON-14) and the genesis
document commits to, and the log of conformance vectors those rules were
tested against (hooks X7, X12, X13; [ADR-174](../docs/adr/ADR-174-rules-identity.md)).

Every value here is computed from the published spec and nothing else: no
binary, no build host, no git history beyond the one commit named. Every hash
is BLAKE3. Two implementations exist, written apart:
`cargo xtask rules-digest` (Rust, `xtask/src/rules_digest.rs` and
`vectors_root.rs`) and `node spec/verifier-ts/rules_identity.ts`
(TypeScript, its own BLAKE3). CI runs both on Linux and on Windows and
requires the four results to agree.

Notation: `‖` is concatenation, `len(x)` is the byte length of `x` as a u64
little-endian, strings are their UTF-8 bytes, and `BLAKE3` is the plain
256-bit hash (not a keyed or derived mode).

## Rules

- **RID-1** *(external vectors: xtask/src/rules_digest.rs)* The **spec bundle** of a commit is every file under `spec/` in
  that commit's git tree, with the bytes git stores for it, and nothing from
  any working tree: a checkout's line-ending conversion or an uncommitted edit
  is not part of it. A submodule or other non-file entry makes the bundle
  undefined. With the files sorted by the bytes of their repository path
  (`spec/…`, `/`-separated), `spec_bundle_digest = BLAKE3("maya2c spec bundle
  v1" ‖ n ‖ for each file: len(path) ‖ path ‖ len(bytes) ‖ bytes)`, `n` the
  file count as a u64 little-endian.
- **RID-2** *(external vectors: crates/node/tests/constants_table_tests.rs)* The **constants table** is `spec/constants.toml` in the bundle:
  `format = 1` and one `[[constant]]` row per consensus constant, each with
  exactly `path` (the Rust path the node's crate graph reaches it by),
  `type` (one of `u8`, `u16`, `u32`, `u64`, `usize`, `u128`) and `value`
  (canonical decimal: digits only, no leading zero unless the value is 0,
  within the type's range; `usize` is 64 bits). The file is read as this
  subset of TOML and nothing wider: UTF-8 with no byte-order mark; lines
  split on LF, with spaces, tabs and CR ignored at either end of a line; each
  line empty, a comment starting `#`, `[[constant]]`, `format = 1` before
  the first row, or `key = "text"` inside a row, with one space on each side
  of `=` and no `"` or `\` in the text. Any other line (an inline comment,
  a literal string, an escape, `0x1`, other spacing), a duplicate path or
  field, an unknown field, another format or a non-canonical value makes
  the table invalid. With the
  rows sorted by the bytes of `path`, `constants_digest = BLAKE3("maya2c
  constants digest v1" ‖ n ‖ for each row: len(path) ‖ path ‖ len(type) ‖
  type ‖ len(value) ‖ value)`. Every row equals the constant the node
  compiles, and every constant the node's test lists has a row
  (`crates/node/tests/constants_table_tests.rs`); a release whose table and
  code disagree fails CI.
- **RID-3** *(external vectors: xtask/src/rules_digest.rs)* `rules_digest = BLAKE3("maya2c rules digest v1" ‖ constants_digest
  ‖ spec_bundle_digest)`: the 22 ASCII bytes of the domain, then the two
  32-byte digests of one commit (RID-1, RID-2). This is the value CON-14
  names. The node's `RULES_DIGEST_GENESIS` equals the rules digest of the
  **genesis commit**, the commit the genesis release is cut from, which
  `chain/rules-genesis.toml` records with its digest once that release is
  tagged; the pin is never changed afterwards. Every release signs that
  digest for every height before the first upgrade entry that names
  another, so two releases never sign different digests for the same
  height. A commit after genesis may change `spec/`; its digest is not in
  force until an upgrade entry names it (CON-14). `cargo xtask
  release-check` refuses a production build whose pin differs from the
  recorded genesis commit's digest (or, before genesis, while the record is
  empty, from HEAD's, the genesis candidate), whose record is not that
  commit's own digest or not an ancestor of HEAD, or that declares no
  digest or an all-zero one.
- **RID-4** *(external vectors: xtask/src/vectors_root.rs)* The **conformance-vector log** of a commit: take every file of the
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
  other number has no canonical form and makes the log undefined. So does a
  file that starts with a byte-order mark, holds a lone surrogate in a key
  or a string (escaped or not), or nests arrays and objects deeper than 64
  levels, the root object being level 1. Each
  vector's leaf is `BLAKE3("maya2c conformance vector v1" ‖ len(path) ‖ path
  ‖ len(json) ‖ json)`. The log is the history compactor's mountain range
  over the leaves in that order: interior node `BLAKE3(0x01 ‖ left ‖ right)`,
  peaks merged as a binary counter carries, and `vectors_root = BLAKE3(0x02
  ‖ vectors_len as u64 LE ‖ peaks, tallest first)`. With no vectors,
  `vectors_len` is 0 and `vectors_root` is 32 zero bytes.
- **RID-5** *(external vectors: xtask/src/height_lint.rs)* A consensus rule that changes at a height names that height
  through the upgrade schedule, a genesis value or a constant in the table
  (RID-2), never through an integer literal other than 0 or 1 compared with
  a height, taken as a height's modulus, or matched against a height.
  `cargo xtask height-literal-lint` reports such literals in these syntactic
  forms, in the consensus source trees it lists: a height operand (an
  identifier containing `height`, the names `h`, `tip`, `number`,
  `block_number` and `tip_number`, a `let` that copies one, a call so named,
  any of these cast with `as` or in parentheses) compared with the literal
  (`==`, `!=`, `<`, `<=`, `>`, `>=`, either side), taken `%` it, or matched
  against it in an arm of `match` or in `matches!`. It is a lexer: a height
  under another name, or after arithmetic it does not follow, is review's
  to find. Its runs over the tree (2026-12-06) found none, so CI runs it
  with `--check` and any new one fails.

## What these values do not cover

- The rules digest names the rules a binary **declares**. RID-2's test
  binds the table to the compiled constants the test lists; a consensus
  constant missing from both, or logic changed without a constant, moves no
  digest. Re-execution (invariant 24) is what catches a node that computes a
  different state.
- The bundle is every file under `spec/`, prose included. An edit that
  changes no rule still changes the digest. That is deliberate (the digest
  names published text, not an interpretation of it), and it is why the
  node pins the digest of the genesis commit (RID-3), not of the commit a
  later release is built from: `spec/` may change after genesis without
  moving what any release signs.
- Order after genesis: RID-4 orders the genesis log. The rule that a later
  log must extend the previous one (feature bit 53, `ERRATA_ADMISSION`,
  spec/11 R4) appends new leaves after these; it is not built here.
