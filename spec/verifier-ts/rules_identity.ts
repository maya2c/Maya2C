// Second implementation of the rules identity (spec/12 RID-1 to RID-4,
// ADR-174), in another language with its own BLAKE3, written from the spec
// text rather than from xtask/src/rules_digest.rs.
//
//   node spec/verifier-ts/rules_identity.ts [--rev REV]   # JSON, same fields as
//                                                         # `cargo xtask rules-digest --json`
//   node spec/verifier-ts/rules_identity.ts --selftest    # golden values on fixed inputs
//
// CI runs both implementations on Linux and on Windows and requires all four
// outputs to agree (.github/workflows/rules-digest.yml). Node >= 22: the
// vector reader needs JSON.parse's source-text access to refuse a number
// written as `1e3` or `-0`.

import { execFileSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { blake3, toHex } from "./blake3.ts";

type Blob = { path: string; bytes: Uint8Array };
type Row = { path: string; type: string; value: string };

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const enc = new TextEncoder();
// ignoreBOM keeps a byte-order mark in the text, so the readers below refuse
// it (RID-2, RID-4) instead of the decoder silently dropping it.
const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const BOM = String.fromCharCode(0xfeff);

const le64 = (n: number | bigint) => {
  const out = new Uint8Array(8);
  let v = BigInt(n);
  for (let i = 0; i < 8; i++) (out[i] = Number(v & 0xffn)), (v >>= 8n);
  return out;
};
const concat = (...parts: Uint8Array[]) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) (out.set(p, at), (at += p.length));
  return out;
};
const byBytes = (a: string, b: string) => Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
const field = (b: Uint8Array) => concat(le64(b.length), b);

// RID-1
export function specBundleDigest(blobs: Blob[]): Uint8Array {
  const sorted = [...blobs].sort((a, b) => byBytes(a.path, b.path));
  return blake3(
    concat(
      enc.encode("maya2c spec bundle v1"),
      le64(sorted.length),
      ...sorted.flatMap((b) => [field(enc.encode(b.path)), field(b.bytes)]),
    ),
  );
}

const MAX: Record<string, bigint> = {
  u8: (1n << 8n) - 1n,
  u16: (1n << 16n) - 1n,
  u32: (1n << 32n) - 1n,
  u64: (1n << 64n) - 1n,
  usize: (1n << 64n) - 1n,
  u128: (1n << 128n) - 1n,
};

// The table is TOML; this reads the subset spec/12 RID-2 allows: no
// byte-order mark, lines split on LF and trimmed of spaces, tabs and CR,
// comments, `format = 1`, `[[constant]]` headers and `key = "string"` lines
// with no escapes. Anything else is refused, never guessed at.
export function parseConstants(text: string): Row[] {
  if (text.startsWith(BOM)) throw new Error("constants.toml: starts with a byte-order mark");
  const rows: Row[] = [];
  let format: string | undefined;
  let cur: Record<string, string> | undefined;
  for (const raw of text.split("\n")) {
    const line = raw.replace(/^[ \t\r]+|[ \t\r]+$/g, "");
    if (line === "" || line.startsWith("#")) continue;
    if (line === "[[constant]]") {
      rows.push((cur = {}) as unknown as Row);
      continue;
    }
    const m = /^([a-z]+) = (?:"([^"\\]*)"|([0-9]+))$/.exec(line);
    if (!m) throw new Error(`constants.toml: cannot read ${JSON.stringify(line)}`);
    const [, key, str, num] = m;
    if (!cur) {
      if (key !== "format" || num === undefined || format !== undefined) throw new Error(`constants.toml: ${line}`);
      format = num;
    } else {
      if (!["path", "type", "value"].includes(key) || str === undefined || key in cur)
        throw new Error(`constants.toml: ${line}`);
      cur[key] = str;
    }
  }
  if (format !== "1") throw new Error(`constants.toml: format ${format} is not 1`);
  rows.sort((a, b) => byBytes(a.path, b.path));
  for (let i = 0; i < rows.length; i++) {
    const r = rows[i];
    if (r.path === undefined || r.type === undefined || r.value === undefined) throw new Error("constants.toml: incomplete row");
    if (i > 0 && rows[i - 1].path === r.path) throw new Error(`constants.toml: ${r.path} twice`);
    if (!/^[A-Za-z_][A-Za-z0-9_]*(::[A-Za-z_][A-Za-z0-9_]*)+$/.test(r.path)) throw new Error(`not a path: ${r.path}`);
    const max = MAX[r.type];
    if (max === undefined) throw new Error(`${r.path}: type ${r.type}`);
    if (!/^(0|[1-9][0-9]*)$/.test(r.value) || BigInt(r.value) > max) throw new Error(`${r.path}: value ${r.value}`);
  }
  return rows;
}

// RID-2
export function constantsDigest(rows: Row[]): Uint8Array {
  return blake3(
    concat(
      enc.encode("maya2c constants digest v1"),
      le64(rows.length),
      ...rows.flatMap((r) => [field(enc.encode(r.path)), field(enc.encode(r.type)), field(enc.encode(r.value))]),
    ),
  );
}

// RID-3, the CON-14 form.
export const rulesDigest = (constants: Uint8Array, bundle: Uint8Array) =>
  blake3(concat(enc.encode("maya2c rules digest v1"), constants, bundle));

// RID-4: canonical JSON. Keys sorted by UTF-8 bytes; JSON.stringify string
// escaping; integers only, within ±(2^53 − 1), written without fraction or
// exponent (checked on the source text, which JSON.parse otherwise forgets).
// A byte-order mark, a lone surrogate (in a key or a string) and nesting
// deeper than MAX_DEPTH make the log undefined; JSON.parse would accept the
// last two, so they are refused here, as serde_json refuses them in xtask.
const MAX_DEPTH = 64;
const depth = (v: unknown): number =>
  v !== null && typeof v === "object" ? 1 + Math.max(0, ...Object.values(v as object).map(depth)) : 0;

function parseVector(text: string, path: string): unknown {
  if (text.startsWith(BOM)) throw new Error(`${path}: starts with a byte-order mark`);
  const root = JSON.parse(text, function (key, value, context?: { source?: string }) {
    if (!key.isWellFormed() || (typeof value === "string" && !value.isWellFormed()))
      throw new Error(`${path}: a string holds a lone surrogate`);
    if (typeof value === "number") {
      const source = context?.source;
      if (source === undefined) throw new Error("this Node has no JSON.parse source access (need >= 22)");
      if (!/^-?(0|[1-9][0-9]*)$/.test(source) || source === "-0" || !Number.isSafeInteger(value))
        throw new Error(`${path}: number ${source} is not an integer within ±(2^53 - 1)`);
    }
    return value;
  });
  if (depth(root) > MAX_DEPTH) throw new Error(`${path}: nested deeper than ${MAX_DEPTH} levels`);
  return root;
}

function canonical(v: unknown): string {
  if (v === null || typeof v === "boolean" || typeof v === "number" || typeof v === "string") return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  const obj = v as Record<string, unknown>;
  const keys = Object.keys(obj).sort(byBytes);
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonical(obj[k])}`).join(",")}}`;
}

const vectorLeaf = (path: string, json: string) =>
  blake3(concat(enc.encode("maya2c conformance vector v1"), field(enc.encode(path)), field(enc.encode(json))));

// The history compactor's range: node = BLAKE3(0x01 ‖ l ‖ r); root =
// BLAKE3(0x02 ‖ n as u64 LE ‖ peaks, tallest first); zero vectors, zero root.
function mountainRoot(leaves: Uint8Array[]): Uint8Array {
  if (leaves.length === 0) return new Uint8Array(32);
  const peaks: { h: number; hash: Uint8Array }[] = [];
  for (const leaf of leaves) {
    let carry = { h: 0, hash: leaf };
    while (peaks.length && peaks[peaks.length - 1].h === carry.h) {
      const left = peaks.pop()!;
      carry = { h: carry.h + 1, hash: blake3(concat(Uint8Array.of(1), left.hash, carry.hash)) };
    }
    peaks.push(carry);
  }
  return blake3(concat(Uint8Array.of(2), le64(leaves.length), ...peaks.map((p) => p.hash)));
}

export function vectorLog(blobs: Blob[]): { len: number; root: Uint8Array } {
  const leaves: Uint8Array[] = [];
  const files = blobs
    .filter((b) => b.path.startsWith("spec/tests/") && b.path.endsWith(".json"))
    .sort((a, b) => byBytes(a.path, b.path));
  for (const f of files) {
    const root = parseVector(utf8.decode(f.bytes), f.path);
    if (root === null || typeof root !== "object" || Array.isArray(root)) throw new Error(`${f.path}: root is not an object`);
    const obj = root as Record<string, unknown>;
    const arrays = Object.keys(obj).filter((k) => Array.isArray(obj[k])).sort(byBytes);
    const vectors = arrays.length ? arrays.flatMap((k) => obj[k] as unknown[]) : [root];
    for (const v of vectors) leaves.push(vectorLeaf(f.path, canonical(v)));
  }
  return { len: leaves.length, root: mountainRoot(leaves) };
}

function treeBlobs(rev: string): Blob[] {
  const git = (args: string[]) => execFileSync("git", ["-C", ROOT, ...args], { maxBuffer: 1 << 30 });
  const listing = git(["ls-tree", "-r", "-z", "--full-tree", rev, "--", "spec"]);
  return utf8
    .decode(listing)
    .split("\0")
    .filter((e) => e !== "")
    .map((entry) => {
      // The path is everything after the first tab, tabs included.
      const tab = entry.indexOf("\t");
      if (tab < 0) throw new Error(`unexpected ls-tree entry ${JSON.stringify(entry)}`);
      const meta = entry.slice(0, tab);
      const path = entry.slice(tab + 1);
      const [, kind, oid] = meta.split(" ");
      if (kind !== "blob") throw new Error(`${path} is a ${kind} entry, not a file`);
      return { path, bytes: new Uint8Array(git(["cat-file", "blob", oid])) };
    });
}

function selftest(): void {
  const b = (path: string, text: string): Blob => ({ path, bytes: enc.encode(text) });
  const bundle = specBundleDigest([b("spec/a.md", "x\n"), b("spec/b/c.json", "{}")]);
  const table =
    'format = 1\n\n[[constant]]\npath = "b::Y"\ntype = "u8"\nvalue = "255"\n\n' +
    '[[constant]]\npath = "a::X"\ntype = "u64"\nvalue = "18446744073709551615"\n';
  const constants = constantsDigest(parseConstants(table));
  const log = vectorLog([
    b("spec/tests/a.json", '{"cases":[{"n":1},{"n":2},{"n":3}]}'),
    b("spec/tests/b.json", '{"s":"\u00e9\\n"}'),
  ]);
  const got = {
    bundle: toHex(bundle),
    constants: toHex(constants),
    rules: toHex(rulesDigest(constants, bundle)),
    vectors_len: log.len,
    vectors_root: toHex(log.root),
  };
  // The same values xtask's unit tests pin (rules_digest.rs, vectors_root.rs).
  const want = {
    bundle: "52070930a268bc169fa53a3f15ff1f5db9d441c1a5041019c6baa0c06324a1f3",
    constants: "8816418680bed3f5a2e04a3ecdb7c0d4fac1bfae7b2d40065e037fdd8c53bbb9",
    rules: "9dcca0332dffe40f2ba13e011179b93640566d0b7050234c2d657dbb47ed9bde",
    vectors_len: 4,
    vectors_root: "f40a719eda4b1144d1b3ede9f5a665b0a314eb132596a643045328c348b90533",
  };
  console.log(JSON.stringify(got, null, 2));
  if (JSON.stringify(got) !== JSON.stringify(want)) throw new Error("selftest: a golden value differs");
  console.log("selftest: all golden values match");

  // Inputs RID-2 and RID-4 leave undefined: refused here as xtask refuses them
  // (rules_digest.rs a_malformed_table_is_refused_not_normalised,
  // vectors_root.rs a_bom_a_lone_surrogate_and_deep_nesting_are_refused).
  const row = (v: string) => `format = 1\n[[constant]]\npath = "a::X"\ntype = "u8"\nvalue = ${v}\n`;
  const nest = (n: number) => `{"a":${"[".repeat(n)}1${"]".repeat(n)}}`;
  const refused: [string, () => unknown][] = [
    ["table BOM", () => parseConstants(BOM + row('"1"'))],
    ["inline comment", () => parseConstants(row('"1" # one'))],
    ["escape", () => parseConstants(row('"\\u0031"'))],
    ["literal string", () => parseConstants(row("'1'"))],
    ["hex format", () => parseConstants(row('"1"').replace("format = 1", "format = 0x1"))],
    ["vector BOM", () => vectorLog([b("spec/tests/a.json", BOM + '{"a":1}')])],
    ["lone surrogate", () => vectorLog([b("spec/tests/a.json", '{"a":"\\ud800"}')])],
    ["lone surrogate key", () => vectorLog([b("spec/tests/a.json", '{"\\udc00":1}')])],
    ["too deep", () => vectorLog([b("spec/tests/a.json", nest(MAX_DEPTH))])],
  ];
  for (const [name, f] of refused) {
    let threw = false;
    try {
      f();
    } catch {
      threw = true;
    }
    if (!threw) throw new Error(`selftest: ${name} was accepted`);
  }
  vectorLog([b("spec/tests/a.json", nest(MAX_DEPTH - 1))]);
  console.log(`selftest: all ${refused.length} undefined inputs refused`);
}

function main(): void {
  const args = process.argv.slice(2);
  if (args.includes("--selftest")) return selftest();
  const at = args.indexOf("--rev");
  const rev = at >= 0 ? args[at + 1] : "HEAD";
  const commit = execFileSync("git", ["-C", ROOT, "rev-parse", "--verify", `${rev}^{commit}`]).toString().trim();
  const blobs = treeBlobs(commit);
  const tableBlob = blobs.find((x) => x.path === "spec/constants.toml");
  if (!tableBlob) throw new Error(`spec/constants.toml is not in ${commit}`);
  const rows = parseConstants(utf8.decode(tableBlob.bytes));
  const bundle = specBundleDigest(blobs);
  const constants = constantsDigest(rows);
  const log = vectorLog(blobs);
  console.log(
    JSON.stringify({
      commit,
      constants: rows.length,
      constants_digest: toHex(constants),
      rules_digest: toHex(rulesDigest(constants, bundle)),
      spec_bundle_digest: toHex(bundle),
      spec_files: blobs.length,
      vectors_len: log.len,
      vectors_root: toHex(log.root),
    }),
  );
}

main();
