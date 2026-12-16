// Independent verifier (Master Prompt 15 §3): replays spec/tests/ in a second
// language with its own BLAKE3 and checks every state root, fee and decode.
//
//   node spec/verifier-ts/verify.ts          # Node >= 22.18 runs .ts directly
//
// It is a second opinion, not a node. Signatures are NOT verified: a vector
// says whether its signature pair is valid, and this program trusts that flag,
// because ML-DSA and SLH-DSA are checked against their FIPS KATs elsewhere.
// Everything else — encoding, ids, addresses, the transfer rules, the root and
// the fee arithmetic — is recomputed here from the spec text, with BigInt for
// every u64 so no value is silently rounded.

import { createPublicKey, verify as cryptoVerify } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { blake3, deriveKey, fromHex, selftest, toHex } from "./blake3.ts";

const TESTS = join(dirname(fileURLToPath(import.meta.url)), "..", "tests");
const U64_MAX = (1n << 64n) - 1n;
// ADR-046: balances and output amounts are 256 bits; nonces stay 64.
const U256_MAX = (1n << 256n) - 1n;
const load = (name: string) => JSON.parse(readFileSync(join(TESTS, name), "utf8"));
const leN = (v: bigint, n: number) => Uint8Array.from({ length: n }, (_, i) => Number((v >> BigInt(8 * i)) & 0xffn));
const le64 = (v: bigint) => leN(v, 8);
const le256 = (v: bigint) => leN(v, 32);
const readLe64 = (b: Uint8Array, at: number) => b.subarray(at, at + 8).reduceRight((acc, x) => (acc << 8n) | BigInt(x), 0n);
const concat = (...parts: Uint8Array[]) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) (out.set(p, at), (at += p.length));
  return out;
};
const text = (s: string) => new TextEncoder().encode(s);

// ---------------------------------------------------------------- state root
interface Account { balance: bigint; nonce: bigint }
type State = Map<string, Account>; // key: address hex

// Trailing byte: the auth kind (ADR-155 P7); only kind 0 exists, so every vector account carries 0.
const leaf = (addr: string, a: Account) => blake3(concat(Uint8Array.of(0), fromHex(addr), le256(a.balance), le64(a.nonce), Uint8Array.of(0)));
const node = (l: Uint8Array, r: Uint8Array) => blake3(concat(Uint8Array.of(1), l, r));

function root(state: State): string {
  let level = [...state.keys()].sort().map((a) => leaf(a, state.get(a) as Account));
  if (level.length === 0) return "00".repeat(32);
  while (level.length > 1) {
    const next: Uint8Array[] = [];
    for (let i = 0; i < level.length; i += 2) next.push(i + 1 < level.length ? node(level[i], level[i + 1]) : level[i]);
    level = next;
  }
  return toHex(level[0]);
}

// --------------------------------------------------------- state transition
interface Tx { from: string; nonce: bigint; outputs: Array<[string, bigint]>; valid: boolean }

// STF-11: the keyless protocol addresses, written from the spec text (ASCII
// tags zero-padded to 32 bytes, and the zero address). They never send.
const padTag = (tag: string) => toHex(concat(text(tag), new Uint8Array(32 - tag.length)));
const KEYLESS = new Set([padTag("maya2c/mining/reserve/v1"), padTag("maya2c/fee/collector/v1"), "00".repeat(32), padTag("maya2c/promise/bond/v1")]);

function applyTx(s: State, tx: Tx): string | null {
  if (KEYLESS.has(tx.from)) return "KeylessSender"; // before every other rule
  if (!tx.valid) return "BadSignature";
  const sender = s.get(tx.from) ?? { balance: 0n, nonce: 0n };
  if (tx.nonce !== sender.nonce) return "InvalidNonce";
  let total = 0n;
  for (const [, amount] of tx.outputs) if ((total += amount) > U256_MAX) return "BalanceOverflow";
  if (sender.balance < total) return "InsufficientBalance";
  if (sender.nonce === U64_MAX) return "BalanceOverflow";
  s.set(tx.from, { balance: sender.balance - total, nonce: sender.nonce + 1n });
  for (const [to, amount] of tx.outputs) {
    const r = s.get(to) ?? { balance: 0n, nonce: 0n };
    if (r.balance + amount > U256_MAX) return "BalanceOverflow";
    s.set(to, { balance: r.balance + amount, nonce: r.nonce });
  }
  return null;
}

function stateTransitions(keys: Map<string, string>): number {
  const addr = (n: string) => keys.get(n) ?? n;
  const doc = load("state_transitions.json");
  for (const c of doc.cases) {
    const pre: State = new Map(c.pre.map((a: any) => [addr(a.account), { balance: BigInt(a.balance), nonce: BigInt(a.nonce) }]));
    check(root(pre) === c.pre_root, `${c.id}: pre_root`);
    const post: State = new Map([...pre].map(([k, v]) => [k, { ...v }]));
    let failure: [number, string] | null = null;
    c.block.forEach((t: any, i: number) => {
      if (failure) return;
      const tx: Tx = { from: addr(t.from), nonce: BigInt(t.nonce), valid: t.signature === "valid", outputs: t.outputs.map((o: any) => [addr(o.to), BigInt(o.amount)]) };
      const why = applyTx(post, tx);
      if (why) failure = [i, why];
    });
    // CON-4: a declared state root must be the one execution produces.
    if (failure === null && c.declared_state_root !== undefined && root(post) !== c.declared_state_root) {
      failure = [-1, "StateRootMismatch"];
    }
    if (c.expect.result === "ok") {
      check(failure === null, `${c.id}: rejected a valid block (${failure})`);
      check(root(post) === c.expect.post_root, `${c.id}: post_root`);
    } else {
      const at = c.expect.tx_index ?? -1;
      check(failure !== null && failure[0] === at && failure[1] === c.expect.error, `${c.id}: expected ${c.expect.error} at ${at}, got ${failure}`);
    }
  }
  return doc.cases.length;
}

// ---------------------------------------------------------------- encoding
const PK = 1952 + 32;
const SIG = 3309 + 7856;
const MAX_COLLECTION = 65536n;

/** Decodes a v5 transfer frame; returns null for any frame the spec rejects. */
function decode(b: Uint8Array): { io: Uint8Array; pk: Uint8Array; nonce: bigint; sig: Uint8Array } | null {
  if (b.length < 1 || b[0] !== 5) return null; // ENC-1 (this verifier covers v5 only)
  let at = 1;
  const count = (elem: number) => {
    if (at + 8 > b.length) return null;
    const n = readLe64(b, at);
    at += 8;
    if (n > MAX_COLLECTION || BigInt(b.length - at) < n * BigInt(elem)) return null; // ENC-6, ENC-7
    at += Number(n) * elem;
    return n;
  };
  if (count(36) === null || count(64) === null) return null; // output: amount_le256 ‖ recipient
  const io = b.subarray(1, at);
  if (at + PK + 9 > b.length) return null;
  const pk = b.subarray(at, at + PK);
  const nonce = readLe64(b, at + PK);
  at += PK + 8;
  const flag = b[at++];
  let sig = new Uint8Array(0);
  if (flag === 1) {
    sig = b.subarray(at, at + SIG);
    at += SIG;
  } else if (flag !== 0) return null; // ENC-4
  if (at !== b.length) return null; // ENC-5
  return { io, pk, nonce, sig };
}

/** ENC-8: `blake3(txid_domain ‖ 0x00 ‖ body ‖ signature)`. The id names no chain. */
function txid(body: Uint8Array, sig: Uint8Array): Uint8Array {
  return blake3(concat(text("custom-l1-node.txid.v1"), new Uint8Array([0]), body, sig));
}

function encoding(): number {
  const doc = load("encoding.json");
  for (const c of doc.cases) {
    const f = decode(fromHex(c.bytes));
    if (c.expect.result === "error") {
      check(f === null, `${c.id}: accepted a frame the spec rejects`);
      continue;
    }
    check(f !== null, `${c.id}: rejected a valid frame`);
    if (!f) continue;
    const body = concat(f.io, f.pk, le64(f.nonce));
    const signing = concat(text("custom-l1-node.tx.v4"), fromHex(c.chain_tag), body); // TX-3, TX-5
    check(toHex(blake3(signing)) === c.expect.signing_bytes_blake3, `${c.id}: signing bytes`);
    check(toHex(txid(body, f.sig)) === c.expect.txid, `${c.id}: txid`); // ENC-8
    check(toHex(blake3(concat(text("custom-l1-node.address.v3"), f.pk))) === c.expect.sender, `${c.id}: sender`);
    check(f.nonce === BigInt(c.expect.nonce), `${c.id}: nonce`);
  }
  return doc.cases.length;
}

// -------------------------------------------------------------------- fees
function fees(): number {
  const doc = load("fees.json");
  for (const c of doc.cases) {
    if (c.fn === "admit") {
      const ok = BigInt(c.max_fee) >= BigInt(c.base_fee) * BigInt(c.size_bytes); // FEE-5
      check(ok === (c.expect.result === "ok"), `${c.id}`);
    } else if (c.fn === "split") {
      const bps = BigInt(c.treasury_bps) < 10000n ? BigInt(c.treasury_bps) : 10000n;
      const treasury = (BigInt(c.base_fee_paid) * bps) / 10000n;
      check(treasury === BigInt(c.expect.treasury) && BigInt(c.base_fee_paid) - treasury === BigInt(c.expect.burned), `${c.id}`);
    } else {
      const [p, size, t, d, floor] = [c.parent_base_fee, c.parent_size, c.target, c.denominator, c.floor].map(BigInt);
      const ceiling = BigInt(c.ceiling); // FEE-6 (ADR-076); the vectors carry it
      let next: bigint;
      if (t === 0n || d === 0n) next = p > floor ? p : floor;
      else {
        const gap = size > t ? size - t : t - size;
        const delta = (p * gap) / t / d;
        if (size > t) {
          const share = p / d > 1n ? p / d : 1n; // FEE-3: one denominator's share
          const rise = delta > 1n ? delta : 1n;
          next = p + (rise < share ? rise : share);
          const cap = ceiling > p ? ceiling : p; // FEE-6: a fee above the ceiling holds
          if (next > cap) next = cap;
          if (next > U256_MAX) next = U256_MAX;
        } else next = p > delta ? p - delta : 0n;
        if (next < floor) next = floor;
      }
      check(next === BigInt(c.expect), `${c.id}: got ${next}`);
    }
  }
  return doc.cases.length;
}

// ------------------------------------------------------------------ headers
function headers(): number {
  const doc = load("headers.json");
  for (const c of doc.cases) {
    const h = c.header;
    const bytes = concat(fromHex(h.prev_hash), fromHex(h.state_root), le64(BigInt(h.timestamp)), le64(BigInt(h.nonce)), fromHex(h.difficulty_target), fromHex(h.tx_root), new Uint8Array([h.version])); // CON-1
    if (!c.transactions) {
      check(toHex(bytes) === c.expect.bytes, `${c.id}: bytes`);
      check(toHex(deriveKey("custom-l1-node header id v1", bytes)) === c.expect.id, `${c.id}: id`); // CON-2
      continue;
    }
    let level = c.transactions.map((t: string) => {
      const f = decode(fromHex(t));
      if (!f) throw new Error(`${c.id}: undecodable transaction`);
      return deriveKey("custom-l1-node tx leaf v1", txid(concat(f.io, f.pk, le64(f.nonce)), f.sig)); // CON-3
    });
    while (level.length > 1) {
      const next: Uint8Array[] = [];
      for (let i = 0; i < level.length; i += 2) next.push(i + 1 < level.length ? node(level[i], level[i + 1]) : level[i]);
      level = next;
    }
    const matches = toHex(level[0]) === h.tx_root;
    check(matches === (c.expect.result === "ok"), `${c.id}: tx_root ${matches ? "matched" : "did not match"}`);
  }
  return doc.cases.length;
}

// -------------------------------------------------------------------- main
let failures = 0;
function check(ok: boolean, what: string): void {
  if (!ok) {
    failures++;
    console.error(`MISMATCH ${what}`);
  }
}

selftest();
const keyDoc = load("keys.json");
const keys = new Map<string, string>();
for (const k of keyDoc.keys) {
  const derived = toHex(blake3(concat(text("custom-l1-node.address.v3"), fromHex(k.public_key))));
  check(derived === k.address, `keys.json ${k.name}: address`);
  keys.set(k.name, k.address);
}
// ------------------------------------------------------------------ mining
// MINE-1..10 from spec/09-mining.md, in BigInt: no width to overflow, so the
// 2^192 ceiling is checked on the exact sum and every product stays exact.
const BPS = 10000n;
const RETARGET_FACTOR = 4n;
const CEILING = 1n << 192n;
const bigOf = (v: unknown) => BigInt(v as string);

function epochReward(initial: bigint, tail: bigint, h: bigint, e: bigint): bigint {
  const n = e / h;
  const halved = n >= 256n ? 0n : initial >> n;
  return halved > tail ? halved : tail;
}

/** MINE-2's miners' part: `⌊reward × min(bps, 10000) / 10000⌋`. */
function bpsOf(value: bigint, bps: bigint): bigint {
  return (value * (bps < BPS ? bps : BPS)) / BPS;
}

/** MINE-4: `min(⌊budget / shares⌋, budget − paid)`, zero when shares is zero. */
function shareReward(reward: bigint, bps: bigint, shares: bigint, paid: bigint): bigint {
  if (shares === 0n) return 0n;
  const budget = bpsOf(reward, bps);
  const left = budget > paid ? budget - paid : 0n;
  const perShare = budget / shares;
  return perShare < left ? perShare : left;
}

/** MINE-3: the lifetime emission, or null at or past 2^192. */
function lifetime(initial: bigint, tail: bigint, h: bigint, blocks: bigint): bigint | null {
  const epochs = U64_MAX / blocks + 1n;
  let total = 0n;
  for (let start = 0n, k = 0n; start < epochs; start += h, k += 1n) {
    const halved = k >= 256n ? 0n : initial >> k;
    const left = epochs - start;
    if (halved <= tail) { total += tail * left; break; }
    total += halved * (h < left ? h : left);
  }
  return total < CEILING ? total : null;
}

/** MINE-5: the next share target, clamped to `limit` and never zero. */
function retarget(target: bigint, limit: bigint, shares: bigint, spent: bigint, blocks: bigint, ts: bigint): bigint {
  const scaled = spent === 0n ? shares : (shares * blocks) / spent;
  const demand = scaled > U64_MAX ? U64_MAX : scaled;
  const low = ts / RETARGET_FACTOR > 1n ? ts / RETARGET_FACTOR : 1n;
  const high = ts * RETARGET_FACTOR;
  const observed = demand < low ? low : demand > high ? high : demand;
  const next = (target * ts) / observed;
  if (next > limit) return limit;
  return next === 0n ? 1n : next;
}

/** MINE-6 to MINE-8 (and MINE-3): the first rule a schedule breaks, or null. */
function refusedBy(c: any): string | null {
  const [initial, tail, h, ts, blocks, mspb, bps, spent, target, limit] = [
    "initial", "tail", "halving_epochs", "target_shares", "epoch_blocks", "max_shares_per_block",
    "miner_share_bps", "spent_after", "target", "target_limit",
  ].map((k) => bigOf(c[k]));
  if (h === 0n || ts === 0n || blocks === 0n || mspb === 0n || bps > BPS || tail > initial || spent > blocks) return "MINE-6";
  if (bps > 0n) {
    const first = shareReward(initial, bps, ts, 0n);
    const tailShare = shareReward(tail, bps, ts, 0n);
    if (first === 0n || (tail !== 0n && tailShare === 0n)) return "MINE-7";
  }
  if (lifetime(initial, tail, h, blocks) === null) return "MINE-3";
  if (target === 0n || target > limit) return "MINE-8";
  return null;
}

function mining(): number {
  const doc = load("mining.json");
  for (const c of doc.cases) {
    if (c.fn === "epoch_reward") {
      const got = epochReward(bigOf(c.initial), bigOf(c.tail), bigOf(c.halving_epochs), bigOf(c.epoch));
      check(got === bigOf(c.expect), `${c.id}: got ${got}`);
    } else if (c.fn === "split") {
      const r = bigOf(c.reward), bps = bigOf(c.miner_bps) < BPS ? bigOf(c.miner_bps) : BPS;
      const miners = (r * bps) / BPS;
      check(miners === bigOf(c.expect.miners) && r - miners === bigOf(c.expect.committee), `${c.id}`);
    } else if (c.fn === "lifetime_emission") {
      const total = lifetime(bigOf(c.initial), bigOf(c.tail), bigOf(c.halving_epochs), bigOf(c.epoch_blocks));
      const want = c.expect.result === "ok" ? bigOf(c.expect.total) : null;
      check(total === want, `${c.id}: got ${total}`);
    } else if (c.fn === "share_reward") {
      const got = shareReward(bigOf(c.reward), bigOf(c.miner_bps), bigOf(c.target_shares), bigOf(c.paid));
      check(got === bigOf(c.expect), `${c.id}: got ${got}`);
    } else if (c.fn === "retarget") {
      const got = retarget(bigOf(c.target), bigOf(c.target_limit), bigOf(c.shares), bigOf(c.spent_after), bigOf(c.epoch_blocks), bigOf(c.target_shares));
      check(got === bigOf(c.expect), `${c.id}: got ${got}`);
    } else if (c.fn === "validate") {
      const got = refusedBy(c);
      const want = c.expect.result === "ok" ? null : c.expect.error;
      check(got === want, `${c.id}: refused by ${got}`);
    } else if (c.fn === "share_header") {
      const material = concat(fromHex(c.chain_tag), le64(bigOf(c.epoch)), fromHex(c.anchor), fromHex(c.miner));
      check(toHex(deriveKey("maya2c mining share v1", material)) === c.expect, `${c.id}: share header`);
    } else if (c.fn === "meets_target") {
      const met = bigOf("0x" + c.digest) <= bigOf("0x" + c.target);
      check(met === (c.expect.result === "ok"), `${c.id}: meets target`);
    } else if (c.fn === "work_payload") {
      // MINE-11: kind 0 only, exact length (kind ‖ epoch ‖ nonce, or kind ‖ beneficiary).
      const p = fromHex(c.payload);
      const len = c.payload_type === "mining_share" ? 1 + 8 + 8 : 1 + 32;
      check((p.length === len && p[0] === 0) === (c.expect.result === "ok"), `${c.id}: work payload`);
    } else check(false, `${c.id}: unknown fn ${c.fn}`);
  }
  return doc.cases.length;
}

// --------------------------------------------------------------- consensus
// CON-21: the bytes a validator signs, `domain ‖ epoch ‖ round ‖ author:u32 ‖
// digest`, recomputed from the spec text; CON-18's vertex digest, signed
// header layout and evidence kind byte; ROOT-1's account record; and the
// CON-14 upgrade-record cases below. Only these cases are replayed here;
// the rest of consensus.json (retargeting, fork choice, block sizes) is
// checked against the node by crates/node/tests/consensus_conformance.rs.
const le32 = (v: bigint) => leN(v, 4);
function slotMessage(domain: string, epoch: bigint, round: bigint, author: bigint, digest: Uint8Array): Uint8Array {
  return concat(text(domain), le64(epoch), le64(round), le32(author), digest);
}

// CON-14: the stored `up:v` record, `1 ‖ version:u32 ‖ activation:u64 ‖
// features:u128 ‖ binary_hash[32] ‖ rules_digest[32] ‖ vectors_root[32] ‖
// vectors_len:u64 ‖ shadow_blocks:u64` (141 bytes), refused for another
// length or layout, a zero rules digest, or a vector root and length of which
// exactly one is zero. Read here from the spec text.
interface UpEntry { version: bigint; activation_height: bigint; features: bigint; binary_hash: string; rules_digest: string; vectors_root: string; vectors_len: bigint; shadow_blocks: bigint }
const ZERO32 = "00".repeat(32);
const readLe = (b: Uint8Array, at: number, n: number) => b.subarray(at, at + n).reduceRight((acc, x) => (acc << 8n) | BigInt(x), 0n);
function decodeUpRecord(b: Uint8Array): UpEntry | null {
  if (b.length !== 141 || b[0] !== 1) return null;
  const e: UpEntry = {
    version: readLe(b, 1, 4),
    activation_height: readLe(b, 5, 8),
    features: readLe(b, 13, 16),
    binary_hash: toHex(b.subarray(29, 61)),
    rules_digest: toHex(b.subarray(61, 93)),
    vectors_root: toHex(b.subarray(93, 125)),
    vectors_len: readLe(b, 125, 8),
    shadow_blocks: readLe(b, 133, 8),
  };
  if (e.rules_digest === ZERO32) return null;
  if ((e.vectors_root === ZERO32) !== (e.vectors_len === 0n)) return null;
  return e;
}
// CON-14: L_0 = genesis id; L_n = derive-key("maya2c rules lineage v1",
// L_{n-1} ‖ rules_digest_n ‖ activation_n:u64), version entries in height order.
function rulesLineage(genesis: Uint8Array, entries: any[]): string {
  // Array.prototype.sort is stable, and a comparator that returns 0 on a tie
  // keeps it consistent, matching Rust's stable `sort_by_key`. Ties cannot
  // occur in a valid schedule (CON-14: heights strictly increase).
  const ordered = [...entries].sort((a, b) => {
    const ha = bigOf(a.activation_height);
    const hb = bigOf(b.activation_height);
    return ha < hb ? -1 : ha > hb ? 1 : 0;
  });
  let l = genesis;
  for (const e of ordered) l = deriveKey("maya2c rules lineage v1", concat(l, fromHex(e.rules_digest), le64(bigOf(e.activation_height))));
  return toHex(l);
}

// CON-18: the vertex digest over its parents and batch roots.
type VertexCase = { epoch: string; round: string; author: string; timestamp_ms: string; parents: string[]; batch: string[] };
function vertexRoots(v: VertexCase): { parents: Uint8Array; batch: Uint8Array } {
  const parents = deriveKey("maya2c dag-bft vertex parents v1", concat(le64(BigInt(v.parents.length)), ...v.parents.map(fromHex)));
  const batch = deriveKey("maya2c dag-bft vertex batch v1", concat(le64(BigInt(v.batch.length)), ...v.batch.map((tx) => blake3(fromHex(tx)))));
  return { parents, batch };
}
function vertexFields(v: VertexCase): Uint8Array {
  return concat(le64(bigOf(v.epoch)), le64(bigOf(v.round)), le32(bigOf(v.author)), le64(bigOf(v.timestamp_ms)));
}

function consensus(): number {
  const doc = load("consensus.json");
  let replayed = 0;
  for (const c of doc.cases) {
    if (c.fn === "vertex_digest") {
      const r = vertexRoots(c.vertex);
      check(toHex(r.parents) === c.expect.parents_root, `${c.id}: parents root`);
      check(toHex(r.batch) === c.expect.batch_root, `${c.id}: batch root`);
      const digest = blake3(concat(text("maya2c/dag-bft/vertex/v3"), vertexFields(c.vertex), r.parents, r.batch));
      check(toHex(digest) === c.expect.digest, `${c.id}: vertex digest`);
      replayed++;
    } else if (c.fn === "signed_header" && c.expect.result === "ok") {
      // `0x01 ‖ epoch ‖ round ‖ author_u32 ‖ timestamp_ms ‖ parents_root ‖ batch_root ‖ sig_len ‖ sig`
      const r = vertexRoots(c.vertex);
      const sig = fromHex(c.signature);
      const got = concat(Uint8Array.of(1), vertexFields(c.vertex), r.parents, r.batch, le64(BigInt(sig.length)), sig);
      check(toHex(got) === c.bytes, `${c.id}: signed header layout`);
      replayed++;
    } else if (c.fn === "account_record") {
      // ROOT-1: `balance_u256 ‖ nonce_u64 ‖ auth_kind_u8`, 41 bytes; only kind 0 decodes.
      const b = fromHex(c.bytes);
      const ok = b.length === 41 && b[40] === 0;
      check(ok === (c.expect.result === "ok"), `${c.id}: account record decode`);
      if (ok && c.balance !== undefined) {
        const want = concat(le256(bigOf(c.balance)), le64(bigOf(c.nonce)), Uint8Array.of(0));
        check(toHex(want) === c.bytes, `${c.id}: account record layout`);
      }
      replayed++;
    } else if (c.fn === "vote_signed_bytes") {
      const bound = deriveKey("maya2c dag-bft vote chain v1", concat(fromHex(c.chain_tag), fromHex(c.vertex_digest)));
      const got = slotMessage("maya2c/dag-bft/vote/v1", bigOf(c.epoch), bigOf(c.round), bigOf(c.author), bound);
      check(toHex(got) === c.expect.bytes, `${c.id}: vote signed bytes`);
      replayed++;
    } else if (c.fn === "evidence_action") {
      // CON-18: `0x05 ‖ kind ‖ len ‖ first ‖ len ‖ second`; only kind 0 decodes.
      const first = fromHex(c.first);
      const second = fromHex(c.second);
      const kind = Number(c.kind);
      const got = concat(
        new Uint8Array([5, kind]),
        le64(BigInt(first.length)), first,
        le64(BigInt(second.length)), second,
      );
      check(toHex(got) === c.bytes, `${c.id}: evidence action layout`);
      check((kind === 0) === (c.expect.result === "ok"), `${c.id}: evidence kind ${kind}`);
      replayed++;
    } else if (c.fn === "attestation_signed_bytes") {
      const digest = deriveKey(
        "maya2c block attestation digest v1",
        concat(fromHex(c.chain_tag), le64(bigOf(c.epoch)), le64(bigOf(c.height)), fromHex(c.block)),
      );
      const got = slotMessage("maya2c block attestation v1", bigOf(c.epoch), bigOf(c.height), bigOf(c.validator), digest);
      check(toHex(got) === c.expect.bytes, `${c.id}: attestation signed bytes`);
      replayed++;
    } else if (c.fn === "upgrade_version_record") {
      const e = decodeUpRecord(fromHex(c.bytes));
      if (c.expect.result === "error") check(e === null, `${c.id}: accepted an upgrade record CON-14 refuses`);
      else {
        check(e !== null, `${c.id}: refused a valid upgrade record`);
        if (e) {
          const want = c.expect.entry;
          for (const k of ["version", "activation_height", "features", "vectors_len", "shadow_blocks"] as const)
            check(e[k] === bigOf(want[k]), `${c.id}: ${k}`);
          for (const k of ["binary_hash", "rules_digest", "vectors_root"] as const) check(e[k] === want[k], `${c.id}: ${k}`);
        }
      }
      replayed++;
    } else if (c.fn === "rules_lineage") {
      check(rulesLineage(fromHex(c.genesis_id), c.entries) === c.expect.lineage, `${c.id}: rules lineage`);
      replayed++;
    }
  }
  check(replayed > 0, "consensus.json: no CON-14, CON-18 or CON-21 cases");
  return replayed;
}

// --------------------------------------------------------- successor claims
// spec/11 R15 (SCL-1, SCL-2): the 193 signed bytes, the addresses a key
// controls and the refusal order, recomputed from the spec text. Signatures
// are checked through node:crypto (OpenSSL) when the runtime has ML-DSA and
// SLH-DSA; otherwise the vector's verdict is trusted and the output says so.
const SCL_DOMAIN = "maya2c.successor-claim.v1";
const SCL_LEN = 193;
const SCL_ADDRESS_AT = 97;
const MAINNET_SUITES = new Set([0x10, 0x11, 0x20, 0x21, 0x30]);
const equalBytes = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i]);
const taggedAddress = (suite: number, pk: Uint8Array) =>
  deriveKey("maya2c 2026-09-21 suite-tagged account address v1", concat(Uint8Array.of(suite), pk));
const untaggedAddress = (pk: Uint8Array) => blake3(concat(text("custom-l1-node.address.v3"), pk));

const rawPublicKey = (type: string, key: Uint8Array) =>
  createPublicKey({ key: Buffer.from(key), format: "raw-public", asymmetricKeyType: type } as any);
// Whether this runtime's node:crypto imports each algorithm at all, probed
// once with a well-formed key. Only this probe may fail quietly: once an
// algorithm is known to be supported, an error verifying a vector is a
// refusal, never a reason to trust the vector's verdict.
const PQ_SUPPORTED = (() => {
  try {
    rawPublicKey("ml-dsa-65", new Uint8Array(1952));
    rawPublicKey("ml-dsa-87", new Uint8Array(2592));
    rawPublicKey("slh-dsa-sha2-128s", new Uint8Array(32));
    return true;
  } catch {
    return false;
  }
})();

function pqVerify(suite: number, pk: Uint8Array, msg: Uint8Array, sig: Uint8Array): boolean | null {
  if (!PQ_SUPPORTED || (suite !== 0x11 && suite !== 0x30)) return null;
  try {
    if (suite === 0x11) return cryptoVerify(null, msg, rawPublicKey("ml-dsa-87", pk), sig);
    if (pk.length !== 1952 + 32 || sig.length !== 3309 + 7856) return false;
    return (
      cryptoVerify(null, msg, rawPublicKey("ml-dsa-65", pk.subarray(0, 1952)), sig.subarray(0, 3309)) &&
      cryptoVerify(null, msg, rawPublicKey("slh-dsa-sha2-128s", pk.subarray(1952)), sig.subarray(3309))
    );
  } catch {
    return false; // a malformed key or signature under a supported algorithm
  }
}

let sclUnchecked = 0;
function successorClaims(): number {
  const doc = load("successor_claims.json");
  check(doc.domain === SCL_DOMAIN, "successor_claims.json: domain");
  const keyByName = new Map<string, any>();
  for (const k of doc.keys) {
    const suite = Number(k.suite), pk = fromHex(k.public_key);
    check(toHex(taggedAddress(suite, pk)) === k.tagged_address, `successor key ${k.name}: tagged address`);
    if (suite === 0x30) check(toHex(untaggedAddress(pk)) === k.untagged_address, `successor key ${k.name}: untagged address`);
    keyByName.set(k.name, k);
  }
  const byId = new Map<string, any>(doc.cases.map((c: any) => [c.id, c]));
  for (const c of doc.cases) {
    const claim = fromHex(c.claim_bytes);
    if (c.fields) {
      const f = c.fields;
      const built = concat(text(SCL_DOMAIN), fromHex(f.chain_tag), le64(BigInt(f.finalized_height)), fromHex(f.state_root),
        fromHex(f.address), fromHex(f.successor_id), fromHex(f.new_key_commitment));
      check(toHex(built) === c.claim_bytes, `${c.id}: fields re-encode`);
    }
    const suite = Number(c.suite), pk = fromHex(keyByName.get(c.key).public_key);
    const sig = fromHex(c.signature ?? byId.get(c.signature_of).signature);
    let got: string | null = null;
    if (!MAINNET_SUITES.has(suite)) got = "suite";
    else if (claim.length !== SCL_LEN) got = "length";
    else if (!equalBytes(claim.subarray(0, SCL_DOMAIN.length), text(SCL_DOMAIN))) got = "domain";
    else {
      const address = claim.subarray(SCL_ADDRESS_AT, SCL_ADDRESS_AT + 32);
      const owns = equalBytes(taggedAddress(suite, pk), address) || (suite === 0x30 && equalBytes(untaggedAddress(pk), address));
      if (!owns) got = "address";
      else {
        const verdict = pqVerify(suite, pk, claim, sig);
        if (verdict === null) {
          sclUnchecked++;
          got = c.expect.result === "ok" ? null : c.expect.error; // trusted from the vector
        } else got = verdict ? null : "signature";
      }
    }
    const want = c.expect.result === "ok" ? null : c.expect.error;
    check(got === want, `${c.id}: got ${got ?? "ok"}, want ${want ?? "ok"}`);
  }
  if (sclUnchecked > 0) {
    console.log(`successor_claims.json: NOT VERIFIED here: ${sclUnchecked} signatures, node:crypto in Node ${process.version} has no ML-DSA/SLH-DSA (layout, addresses and refusal order were checked)`);
    // CI sets this, so a runner without the algorithms fails instead of
    // trusting the vectors' signature verdicts.
    check(process.env.MAYA_SCL_REQUIRE_PQ !== "1", "successor_claims.json: MAYA_SCL_REQUIRE_PQ=1 but signatures went unchecked");
  } else console.log(`successor_claims.json: ${doc.cases.length} cases, every signature reached was checked through node:crypto (Node ${process.version})`);
  return doc.cases.length;
}

// ------------------------------------------------------------ beacon frame
// spec/07 BCN-1 .. BCN-8 (ADR-173): the hash-only checkpoint beacon, every
// hash `derive(role ‖ ...)` under one domain. Off-chain; recomputed in full,
// written from the spec text rather than from spec-ref.
const BEACON_DOMAIN = "maya2c.beacon-checkpoint.v1";
const BEACON_MAX_LENGTH = 1 << 22;
const bDerive = (role: number, ...parts: Uint8Array[]) => deriveKey(BEACON_DOMAIN, concat(Uint8Array.of(role), ...parts));
const readLe32 = (b: Uint8Array, at: number) => b[at] | (b[at + 1] << 8) | (b[at + 2] << 16) | (b[at + 3] * 0x1000000);
type BeaconEntry = { validator: number; tag: Uint8Array; key: Uint8Array };
type BeaconFrame = { header: Uint8Array; slot: number; lag: number; entries: BeaconEntry[] };
function beaconDecode(b: Uint8Array): BeaconFrame | string {
  if (b.length < 87) return "Truncated";
  if (b[0] !== 1) return "Version";
  const slot = readLe32(b, 81), lag = b[85], n = b[86];
  if (slot === 0) return "ZeroSlot";
  if (lag === 0) return "ZeroLag";
  if (n === 0) return "Empty";
  if (b.length < 87 + 52 * n) return "Truncated";
  if (b.length > 87 + 52 * n) return "Trailing";
  const entries: BeaconEntry[] = [];
  for (let i = 0; i < n; i++) {
    const at = 87 + 52 * i;
    entries.push({ validator: readLe32(b, at), tag: b.subarray(at + 4, at + 20), key: b.subarray(at + 20, at + 52) });
    if (i > 0 && entries[i - 1].validator >= entries[i].validator) return "Order";
  }
  return { header: b.subarray(0, 86), slot, lag, entries };
}
const beaconStep = (chain: Uint8Array, k: Uint8Array) => bDerive(1, chain, k);
const beaconWalk = (chain: Uint8Array, k: Uint8Array, steps: number) => { for (let i = 0; i < steps; i++) k = beaconStep(chain, k); return k; };
const beaconTag = (k: Uint8Array, statement: Uint8Array, v: number) => bDerive(2, k, statement, le32(BigInt(v))).subarray(0, 16);
type BeaconOpening = { length: string; lag: string; start: string; interval: string; tip: string; few_time_root: string };
type BeaconMember = BeaconOpening & { validator: string; weight: string; commit: string; anchor_slot: string; anchor_key: string };
type BeaconKey = { validator: string; slot: string; key: string };
function beaconCheckOpening(o: BeaconOpening): string {
  const length = Number(o.length);
  if (length === 0 || length > BEACON_MAX_LENGTH) return "Length";
  if (Number(o.lag) === 0) return "ZeroLag";
  if (Number(o.interval) === 0) return "ZeroInterval";
  return "ok";
}
// BCN-6: when k[slot] may first be public — the window of slot + lag opens.
const beaconDisclosureTime = (o: BeaconOpening, slot: number) => bigOf(o.start) + (BigInt(slot) + bigOf(o.lag)) * bigOf(o.interval);
// BCN-3, from the receiver's anchor: above it walk the key down, below it walk the anchor down.
function beaconReaches(chain: Uint8Array, m: BeaconMember, slot: number, key: Uint8Array): boolean {
  const a = Number(m.anchor_slot);
  return slot >= a ? toHex(beaconWalk(chain, key, slot - a)) === m.anchor_key : toHex(beaconWalk(chain, fromHex(m.anchor_key), a - slot)) === toHex(key);
}
type BeaconView = { chain: Uint8Array; members: BeaconMember[]; disclosed: BeaconKey[]; now: bigint; err: bigint };
function beaconStatuses(view: BeaconView, f: BeaconFrame, at: bigint): string[] {
  const statement = bDerive(3, view.chain, f.header);
  return f.entries.map((e) => {
    const m = view.members.find((x) => Number(x.validator) === e.validator);
    if (!m) return "UnknownValidator";
    if (beaconCheckOpening(m) !== "ok") return "BadOpening";
    if (Number(m.lag) !== f.lag) return "LagMismatch";
    if (f.slot > Number(m.length)) return "BeyondChain";
    if (at + view.err >= beaconDisclosureTime(m, f.slot)) return "Late";
    const tried = new Set<string>();
    let offered = false;
    for (const d of view.disclosed) {
      const slot = Number(d.slot);
      if (Number(d.validator) !== e.validator || slot < f.slot) continue;
      const beyond = slot > Number(m.length);
      if (!beyond && beaconDisclosureTime(m, slot) > view.now + view.err) continue;
      offered = true;
      if (beyond || tried.has(`${slot}:${d.key}`)) continue;
      tried.add(`${slot}:${d.key}`);
      if (!beaconReaches(view.chain, m, slot, fromHex(d.key))) continue;
      const k = beaconWalk(view.chain, fromHex(d.key), slot - f.slot);
      return toHex(beaconTag(k, statement, e.validator)) === toHex(e.tag) ? "Verified" : "BadTag";
    }
    return offered ? "BadKey" : "Pending";
  });
}
const beaconConflicting = (chain: Uint8Array, a: BeaconFrame, b: BeaconFrame) => a.slot === b.slot && toHex(bDerive(3, chain, a.header)) !== toHex(bDerive(3, chain, b.header));
// BCN-8: validators whose tags verify in both conflicting frames.
function beaconEquivocators(view: BeaconView, a: BeaconFrame, aAt: bigint, b: BeaconFrame, bAt: bigint): number[] {
  if (!beaconConflicting(view.chain, a, b)) return [];
  const verified = (f: BeaconFrame, at: bigint) => new Set(beaconStatuses(view, f, at).flatMap((s, i) => (s === "Verified" ? [f.entries[i].validator] : [])));
  const vb = verified(b, bAt);
  return [...verified(a, aAt)].filter((v) => vb.has(v)).sort((x, y) => x - y);
}
const beaconView = (c: any): BeaconView => ({ chain: fromHex(c.chain_tag), members: c.members, disclosed: c.disclosed, now: bigOf(c.now), err: bigOf(c.clock_error) });

function beacon(): number {
  const doc = load("beacon.json");
  for (const c of doc.cases) {
    if (c.fn === "frame_layout") {
      const f = c.frame;
      const header = concat(Uint8Array.of(1), le64(bigOf(f.epoch)), le64(bigOf(f.height)), fromHex(f.block_id), fromHex(f.rules_digest), le32(bigOf(f.slot)), Uint8Array.of(Number(f.lag)));
      const statement = bDerive(3, fromHex(c.chain_tag), header);
      check(toHex(statement) === c.expect.statement, `${c.id}: statement`);
      const entries = c.slot_keys.map((k: string, v: number) => concat(le32(BigInt(v)), beaconTag(fromHex(k), statement, v), fromHex(c.disclosed_keys[v])));
      const bytes = concat(header, Uint8Array.of(entries.length), ...entries);
      check(toHex(bytes) === c.expect.bytes && String(bytes.length) === c.expect.len, `${c.id}: frame bytes`);
    } else if (c.fn === "chain_commit") {
      const chainTag = fromHex(c.chain_tag);
      let k = fromHex(c.top_key);
      const chain = [toHex(k)];
      for (let i = 0; i < Number(c.length); i++) chain.unshift(toHex((k = beaconStep(chainTag, k))));
      check(JSON.stringify(chain) === JSON.stringify(c.expect.chain), `${c.id}: hash chain`);
      for (const m of c.members as BeaconMember[]) {
        const commit = bDerive(4, chainTag, le32(bigOf(m.length)), Uint8Array.of(Number(m.lag)), le64(bigOf(m.start)), le32(bigOf(m.interval)), fromHex(m.tip), fromHex(m.few_time_root));
        check(toHex(commit) === m.commit, `${c.id}: commit of ${m.validator}`);
      }
    } else if (c.fn === "opening_check") {
      const got = beaconCheckOpening(c.opening);
      check(got === (c.expect.result === "ok" ? "ok" : c.expect.error), `${c.id}: opening check ${got}`);
    } else if (c.fn === "decode") {
      const got = beaconDecode(fromHex(c.bytes));
      check(got === c.expect.error, `${c.id}: decode refusal ${String(typeof got === "string" ? got : "ok")}`);
    } else if (c.fn === "finality") {
      const f = beaconDecode(fromHex(c.bytes));
      if (typeof f === "string") { check(false, `${c.id}: decode ${f}`); continue; }
      const view = beaconView(c);
      const at = bigOf(c.recorded_at);
      const excluded = new Set<number>();
      for (const o of c.others) {
        const of = beaconDecode(fromHex(o.bytes));
        if (typeof of === "string") { check(false, `${c.id}: decode other ${of}`); continue; }
        for (const v of beaconEquivocators(view, f, at, of, bigOf(o.recorded_at))) excluded.add(v);
      }
      let weight = 0n;
      const statuses = beaconStatuses(view, f, at).map((s, i) => {
        if (s !== "Verified") return s;
        const v = f.entries[i].validator;
        if (excluded.has(v)) return "Equivocated";
        weight += bigOf(view.members.find((x) => Number(x.validator) === v)!.weight);
        return s;
      });
      const total = view.members.reduce((n, m) => n + bigOf(m.weight), 0n);
      const faults = total > 0n ? (total - 1n) / 3n : 0n;
      const isFinal = total > 0n && weight >= total - faults;
      check(JSON.stringify(statuses) === JSON.stringify(c.expect.entries), `${c.id}: entry statuses ${JSON.stringify(statuses)}`);
      check(String(weight) === c.expect.weight && isFinal === c.expect.final, `${c.id}: weight and finality`);
    } else if (c.fn === "equivocators") {
      const a = beaconDecode(fromHex(c.a.bytes)), b = beaconDecode(fromHex(c.b.bytes));
      if (typeof a === "string" || typeof b === "string") { check(false, `${c.id}: decode`); continue; }
      const view = beaconView(c);
      check(beaconConflicting(view.chain, a, b) === c.expect.conflicting, `${c.id}: conflicting`);
      const names = beaconEquivocators(view, a, bigOf(c.a.recorded_at), b, bigOf(c.b.recorded_at)).map(String);
      check(JSON.stringify(names) === JSON.stringify(c.expect.equivocators), `${c.id}: equivocators ${JSON.stringify(names)}`);
    } else check(false, `${c.id}: unknown fn ${c.fn}`);
  }
  return doc.cases.length;
}

const counts = { state_transitions: stateTransitions(keys), encoding: encoding(), fees: fees(), headers: headers(), mining: mining(), consensus_signed_bytes: consensus(), successor_claims: successorClaims(), beacon: beacon(), keys: keys.size };
console.log(`verifier-ts (independent, signatures trusted from vectors): ${JSON.stringify(counts)} cases, ${failures} mismatches`);
process.exit(failures === 0 ? 0 : 1);
