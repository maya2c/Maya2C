// Independent verifier (Master Prompt 15 §3): replays spec/tests/ in a second
// language with its own BLAKE3 and checks every state root, fee and decode.
//
//   node spec/verifier-ts/verify.ts          # Node >= 22.18 runs .ts directly
//
// It is a second opinion, not a node. Signatures are NOT verified: a vector
// says whether its signature pair is valid, and this program trusts that flag,
// because ML-DSA and SLH-DSA are checked against their FIPS KATs elsewhere.
// One exception: the split-custody vector (CRY-13) is verified with
// node:crypto when the runtime has ML-DSA and SLH-DSA, and the output says
// how many were (`split_signatures_verified`).
// Everything else — encoding, ids, addresses, the transfer rules, the root and
// the fee arithmetic — is recomputed here from the spec text, with BigInt for
// every u64 so no value is silently rounded.

import { createHash, createHmac, createPrivateKey, createPublicKey, pbkdf2Sync, verify as cryptoVerify } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { blake3, blake3Xof, deriveKey, fromHex, selftest, toHex } from "./blake3.ts";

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
    } else check(false, `${c.id}: unknown fn ${c.fn}`);
  }
  return doc.cases.length;
}

// --------------------------------------------------------------- consensus
// CON-21: the bytes a validator signs, `domain ‖ epoch ‖ round ‖ author:u32 ‖
// digest`, recomputed from the spec text; CON-18's vertex digest, signed
// header layout and evidence kind byte; ROOT-1's account record.
// Only these cases are replayed here;
// the rest of consensus.json (retargeting, fork choice, block sizes) is
// checked against the node by crates/node/tests/consensus_conformance.rs.
const le32 = (v: bigint) => leN(v, 4);
function slotMessage(domain: string, epoch: bigint, round: bigint, author: bigint, digest: Uint8Array): Uint8Array {
  return concat(text(domain), le64(epoch), le64(round), le32(author), digest);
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
    }
  }
  check(replayed > 0, "consensus.json: no CON-21 signed-bytes cases");
  return replayed;
}

// ------------------------------------------------------- key derivation
// CRY-10..12 from spec/08: every step from the words to each suite's seeds,
// the addresses and the validator id. SHA-512, PBKDF2 and SHAKE256 come from
// node:crypto (OpenSSL), BLAKE3 from blake3.ts: neither is the node's code.
// Lattice and SLH-DSA key generation are not re-run; what links a seed to a
// public key here is the part of each key a hash fixes: ML-DSA's rho, the
// first 32 bytes of SHAKE256(xi || k || l) (FIPS 204 KeyGen_internal), and
// SLH-DSA's PK.seed, the last third of its seeds.
const HARDENED = 0x80000000;
const hmac512 = (key: Uint8Array, data: Uint8Array) => new Uint8Array(createHmac("sha512", key).update(data).digest());
const be32 = (v: number) => Uint8Array.of((v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff);
const equal = (a: Uint8Array, b: Uint8Array) => toHex(a) === toHex(b);
const mlDsaRho = (xi: Uint8Array, k: number, l: number) =>
  new Uint8Array(createHash("shake256", { outputLength: 32 }).update(concat(xi, Uint8Array.of(k, l))).digest());

function slip10(seed: Uint8Array, path: string): Uint8Array {
  const parts = path.split("/");
  if (parts.shift() !== "m") throw new Error(`${path}: no m`);
  let i = hmac512(text("ed25519 seed"), seed);
  for (const p of parts) {
    if (!p.endsWith("'")) throw new Error(`${path}: ${p} is not hardened`);
    // The wallet refuses an index at or past 2^31 (hd.rs); OR-ing the hardened
    // bit into one would silently alias it to a smaller index, and Number()
    // of a non-digit string is NaN, which ORs to index 0.
    const digits = p.slice(0, -1);
    if (!/^[0-9]+$/.test(digits)) throw new Error(`${path}: ${p} is not a decimal index`);
    const raw = Number(digits);
    if (raw >= HARDENED) throw new Error(`${path}: ${p} is out of range`);
    const index = (raw | HARDENED) >>> 0;
    i = hmac512(i.subarray(32), concat(Uint8Array.of(0), i.subarray(0, 32), be32(index)));
  }
  return i.subarray(0, 32);
}

function derivation(): number {
  const d = keyDoc.derivation;
  if (!d) {
    check(false, "keys.json: no derivation section (CRY-10..12)");
    return 0;
  }
  const tagged = (suite: number, pk: Uint8Array) => deriveKey("maya2c 2026-09-21 suite-tagged account address v1", concat(Uint8Array.of(suite), pk));
  const pkSeed = (pk: Uint8Array, seeds: Uint8Array) => equal(pk.subarray(0, seeds.length / 3), seeds.subarray((2 * seeds.length) / 3));
  for (const a of d.accounts) {
    const id = `keys.json ${a.name}`;
    // CRY-12: the words joined by single spaces; the passphrase's bytes as given.
    const words = a.mnemonic.trim().split(/\s+/).join(" ");
    const seed = new Uint8Array(pbkdf2Sync(text(words), text("mnemonic" + a.passphrase), 2048, 64, "sha512"));
    check(toHex(seed) === a.bip39_seed, `${id}: BIP-39 seed`);
    const k = slip10(seed, a.path);
    check(toHex(k) === a.chain_key, `${id}: SLIP-0010 chain key`);
    // CRY-10, 0x30.
    const h = a.suites["30"];
    const sL = blake3(concat(text("custom-l1-node.hybrid-seed.ml-dsa-65.v1"), k));
    const sH = blake3(concat(text("custom-l1-node.hybrid-seed.slh-dsa-sha2-128s.v1"), k));
    const hashSeeds = blake3Xof(concat(text("maya2c.slh-dsa-sha2-128s.seed.v1"), sH), 48);
    const pk30 = fromHex(h.public_key);
    check(toHex(sL) === h.lattice_seed && toHex(sH) === h.hash_seed, `${id}: 0x30 seeds`);
    check(toHex(hashSeeds) === h.hash_material, `${id}: 0x30 hash-half seeds`);
    check(pk30.length === 1984, `${id}: 0x30 key length`);
    check(equal(pk30.subarray(0, 32), mlDsaRho(sL, 6, 5)), `${id}: 0x30 lattice rho`);
    check(pkSeed(pk30.subarray(1952), hashSeeds), `${id}: 0x30 PK.seed`);
    check(toHex(blake3(concat(text("custom-l1-node.address.v3"), pk30))) === h.address, `${id}: 0x30 untagged address`);
    check(toHex(tagged(0x30, pk30)) === h.tagged_address, `${id}: 0x30 tagged address`);
    // CRY-10, the single-key suites: [suite, context, seed bytes, pk bytes, ML-DSA (k, l)].
    const single: Array<[number, string, number, number, [number, number] | null]> = [
      [0x10, "maya2c 2026-09-21 suite 0x10 ml-dsa-65 xi v1", 32, 1952, [6, 5]],
      [0x11, "maya2c 2026-09-21 suite 0x11 ml-dsa-87 xi v1", 32, 2592, [8, 7]],
      [0x20, "maya2c 2026-09-21 suite 0x20 slh-dsa-sha2-128s seeds v1", 48, 32, null],
      [0x21, "maya2c 2026-09-21 suite 0x21 slh-dsa-shake-256f seeds v1", 96, 64, null],
    ];
    for (const [suite, context, len, pkLen, kl] of single) {
      const e = a.suites[suite.toString(16)];
      const seeds = deriveKey(context, k, len);
      const pk = fromHex(e.public_key);
      check(toHex(seeds) === (kl ? e.xi : e.material), `${id}: 0x${suite.toString(16)} seed`);
      check(pk.length === pkLen, `${id}: 0x${suite.toString(16)} key length`);
      check(kl ? equal(pk.subarray(0, 32), mlDsaRho(seeds, kl[0], kl[1])) : pkSeed(pk, seeds), `${id}: 0x${suite.toString(16)} key from seed`);
      check(toHex(tagged(suite, pk)) === e.tagged_address, `${id}: 0x${suite.toString(16)} tagged address`);
    }
  }
  // CRY-11: the seed is the key; the id is a derive-key hash of it.
  for (const v of d.validators) {
    const pk = fromHex(v.public_key);
    check(pk.length === 2592 && equal(pk.subarray(0, 32), mlDsaRho(fromHex(v.xi), 8, 7)), `keys.json ${v.name}: validator key from seed`);
    check(toHex(deriveKey("maya2c validator id v1", pk)) === v.validator_id, `keys.json ${v.name}: validator id`);
  }
  check(d.accounts.length > 0 && d.validators.length > 0, "keys.json: no derivation cases");
  return d.accounts.length + d.validators.length;
}

// ------------------------------------------------------- split custody
// CRY-13 from spec/08: a 0x30 key whose lattice half comes from one holder's
// chain key and whose hash half comes from another's. Every hash step and the
// links to the holders' own keys.json keys are recomputed. Where this Node's
// node:crypto (OpenSSL 3.5+) has ML-DSA and SLH-DSA, the ML-DSA-65 half is
// also rebuilt from its seed and both half-signatures are verified; where it
// has not, that is printed and counted, never silently skipped.
const pqInNode = (() => {
  try {
    createPrivateKey({ key: Buffer.alloc(32), format: "raw-seed", asymmetricKeyType: "ml-dsa-65" } as any);
    createPublicKey({ key: Buffer.alloc(32), format: "raw-public", asymmetricKeyType: "slh-dsa-sha2-128s" } as any);
    return true;
  } catch {
    return false;
  }
})();
let splitSignaturesVerified = 0;

function splitCustody(): number {
  const doc = load("split_keys.json");
  const accounts = new Map<string, any>((keyDoc.derivation?.accounts ?? []).map((a: any) => [a.name, a]));
  for (const c of doc.cases) {
    const id = `split_keys.json ${c.name}`;
    const a = accounts.get(c.lattice_holder);
    const b = accounts.get(c.hash_holder);
    if (!a || !b) {
      check(false, `${id}: holder not in keys.json derivation`);
      continue;
    }
    check(c.lattice_chain_key === a.chain_key && c.hash_chain_key === b.chain_key, `${id}: chain keys are the holders'`);
    check(c.lattice_chain_key !== c.hash_chain_key, `${id}: one chain key, not a split`);
    const sL = blake3(concat(text("custom-l1-node.hybrid-seed.ml-dsa-65.v1"), fromHex(c.lattice_chain_key)));
    const sH = blake3(concat(text("custom-l1-node.hybrid-seed.slh-dsa-sha2-128s.v1"), fromHex(c.hash_chain_key)));
    const hashSeeds = blake3Xof(concat(text("maya2c.slh-dsa-sha2-128s.seed.v1"), sH), 48);
    check(toHex(sL) === c.lattice_seed && toHex(sH) === c.hash_seed, `${id}: seeds`);
    check(toHex(hashSeeds) === c.hash_material, `${id}: hash-half seeds`);
    const latticePk = fromHex(c.lattice_public_key);
    const hashPk = fromHex(c.hash_public_key);
    check(latticePk.length === 1952 && hashPk.length === 32, `${id}: half key lengths`);
    check(equal(latticePk.subarray(0, 32), mlDsaRho(sL, 6, 5)), `${id}: lattice rho`);
    check(equal(hashPk.subarray(0, 16), hashSeeds.subarray(32)), `${id}: PK.seed`);
    // Each half is the matching half of its holder's own CRY-10 key.
    check(equal(latticePk, fromHex(a.suites["30"].public_key).subarray(0, 1952)), `${id}: lattice half is ${c.lattice_holder}'s`);
    check(equal(hashPk, fromHex(b.suites["30"].public_key).subarray(1952)), `${id}: hash half is ${c.hash_holder}'s`);
    const pk = concat(latticePk, hashPk);
    check(toHex(blake3(concat(text("custom-l1-node.address.v3"), pk))) === c.address, `${id}: untagged address`);
    check(toHex(deriveKey("maya2c 2026-09-21 suite-tagged account address v1", concat(Uint8Array.of(0x30), pk))) === c.tagged_address, `${id}: tagged address`);
    const latticeSig = fromHex(c.lattice_signature);
    const hashSig = fromHex(c.hash_signature);
    check(latticeSig.length === 3309 && hashSig.length === 7856, `${id}: half-signature lengths`);
    check(toHex(blake3(concat(latticeSig, hashSig))) === c.signature_blake3, `${id}: signature hash`);
    if (pqInNode) {
      const message = fromHex(c.message);
      const rebuilt = createPublicKey(createPrivateKey({ key: Buffer.from(sL), format: "raw-seed", asymmetricKeyType: "ml-dsa-65" } as any));
      const latticeKey = createPublicKey({ key: Buffer.from(latticePk), format: "raw-public", asymmetricKeyType: "ml-dsa-65" } as any);
      const hashKey = createPublicKey({ key: Buffer.from(hashPk), format: "raw-public", asymmetricKeyType: "slh-dsa-sha2-128s" } as any);
      const rebuiltPk = new Uint8Array(Buffer.from(String(rebuilt.export({ format: "jwk" }).pub), "base64url"));
      check(equal(rebuiltPk, latticePk), `${id}: lattice half from s_L (node:crypto)`);
      check(cryptoVerify(null, message, latticeKey, latticeSig), `${id}: lattice half-signature (node:crypto)`);
      check(cryptoVerify(null, message, hashKey, hashSig), `${id}: hash half-signature (node:crypto)`);
      // The other holder's half under this half's key does not verify.
      check(!cryptoVerify(null, text("another message"), latticeKey, latticeSig), `${id}: lattice half binds the message`);
      splitSignaturesVerified++;
    }
  }
  check(doc.cases.length > 0, "split_keys.json: no cases");
  if (!pqInNode) console.log(`split_keys.json: NOT VERIFIED here: node:crypto in Node ${process.version} has no ML-DSA/SLH-DSA, so the half-signatures were not checked (hash steps were)`);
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

const counts = { state_transitions: stateTransitions(keys), encoding: encoding(), fees: fees(), headers: headers(), mining: mining(), consensus_signed_bytes: consensus(), beacon: beacon(), keys: keys.size, key_derivation: derivation(), split_keys: splitCustody(), split_signatures_verified: splitSignaturesVerified };
console.log(`verifier-ts (independent, signatures trusted from vectors): ${JSON.stringify(counts)} cases, ${failures} mismatches`);
process.exit(failures === 0 ? 0 : 1);
