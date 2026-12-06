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

function applyTx(s: State, tx: Tx): string | null {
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
// CON-20 from spec/05-consensus.md: a quorum needs W - f_W of the weight AND
// n - f_n of the seats, n counting the members that hold a seat; validity
// f_W + 1 and f_n + 1. STK-24 from spec/06-staking.md: walking the committee
// in order, a member holds a seat when its weight is positive and fewer than
// max_per_operator earlier members of its operator hold one; then the seat
// floor seats further voters until four hold seats or every voter does: each
// operator's next voter in committee order, round by round. STK-23: who
// joins the next committee (case `committee_entry`).
const SEAT_FLOOR = 4;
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
    } else if (c.fn === "operator_seats") {
      replayed++;
      const max = Number(c.max_per_operator);
      const ops = c.operators as string[];
      const voter = (i: number) => bigOf(c.weights[i]) > 0n;
      // How many voters of a member's own operator come before it.
      const place = ops.map((op, i) => ops.slice(0, i).filter((o, j) => o === op && voter(j)).length);
      const seats = ops.map((_, i) => voter(i) && place[i] < max);
      let seated = seats.filter((s) => s).length;
      for (let round = max; seated < SEAT_FLOOR; round++) {
        const at = ops.map((_, i) => i).filter((i) => voter(i) && place[i] === round);
        if (at.length === 0) break;
        for (const i of at) {
          if (seated === SEAT_FLOOR) break;
          seats[i] = true;
          seated++;
        }
      }
      check(JSON.stringify(seats) === JSON.stringify(c.expect.seats), `${c.id}: seats`);
    } else if (c.fn === "committee_entry") {
      // STK-23 from spec/06-staking.md: members of the ending committee always
      // join; the refill slots (MIN_COMMITTEE - seats past the growth term)
      // need proven liveness, which no newcomer has on the chain (decision
      // 22), so newcomers join while fewer than max(1, floor(floor((seats -
      // 1) / 3) / 2)) have; the first max_validators that join, in rank order.
      replayed++;
      const seats = Number(c.seats);
      const limit = Math.max(1, Math.floor(Math.floor(Math.max(seats - 1, 0) / 3) / 2));
      const max = Number(c.max_validators);
      const out: string[] = [];
      let newcomers = 0;
      (c.ranked as string[]).forEach((id, i) => {
        if (out.length === max) return;
        if (c.members[i]) out.push(id);
        else if (newcomers < limit) {
          newcomers++;
          out.push(id);
        }
      });
      check(JSON.stringify(out) === JSON.stringify(c.expect.committee), `${c.id}: committee`);
    } else if (c.fn === "quorum" || c.fn === "validity") {
      replayed++;
      // A member of weight 0 is no voter and holds no seat; a voter without a
      // seat adds its weight only. A committee with no members, no weight, a
      // seat on a zero-weight member, or voters none of which is seated is
      // refused.
      const weights: bigint[] = c.weights.map((w: string) => bigOf(w));
      const seated: boolean[] = c.seats;
      const anyVoter = weights.some((w) => w > 0n);
      const refused =
        weights.length === 0 ||
        seated.length !== weights.length ||
        weights.some((w, i) => seated[i] && w === 0n) ||
        (weights.length > 0 && !anyVoter) ||
        (anyVoter && !seated.some((s) => s));
      if (refused) {
        check(c.expect.error === "NoCommittee", `${c.id}: refused committee not refused`);
        continue;
      }
      const total = weights.reduce((a, b) => a + b, 0n);
      const n = BigInt(seated.filter((s) => s).length);
      const fw = total === 0n ? 0n : (total - 1n) / 3n;
      const fn = n === 0n ? 0n : (n - 1n) / 3n;
      const [needW, needN] = c.fn === "quorum" ? [total - fw, n - fn] : [fw + 1n, fn + 1n];
      const seen = new Set<number>();
      let w = 0n;
      let s = 0n;
      for (const m of c.signers as number[]) {
        if (m < weights.length && weights[m] > 0n && !seen.has(m)) {
          seen.add(m);
          w += weights[m];
          if (seated[m]) s += 1n;
        }
      }
      const met = w >= needW && s >= needN;
      check(met === (c.expect.result === "ok"), `${c.id}: ${c.fn} ${met ? "met" : "not met"}`);
      if (met) check(bigOf(c.expect.weight) === needW && bigOf(c.expect.seats) === needN, `${c.id}: thresholds`);
    }
  }
  check(replayed > 0, "consensus.json: no replayed cases");
  return replayed;
}

const counts = { state_transitions: stateTransitions(keys), encoding: encoding(), fees: fees(), headers: headers(), mining: mining(), consensus: consensus(), keys: keys.size };
console.log(`verifier-ts (independent, signatures trusted from vectors): ${JSON.stringify(counts)} cases, ${failures} mismatches`);
process.exit(failures === 0 ? 0 : 1);
