# 7. Networking — v0.2.0

Not consensus: two nodes that disagree here fail to talk, they do not fork.
Listed so a second client can interoperate. Node: `crates/node/src/network/`.

- **NET-1** Transport is libp2p over a Noise XX session (X25519, authenticating the peer against its `PeerId`), inside which an ML-KEM-768 (FIPS 203) exchange adds a secret a recording adversary cannot recover later: responder sends `version ‖ ek[1184]`, initiator replies `version ‖ ct[1088]`, and the derived keys bind the transcript. A dual-KEM mode adds HQC where the build includes it (node feature `hqc`).
- **NET-2** Gossip messages above 8 MiB are dropped.
- **NET-3** Blocks and transactions are gossiped in the encodings of §1 and §5.

## Node-local bounds (not interoperability rules)

A second client need not copy these; they are one node's resource limits
(ADR-147). Blocks whose parent is unknown are buffered up to 512 blocks and
64 MiB of wire bytes in all, at most 8 under one parent; a block over the
block byte cap, or whose body does not match its `tx_root`, is refused before
it is buffered. When the pool is full, a block a buffered orphan waits on
displaces the newest orphan nothing waits on. The block-sync request table evicts its oldest entry at
its ceiling, and the RPC per-address rate table, at its ceiling of 65,536
buckets, evicts the 4,096 buckets touched least recently; neither refuses a
newcomer or grows. Block-sync serving sends one peer at most 48 MiB and all
peers 256 MiB and 1,024 requests per 10 s window, a quarter of each kept for
peers the node dialed, over at most 8 streams per connection. The market HTTP server serves at most 256 live connections, closes
one whose request head takes longer than 10 s or that lives past 60 s, and
answers one non-loopback address at most 5 requests a second (burst 20).

## Beacon frame (version 1)

Hooks X8 and X21, ADR-173. A checkpoint statement small enough for a
low-rate broadcast (shortwave, LoRa), which a receiver checks with BLAKE3
alone: no signature verification, so it still works for a receiver that
cannot run ML-DSA or that no longer trusts it. Off-chain and not consensus:
no node decoder reads a beacon frame, the node does not emit one yet, and its
domain stays `reserved` in spec/11 R11 until it does. The frame is fixed now so
the per-validator commitment it opens (hook X21, a genesis bond field) has a
format to commit to.

Every hash below is `derive(x) = BLAKE3-derive-key("maya2c.beacon-checkpoint.v1", x)`;
the first byte of `x` is a role (1 step, 2 tag, 3 statement, 4 commit) and
every input has a fixed length. Integers are little-endian.

- **BCN-1** A version-1 frame is `0x01 ‖ epoch (u64) ‖ height (u64) ‖ block_id[32] ‖ rules_digest[32] ‖ slot (u32) ‖ lag (u8) ‖ n (u8) ‖ entry*n`, each entry `validator (u32) ‖ tag[16] ‖ disclosed_key[32]`: 87 header bytes and 52 per entry. `block_id` is the checkpoint block's id (CON-2), `rules_digest` the rules digest the checkpoint names (hook X12). A decoder refuses another version, `slot = 0`, `lag = 0`, `n = 0`, entries not in strictly ascending `validator` order, and any length other than `87 + 52n`.
- **BCN-2** A validator's beacon commitment is `derive(0x04 ‖ chain_tag ‖ length (u32) ‖ lag (u8) ‖ start (u64) ‖ interval (u32) ‖ k[0] ‖ few_time_root[32])`. `length` is the last usable slot, `1 ≤ length ≤ 2^22`; `lag ≥ 1` is the disclosure lag of every frame it makes; `start` is the Unix time in seconds at which slot 0's window opens and `interval ≥ 1` the seconds per slot, so slot `s`'s window is `[start + s·interval, start + (s+1)·interval)`; `k[0]` is its hash-chain tip; `few_time_root` is the root of a hash-based few-time key tree for a later, transferable frame version (zero until that version is written). The validator index is not committed: it changes with the committee. A receiver refuses an opening outside these bounds, uses a validator's entry only after checking the opening against the validator's committed value, and only when the frame's `lag` equals the committed one.
- **BCN-3** The chain runs `k[s−1] = derive(0x01 ‖ chain_tag ‖ k[s])` for `s = length … 1`; `k[length]` is the validator's secret, generated for one chain and used on no other. A receiver keeps, per member, a verified anchor `(a, k[a])`: first `(0, k[0])`, later any key it has admitted. A key `k` claimed for slot `s ≤ length` is that slot's key when, for `s ≥ a`, `s − a` steps from `k` reach `k[a]`, or, for `s < a`, `a − s` steps from `k[a]` reach `k`. A key for slot `s'` yields every key below it, so any later disclosure settles an earlier slot. A receiver hashes each distinct `(slot, key)` it is offered for an entry at most once.
- **BCN-4** The statement of a frame is `derive(0x03 ‖ chain_tag ‖ the frame's first 86 bytes)` (everything before `n`). The chain tag is the receiver's, not carried. An entry's tag is the first 16 bytes of `derive(0x02 ‖ k[slot] ‖ statement ‖ validator (u32))`.
- **BCN-5** An entry in the frame at `slot` discloses that validator's key for slot `slot − lag`, or `k[0]` while `slot ≤ lag`. A validator sends its entry for slot `s` only during slot `s`'s window, so `k[s]` goes out no earlier than the opening of slot `s + lag`'s window, `start + (s + lag)·interval`, and over no other carrier earlier.
- **BCN-6** *(receiver rule; the clock readings are the receiver's)* With `e` the receiver's bound on its clock error, an entry counts only if the receiver recorded its frame at a clock reading `t` with `t + e < start + (slot + lag)·interval` under that validator's opening, and before any disclosure of that validator's slot `slot` or above reached it. A key offered for slot `s` with `start + (s + lag)·interval > now + e` cannot be public yet and is ignored without hashing. A receiver with no bound on its clock error gets no assurance from this path, and a recorded frame is not a proof to anyone else.
- **BCN-7** A receiver holding the epoch's committee (indices, stake weights `w`, checked openings) treats the frame's statement as final when the entries whose tags verify under keys it obtained after BCN-6, less the validators BCN-8 excludes, carry weight at least `W − f`, where `W` is the committee's total weight and `f = (W − 1) / 3`, in integers: the DAG-BFT quorum weight.
- **BCN-8** Two frames with one `slot` and different statements name an equivocator only through tags: a validator whose tag verifies in both, each frame passing BCN-6 for it, used one key twice, and a receiver holding both counts that validator toward neither. Differing statements alone name nobody: a copy of a frame with a changed header carries tags that fail in the copy, and a second frame made after the key was out arrives late.

Vectors: `spec/tests/beacon.json` (layout, chain and commitment, opening
bounds, the seven decode refusals, one finality case per entry status, the
clock and work bounds, equivocation and its negatives), from
`crates/spec-ref/src/beacon.rs`, also replayed by `spec/verifier-ts`. Size,
by BCN-1's arithmetic and not measured on a radio: 451 bytes with all seven
of seven validators, 347 with the five a quorum of seven equal weights needs.
Receiver work, by the same arithmetic: each step hashes 65 bytes (two BLAKE3
compressions once the domain's context key is derived); a receiver with no cached anchor walks at most `2^22` steps
once per member, and after that a key costs the slots elapsed since its
anchor, never more than the schedule says can be public.

## Gaps

No handshake vectors; the handshake is covered by `crates/node/tests` and the KEM KATs.

## Node-local peer and RPC bounds (ADR-151)

Not interoperability rules: one node's limits, which a second client need not copy.
A gossiped block message whose bytes this node already accepted from gossip
is ignored rather than relayed again (keyed on the bytes, since a block id
does not commit to multisig approvals); gossipsub message ids stay author plus
sequence number. `/l1/bft` is scored like the other topics. A `/l1/bft` frame is
relayed only after every signature it carries verifies against its epoch's
committee and this chain's tag (a fetch, which carries none, when its sender id
is a member); one for an epoch the node cannot check is dropped, not relayed.
The node dials no private, loopback or link-local address unless started with
`--allow-private-peers`, and no DNS name the operator did not configure. At most 192 of
256 established connections are inbound, and one source (IPv4 address or
IPv6 /56, loopback exempt) holds at most 8 established inbound connections and
4 handshakes in flight, an IPv6 /48 at most four times that; pinned bootnodes
are exempt from these per-source caps only, and hold at most 2 connections
like any peer. A `/l1/blocks` message is never relayed by a DAG-BFT node,
which imports no gossiped block. A bootnode at a public or
DNS address must name `/p2p/<peer id>` unless the node is started with
`--allow-unpinned-bootnodes`. Post-quantum sessions are rotated oldest first,
at most 4 per sweep, once at least 10 sweeps old. JSON-RPC request bodies are
capped at two maximal transactions plus 64 KiB and must arrive within 30 s;
storage faults answer `-32603 "internal node error"`; public `get_peers` omits
direction, score and quarantine state; `threat_indicators` pages at most 256.
