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
displaces the newest orphan nothing waits on. The block-sync request table and the RPC per-address
rate table evict their oldest entry at their ceiling rather than refusing a
newcomer or growing. Block-sync serving sends one peer at most 48 MiB and all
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
- **BCN-2** A validator's beacon commitment is `derive(0x04 ‖ length (u32) ‖ lag (u8) ‖ k[0] ‖ few_time_root[32])`. `length` is the last usable slot, `lag` the disclosure lag of every frame it makes, `k[0]` its hash-chain tip, and `few_time_root` the root of a hash-based few-time key tree for a later, transferable frame version (zero until that version is written). A receiver uses a validator's entry only after checking this opening against the validator's committed value, and only when the frame's `lag` equals the committed one.
- **BCN-3** The chain runs `k[s−1] = derive(0x01 ‖ k[s])` for `s = length … 1`; `k[length]` is the validator's secret. A key `k` is the key for slot `s` when `s ≤ length` and `s` steps from `k` reach `k[0]`; a receiver that already verified the key of slot `a < s` may stop after `s − a` steps at it. A key for slot `s'` yields every key below it, so any later disclosure settles an earlier slot.
- **BCN-4** The statement of a frame is `derive(0x03 ‖ chain_tag ‖ the frame's first 86 bytes)` (everything before `n`). The chain tag is the receiver's, not carried. An entry's tag is the first 16 bytes of `derive(0x02 ‖ k[slot] ‖ statement ‖ validator (u32))`.
- **BCN-5** An entry in the frame at `slot` discloses that validator's key for slot `slot − lag`, or `k[0]` while `slot ≤ lag`. A validator discloses `k[s]` only from the frame at `s + lag` on, never earlier and over no other carrier.
- **BCN-6** *(receiver rule, not checkable from bytes)* A tag counts only if the receiver recorded its frame before the key under it could be public: before any disclosure of that validator's slot `slot` or above reached it, and, by its own clock, before the broadcast window of slot `slot + lag` opened, less its clock error. A receiver with no bound on its clock error gets no assurance from this path, and a recorded frame is not a proof to anyone else.
- **BCN-7** A receiver holding the epoch's committee (indices, stake weights `w`, checked openings) treats the frame's statement as final when the entries whose tags verify under keys it obtained after BCN-6 carry weight at least `W − f`, where `W` is the committee's total weight and `f = (W − 1) / 3`, in integers: the DAG-BFT quorum weight.
- **BCN-8** Two frames with one `slot` and different statements mean a validator whose tag verifies in both used one key twice; a receiver holding both counts that validator toward neither.

Vectors: `spec/tests/beacon.json` (layout, chain and commitment, the seven
decode refusals, finality, conflict), from `crates/spec-ref/src/beacon.rs`,
also replayed by `spec/verifier-ts`. Size, by BCN-1's arithmetic and not
measured on a radio: 451 bytes with all seven of seven validators, 347 with
the five a quorum of seven equal weights needs.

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
