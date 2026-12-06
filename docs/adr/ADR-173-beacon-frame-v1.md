# ADR-173: Beacon frame version 1, a hash-only checkpoint statement

- **Status:** proposed, 2026-12-06. Paper and reference code only; nothing in the node reads or writes the frame.
- **Decision owner:** Eric, owner decision 2026-11-30 (hooks X8 and X21 taken as hooks; X21 corrects X8's size).
- **Related:** [spec/07-networking.md](../../spec/07-networking.md) §"Beacon frame" (BCN-1 .. BCN-8), [spec/11-registry.md](../../spec/11-registry.md) R4 (bit 61 `BEACON`) and R11 (domain `maya2c.beacon-checkpoint.v1`), ADR-156 (genesis reservations), hook X12 (the rules digest a checkpoint names; PR #737), CON-2, CON-21; DAG-BFT quorum ADR-039/ADR-040.

## Context

Hook X8 asked for a checkpoint that a receiver with no internet can follow
over a low-rate broadcast. As first written it promised "a few dozen bytes".
That is not reachable with signatures: one ML-DSA-87 signature is 4,627
bytes, one ML-DSA-65 signature 3,309 and one SLH-DSA-SHA2-128s signature
7,856 (FIPS 204 and 205), so a quorum of five is 16 KB or more before any
header. Hook X21 replaces signatures on this path with a delayed-disclosure
hash chain per validator, the construction of TESLA (Perrig et al. 2000,
RFC 4082), which Galileo's OSNMA service broadcasts today. Receivers then need
one hash function and a clock, and the path does not depend on any signature
scheme staying unbroken.

The frame has no consensus role. It is fixed now because X21's genesis part
(item L8.7) is a 32-byte commitment in each validator's genesis bond, and a
commitment needs a format that says what it opens to.

## Decision

1. **Layout (BCN-1).** `0x01 ‖ epoch u64 ‖ height u64 ‖ block_id[32] ‖
   rules_digest[32] ‖ slot u32 ‖ lag u8 ‖ n u8`, then `n` entries of
   `validator u32 ‖ tag[16] ‖ disclosed_key[32]`, little-endian, entries in
   strictly ascending validator order, one encoding per frame. The statement
   fields are the ones a block attestation signs under X12 (epoch, height,
   block id, rules digest), so a beacon checkpoint and a signed checkpoint
   name the same thing. Validator indices are four bytes, as in CON-21. The
   chain tag is bound into the statement, not carried: a receiver knows its
   chain, and 32 bytes is 7% of a seven-validator frame.
2. **One domain, four roles (BCN-2 .. BCN-4).** Every hash is
   `BLAKE3-derive-key("maya2c.beacon-checkpoint.v1", role ‖ fixed-length
   inputs)`: role 1 steps the chain, 2 makes a tag, 3 makes the statement,
   4 makes the commitment. The registry reserves one domain for these hooks
   (R11), and REG-3 forbids a domain that prefixes another; a role byte keeps
   the uses apart without new domain rows. Derive-key mode only, no keyed
   mode, so a receiver and the TypeScript verifier need one BLAKE3 entry point.
3. **Commitment (BCN-2).** `derive(4 ‖ length ‖ lag ‖ k[0] ‖ few_time_root)`.
   The lag lives in the commitment, not in a receiver setting: what makes a
   tag safe is that the validator never discloses `k[s]` before frame
   `s + lag`, so the lag is the validator's promise and a frame with another
   lag does not count. `few_time_root` holds a place for the transferable,
   few-time-signature certificate X21 also describes; it is zero until that
   frame version is written.
4. **Tag length 16 bytes (BCN-4).** A tag only has to resist forgery while
   its key is still secret (BCN-6). In that window a forger cannot test a
   guess offline, so each attempt succeeds with probability 2^-128. Recovering
   a slot key from tags, or the next key from a disclosed one, is a search
   over a 256-bit preimage: about 2^128 work for a quantum (Grover) search.
   After disclosure anyone can make a valid tag, which is why BCN-6 refuses
   frames recorded late, and why a recorded frame proves nothing to a third
   party.
5. **Finality (BCN-7)** is the DAG-BFT quorum weight, `W − f` with
   `f = (W − 1) / 3` in integers, over the epoch's committee as the receiver
   knows it.
6. **Reuse of a slot key (BCN-8)** for two statements is detectable by any
   receiver holding both frames once the key is out; that validator counts
   toward neither.

## Size, by arithmetic

From BCN-1: `87 + 52n` bytes. Not measured on any radio; there is no radio
test.

| Entries | Bytes | Case |
|---|---|---|
| 5 | 347 | the quorum of seven equal weights (`W = 7`, `f = 2`) |
| 7 | 451 | all seven genesis validators |

Per entry, 32 of the 52 bytes are the disclosed key. The beyond list's
"about 256 bytes" for seven validators was an estimate, not a layout; it is
replaced by the figures above. Both frames exceed the 255-byte payload of one
raw LoRa packet, so a carrier with that limit needs two packets per frame; a
later frame version can split disclosures from tags if that matters.

## Not decided here

- When validators emit frames, which heights are beacon checkpoints, and how
  a slot maps to a height. The frame carries both, so either policy fits.
- Which carriers relay frames. Nothing here assumes one.
- The few-time certificate (a later frame version) and how validators set a
  commitment after genesis (key rotation, gap G47).
- Node emission. The domain stays `reserved` in R11, and bit 61 `BEACON` stays
  reserved, until a binary emits frames under an activation height.

## Consequences

- `crates/spec-ref/src/beacon.rs` is the reference: codec, chain check,
  commitment, tag and finality, depending on `blake3` alone, with no new
  workspace member. `spec/tests/beacon.json` pins it (17 cases), and
  `spec/verifier-ts` recomputes every case.
- The node gains nothing. Item L8.7 adds the commitment field to the genesis
  bond, zero allowed, and is the part that touches genesis.
- The live path is for live listeners. Wording about it says that a receiver
  needs a bounded clock and that a recorded frame is not a transferable proof.

## Alternatives

- **A signed frame.** Sixteen kilobytes or more for a quorum (Context). Kept
  for the internet path, where light clients already verify signatures.
- **Carry the chain tag.** 32 bytes per frame for something every receiver
  already knows.
- **A presence bitmap instead of four-byte indices.** Saves 27 bytes at seven
  validators and costs a committee-order dependency in the decoder. Left to a
  later version if the bytes matter on a real carrier.
- **Lag as a receiver parameter.** A receiver cannot know when a validator
  will disclose unless the validator committed to it.
