# Prior art: Hash-only beacon (finality a receiver checks with a hash function and a loose clock, no signature verification)

**Search status:** searched 2026-12-07 (WebSearch, 3 queries; sources cited below).

Feature: hooks X8 and X21. Registry rows on master: signing domain `maya2c.beacon-checkpoint.v1` and feature bit 61 `BEACON`, reserved (`spec/11-registry.md` R4, R11). Design: PR #758 (spec/07 BCN-1..8, reference codec in `crates/spec-ref`, ADR-173), open and not merged on 2026-12-07. Off chain: nothing in the node reads or writes the frame.

**Queries:** "Galileo OSNMA TESLA key chain delayed disclosure RFC 4082"; "Blockstream Satellite broadcast bitcoin blocks one-way receive headers"; "blockchain finality checkpoint broadcast LoRa satellite light client hash-based verification without signatures".

## Who else does something similar

| Project | What it does | Source |
|---|---|---|
| TESLA (RFC 4082) | Broadcast authentication with MACs keyed from a one-way hash chain; each key is disclosed after a delay, and receivers need loose time synchronisation. | [RFC 4082](https://www.rfc-editor.org/rfc/rfc4082.txt) |
| Galileo OSNMA | Live satellite navigation-message authentication built on TESLA, with a signed root key and key disclosure delayed by more than 30 seconds. | [ESA Navipedia, OSNMA](https://gssc.esa.int/navipedia/index.php/Galileo_Open_Service_Navigation_Message_Authentication) |
| Blockstream Satellite | One-way satellite broadcast of Bitcoin blocks and transactions; receivers check proof-of-work headers. | [bitcoinsatellite wiki](https://github.com/Blockstream/bitcoinsatellite/wiki) |
| Light clients in general | Ethereum and Tendermint light clients verify validator signatures; Bitcoin SPV checks proof-of-work. | [A Tendermint Light Client](https://arxiv.org/pdf/2010.07031) |

This search found no deployed system in which validators commit a hash-chain key so that a hash-only receiver can check a two-thirds checkpoint.

## What Maya2C has (checked on master `9ce5f6add`, 2026-12-07)

- On master: the domain and feature bit are reserved.
- In PR #758: the frame layout, the hash-chain and tag rules, the receiver's clock test and 37 vectors checked by two implementations. The validator commitment that a receiver needs is not yet in the genesis document.

## How the Maya2C version differs

- TESLA and satellite block broadcast exist. The proposed difference: validators commit their hash-chain key in their validator record, so finality of a checkpoint can be followed by a receiver that checks no signature: it needs a hash function, a clock reading within the disclosure lag, and the validator commitments fixed at genesis.
- The live path is for live listeners. A recorded frame is not a transferable proof, and a receiver needs a clock reading within the disclosure lag.

**Verdict: partial prior art (TESLA, OSNMA, satellite broadcast). Wording may describe it as "a new combination of known parts", once the frame and the validator commitment are both built and tested.**

Allowed, once built: "a receiver can follow finality by broadcast, checking it with a hash function and a loosely synchronised clock, against validator commitments fixed at genesis, using the TESLA construction; a new combination of known parts."

**forbidden**: "first", "only", "unprecedented", "world's first", "works without internet", "transferable proof", "a few dozen bytes".
