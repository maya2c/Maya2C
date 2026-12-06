# Prior art: Two-part annex (a part consensus reads and a part the network can erase)

**Search status:** searched 2026-12-07 (WebSearch, 4 queries; sources cited below).

Feature: hook X20. Registry rows on master: wire version and txid kind 15 (annex frame), feature bit 60 `ANNEX` and annex item types 1-5, all reserved (`spec/11-registry.md` R4-R6, R12). Design: ADR-178 in PR #760, open and not merged on 2026-12-07. The display digest is covered in [clear-signing.md](clear-signing.md).

**Queries:** "redactable blockchain chameleon hash Ateniese 2017 erase content"; "CNIL blockchain GDPR 2018 salted hash commitment erasure personal data off-chain"; "EIP-4844 blob data pruned after 18 days commitment remains versioned hash"; "Cosmos SDK SIGN_MODE_TEXTUAL removed v0.55 deprecated".

## Who else does something similar

| Project | What it does | Source |
|---|---|---|
| CNIL guidance (2018) | Prefers keeping personal data off chain and recording only a commitment, keyed hash or ciphertext; erasing the off-chain data and the witness or key brings the subject closer to erasure. | [CNIL, blockchain (English)](https://www.cnil.fr/sites/default/files/atoms/files/blockchain_en.pdf) |
| Redactable blockchain (Ateniese et al., EuroS&P 2017) | Chameleon hashes let a trusted party, or a multi-party protocol, rewrite block content without breaking the chain. Research. | [ePrint 2016/757](https://eprint.iacr.org/2016/757.pdf) |
| Ethereum EIP-4844 blobs | Blob data is served for about 18 days and may then be pruned; the versioned hash stays on chain, and the EVM cannot read blob contents. | [arXiv 2409.11043](https://arxiv.org/pdf/2409.11043), [Cyfrin glossary](https://www.cyfrin.io/glossary/eip-4844) |

Also named in an internal search on 2026-11-30 and not re-checked in this run: Bitcoin SegWit (witness separated for scaling).

## What Maya2C has (checked on master `9ce5f6add`, 2026-12-07)

- On master: wire version and txid kind 15 and feature bit 60 are reserved and refused by the decoder that reads each. Item types 1-5 are reserved only: no annex frame exists, so no decoder reads them yet.

## How the Maya2C version differs

- Committing to off-chain data and pruning it later both exist (CNIL guidance, EIP-4844).
- The proposed difference: the transaction signs only `C = H(domain ‖ salt ‖ bytes)` (the domain is added to `spec/11-registry.md` R11 by the building PR, per ADR-178), the salt travels inside the erasable part, and a spec rule forbids any consensus rule from reading that part, so a node can drop it at any time and still verify every block.

**Verdict: partial prior art. Wording may describe it as "a new combination of known parts" only once the annex frame is built and a test shows a block verifies with the erasable bytes removed.**

Allowed, once built: "a transaction can carry text the network is able to forget; consensus never reads it; a new combination of known parts."

Erasure here means a node may delete the bytes. It does not recall copies already made.

**forbidden**: "first", "only", "unprecedented", "world's first", "private", "privacy", "GDPR-compliant", "permanently deleted".
