# ADR-183: Ceremony keys are made offline, with dice mixed into the OS randomness

- **Status:** accepted, 2026-12-06. Lands before genesis with the re-freeze.
- **Decision owner:** Eric, 2026-12-06 (pre-genesis security fixes).
- **Related:** ADR-049 (sealed key format), ADR-050 (security council), ADR-037 (mainnet genesis shape), `docs/runbooks/genesis-ceremony.md`, `docs/runbooks/regenesis-checklist.md`.

## Context

`genesis-ceremony` makes the keys a chain cannot rotate: contributed root keys
(`contribute`), single-party root and treasury keys, and the security council's
keys (`council key`). Every one of them came from a single `getrandom` call
(`hybrid::generate_signing_key`, `keys::generate_signing_key`). That is the
right source on a healthy machine and a single point of trust for keys that
live as long as the chain does. Known ways it has failed elsewhere:

- a VM restored from a snapshot, or a cloned live image, replays its RNG state,
  so two "fresh" keys share a seed;
- a distribution patch reduced OpenSSL's seed to the process id (Debian,
  CVE-2008-0166): every key was one of 32,767 for two years before anyone
  noticed;
- a tampered build returns whatever randomness its author chose.

Separately, the runbooks told council members to generate keys on named
everyday devices, one of them the development machine. A machine that is
online while a key exists, and that runs agents, auto-updating tools or build
jobs, can copy the key at the moment it is made. Malware that drove local AI
command-line tools to exfiltrate secrets has been seen in the wild (2025).
Nothing in the tool checked where it ran.

## Decision

1. **`--dice-entropy <FILE|->`** on `contribute`, `council key` and a
   single-party run that makes keys. The operator types at least 100 d6 rolls
   (6^100 > 2^256 > 6^99; pinned by a test with checked 256-bit arithmetic).
   Every key's 32-byte seed is
   `BLAKE3-derive-key("maya2c genesis-ceremony 2026-12-06 dice-mix v1",
   os ‖ len(role) ‖ role ‖ len(dice) ‖ dice)` with 32 fresh OS bytes per key.
   The dice are **mixed in, never substituted**: the OS bytes are always drawn,
   so a careless transcript cannot make a key weaker than the OS alone, and a
   broken OS cannot make it weaker than the dice alone. The role (`root-0`,
   `treasury`, the contribution label, `council:<label>`) separates the keys of
   one run even if the OS repeated itself. A transcript with fewer than 100
   rolls, any character other than 1-6 (whitespace and commas aside), or a
   face that never appears (probability below 1 in 13 million for fair rolls)
   is refused.
2. **Only a hash of the transcript is recorded:** `BLAKE3-derive-key` under a
   separate `dice-transcript v1` context. `contribute` and `council key` print
   it on their output (stdout only: the participant copies it onto the paper
   record); a single-party run writes it into `COMMITMENT.txt`. `assemble`'s
   `COMMITMENT.txt` does not yet carry the participants' lines. It shows the
   dice were used and can be compared with the paper record; it reveals
   nothing about any seed. `--dice-entropy` on a command that makes no key
   (`assemble`, `council approve`, `council combine`, a `--supply 0` run) is
   refused rather than ignored.
3. **No key on a machine with a network interface up.** Before any key or
   output directory exists, the tool reads `/sys/class/net` and refuses while
   any non-loopback interface is administratively up (`IFF_UP`). An interface
   whose flags cannot be read counts as up. On any platform other than Linux
   there is no way to check without `unsafe` platform calls, so it refuses
   outright. `--i-am-offline-confirmed` overrides both, and the output records
   which of the two applied ("checked" or "confirmed by the operator"). When
   dice are given the check runs again after they are typed, since entry takes
   minutes. A `--supply 0` assembly makes no key and is not gated.
4. **Runbooks:** every ceremony, council and validator key is generated on a
   dedicated offline machine booted from a live USB, never on a development or
   agent host. The runbooks no longer name everyday devices for key generation.

Seeds and transcripts are held in `Zeroizing` buffers from input to use. The
derived keys go through the existing `signing_key_from_seed` paths, the same
ones the wallet uses, so there is still one key-expansion path to audit.

## Consequences

- No consensus change: genesis bytes, key formats and the sealed format are
  unchanged. A key made with dice is indistinguishable from one made without.
- Rehearsal tooling on networked hosts (`xtask ceremony-rehearsal`,
  `xtask proving`, `scripts/local_cluster.sh`) now passes
  `--i-am-offline-confirmed` for its throwaway keys. Anyone running the tool by
  hand on Windows or macOS must disconnect and pass the flag.
- The offline check is a guard against mistakes, not against an adversary who
  controls the machine: a hostile kernel can report any interface state.
  The runbook's live-USB procedure is what addresses that. It also sees only
  the current network namespace: a container started with `--network none`,
  or a VM with no virtual NIC on a networked host, reads as offline. The
  check runs before the key is made, not continuously while it exists.
- Not covered here: `maya2c-node --generate-validator-key` and wallet key
  generation still draw on the OS alone; the runbooks require them to run on
  the offline machine too. Adding the same dice option there is follow-up work.
- BLAKE3's internal hasher state is not zeroized after hashing (the crate's
  `zeroize` feature is not enabled in this workspace); it lives on the stack
  of a process that exits right after the ceremony. Copies the library makes
  while expanding a seed into a key, and the bytes of typed rolls held by the
  terminal and stdin buffers, are outside this tool's buffers and are not
  wiped either.
- This narrows `genesis-ceremony-integrity`; it does not close it. A signed
  ceremony attestation, proof of possession by every key over the genesis
  hash, and `genesis-check` refusing a genesis without them are still open.
