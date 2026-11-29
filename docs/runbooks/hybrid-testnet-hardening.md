# Runbook: Hardening the Oracle + PC testnet (pre-audit checklist)

**Status.** Written 2026-10-25 from the self-run threat model
(`reports/security/2026-10-25-hybrid-topology-threat-model.md`). Nothing here has
been done; this is a list with a read-only check per item. Self-run and pre-audit,
not an external assessment. Anything marked **APPROVED** touches a live server, the
Cloudflare account or keys and needs Eric's `APPROVED: <step>`.

**Why it matters.** The Oracle validator holds 71.4% of stake and alone meets
quorum, so whoever controls that VM can sign any finality. Its protection is the
chain's protection until the stake is spread.

## 1. Oracle VM
| Check (read-only) | Want | Change |
|---|---|---|
| `sudo sshd -T \| grep -Ei 'passwordauthentication|permitrootlogin|pubkeyauthentication'` | `no`, `no`/`prohibit-password`, `yes` | **APPROVED**: edit `/etc/ssh/sshd_config.d/` |
| `grep -n . ~/.ssh/authorized_keys` options column | the PC's key limited with `restrict,port-forwarding,permitopen="127.0.0.1:8545"` | **APPROVED**: a stolen PC key then cannot open a shell |
| `sudo ss -tlnp` | only sshd and the validator's p2p 31100 public; RPC on 127.0.0.1 | **APPROVED**: close the rest in the OCI security list |
| OCI security list ingress for 31100 | a rate limit or known-peer allowlist where addresses are stable | **APPROVED**: console change; mitigates floods that halt the chain |
| `ls -l` on the passphrase file of `maya2c-validator@1` | mode 600, owner the service user; not readable by `ubuntu` | **APPROVED** |
| `unattended-upgrades --dry-run -d` | security updates automatic | **APPROVED** |

## 2. Cloudflare account (public route to the PC services)
| Check | Want |
|---|---|
| Account sign-in and the GitHub account | hardware-key 2FA, no SMS fallback |
| API tokens | scoped to one zone, short expiry; none with `Account:Edit` left lying around |
| Audit log | an alert (email/webhook) on token creation and DNS/tunnel changes |
| DNS | DNSSEC on; CAA limiting issuers; SPF, DKIM, DMARC for the sending domain |
| Response headers on `*.maya2c.dev` | CSP, `X-Content-Type-Options`, `Referrer-Policy`, HSTS |
Faucet CORS trusts `maya2c.dev`, so a script injected there can call the faucet
(precedent: the 2026-10-06 injection). Changing any of this is **APPROVED**.

## 3. The PC host (validators pc1-pc4, services)
| Check | Want | Change |
|---|---|---|
| BitLocker status (`manage-bde -status`) | on for D: and E: | **APPROVED** (restart, recovery key to Eric) |
| ACLs on `E:\Maya2C-secrets`, `D:\Maya2C-validators`, `D:\Maya2C-testnet` | EricW and SYSTEM only | allowed (testnet ops), but recheck after Windows updates |
| Windows Firewall inbound | p2p ports 31401-31404 only from Oracle and known peers; 8545, 18702-4, 3100, 8080... loopback only | **APPROVED** |
| Passphrases | in DPAPI/Credential Manager, not plaintext files (`start-pc-validators.ps1` reads files today) | **APPROVED** with a script change |
| Watchdog scripts | hash recorded in git (`infra/hybrid-testnet/`); the task runs `-ExecutionPolicy Bypass`, so the directory must not be user-writable by anything else | allowed |
| `ssh` host key | pinned (`StrictHostKeyChecking=yes` with the key in `known_hosts`), not `accept-new` | allowed on the PC |

## 4. Bootstrap trust (ADR-060)
When a peer restores from a snapshot, give it `--trusted-block HEIGHT:ID` from two
paths that are not the bootstrap source, at or above the snapshot height. Without
it the source alone decides which chain the node starts on.

The same flag guards a rejoin (B49). A node is stale when a source reports a head
`unbonding_epochs` (U) epochs or more past its committed epoch, or when its tip is older than
U − 1 epochs of time AND a source reports a head more than U − 1 epochs of blocks past its
tip. U, not U + 1: evidence of a double-sign in epoch `e` is admissible only through epoch
`e + U − 1` (STK-21), so a node U epochs behind could not have one in its own epoch proven. A time-old tip with
no newer head is not stale: a halted network, or a fresh node on an old genesis, starts with a
loud warning. A stale node refuses to start without `--trusted-block`, because validators
that unbonded can sign a forged chain. Heads reported by sources are unverified.

Maximum offline span through a trusted block: the block cap (50,000 blocks, 8.7 days at 15 s)
plus the recency allowance (one window of the head: 25,200 blocks, 4.4 days on the 3,600-block
testnet), about 13 days. The byte cap (512 MiB, about 10.7 KiB per block across the full block
cap) binds first if blocks average more than that, so the real span is shorter on large blocks.
Beyond the span, restore from a snapshot with `--bootstrap-from`.

Known residual: a P2P-only node (no `--catch-up-from`) that goes stale while running has no
follower to stop. It keeps running, and a restart applies the start-up rule.
The block must be **recent**: within the unbonding window of the network's head, and above
the node's tip. Outside operators set `MAYA2C_TRUSTED_BLOCK=HEIGHT:HEX` from the explorer, or
from two independent peers, before the start. The launchers below fetch a block only when
that variable is not set.

Windows, computed as `unbonding_epochs (7) x epoch_blocks x block interval`. The interval is
measured from the node's own headers over the last `epoch_blocks` blocks and capped at 15 s,
so a fast chain has a shorter window. The figures below use the 15 s cap, the longest case:

| Network (source of `epoch_blocks`) | `epoch_blocks` | Window |
|---|---|---|
| testnet (`docs/site/public/testnet/genesis.json`) | 3,600 | 105 h (4.4 days) |
| Oracle VM testnet (`infra/testnet-vm/install.sh`) | 20 | 35 min |
| localnet / devnet (`xtask/src/localnet.rs`) | 20 | 35 min |
| attacknet (`xtask/src/attacknet.rs`) | 60 | 1.75 h |
| mainnet | not in this repo; read it from the genesis file | - |

Short windows mean a node restarted after a 35-minute outage on the Oracle VM testnet or a
devnet is refused until it is given a trusted block. That is intended.

**Restart rule (B49), now in every launcher.** Before a node with `--catch-up-from` starts, the
launcher picks its `--trusted-block HEIGHT:HEX` in this order:

1. `MAYA2C_TRUSTED_BLOCK` in the environment (`-TrustedBlock` on the `.ps1` launchers). An
   operator's explorer block always wins over any fetch.
2. Otherwise a fetch: `get_chain_info` for the tip height, then `get_block_by_height` for its id,
   from two sources. The two must agree on the block at the lower tip. One source is a warned
   convenience.

The tip is recent by definition. A node within the window accepts the block as a checked anchor,
so passing it is always safe.

| Launcher | Fetches from | Notes |
|---|---|---|
| `infra/hybrid-testnet/start-pc-validators.ps1` | the first two live peers from `Get-Sources` | our own PC nodes; with one live peer it warns |
| `infra/testnet-vm/join-validator.ps1` | `-Bootstrap` and optional `-TrustedSource` | our own VM: convenience fetch. Outside operators set `-TrustedBlock` from the explorer |
| `scripts/join-testnet.sh` | `$BOOTSTRAP` and optional `MAYA2C_TRUSTED_SOURCE` at install | outside operators: set `MAYA2C_TRUSTED_BLOCK` (systemd `Environment=`, or launchd `EnvironmentVariables`) from the explorer, or give a second independent peer in `MAYA2C_TRUSTED_SOURCE` |
| `scripts/dr-drill.ps1` | the drill's `$peer` and `$seed` | a drill against our own nodes |

**Who does what:**
- **Our own nodes** (the PC, the Oracle VM, the drill, attacknet, the controller): the fetch is a
  convenience. Attacknet and the controller run against our own lab nodes, so one source is fine
  there.
- **Outside operators:** set `MAYA2C_TRUSTED_BLOCK=HEIGHT:HEX` from the explorer, or from two
  independent peers you verify yourself. Do not rely on a single fetched source.

A launcher that finds no block still starts the node. A node behind the window then refuses,
and the log says why. The restart fails loudly only in the lab (`cargo xtask attacknet`, the
controller), where a missing block would make the scenario meaningless.

If the node is behind by more than the 50,000-block catch-up cap, the restart still refuses:
restore from a snapshot with `--bootstrap-from` instead.

**Start-up with no confirming head.** A node whose tip is older than the window, and that no
source confirms with a head beyond the window, is refused at start-up at any height. This is
the eclipse guard: an eclipsed node sees exactly what a halted network or an old genesis
looks like. Two honest cases need the operator's word:

- the network halted for longer than the window (pass `--allow-unconfirmed-start`), or
- the genesis was signed long before launch and this node has not yet seen a head
  (pass `--allow-unconfirmed-start`).

Prefer `--trusted-block HEIGHT:HEX` (at least one epoch inside the window, from two or more
independent sources) or `--bootstrap-from` whenever a block or snapshot is available. A
fresh genesis whose timestamp is inside the window starts with no flag.

**Trust model.** A running follower assumes at least one honest source. A stale restart is
safe with `--trusted-block`, or with the operator's explicit `--allow-unconfirmed-start`. List
two or more `https` sources in `--catch-up-from`, so one hostile source is never the only
voice. A running follower with no confirming head keeps following and warns; that is the
known residual above.

A halted network does not stop its running nodes. Followers keep running and log a line each
time they probe. A follower exits only when a source confirms a head beyond the window and no
trusted block is pending. A restart then needs `--trusted-block`.

## 5. What this does not fix
Stake concentration (a design decision: a validator above 1/3 of stake is a
single point of failure and of capture) and the absence of an external audit.
Neither is solved by hardening a host.

**Rehearsal.** not rehearsed; checklist only.
