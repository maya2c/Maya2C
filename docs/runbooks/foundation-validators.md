# Foundation validators: four machines, one operator (ADR-042, gate 5)

> **Superseded for launch by [ADR-047](../adr/ADR-047-single-pc-foundation-set.md)
> (2026-10-12):** mainnet launches with all seven foundation validators on
> one PC (n = 7, f = 2; ADR-047 amendment 2026-11-16), hardened by
> `infra/foundation-pc/harden-host.ps1`. The four-machine layout below is
> the old target, kept as the testnet rehearsal record; a multi-machine set
> replaces the single-PC set without a new genesis once machines or money
> arrive.

Rehearsed on maya-testnet-1 first. These steps are the testnet procedure:
steps 4, 7 and 8 use `--validator-key`, which a mainnet node refuses
(ADR-181). Mainnet validators named in the genesis follow
[genesis-ceremony.md](genesis-ceremony.md) (key made inside `maya2c-signer`,
node started with `--remote-signer`). A validator added to mainnet after
genesis has no supported path yet; see "When it counts" below.

## The old four-machine target, and what it survives

| Validator | Machine | Cost |
|---|---|---|
| v1 | the PC (the testnet seed) | already running |
| v2 | Oracle Cloud Always Free, Ampere A1 (2 OCPU, 12 GB, Ubuntu 24.04) | free |
| v3 | Google Cloud free tier e2-micro (1 GB + 2 GB swap, Ubuntu 24.04) | free |
| v4 | Oracle Always Free, a second A1 VM in another **fault domain** | free |

With n = 4 the chain tolerates f = 1 down (mainnet is n = 7, f = 2):

- **Survives:** any one machine dying, the PC rebooting for Windows Update,
  a power cut or ISP outage at home, a single Oracle or Google host failing.
- **Halts, but does not fork:** the Oracle home region going down (v2 and
  v4 together), or any two machines down at once. It resumes when one
  returns.

Why not four Oracle VMs: one region outage would take three of four. A
paid VM elsewhere replaces v4 when there is money.

None of the VMs needs an inbound port: a validator dials the WebSocket
bootnode (`p2p.maya2c.dev`) outward. Leave the cloud firewalls at
"deny all inbound except SSH".

## Steps for Eric (about 30 minutes per VM)

1. **Create the accounts.** Use cloud.oracle.com ("Start for free") and
   cloud.google.com/free. Both ask for a card to verify identity. Stay
   inside Always Free / free tier and set a **budget alert of $1**, so a
   mistake is caught at once.
2. **Create the VM** with Ubuntu 24.04 and your SSH public key (never a
   password login).
   - Oracle: shape VM.Standard.A1.Flex, 2 OCPU and 12 GB.
   - Google: e2-micro in us-west1, us-central1 or us-east1 (only those
     are free), 30 GB standard disk.
3. **On the e2-micro only**, add swap:
   `sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile && echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab`
4. **Install and join** (any VM):
   `curl -fsSL https://raw.githubusercontent.com/maya2c/Maya2C/master/scripts/join-testnet.sh | bash`
   - The script checks the release and genesis hashes, makes the validator
     key sealed under a passphrase file (`/var/lib/maya2c/validator.pass`,
     owner-only), and starts the node as a service. **Back up
     `validator.pass`: without it the key cannot be opened.** Keep it off
     the key's volume, and never send it (ADR-049).
   - Watch it catch up with `journalctl -u maya2c-node -f` until it
     follows the tip.
5. **Give the VM its own small wallet.** Your main wallet key stays on
   the PC.
   `sudo -u maya2c l1-wallet --rpc-url http://127.0.0.1:8545 generate` →
   note the address.
6. **Fund it from the PC** with exactly the bond plus 1,000,000 for fees:
   `l1-wallet --rpc-url https://rpc.maya2c.dev/rpc send --to <vm address> --amount <bond + 1000000>`
7. **Register, on the VM:**
   `sudo -u maya2c env MAYA2C_VALIDATOR_PASSPHRASE_FILE=/var/lib/maya2c/validator.pass l1-wallet --rpc-url http://127.0.0.1:8545 register-validator --validator-key /var/lib/maya2c/validator.key --bond <bond>`
   - The testnet seed only proposes registrations at or above
     `--min-register-bond` (10^9), so use that bond.
   - The validator joins the committee at the next epoch boundary, within
     about an hour.
8. **Check the node already uses the key.** The installer's
   `/var/lib/maya2c/run-node.sh` passes `--validator-key` and exports the
   passphrase file on every start, so there is nothing to add to
   `/etc/systemd/system/maya2c-node.service`. If you ever edit the unit,
   keep `ExecStart=/var/lib/maya2c/run-node.sh`.
9. **Check it signs:** status.maya2c.dev and the explorer show the
   committee size, and `get_bft_status` on the VM shows it as a validator,
   not an observer.

## Key handling

- A validator key exists in exactly one place: its VM, mode 600, owned by
  `maya2c`. Back it up encrypted and offline. **Never run the same key on
  two machines** — that is double signing, slashed 50 % (the attacknet's
  stolen-key test shows it).
- Each VM's wallet holds only its bond and fees.
- Use separate SSH keys per provider, and turn on 2FA on both cloud
  accounts.

## When it counts

Gate 5 was set on testnet as four validators on these four machines having
committed for seven days with none halting, as measured by
status.maya2c.dev.

On mainnet these steps do not carry over as written. A mainnet node refuses
`--validator-key` (ADR-181), so steps 4, 7 and 8 stop working there:

- **Validators in the mainnet genesis** use the ceremony instead
  ([genesis-ceremony.md](genesis-ceremony.md), steps 2 and 9): the key is
  made inside `maya2c-signer` and the node signs through `--remote-signer`.
  They need no registration transaction.
- **A validator added after genesis** (the four-machine layout above
  replacing the single-PC set) cannot both register and sign yet. Step 7's
  `l1-wallet register-validator` signs the proof of possession with a node
  key file; `maya2c-signer` cannot import that file and does not sign a
  proof of possession, and a key made inside the signer cannot be
  registered. Until a follow-up adds a signer request for the proof of
  possession, a wallet path that reads the signer keystore, or a signer
  key-import command (ADR-181, Consequences), do not plan a post-genesis
  mainnet validator on this runbook.
