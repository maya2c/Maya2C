# Security policy

## Reporting a vulnerability

**Do not open a public issue for a security problem.** Report privately
through GitHub's *Report a vulnerability* (private vulnerability reporting) on
this repository: <https://github.com/maya2c/Maya2C/security/advisories/new>.

| Channel | Status |
|---|---|
| GitHub private vulnerability reporting | **Use this.** Enabled; only the maintainer sees the report. |
| `security@maya2c.dev` | Reserved for disclosures, **not receiving mail yet**: the domain had no MX record when checked on 2026-11-13. This file will say when it works. Until then, use the GitHub form. |

Include what you found, the steps to reproduce it, the commit or release you
tested, and what you think an attacker could do with it. A proof of concept
helps, but a clear description without one is still accepted.

## Audit status

Reviewed by the founder and independent AI security reviewers, with every
test, proof and drill published; no independent human audit.

"Independent AI security reviewers" means only this, and nothing more:

- **From 2026-12-06 KST (2026-12-05 UTC),** security changes are reviewed by
  separate AI reviewer agents, each with its own context, that did not write
  the change; they are started and briefed by the same automated workflow,
  under the same account, as the author agent. The reviews are a second-key
  review (Claude Opus) and an assurance review (Claude Fable, a different
  model tier), and the verdicts are recorded as a "Security review record"
  comment on the pull request. The first records:
  [#736](https://github.com/maya2c/Maya2C/pull/736) and
  [#751](https://github.com/maya2c/Maya2C/pull/751) had both reviews;
  [#714](https://github.com/maya2c/Maya2C/pull/714) had the Fable review only
  (BLOCK, then APPROVE after the fixes).
- **Before 2026-12-06,** most pull requests have no recorded review. Some
  carry review comments, and a few of those name the reviewing model (for
  example #489 and #493, 2026-11-12, name Claude Opus). A third-party
  automated review bot (Graphify) also posted reviews on 42 pull requests
  between 2026-09-28 and 2026-11-01; it is an automated tool, not a security
  audit.
- **They are not an outside party.** They come from the same vendor
  (Anthropic) as the models that write the code. There is no outside security
  review by people or firms (CodeQL runs on pull requests, and a third-party
  review bot, Graphify, reviewed 42 pull requests from 2026-09-28 to
  2026-11-01) and no code review on record that is identified as written by a
  person. The project's pull-request comments and reviews are posted under the
  founder's GitHub account, which the AI agents also post through, so an entry
  under that account does not show that a person reviewed the code (for
  example, the 2026-11-12 review on #500 is marked "Generated with Claude
  Code", and eleven replies to CodeQL alerts on #446, #481, #482 and #515 carry
  no author mark). The founder approves decisions; the record does not say
  whether he reviews code line by line.
- **Where findings go.** Fixed findings are recorded in
  [docs/audit/FINDINGS.md](docs/audit/FINDINGS.md), whose rows are labelled
  "self" or "self (not independent)" because the project found them itself,
  and in dated [DECISIONS.md](DECISIONS.md) entries. Some open and deferred
  findings are public:
  [docs/audit/FINDINGS.md](docs/audit/FINDINGS.md),
  [docs/audit/KNOWN_ISSUES.md](docs/audit/KNOWN_ISSUES.md) and
  [docs/audit/pending-consensus-decisions-2026-11-24.md](docs/audit/pending-consensus-decisions-2026-11-24.md).
  Others are kept in private working notes before disclosure: `.gitignore`
  keeps `/_audit/` out of this public repository as "findings before
  disclosure".

[RISKS.md](RISKS.md) R8 stays open for this reason.

No independent firm has audited Maya2C's cryptography, consensus or
contracts. What exists instead, and what it does not prove, is in
[docs/security-audit.md](docs/security-audit.md): fuzzing, Kani model checks
of ledger arithmetic, an unsafe-code survey, a self-review of the committee
code, and self-run attack rounds. None of those is independent review.

Mainnet launches with that status: no outside reviewers are engaged before
mainnet, by the owner's decision recorded in [DECISIONS.md](DECISIONS.md)
"2026-10-25 — Launch without an external audit", reaffirmed 2026-12-06
([ADR-042](docs/adr/ADR-042-solo-launch-path.md), amended). Shielded transfers stay
off until their circuit is externally audited (`CIRCUIT_IS_AUDITED = false`).

## Response targets

These are targets for a one-maintainer project, not guarantees.

| Step | Target |
|---|---|
| Acknowledgement | within 3 working days |
| Initial assessment (valid, invalid, or needs more detail) | within 10 working days |
| Status update while open | at least every 14 days |
| Fix for Critical or High | as fast as a safe patch allows, coordinated with validators (see severity table) |
| Public advisory | after a fix has shipped, or 90 days after the report, whichever is sooner |

Please give us 90 days, or until a fix has shipped to validators, before
publishing. We credit reporters in the advisory unless you ask us not to.

## Scope

In scope: code and services in this repository on a production path.

- **Node and consensus:** `crates/node`, `bins/maya2c-node`, `crates/dag-bft`,
  `crates/state-sync`, `crates/light-client`.
- **Cryptography:** `crates/crypto-pq`, `crates/zk-stark`, `crates/custody-mpc`,
  `crates/signer`.
- **VM and ledger arithmetic:** `crates/vm`, `crates/ledger-math`,
  `crates/amount`.
- **Wallet:** `apps/wallet-gui` (including its core), and the Ledger app
  `apps/ledger-maya2c`.
- **APIs and services:** `crates/api-gateway` (RPC), `apps/faucet`,
  `crates/stratum-v2` (mining port), and the peer-to-peer transport.
- **Websites:** the documentation site in `docs/site` and the sites under
  `apps/portal`, `apps/explorer` and `apps/status`.

Out of scope:

- Anything the reality ledger (`features.toml`) marks `SIM` or `RESEARCH`,
  *unless* you can show it reachable from a production path. That reachability
  is itself a finding, and it is welcome.
- Denial of service by volume alone against one node, or against shared
  testnet infrastructure.
- Findings that need a host you do not control, or a compromised operator.
- Social engineering, physical attacks, and attacks on third-party services.
- Automated scanner output with no reproduction. A scanner result is a lead,
  not a report.
- Known issues listed below.

## Rules of engagement

- Test on your own local devnet, or on the public testnet. Do not test against
  anyone else's funds or accounts.
- Do not access, modify or delete data that is not yours. Stop and report if you
  reach it by accident.
- Do not degrade a shared service for other users.

## Safe harbour

If you make a good-faith effort to follow this policy, we will not start or
support legal action against you for security research on the in-scope systems,
and we will treat your report as research rather than as an attack. This
applies to actions taken within the rules above. It does not cover breaking
any law unrelated to this project. The maintainer is not a lawyer; a counsel
review of this wording is pending (see `docs/legal/`).

## Severity

| Level | Examples | Target fix |
|---|---|---|
| Critical | value created or destroyed, consensus split, key extraction | patch to validators before disclosure (docs/security/INCIDENT_RESPONSE.md) |
| High | remote node crash, signature bypass on a non-default path | next release |
| Medium | resource exhaustion with amplification, information leak | scheduled release |
| Low | hardening | backlog |

## Recognition

Reporters of valid vulnerabilities are listed in the
[Security Hall of Fame](https://maya2c.dev/guides/security-hall-of-fame/),
with your consent. Contributor badges, including the security one, are described
on the [Contributors & badges](https://maya2c.dev/guides/contributors/) page.

**There are no cash rewards yet.** A bounty programme is planned but not live.
The draft scope and reward table in `docs/security/BUG_BOUNTY.md` is not
published, and no amount is promised. Rewards will be offered once funding
exists, and this file will say so when they are.

## Known issues

Tracked honestly in `THREAT_MODEL.md` (the **Gap** column) and in
`reports/`. The standing ones: HQC decapsulation is not constant-time
(ADR-009), and the shielded-pool circuit has not been externally audited
(`CIRCUIT_IS_AUDITED = false`).
