# ADR-069: post-mainnet consensus features

- Status: Proposed (2026-10-29).
- Scope: after the mainnet code freeze. Nothing here enters the launch binary.

## Decision

A consensus feature added after mainnet, such as the account protections
(duress keys, safety-window payments) or the Sentinel Recovery Network
([ADR-077](ADR-077-sentinel-recovery-network.md),
[MIP-0001](../mip/MIP-0001-sentinel-recovery-network.md)), is built on its own
branch and switched on by an activation height that ships at `u64::MAX` until
its own ADR, tests, spec rules and vectors are in (the house pattern, ADR-002).

## Rules that apply to every one

- A dated `docs/prior-art/<feature>.md` search before any "first" claim (Standing Order 10).
- Consensus changes get spec rules, conformance vectors, and rust-reviewer + security-reviewer.
- No change to the launch binary before mainnet; no third parties (Eric, 2026-10-28).
- Phone mining stays visible and opt-in (platform-compliance rule).
