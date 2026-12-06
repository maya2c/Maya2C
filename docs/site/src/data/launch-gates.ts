// LAUNCH.md's gates as `cargo xtask go-no-go` computed them on 2026-09-28
// (8 PASS, 5 FAIL, 3 NEEDS HUMAN). A gate only turns green when the command
// does; copy its output here, never an intention.
// Gates 5-7 restated for a one-operator project on 2026-10-05 (ADR-042);
// gate 5 restated again for a single-PC set on 2026-10-12 (ADR-047).
// 2026-11-09: attacknet and pre-audit marked done from reports/attacknet
// (31 runs, 10-05..11-04) and docs/audit; Eric dropped the external-audit label.
// 2026-11-16: seven validators and the pre-audit sentence (Eric 2026-11-14 MCQ,
// ADR-047 amendment).
export type GateState = "done" | "next" | "later";

export const gates: { name: string; detail: string; state: GateState; href: string }[] = [
  { name: "Localnet", detail: "4 validators over real libp2p: agree, survive a kill, catch up", state: "done", href: "/guides/quickstart" },
  { name: "Devnet software", detail: "DAG-BFT finality, staking, slashing, fee market, SLO metrics", state: "done", href: "/reference/blockgraph" },
  { name: "Operations rehearsed", detail: "state sync, crash restore, coordinated restart", state: "done", href: "/guides/validators" },
  { name: "Public testnet", detail: "maya-testnet-1 ran 7 days 15 h with zero halts to block 393,812, then was paused on purpose 2026-10-28 for the next genesis", state: "done", href: "/guides/testnet" },
  { name: "Foundation validator set", detail: "seven validators, the genesis floor, run by one operator on one PC and said so: any two can stop without halting the chain, the PC failing halts it until it returns; other operators join after launch (ADR-047)", state: "next", href: "/guides/validators" },
  { name: "Attacknet, 4 weeks", detail: "31 attacknet runs across 2026-10-05 to 2026-11-04: crashes, a stolen key, floods, outages, a validator down beyond retention; every halt recovered", state: "done", href: "https://github.com/maya2c/Maya2C/tree/master/reports/attacknet" },
  { name: "Security pre-audit", detail: "Pre-audit: no external audit yet; validators run by one operator at launch; external audit planned after funding. Threat model, findings tracker, known issues and per-scope audit packets are published; a protocol design review against 25 chains (2026-11-08)", state: "done", href: "https://github.com/maya2c/Maya2C/tree/master/docs/audit" },
  { name: "Mainnet", detail: "blocked until every gate above passes", state: "later", href: "/reference/empire" },
];
