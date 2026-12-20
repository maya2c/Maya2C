// One switch for "is a public testnet running?" (decided 2026-11-30).
//
// The testnet stopped on purpose on 2026-10-28, after the 7-day soak
// (reports/sessions/2026-10-28-testnet-stopped.md), and its hosts
// (explorer, status, rpc and the faucet under maya2c.dev) have answered 502
// since. While this is true the site neither links to those hosts nor calls
// them, and says the testnet is paused instead of "connecting".
//
// Set it to false with the next network. Every spot that reads it comes back
// in that one change:
//   - components/Header.astro       Explorer and Status in the top bar
//   - components/Maintenance.astro  the halt overlay and its status poll
//   - components/Head.astro         preconnect hints on the home page
//   - components/Hero3D.astro       the home hero's block stream and RPC poll
//   - pages/experience.astro        live tiles, block stream and RPC buttons
// One spot cannot import this file and is restored by hand:
//   - astro.config.mjs              "Join the testnet" in the sidebar
export const TESTNET_PAUSED: boolean = true;
