# Repository hygiene

How the tree stays crawlable. Rules first, then the cleanup ledger.
Map of what lives where: [REPO-MAP.md](REPO-MAP.md).

## Rules

1. **One home per kind of file.** Source in `crates/ bins/ apps/ hal/ sdks/`;
   design prose in `docs/`; evidence in `reports/`; operations in `infra/` and
   `scripts/`. The repo root holds only: manifests, the status/governance docs
   listed in REPO-MAP, and files that tools read by fixed path.
2. **No new root files** without a line in REPO-MAP.md in the same change.
3. **A new top-level directory** needs an ADR line and a REPO-MAP row.
4. **Working plans stay out of the repository** (`cargo xtask guides-check`
   scans every command in `docs/`, and a plan names things that do not exist
   yet); when a plan is finished, its outcome is recorded in an ADR.
5. **Status is stated once.** `features.toml` for "works". Other docs link;
   they do not restate counts.
6. **Machine state is ignored, not deleted by hand.** If a tool writes it
   (build dirs, caches, symlink installers, `*.bak-*`), add it to `.gitignore`
   in the same change that first creates it.
7. **Branches and worktrees:** delete a branch once merged; remove its
   worktree once clean. Quarterly: `git branch --merged master`,
   `git worktree list`, `cargo xtask disk`.
8. **Generated files carry a header** saying which command regenerates them.
9. **Never delete evidence** (`reports/`, `incidents/`, ADRs). Supersede it.

## Cleanup ledger

### Done (2026-10-27)

| Action | Why |
|---|---|
| 28 merged local branches deleted | merged into `master`; `git branch -d` refuses unmerged |
| 7 worktrees removed (staking, cb, docs, hud, ci, u256, site-rebuild) | each saved first: cb's one-line DECISIONS edit applied here; hud's WIP committed on `feat/explorer-hud` (unmerged, kept); ci/u256/site-rebuild commits live on their branches; docs' only changes were generated (`health.json`, `src/content`) |
| 10 attacknet daily reports copied to `reports/attacknet/` | were untracked in the runner worktree |
| `skills/` (115 AWS skill symlinks) deleted; `/skills/`, `/genesis.json`, `/offsec-sandbox/target/` ignored | installer output; 1.8 GiB nested build dir |
| monitoring configs → `infra/monitoring/`; `ATTACKNET_LAB_GUIDE.md` → `docs/runbooks/attacknet-lab-guide.md`; `deploy-production.sh` → `scripts/` (now `cd`s to the repo root) | root holds only manifests and status docs; references updated in `scripts/attacknet-lab.ps1`, `LAUNCH.md`, infra comments. `bash -n` passes; the script was **not** run (Standing Order 6) |
| `docs/REPO-MAP.md`, this file; linked from README and docs/README | single crawl entry point |

Historical `reports/` still mention the old paths (`./deploy-production.sh`);
they are evidence and are not rewritten.
