# Runbook: Stuck upgrade (upgrade required)

**Symptom.** Node refuses blocks with `upgrade required before height H`.

**Check.** Binary version vs the genesis `protocol_upgrades` schedule. The rest of the line names the cause: a newer protocol version, feature bits this binary does not implement, or a shadow run ("asks for a shadow run of N blocks, which this binary does not define"); the full list of forms is in `docs/integrations/EXCHANGES.md`, "A chain halt".

**Act.** Install a binary that implements what the line names (the version, the bits, or the shadow run) and restart; it resumes from its last block. Do not edit genesis to skip the upgrade.

**Rehearsal.** rehearsed: 30 late nodes halt and catch up, `crates/node/tests/upgrade_rehearsal.rs`
