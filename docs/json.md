# JSON report format

`are diagnose --json` (and `--save-baseline`) emit a document validated by
[`report.schema.json`](report.schema.json). Top level: `schemaVersion`, `tool`,
`target`, `generatedAt`, `findings[]`, `exposureScore`, `modulesRun`.

- **Compatibility:** `schemaVersion` changes only on breaking changes; new
  optional fields may appear within a version. Consumers should ignore unknown fields.
- **Baselines** saved before schema versioning (no `schemaVersion`) are still accepted.
- **Secrets** never appear in full in `evidence`; they are redacted.
- **`findings[].inconclusive`** marks a finding that says the check could not judge
  the target (for example, it needs the source tree). Don't count it as a
  confirmed defense.
- **`findings[].masvs`** and top-level **`masvs`** (Android, iOS and HarmonyOS
  targets) relate the run to [OWASP MASVS](https://mas.owasp.org/MASVS/) v2.1.0. Each
  control has a `status`:
  - `gap`: ARE reported a weakness; `findings` lists the ids.
  - `accepted`: the only weaknesses are suppressed by your ignore rules.
  - `no-gap`: ARE checked something about the control and found nothing.
  - `not-assessed`: no check that ran could say anything about it.

  ARE covers part of each control, mostly from static evidence, so this is a
  starting point for an assessment and not a statement of compliance.
- Exit codes: `0` pass, `1` gate failed, `2` usage/config/tool error.
