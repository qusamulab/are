# JSON report format

`are diagnose --json` (and `--save-baseline`) emit a document validated by
[`report.schema.json`](report.schema.json). Top level: `schemaVersion`, `tool`,
`target`, `generatedAt`, `findings[]`, `exposureScore`, `modulesRun`.

- **Compatibility:** `schemaVersion` changes only on breaking changes; new
  optional fields may appear within a version. Consumers should ignore unknown fields.
- **Baselines** saved before schema versioning (no `schemaVersion`) are still accepted.
- **Secrets** never appear in full in `evidence`; they are redacted.
- Exit codes: `0` pass, `1` gate failed, `2` usage/config/tool error.
