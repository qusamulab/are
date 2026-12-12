# CI & gating

```bash
are init .                         # writes are.config.json, .areignore, .github/workflows/are.yml
are diagnose ./app-release.apk --fail-on high --sarif are.sarif
```

## Exit codes
| code | meaning |
|---|---|
| 0 | pass |
| 1 | gate failed (`--fail-on` / `--max-score` / baseline regression) |
| 2 | usage, config, plugin or target error |

## Baselines (fail only on regressions)
```bash
are diagnose ./app.apk --save-baseline baseline.json                   # records; does not enforce the gate
are diagnose ./app.apk --baseline baseline.json --fail-on medium              # fails only on NEW findings / score increase
```
Keep the baseline **outside** the scanned tree or rely on ARE skipping its own
files (`are.config.json`, `.areignore`, `*.sarif`, declared outputs).

## `are.config.json`
```json
{
  "platform": "android",
  "modules": { "include": ["android.*", "common.*"], "exclude": ["android.apk-packing"] },
  "ignore": ["android.emulator-detection.missing"],
  "failOn": "high",
  "maxScore": 20,
  "plugins": ["./are-plugins/internal.mjs"],
  "monitor": { "port": 7879 }
}
```
`ignore` accepts finding-id patterns with `*`; `.areignore` takes the same, one per line, `#` comments.

## Reports
`--json`, `--markdown <file>`, `--sarif <file>` (GitHub Code Scanning), `--html <file>`.
Findings never contain full secrets; secret evidence is redacted.

## Emit only what's missing
```bash
are diagnose ./app --json > d.json
are protect ./app --from-diagnosis d.json    # also writes .are-out/WIRING.md
```
