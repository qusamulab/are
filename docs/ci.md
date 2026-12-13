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

## Comparing two runs: `are diff`
```bash
are diff main.json pr.json                                   # new / worsened / resolved / improved + score delta
are diff main.json pr.json --markdown "$GITHUB_STEP_SUMMARY" # PR summary
are diff main.json pr.json --fail-on-regression --fail-on medium   # exit 1 on new/worsened findings ≥ medium
```
It uses the same comparison as `--baseline`: info-level confirmations are never
"new", and a finding whose severity rises counts as worsened.

## Pinning evidence in CI
If your device-test stage records a proxied session, gate on it too:
```bash
are pinning mitm.pcap --fail-on-bypass
are diagnose app.apk --capture mitm.pcap --fail-on high   # a bypass is a high finding
```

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

## Did the hardening actually work? `are verify`
```bash
are verify app-hardened.apk --before app-plain.apk      # exit 1 if any recoverability metric got worse
are verify app-hardened.apk --external                  # also runs jadx if installed (skipped if not)
```
Measures what falls out with strings, DEX class tables and binary headers:
readable identifiers, recoverable URLs, source-path leaks, secrets (redacted),
shipped debug artifacts, class-name obfuscation ratio, unstripped native
binaries and PDB leaks. These are cheap-attacker proxies, not proof of resistance.
