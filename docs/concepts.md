# Concepts

## Modules
A **module** counters one class of reverse-engineering tooling on one platform
(for example `android.frida-detection`, `common.secret-leak`). Each can `diagnose`
and usually `protect`. The full list is the [module catalog](modules.md); you can
add your own with [plugins](plugins.md).

## Targets
A target is a **source/build directory** or a **packaged artifact**. For artifacts ARE
reads the relevant members itself (manifest, DEX class table, signing block, native
binary headers, bundled assets, strings) — nothing is executed or installed.

For a directory the platform comes from `--platform` (or `are.config.json`).

## Findings
| field | meaning |
|---|---|
| `id` | stable, e.g. `android.root-detection.missing`; the first two segments are the module id |
| `severity` | `info` · `low` · `medium` · `high` · `critical` |
| `evidence` | what was seen (paths, counts; secrets redacted) |
| `threats` | the RE tools/techniques this relates to |
| `remediation` | usually a `protect` command or a tool from `are tools` |
| `masvs` | the OWASP MASVS controls it is about (Android, iOS and HarmonyOS targets) |

`info` findings confirm a defense is present, or say that a check couldn't judge this
target (`inconclusive`, e.g. it needs the source tree). They never count against you.

## Exposure score
The sum of severity weights (info 0, low 1, medium 3, high 7, critical 12). **Lower is
better.** It is shown with the number of modules that ran, because a low score from few
modules is not strong coverage.

## Gates and exit codes
| code | meaning |
|---|---|
| 0 | ok |
| 1 | gate failed (`--fail-on`, `--max-score`, baseline regression) or `verify --before` regression |
| 2 | usage, config, plugin or tool error |

## Baselines and accepted risks
`--save-baseline` records today's state; later runs with `--baseline` fail only on
**regressions**. Accept a risk explicitly with `ignore` in `are.config.json` or a line in
`.areignore`. ARE never scans its own config, baselines or reports as evidence.

## Diagnose vs verify
`diagnose` asks whether a defense **is present**. `verify` asks what an analyst can still
**recover** from the built artifact. Use both: presence without effect (an unused
obfuscator config) and effect without presence evidence both happen.

## Client-side vs server-side
A check that runs on the user's device can be patched out by the person who owns the
device. ARE's emitted checks are signals to report, not locks. See [Scope and limits](security.md).
