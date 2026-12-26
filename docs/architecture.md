# Architecture

```
src/
  core/       types, finding kit, errors, text helpers, registry, version, OWASP MASVS table — the vocabulary; imports nothing
  formats/    container & binary parsers          — zip, magic, strings, APK/AAB/IPA/HAP, AXML, protobuf XML,
                                                    property lists, DEX, ELF/Mach-O/PE,
                                                    asar, wasm, .NET, JSON5, HarmonyOS config, firmware,
                                                    SquashFS/CramFS/JFFS2/UBI/UBIFS (+ xz/LZMA, LZ4, LZO decoders), pcap, TLS
  analysis/   content analysers                   — secrets (redacted), CSP
  ci/         config, project, gate, diff, plugins, init, report — everything CI-facing
  engine/     target resolution, scan sessions, walking, units, members, firmware view (carved rootfs), presence factory, diagnose
  toolbelt/   catalog of external hardening tools, linked to module ids
  monitor/    events, auth/signing, severity+anomalies, forwarding, dashboard, ingest server
  protect/    module selection + run, WIRING.md
  verify/     recoverability metrics, optional external adversaries (jadx, nm), capture-based pinning evidence
  modules/    the defense modules, by platform (+ kit.ts helper, index.ts registry)
  mcp/        MCP protocol over stdio (server.ts), the tools it offers (tools.ts), client setup
  cli/        main.ts + commands/* (one file per command) + shared.ts
  test/       fixture builders (excluded from the build)
```

## Dependency rule
A layer may import only the layers below it. Enforced by `src/architecture.test.ts`:

| layer | may import |
|---|---|
| core | — |
| formats, ci, toolbelt, monitor, protect | core |
| analysis | core, formats |
| engine | core, formats, ci |
| verify | core, formats, analysis, engine |
| modules | core, formats, analysis, engine, toolbelt |
| mcp | core, ci, engine, modules, monitor, protect, toolbelt, verify |
| cli | everything |

`cli` and `mcp` are thin front ends over the same functions (`loadProject`,
`diagnose`, `runProtect`, `measureRecoverability`, `analyzeCapture`,
`compareReports`), so they behave identically.

## Single sources of truth
- Platforms and severities: `PLATFORMS` / `SEVERITIES` in `core/types.ts` (CLI flags, config, plugins, MCP schemas and the monitor validate against them).
- Finding shape: `findingKit(moduleId, platform, threats)` in `core/finding.ts` builds ids, the standard `target-missing` / `needs-source` / `needs-artifact` / `unsupported-target` notices, and binds platform/threats once per module. `notice()` is for "this check couldn't judge the target"; `info()` is for a confirmed defense.
- OWASP MASVS: `core/masvs.ts` maps module and finding ids to controls; `buildReport` applies it. A test fails when a module that runs on mobile targets isn't mapped.
- Expected failures (bad path, config, report, capture) extend `UserError` (`core/errors.ts`); the CLI prints their message only, and offers a stack trace (`ARE_DEBUG=1`) for anything else.
- "What is this path?": `inspectTarget()` (`engine/target.ts`); magic-byte sniffing in `formats/magic.ts`.

## Scan sessions
`diagnose()` runs every module inside `withScanSession()` (`engine/session.ts`,
AsyncLocalStorage). Within a session `inspectTarget`, `loadTargetUnits`,
`scanSource`, `listMembers` and `loadFirmware` (decoded image + carved
filesystems) are memoised, so a 50-module run reads, unzips and
string-extracts the target once; the ZIP inflation budget counts each entry only
on its first read. The session also carries the run's excluded paths (reports and
baselines it writes/reads), replacing what used to be process-global state.
Outside a session nothing is cached, so module code — including plugins written
against `diagnose(target)` — needs no new parameter.

## Adding things
- **A module:** a file in `modules/<platform>/`, added to `BUILTIN_MODULES` in `modules/index.ts`. Presence checks use `presenceModule`; runtime/packaging checks use `runtimeModule` (`modules/kit.ts`); anything else builds findings with `findingKit` (source-only checks start with `requireSourceDir`) and a fixed `protect` with `emitProtect`. Add a test, its MASVS controls (`core/masvs.ts`) if it runs on mobile targets and, if a tool fixes it, a toolbelt entry listing the module id (a test checks ids exist). Then `npm run docs:gen`.
- **A platform:** add it to `PLATFORMS` (and `NATIVE_PLATFORMS` if it ships machine code) in `core/types.ts`; map its artifact kind in `formats/artifact.ts` (`EXT_KIND`, `platformForKind`, member filters).
- **A command:** `cli/commands/<name>.ts` exporting `register<Name>(program)`, wired in `cli/main.ts`.
- **A format parser:** `formats/`, pure functions over `Buffer`; build a fixture in `test/builders.ts`.
