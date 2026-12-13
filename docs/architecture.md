# Architecture

```
src/
  core/       types, registry, version            — the vocabulary; imports nothing
  formats/    container & binary parsers          — zip/APK/IPA, AXML, DEX, ELF/Mach-O/PE, asar, wasm, .NET
  analysis/   content analysers                   — secrets (redacted), CSP
  ci/         config, gate, plugins, init, report — everything CI-facing
  engine/     target resolution, scanning, diagnose
  toolbelt/   catalog of external hardening tools, linked to module ids
  monitor/    events, auth/signing, severity+anomalies, forwarding, dashboard
  protect/    module selection + run, WIRING.md
  verify/     recoverability metrics, optional jadx adversary
  modules/    the defense modules, by platform (+ kit.ts helper, index.ts registry)
  mcp/        MCP server (stdio)
  cli/        main.ts + commands/* (one file per command) + shared.ts
  test/       fixture builders (excluded from the build)
```

![Layer dependency rules](assets/architecture.png)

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

`cli` and `mcp` are thin front ends over the same functions (`diagnose`,
`runProtect`, `measureRecoverability`), so they behave identically.

## Adding things
- **A module:** a file in `modules/<platform>/`, registered in `modules/index.ts`. Presence checks use `presenceModule`; runtime/packaging checks use `runtimeModule` (`modules/kit.ts`). Add a test and, if a tool fixes it, a toolbelt entry listing the module id (a test checks ids exist).
- **A command:** `cli/commands/<name>.ts` exporting `register<Name>(program)`, wired in `cli/main.ts`.
- **A format parser:** `formats/`, pure functions over `Buffer`; build a fixture in `test/builders.ts`.
