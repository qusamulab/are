# ARE Roadmap

ARE's goal is broad: **cover every major platform and every RE tool/technique
attackers use against it**, one `DefenseModule` at a time. Each module does some
or all of diagnose / protect / monitor for one class of RE tooling.

Legend: ✅ done · 🚧 in progress · ⬜ planned

## Phase 0 — Engine (done)

- ✅ Core types + `DefenseModule` interface
- ✅ Module registry (plugin-style registration)
- ✅ Scored diagnosis reports (`exposureScore`, JSON output)
- ✅ CLI: `list`, `diagnose`, `protect`

## Phase 1 — Android (first vertical slice)

Attacker tools: **Frida, jadx, apktool, Ghidra, root/Magisk, debuggers.**

- ✅ `android.frida-detection` — diagnose + protect (Kotlin + native JNI)
- ⬜ `android.root-detection` — su/Magisk/known-paths checks
- ⬜ `android.debugger-detection` — `Debug.isDebuggerConnected`, TracerPid
- ⬜ `android.dex-obfuscation-check` — assess R8/ProGuard + name/string exposure
- ⬜ `android.repackage-detection` — signature/APK-integrity verification
- ⬜ `android.apk-scan` — decompile an APK directly (feed diagnose without source)

## Phase 2 — Desktop

### Windows
Attacker tools: **x64dbg, IDA, Ghidra, dnSpy, Cheat Engine.**
- ⬜ `windows.anti-debug` — `IsDebuggerPresent`, PEB, timing checks
- ⬜ `windows.dotnet-obfuscation-check` — IL/name/string exposure (dnSpy readability)
- ⬜ `windows.integrity-check` — code-section checksums, inline-hook detection
- ⬜ `windows.memory-protection` — important-value encryption vs. Cheat Engine scans

### macOS
Attacker tools: **Hopper, IDA, lldb, Frida.**
- ⬜ `macos.anti-debug` — `ptrace(PT_DENY_ATTACH)`, `sysctl` P_TRACED
- ⬜ `macos.symbol-exposure` — stripped-symbol / string-exposure assessment
- ⬜ `macos.codesign-check` — signature & notarization verification

## Phase 3 — iOS

Attacker tools: **Frida, Cycript, class-dump, lldb, jailbreak.**
- ⬜ `ios.jailbreak-detection` — known paths, sandbox escape, URL schemes
- ⬜ `ios.debugger-detection` — `ptrace`/`sysctl` anti-debug
- ⬜ `ios.class-dump-exposure` — Obj-C/Swift metadata exposure assessment
- ⬜ `ios.repackage-detection` — re-sign / provisioning-profile checks

## Phase 4 — Cross-platform ("common") & web

- ⬜ `common.hook-detection` — detect inline/IAT/PLT hooks generically
- ⬜ `common.value-protection` — encrypted / split / honeypot in-memory values
- ⬜ `web.js-obfuscation-check` — bundle readability, source-map exposure
- ⬜ `web.devtools-detection` — Electron / browser devtools-open detection

## Phase 5 — Workflow & integration

- ⬜ **Monitor mode** — runtime telemetry format shared by all detection modules,
  with a server-side "make the real decision here" reference design
- ⬜ **Before/after scoring** — run a RE tool against the artifact and quantify how
  much `protect` raised the cost (direct comparison with a RE framework)
- ⬜ HTML / Markdown report export
- ⬜ CI integration (`are diagnose --fail-over <score>`)
- ⬜ MCP server, so an AI agent can drive ARE the way one drives a RE framework

## How to add a module

1. Create `src/modules/<platform>/<id>.ts` implementing `DefenseModule`.
2. Register it in `src/modules/index.ts`.
3. Add a test under the same folder.

That's the whole extension surface — the CLI, registry, and reporting pick it up
automatically.
