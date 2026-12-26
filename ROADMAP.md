# ARE Roadmap

**Vision.** ARE is the definitive *defensive* counterpart to a reverse-engineering
framework like [REA](https://github.com/morluto/rea). For any artifact you own,
ARE should answer — with evidence — three questions, for every analysis vector a
real attacker's toolchain brings to bear:

1. **Diagnose** — how exposed am I, concretely, right now?
2. **Protect** — raise the cost: emit hardening and wire in purpose-built tools.
3. **Monitor** — detect, at runtime, when those tools are used against me.

The guiding principle never changes: **client-side defenses only raise the
attacker's cost; real trust decisions are made server-side.** ARE measures and
improves that cost; it never claims an app is un-reversible.

Each ARE analysis vector maps to something REA actually does:

| REA vector | ARE answer |
|---|---|
| jadx / apktool / adb | Android frida/root/debugger/repackage/dex-obfuscation/packing/manifest |
| lldb / Ghidra / IDA / Hopper / objc / swift | iOS & macOS anti-debug, symbol/class-dump exposure, codesign, binary hardening |
| dnSpy / CIL | Windows .NET obfuscation |
| Frida / Substrate / Xposed | hook detection (all platforms) |
| JavaScript / sourceMaps / Electron / CDP | web source-map/obfuscation/devtools/secret-leak |
| il2cpp / flutter / wasm | Unity/Flutter/Wasm exposure |
| Ark bytecode / hdc | HarmonyOS app config, ArkGuard coverage, pinning |
| binwalk / flash dumps / JTAG | firmware encryption, rootfs carving & exposure, debug surface, secure boot, debug-port lockdown |
| mitmproxy / Burp (dynamic) | capture-based pinning evidence (`are pinning`, `diagnose --capture`) |

---

## v0.1 — Engine & breadth ✅ (shipped)

- Core engine: `DefenseModule` interface, registry, scored reports, shared
  source-scan + `presenceModule` factory.
- **21 modules** across Android, iOS, macOS, Windows, web, common — each with
  `diagnose` and, where it applies, `protect`.
- **Three pillars wired**: `diagnose`, `protect`, `monitor` (+ `list`, `tools`).
- **Source *and* packaged-artifact input**: dependency-free ZIP reader + strings
  extractor; APK/AAB/IPA/PE/Mach-O/ELF; platform auto-detected.
- **Reports**: text, JSON, SARIF 2.1.0, self-contained HTML.
- **Toolbelt**: module-linked catalog (qusamulab / third-party free & commercial
  / platform attestation); findings recommend concrete fixes.

## v0.2 — Deep artifact analysis ✅ (shipped)

Move past strings-based triage to *structural* facts, so artifact verdicts are
authoritative rather than heuristic.

- [x] **Android binary XML (AXML)** parser → read `AndroidManifest.xml` from an
      APK. New `android.manifest-exposure` module: flags `android:debuggable`,
      `allowBackup`, `usesCleartextTraffic`, and exported components.
- [x] **APK signing scheme** detection (v1/v2/v3) feeding `repackage-detection`.
- [x] **DEX obfuscation coverage** measured from the APK (names-obfuscated ratio),
      so `dex-obfuscation-check` works on a built artifact, not only Gradle.
- [x] **Native binary facts** (`core/binfacts.ts`): Mach-O / PE / ELF header parse
      for PIE/ASLR, NX, stack canaries, stripped symbol table, RELRO, and
      (Mach-O) `LC_CODE_SIGNATURE` + embedded entitlements. Upgrades
      `macos.symbol-exposure` / `codesign-check` and adds a cross-platform
      `*.binary-hardening` module.
- [x] **PE .NET metadata** detection (CLR header) to confirm the .NET module path.

## v0.3 — CI-grade gating & reporting 🚦

- [x] `are diagnose --fail-on <severity>` and `--max-score <n>` → non-zero exit.
- [x] Baseline diff: `--baseline report.json` fails only on *regressions*.
- [x] Markdown report output; documented JSON schema.
- [x] `are.config.json` (platform, module allow/deny, thresholds) + `.areignore`.
- [x] `are init` scaffolds config and a CI workflow.

## v0.4 — Coverage expansion 🧩

- [x] Runtimes REA targets: **Unity/IL2CPP**, **Flutter**, **WebAssembly**,
      **Electron (asar)** exposure modules.
- [x] web: **secret/API-key leak** scan in bundles, **CSP** check, CDP/automation
      detection.
- [x] Android: emulator detection, SSL-pinning check. iOS: SSL pinning, keychain
      /pasteboard exposure.

## v0.5 — Protect depth 🛡️

- [x] `are protect --from-diagnosis` — emit only what the diagnosis found missing.
- [x] Attestation server-verification stubs (Play Integrity / App Attest).
- [x] Combined wiring guide + an index of everything emitted.

## v0.6 — Monitor depth 📡

- [x] Ingest auth token; signed events.
- [x] Forward events to a real backend (Kohaku) via webhook.
- [x] Per-event severity scoring, rate/anomaly surfacing, minimal dashboard.

## v1.0 — Hardening & polish 🏁

- [x] Robustness on large artifacts: ZIP64, fat Mach-O slice selection, limits.
- [x] Plugin API so external/private modules register without forking.
- [x] Docs site + end-to-end guides per platform.

## Post-1.0 — shipped 🚀

- [x] CI for ARE itself, CLI/MCP end-to-end tests, version from `package.json`, JSON schema (`docs/json.md`).
- [x] `are verify` — before/after recoverability metrics; optional jadx adversary.
- [x] Runtime coverage: Go, Rust, SQLite, React Native/Cordova/Capacitor (Hermes), packaged Python, Electron Fuses.
- [x] `are mcp` — MCP server for coding agents (dry-run protect, root confinement).

## Next 🔭

- [x] Conformance against real tool output (`tests/conformance`): system Mach-O/ELF binaries, `zip`-built archives, system `nm`.
- [ ] Real APK / IPA / PE fixtures (needs Android SDK / Xcode / a Windows toolchain; today those formats are synthetic only).
- [x] `verify` adversaries: ObjC/Swift symbol surface (class-dump), `nm`; jadx for APKs.
- [ ] `verify`: Frida-based hook probe (needs a device/emulator).
- [x] Generated module catalog (`docs/modules.md`) + tests that fail when docs drift.
- [x] `are setup` registers the MCP server with Claude Code / Cursor / VS Code / Claude Desktop (merge, backup, dry-run).
- [x] App Attest x5c chain validation in the emitted verifier (root CA supplied by you; tested with real X.509 chains).
- [x] Godot `.pck` module.
- [x] HarmonyOS platform (`.hap`/`.hsp`): `harmonyos.app-config`, `harmonyos.arkguard-obfuscation`, `harmonyos.ssl-pinning`.
- [x] Embedded platform (raw / Intel HEX / S-record / UF2 images): `embedded.firmware-encryption`, `embedded.debug-surface`, `embedded.secure-boot`, `embedded.debug-port-lockdown`.
- [x] pcap/pcapng capture-based pinning evidence: `are pinning`, `are diagnose --capture`, MCP `are_pinning`.
- [x] `are diff` (text / JSON / Markdown, `--fail-on-regression`) and MCP `are_diff`.
- [x] Engine refactor: per-run scan sessions (shared target reads, scoped exclusions), single platform/severity definitions, `findingKit`, shared project loading for CLI + MCP.
- [ ] Real HAP fixtures (needs DevEco/hvigor) and a real-device pcap in `tests/conformance`.
- [x] Firmware: carve SquashFS (gzip/xz/lzma/lzo/lz4/zstd) and CramFS in-process; the rootfs feeds every unit/member-based module, plus new `embedded.rootfs-exposure` (baked-in keys, debug tools, setuid, world-writable). Conformance against real `mksquashfs`/`xz`.
- [x] Firmware: JFFS2 (both endiannesses), UBI volumes and UBIFS are extracted too. Checked byte for byte against OpenWrt release images.
- [x] `ios.app-config`: Info.plist (XML or binary) for App Transport Security, file sharing and URL schemes.
- [x] App bundles (`.aab`): the protobuf manifest and `base/…` resources are read directly.
- [x] OWASP MASVS v2.1.0 mapping in JSON, SARIF, HTML and Markdown reports.
- [ ] UBIFS journal replay, so a dump of a running device shows its latest state.

---

*Checked boxes move to the shipped section as they land. This file is the source
of truth for direction; the README documents what works today.*
