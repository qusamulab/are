<p align="center"><img src="docs/assets/hero.png" alt="ARE — Anti Reverse Engineering: a shield with a padlock over a stylised disassembly listing" width="100%"></p>

# ARE — Anti Reverse Engineering

**ARE is the defensive counterpart to a reverse-engineering framework.** Where a
RE tool points analysis engines at an *unknown* binary to pull it apart, ARE
points a suite of **defense modules** at *your own* app to answer four
questions:

1. **Diagnose** — how exposed is my app to the tools attackers actually use
   (Frida, IDA/Ghidra, jadx, dnSpy, Cheat Engine, lldb, …)?
2. **Protect** — emit hardening to raise the cost of reverse engineering.
3. **Verify** — measure what an analyst can still recover from the built app.
4. **Monitor** — detect at runtime when those tools are being used against it.

> ⚠️ ARE is for protecting software **you own or are authorized to test**.
> Client-side defenses only raise the attacker's cost — they never make an app
> un-reversible. Make real trust decisions server-side.

<p align="center"><img src="docs/assets/pillars.png" alt="Workflow: diagnose, protect, verify, monitor" width="100%"></p>

## Design

ARE is a small TypeScript/Node orchestrator plus **one plugin per RE
tool/technique, per platform**, so coverage grows by adding modules:

```
src/
  core/ formats/ analysis/ ci/ engine/   # vocabulary, parsers, scanning, gating
  modules/                               # defense modules by platform (+ common runtimes)
  verify/ protect/ monitor/ toolbelt/    # the other pillars and the tool catalog
  mcp/ cli/                              # front ends
```
Full layout and dependency rules: [docs/architecture.md](docs/architecture.md).
The complete, generated list of modules is in [docs/modules.md](docs/modules.md).

Each module implements a common `DefenseModule` interface (`diagnose`, optional
`protect`), so Android / iOS / HarmonyOS / macOS / Windows / web / embedded /
common modules all plug into the same CLI and reporting. Most "is this defense
present?" modules are a short declaration on top of a shared `presenceModule`
factory (`src/engine/scan.ts`). A diagnosis runs inside a *scan session*, so the
target is read, unzipped and string-extracted once and shared by every module.

### Platform coverage

ARE's modules mirror the analysis vectors of a reverse-engineering framework
(REA): jadx/apktool, lldb/Ghidra/IDA/Hopper, dnSpy, Frida, and browser/source-map
tooling. Highlights per platform (the full, generated list is [docs/modules.md](docs/modules.md); or run `are list`):

| Platform | Modules |
|----------|---------|
| **Android** | `frida-detection`, `root-detection`, `debugger-detection`, `dex-obfuscation-check` (+ CI gate), `repackage-detection`, `apk-packing` |
| **iOS** | `app-config` (App Transport Security, file sharing, URL schemes), `jailbreak-detection`, `debugger-detection`, `class-dump-exposure` |
| **HarmonyOS** | `app-config` (debug build, exported abilities, cleartext), `arkguard-obfuscation`, `ssl-pinning` |
| **macOS** | `anti-debug`, `symbol-exposure`, `codesign-check` |
| **Windows** | `anti-debug`, `integrity-check`, `dotnet-obfuscation-check` |
| **web** | `sourcemap-exposure`, `js-obfuscation-check`, `devtools-detection` |
| **embedded** | `firmware-encryption` (entropy, carvable filesystems), `rootfs-exposure` (carves SquashFS/CramFS/JFFS2/UBIFS: baked-in keys, debug tools, setuid), `debug-surface` (accounts, telnetd, U-Boot console), `secure-boot`, `debug-port-lockdown` |
| **common** | `hook-detection`, `value-encryption`, `kagura-obfuscation` |

### Toolbelt — integrating real hardening tools

ARE's own `protect` modules emit lightweight, source-level checks. For serious
protection it points you at purpose-built tools, tagged by vendor and **linked to
the modules each one remedies** — so a finding recommends a concrete fix and
`are tools` lists your options (grouped qusamulab / third-party / platform):

**qusamulab stack**

| Tool | Stage | What it does |
|------|-------|--------------|
| [Kagura](https://github.com/qusamulab/kagura) | protect | LLVM obfuscation & anti-tamper (string enc, CFG flattening, anti-debug, checksums) for native code. `are protect -m common.kagura-obfuscation` emits a `kagura.json`. |
| [fuin](https://github.com/qusamulab/fuin) | protect | Android APK packer (AES-256-GCM DEX/.so/asset encryption). `are protect -m android.apk-packing` emits a pack recipe. |
| [android-obfuscheck](https://github.com/qusamulab/android-obfuscheck) | diagnose | CI gate measuring R8/ProGuard coverage. `are protect -m android.dex-obfuscation-check` emits a GitHub Action. |
| [shingan](https://github.com/qusamulab/shingan) | diagnose | Static+dynamic RE-exposure analysis → OWASP MASVS / SARIF. |
| [Kohaku](https://github.com/qusamulab/kohaku) | monitor | Client SDK + server for the server-side trust decision ARE's checks should feed. |

**third-party (free / open-source)**

| Tool | Stage | What it does |
|------|-------|--------------|
| [freeRASP](https://github.com/talsec/Free-RASP-Community) (Talsec) | monitor | Open-source RASP SDK (Android/iOS/Flutter/RN/Unity): root/jailbreak, debugger, emulator and **hook (Frida)** callbacks + monitoring. |
| [Tigress](https://tigress.wtf) | protect | Source-to-source C obfuscator (virtualization, CFG flattening) — alternative/complement to an LLVM pass. |
| [Obfuscapk](https://github.com/ClaudiuGeorgiu/Obfuscapk) | protect | Black-box APK obfuscator when source-level R8 isn't enough. |
| [SwiftShield](https://github.com/rockbruno/swiftshield) | protect | Swift/Obj-C name obfuscator — shrinks class-dump / symbol exposure. |
| [ConfuserEx](https://github.com/mkaring/ConfuserEx) | protect | .NET obfuscator (renaming, control-flow, string enc, anti-tamper). |
| [javascript-obfuscator](https://github.com/javascript-obfuscator/javascript-obfuscator) | protect | JS string-array + control-flow flattening beyond plain terser minification. |
| [Hikari (OLLVM)](https://github.com/HikariObfuscator/Hikari) | protect | Open-source Obfuscator-LLVM derivative for native targets. |
| [DexGuard / iXGuard](https://www.guardsquare.com/) (GuardSquare) | protect | **Commercial** mobile obfuscation + RASP for Android/iOS. |
| [Jscrambler](https://jscrambler.com/) | protect | **Commercial** polymorphic JS protection + self-defending/RASP. |
| [Dotfuscator](https://www.preemptive.com/products/dotfuscator/) | protect | **Commercial** .NET obfuscation + tamper/debug detection. |
| [MCUboot](https://github.com/mcu-tools/mcuboot) | protect | Secure bootloader for MCUs: signed + encrypted images, anti-rollback. |
| [unblob](https://github.com/onekey-sec/unblob) | diagnose | Firmware extraction — run it on your own image to see what an attacker carves out. |

**platform (attestation, built-in obfuscators, secure boot)**

| Tool | Stage | What it does |
|------|-------|--------------|
| [R8 / ProGuard](https://developer.android.com/build/shrink-code) | protect | Android's built-in shrinker/obfuscator — the zero-cost baseline. |
| [Play Integrity API](https://developer.android.com/google/play/integrity) | monitor | Google's server-verified device/app/account integrity — pair with the client root/repackage checks. |
| [App Attest / DeviceCheck](https://developer.apple.com/documentation/devicecheck) | monitor | Apple's server-verified app attestation — pair with the client jailbreak/debugger checks. |
| [ArkGuard](https://developer.huawei.com/consumer/en/doc/harmonyos-guides/source-obfuscation) | protect | HarmonyOS's built-in ArkTS obfuscator (hvigor) — enable it for release with full scope. |
| [ESP-IDF Secure Boot & Flash Encryption](https://docs.espressif.com/projects/esp-idf/en/stable/esp32/security/security-features-enablement-workflows.html) | protect | eFuse-anchored verified boot, flash encryption and JTAG-disable fuses. |

Docs: **https://qusamulab.github.io/are/** · Guides: [docs/](docs/README.md) — CI, plugins, monitor, MCP, per-platform walkthroughs.

## Quick start

```bash
npm install
npm run build

# List defense modules (optionally per platform)
are list --platform android

# List external hardening tools ARE can wire in
are tools --platform android

# Diagnose a source tree (android | ios | harmonyos | macos | windows | web | embedded | common)
are diagnose ./path/to/app --platform android
are diagnose ./path/to/webapp/dist --platform web --json

# …or point it straight at a packaged artifact — platform is auto-detected
are diagnose ./app-release.apk          # → android (scans classes.dex, lib/*.so, manifest)
are diagnose ./app-release.aab          # → android (app bundle: every module's manifest, dex and libs)
are diagnose ./MyApp.ipa                # → ios
are diagnose ./game.exe                 # → windows (PE strings)
are diagnose ./libnative.so             # → ELF strings
are diagnose ./entry-default-signed.hap # → harmonyos (module.json, .abc, libs/*.so)
are diagnose ./firmware.bin             # → embedded (also .hex/.uf2/.img/.squashfs/.ubi/.jffs2; entropy, carves the rootfs)

# Prove pinning works: record the device side of a session through mitmproxy/Burp as pcap
are pinning ./mitm.pcap --fail-on-bypass          # per host: bypassed / enforced / inconclusive
are diagnose ./app-release.apk --capture ./mitm.pcap   # …or fold that evidence into the report

# Compare two saved reports (e.g. before/after a hardening PR)
are diff before.json after.json --markdown "$GITHUB_STEP_SUMMARY" --fail-on-regression

# Export a report for CI / sharing
are diagnose ./app-release.apk --sarif are.sarif   # GitHub Code Scanning
are diagnose ./app-release.apk --html  are.html    # self-contained page

# Emit hardening into ./.are-out
are protect ./path/to/app --platform android              # all applicable modules
are protect ./path/to/app --platform android --module android.frida-detection
are diagnose ./app --json > d.json && are protect ./app --from-diagnosis d.json   # emit only what is missing; writes .are-out/WIRING.md
are protect ./path/to/app --platform android --module common.kagura-obfuscation --dry-run

# Monitor: collect the runtime detection events the emitted checks report
are monitor --port 7879                 # ingest POSTed events, Ctrl-C for a summary
are monitor --report .are-out/events.jsonl   # aggregate a saved capture, offline (flags anomalies)
are monitor --token "$T" --secret "$S" --forward https://kohaku.example/ingest   # authed, signed, forwarded; dashboard at /dashboard
# Non-loopback binds require --token or --secret. Clients sign: X-ARE-Signature: sha256=HMAC(body)
```

The checks ARE emits all end by reporting hits to your server for the real
trust decision. `are monitor` is a zero-dependency reference ingest for exactly
those reports — POST JSON events to it and it aggregates by app / module /
indicator. In production, forward the same events to a real backend (e.g.
Kohaku; see `are tools`). Event shape:

```json
{ "app": "com.example", "platform": "android",
  "module": "android.frida-detection", "indicators": ["frida-in-maps"],
  "deviceId": "opaque-id", "ts": "2026-01-01T00:00:00Z" }
```

During development you can skip the build step with `npm run dev -- <args>`
(e.g. `npm run dev -- list`).

> **Point `web` at your build output.** The web modules inspect what actually
> ships (shipped `.map` files, minification), so run them against `dist/` — ARE
> deliberately does not skip build-output directories.

## Status

Implemented and usable end-to-end:

- **All four pillars** — `diagnose`, `protect`, `verify`, `monitor` — plus `list`, `tools`, `pinning` and `diff`.
- **53 modules** across Android, iOS, HarmonyOS, macOS, Windows, web, embedded
  and common, each with `diagnose` and (where it applies) `protect`.
- **Source *and* packaged-artifact inspection** — point ARE at a source/build
  tree or straight at a `.apk`/`.aab`/`.ipa`/`.hap`/`.exe`/`.dll`/Mach-O/`.so`
  or a firmware image (`.bin`/`.hex`/`.uf2`/`.img`); a dependency-free ZIP reader
  + strings scanner inspects the relevant members, SquashFS/CramFS/JFFS2/UBIFS root
  filesystems (UBI volumes included) are carved out of firmware so file-level checks run on them, and
  the platform is auto-detected from the artifact.
- **Capture-based pinning evidence** — `are pinning` / `diagnose --capture` read a
  pcap/pcapng recorded through an intercepting proxy and decide, per host, whether
  the app's traffic flowed through it. Plaintext TLS framing only; nothing is decrypted.
- **Report diffs** — `are diff before.json after.json` (text / JSON / Markdown, `--fail-on-regression`).
- **MCP server** — `are mcp` exposes diagnose / verify / protect (dry-run by default) / pinning / diff / tools to coding agents; see [docs/mcp.md](docs/mcp.md).
- **`are verify`** — measures what a reverse engineer can still recover from a built artifact, before vs after hardening.
- **CI gating** — `--fail-on <severity>`, `--max-score`, `--baseline` (fail only on regressions), `are.config.json`, `.areignore`, ES-module plugins, and `are init`. Exit codes: `1` gate failed, `2` usage/config error.
- **Runtime & secret coverage** — Unity/IL2CPP, Flutter, Electron (asar), WebAssembly, CSP, secret leaks (always redacted), SSL pinning, keychain exposure.
- **OWASP MASVS mapping** — on Android, iOS and HarmonyOS targets, every finding names the MASVS v2.1.0
  controls it is about, and each report sums up where gaps were found, what was checked and what wasn't.
- **Reports** as text, `--json`, `--sarif` (GitHub Code Scanning) and `--html`.
- A module-linked **toolbelt** (qusamulab, third-party free/commercial, platform
  attestation) so each finding points to a concrete fix.

Artifact inspection is strings-based triage, not full decompilation: it tells
you whether a class of defense is present, not line-by-line what an attacker
would see. For deep static/dynamic analysis, pair with shingan (see `are tools`).

## Roadmap

See [ROADMAP.md](./ROADMAP.md) for what has shipped and what is next — chiefly
real APK/IPA/PE/HAP fixtures from vendor toolchains and a device-backed Frida
hook probe for `verify`.

## License

MIT
