# ARE — Anti Reverse Engineering

**ARE is the defensive counterpart to a reverse-engineering framework.** Where a
RE tool points analysis engines at an *unknown* binary to pull it apart, ARE
points a suite of **defense modules** at *your own* app to answer three
questions:

1. **Diagnose** — how exposed is my app to the tools attackers actually use
   (Frida, IDA/Ghidra, jadx, dnSpy, Cheat Engine, lldb, …)?
2. **Protect** — emit hardening to raise the cost of reverse engineering.
3. **Monitor** — detect at runtime when those tools are being used against it.

> ⚠️ ARE is for protecting software **you own or are authorized to test**.
> Client-side defenses only raise the attacker's cost — they never make an app
> un-reversible. Make real trust decisions server-side.

## Design

ARE is a small TypeScript/Node orchestrator plus **one plugin per RE
tool/technique, per platform**, so coverage grows by adding modules:

```
src/
  core/        # shared types, module registry, scored reports,
               # the source-scan/presence-module factory, and the toolbelt
  modules/     # defense modules (one class of RE tooling each)
    android/ ios/ macos/ windows/ web/ common/
  cli.ts       # are diagnose | protect | list | tools
```

Each module implements a common `DefenseModule` interface (`diagnose`, optional
`protect`), so Android / iOS / macOS / Windows / web / common modules all plug
into the same CLI and reporting. Most "is this defense present?" modules are a
short declaration on top of a shared `presenceModule` factory
(`src/core/scan.ts`).

### Platform coverage

ARE's modules mirror the analysis vectors of a reverse-engineering framework
(REA): jadx/apktool, lldb/Ghidra/IDA/Hopper, dnSpy, Frida, and browser/source-map
tooling. Each row is a registered module (`are list`):

| Platform | Modules |
|----------|---------|
| **Android** | `frida-detection`, `root-detection`, `debugger-detection`, `dex-obfuscation-check` (+ CI gate), `repackage-detection`, `apk-packing` |
| **iOS** | `jailbreak-detection`, `debugger-detection`, `class-dump-exposure` |
| **macOS** | `anti-debug`, `symbol-exposure`, `codesign-check` |
| **Windows** | `anti-debug`, `integrity-check`, `dotnet-obfuscation-check` |
| **web** | `sourcemap-exposure`, `js-obfuscation-check`, `devtools-detection` |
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

**platform attestation (server-verified)**

| Tool | Stage | What it does |
|------|-------|--------------|
| [R8 / ProGuard](https://developer.android.com/build/shrink-code) | protect | Android's built-in shrinker/obfuscator — the zero-cost baseline. |
| [Play Integrity API](https://developer.android.com/google/play/integrity) | monitor | Google's server-verified device/app/account integrity — pair with the client root/repackage checks. |
| [App Attest / DeviceCheck](https://developer.apple.com/documentation/devicecheck) | monitor | Apple's server-verified app attestation — pair with the client jailbreak/debugger checks. |

## Quick start

```bash
npm install
npm run build

# List defense modules (optionally per platform)
are list --platform android

# List external hardening tools ARE can wire in
are tools --platform android

# Diagnose a source tree (android | ios | macos | windows | web | common)
are diagnose ./path/to/app --platform android
are diagnose ./path/to/webapp/dist --platform web --json

# Emit hardening into ./.are-out
are protect ./path/to/app --platform android              # all applicable modules
are protect ./path/to/app --platform android --module android.frida-detection
are protect ./path/to/app --platform android --module common.kagura-obfuscation --dry-run
```

During development you can skip the build step with `npm run dev -- <args>`
(e.g. `npm run dev -- list`).

> **Point `web` at your build output.** The web modules inspect what actually
> ships (shipped `.map` files, minification), so run them against `dist/` — ARE
> deliberately does not skip build-output directories.

## Status

Implemented: core engine, scored diagnosis reports, the shared source-scan /
`presenceModule` factory, the external-tool toolbelt, and **21 modules across
Android, iOS, macOS, Windows, web and common** — each with `diagnose` and, where
it applies, `protect`. Direct packaged-artifact inspection (APK/IPA/PE/Mach-O
decompilation) is the next step; today the modules scan source/build trees.

## License

MIT
