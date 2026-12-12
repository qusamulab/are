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
  core/        # shared types, module registry, scored reports
  modules/     # defense modules (one class of RE tooling each)
    android/   # ← first platform
  cli.ts       # are diagnose | protect | list
```

Each module implements a common `DefenseModule` interface (`diagnose`, optional
`protect`), so Windows / macOS / Android / iOS modules all plug into the same
CLI and reporting.

### Platform roadmap

| Platform | RE tools countered (planned) |
|----------|------------------------------|
| **Android** (first) | Frida ✅, root detection, debugger detection, DEX obfuscation check, repackage detection |
| Windows | x64dbg / IDA anti-debug, .NET obfuscation check, integrity check |
| macOS | lldb/ptrace anti-debug, symbol exposure, codesign check |
| iOS | jailbreak detection, debugger detection, class-dump exposure |
| common | runtime hook detection, in-memory value encryption |

## Quick start

```bash
npm install
npm run build

# List defense modules
are list --platform android

# Diagnose an Android app's source tree
are diagnose ./path/to/app --platform android

# Emit hardening into ./.are-out
are protect ./path/to/app --platform android --module android.frida-detection
```

During development you can skip the build step with `npm run dev -- <args>`
(e.g. `npm run dev -- list`).

## Status

Early scaffold. Implemented: core engine, scored diagnosis reports, and the
first module — **Android Frida detection** (diagnose + protect). Everything in
the roadmap table is next.

## License

MIT
