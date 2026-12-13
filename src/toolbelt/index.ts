import type { Platform } from "../core/types.js";

/**
 * Toolbelt — a catalog of real hardening/analysis tools ARE can point you at,
 * and (crucially) which ARE modules each one applies to.
 *
 * ARE's own `protect` modules emit lightweight, source-level checks to raise the
 * attacker's cost. For serious protection you reach for purpose-built tools: an
 * LLVM obfuscator, an APK packer, a .NET obfuscator, a runtime RASP SDK, a
 * platform attestation API. Entries are tagged by vendor so `are tools` can
 * separate the qusamulab stack from third-party and first-party platform
 * options, and by the module ids they help with so a finding can recommend a
 * concrete fix. These are the defensive counterparts to the analysis engines REA
 * drives.
 */
export interface ExternalTool {
  /** Stable key, e.g. "kagura". */
  key: string;
  name: string;
  repo: string;
  /** One-line description of what it does. */
  summary: string;
  /** Where it fits in the ARE workflow. */
  stage: "protect" | "diagnose" | "monitor";
  /** Who ships it. `platform` = the OS/runtime vendor's own API. */
  vendor: "qusamulab" | "third-party" | "platform";
  /** Free / open-source to adopt (commercial tools are marked false). */
  free: boolean;
  /** Platforms it meaningfully applies to. */
  platforms: Platform[];
  /** RE tools / techniques it raises the cost of. */
  counters: string[];
  /** ARE module ids this tool is a concrete remedy for. */
  modules: string[];
}

export const TOOLBELT: ExternalTool[] = [
  // ── qusamulab stack ───────────────────────────────────────────────────────
  {
    key: "kagura",
    name: "Kagura",
    repo: "https://github.com/qusamulab/kagura",
    summary:
      "LLVM pass plugin for native code obfuscation & anti-tamper: string encryption, CFG flattening, bogus control flow, per-value masking, anti-debug and startup checksums.",
    stage: "protect",
    vendor: "qusamulab",
    free: true,
    platforms: ["ios", "android", "macos", "windows"],
    counters: ["Ghidra", "IDA", "Hopper", "strings", "Frida", "memory editor", "binary patching"],
    modules: [
      "common.kagura-obfuscation",
      "common.value-encryption",
      "common.hook-detection",
      "common.binary-hardening",
      "macos.symbol-exposure",
      "windows.integrity-check",
    ],
  },
  {
    key: "fuin",
    name: "fuin",
    repo: "https://github.com/qusamulab/fuin",
    summary:
      "Android APK packer. Encrypts DEX bytecode, native libraries and assets with AES-256-GCM and decrypts in memory at launch; adds anti-tamper, root and emulator blocking. No source changes.",
    stage: "protect",
    vendor: "qusamulab",
    free: true,
    platforms: ["android"],
    counters: ["jadx", "apktool", "dex2jar", "Frida", "Xposed", "static decompilation"],
    modules: ["android.apk-packing", "android.dex-obfuscation-check"],
  },
  {
    key: "android-obfuscheck",
    name: "android-obfuscheck",
    repo: "https://github.com/qusamulab/android-obfuscheck",
    summary:
      "CI gate that measures how much of your APK/AAB R8/ProGuard actually obfuscated (per-package breakdown) and verifies the toolchain via APKiD. Ships as a GitHub Action.",
    stage: "diagnose",
    vendor: "qusamulab",
    free: true,
    platforms: ["android"],
    counters: ["jadx", "apktool", "weak obfuscation"],
    modules: ["android.dex-obfuscation-check"],
  },
  {
    key: "shingan",
    name: "shingan",
    repo: "https://github.com/qusamulab/shingan",
    summary:
      "Static + dynamic security analysis for iOS and Android that maps reverse-engineering exposure to OWASP MASVS and exports terminal / HTML / SARIF reports.",
    stage: "diagnose",
    vendor: "qusamulab",
    free: true,
    platforms: ["ios", "android"],
    counters: ["class-dump", "jadx", "Frida", "static analysis"],
    modules: [
      "ios.class-dump-exposure",
      "android.dex-obfuscation-check",
      "android.frida-detection",
      "android.manifest-exposure",
    ],
  },
  {
    key: "kohaku",
    name: "Kohaku",
    repo: "https://github.com/qusamulab/kohaku",
    summary:
      "Cheat/tamper detection platform: client SDKs run root/jailbreak, emulator, tamper, hook and memory-injection detectors and report structured threat events to a server you triage — the server-side trust decision ARE's client checks should feed.",
    stage: "monitor",
    vendor: "qusamulab",
    free: true,
    platforms: ["android", "ios", "common"],
    counters: ["Frida", "memory editor", "runtime tampering"],
    modules: [
      "android.frida-detection",
      "android.root-detection",
      "android.debugger-detection",
      "android.repackage-detection",
      "android.emulator-detection",
      "ios.jailbreak-detection",
      "ios.debugger-detection",
      "common.hook-detection",
      "common.value-encryption",
    ],
  },

  // ── third-party (free / open-source unless noted) ─────────────────────────
  {
    key: "freerasp",
    name: "freeRASP (Talsec)",
    repo: "https://github.com/talsec/Free-RASP-Community",
    summary:
      "Open-source RASP SDK for Android/iOS (+ Flutter, React Native, Unity): root/jailbreak, debugger, emulator, hook (Frida/Substrate) and app-integrity callbacks with a monitoring backend. MIT community edition.",
    stage: "monitor",
    vendor: "third-party",
    free: true,
    platforms: ["android", "ios"],
    counters: ["Frida", "root", "jailbreak", "debugger", "repackage"],
    modules: [
      "android.frida-detection",
      "android.root-detection",
      "android.debugger-detection",
      "android.emulator-detection",
      "ios.jailbreak-detection",
      "ios.debugger-detection",
      "common.hook-detection",
    ],
  },
  {
    key: "tigress",
    name: "Tigress",
    repo: "https://tigress.wtf",
    summary:
      "Source-to-source C obfuscator (virtualization, control-flow flattening, opaque predicates, encoding). Free for non-commercial use; an alternative/complement to an LLVM-pass obfuscator for C targets.",
    stage: "protect",
    vendor: "third-party",
    free: true,
    platforms: ["macos", "windows", "common"],
    counters: ["Ghidra", "IDA", "Hopper", "static analysis"],
    modules: ["common.kagura-obfuscation", "macos.symbol-exposure"],
  },
  {
    key: "r8",
    name: "R8 / ProGuard",
    repo: "https://developer.android.com/build/shrink-code",
    summary:
      "Android's built-in code shrinker/obfuscator. Renames classes/methods/fields and strips unused code on release builds. The zero-cost baseline against jadx/apktool.",
    stage: "protect",
    vendor: "platform",
    free: true,
    platforms: ["android"],
    counters: ["jadx", "apktool", "dex2jar"],
    modules: ["android.dex-obfuscation-check"],
  },
  {
    key: "obfuscapk",
    name: "Obfuscapk",
    repo: "https://github.com/ClaudiuGeorgiu/Obfuscapk",
    summary:
      "Open-source black-box APK obfuscator (renaming, string encryption, control-flow, reflection). Operates on a built APK when source-level R8 isn't enough.",
    stage: "protect",
    vendor: "third-party",
    free: true,
    platforms: ["android"],
    counters: ["jadx", "apktool", "static decompilation"],
    modules: ["android.dex-obfuscation-check"],
  },
  {
    key: "swiftshield",
    name: "SwiftShield",
    repo: "https://github.com/rockbruno/swiftshield",
    summary:
      "Open-source name obfuscator for Swift/Objective-C Xcode projects — randomises type and method names so class-dump / symbol recovery yields far less.",
    stage: "protect",
    vendor: "third-party",
    free: true,
    platforms: ["ios", "macos"],
    counters: ["class-dump", "symbol table", "static analysis"],
    modules: ["ios.class-dump-exposure", "macos.symbol-exposure"],
  },
  {
    key: "confuserex",
    name: "ConfuserEx",
    repo: "https://github.com/mkaring/ConfuserEx",
    summary:
      "Open-source .NET obfuscator: symbol renaming, control-flow obfuscation, string encryption and anti-tamper for managed assemblies.",
    stage: "protect",
    vendor: "third-party",
    free: true,
    platforms: ["windows"],
    counters: ["dnSpy", "ILSpy", "dotPeek", "CIL decompilation"],
    modules: ["windows.dotnet-obfuscation-check"],
  },
  {
    key: "javascript-obfuscator",
    name: "javascript-obfuscator",
    repo: "https://github.com/javascript-obfuscator/javascript-obfuscator",
    summary:
      "Open-source JS obfuscator: string-array extraction/encoding, control-flow flattening, dead-code injection. Goes beyond terser minification for sensitive client logic (at a runtime cost).",
    stage: "protect",
    vendor: "third-party",
    free: true,
    platforms: ["web"],
    counters: ["js-beautify", "DevTools", "static reading"],
    modules: ["web.js-obfuscation-check", "common.hybrid-exposure"],
  },
  {
    key: "hikari",
    name: "Hikari (OLLVM)",
    repo: "https://github.com/HikariObfuscator/Hikari",
    summary:
      "Open-source Obfuscator-LLVM derivative (string/constant encryption, CFG flattening, bogus control flow, indirect branching). A free LLVM-based alternative for native targets.",
    stage: "protect",
    vendor: "third-party",
    free: true,
    platforms: ["ios", "macos", "android", "windows"],
    counters: ["Ghidra", "IDA", "Hopper", "strings", "static analysis"],
    modules: ["common.kagura-obfuscation", "macos.symbol-exposure"],
  },
  {
    key: "guardsquare",
    name: "DexGuard / iXGuard (GuardSquare)",
    repo: "https://www.guardsquare.com/",
    summary:
      "Commercial mobile hardening: name/string/control-flow obfuscation, encryption, and RASP (root/jailbreak, hook, debugger, repackage) for Android (DexGuard) and iOS (iXGuard).",
    stage: "protect",
    vendor: "third-party",
    free: false,
    platforms: ["android", "ios"],
    counters: ["jadx", "class-dump", "Frida", "root", "jailbreak", "repackage"],
    modules: [
      "android.dex-obfuscation-check",
      "android.frida-detection",
      "android.root-detection",
      "android.repackage-detection",
      "ios.class-dump-exposure",
      "ios.jailbreak-detection",
    ],
  },
  {
    key: "jscrambler",
    name: "Jscrambler",
    repo: "https://jscrambler.com/",
    summary:
      "Commercial JS protection: polymorphic obfuscation, code locks, self-defending/anti-tamper and runtime (RASP) checks for web and hybrid apps.",
    stage: "protect",
    vendor: "third-party",
    free: false,
    platforms: ["web"],
    counters: ["js-beautify", "DevTools", "debugger", "static reading"],
    modules: ["web.js-obfuscation-check", "web.devtools-detection"],
  },
  {
    key: "dotfuscator",
    name: "Dotfuscator (PreEmptive)",
    repo: "https://www.preemptive.com/products/dotfuscator/",
    summary:
      "Commercial .NET obfuscator: renaming, control-flow + string encryption, tamper/debug detection and anti-tamper checks for managed assemblies.",
    stage: "protect",
    vendor: "third-party",
    free: false,
    platforms: ["windows"],
    counters: ["dnSpy", "ILSpy", "dotPeek", "CIL decompilation"],
    modules: ["windows.dotnet-obfuscation-check"],
  },

  // ── secrets, pinning, runtime-specific hardening ──────────────────────────
  {
    key: "gitleaks",
    name: "gitleaks",
    repo: "https://github.com/gitleaks/gitleaks",
    summary:
      "Open-source secret scanner for git history, working trees and CI. Catches credentials before they are committed or built into a client, complementing ARE's artifact scan.",
    stage: "diagnose",
    vendor: "third-party",
    free: true,
    platforms: ["common"],
    counters: ["credential harvesting", "strings", "source map recovery"],
    modules: ["common.secret-leak"],
  },
  {
    key: "trufflehog",
    name: "TruffleHog",
    repo: "https://github.com/trufflesecurity/trufflehog",
    summary:
      "Secret scanner that can verify whether a found credential is still live against the provider — useful for triaging what ARE reports as leaked.",
    stage: "diagnose",
    vendor: "third-party",
    free: true,
    platforms: ["common"],
    counters: ["credential harvesting", "strings"],
    modules: ["common.secret-leak"],
  },
  {
    key: "trustkit",
    name: "TrustKit",
    repo: "https://github.com/datatheorem/TrustKit",
    summary:
      "Open-source SSL public-key pinning for iOS (and TrustKit-Android for Android) with violation reporting hooks.",
    stage: "protect",
    vendor: "third-party",
    free: true,
    platforms: ["ios", "android"],
    counters: ["mitmproxy", "Burp Suite", "user-installed CA"],
    modules: ["ios.ssl-pinning", "android.ssl-pinning"],
  },
  {
    key: "bytenode",
    name: "bytenode",
    repo: "https://github.com/bytenode/bytenode",
    summary:
      "Compiles JavaScript to V8 bytecode (.jsc) so an Electron app's logic isn't shipped as readable source. Raises the bar over plain asar; not unbreakable.",
    stage: "protect",
    vendor: "third-party",
    free: true,
    platforms: ["windows", "macos"],
    counters: ["asar extract", "static reading"],
    modules: ["common.electron-exposure"],
  },
  {
    key: "electron-fuses",
    name: "Electron Fuses (@electron/fuses)",
    repo: "https://github.com/electron/fuses",
    summary:
      "Flips Electron build-time switches: embedded asar integrity validation, only-load-from-asar, and disabling RunAsNode / --inspect, closing the easy debugging and swap-the-asar paths.",
    stage: "protect",
    vendor: "third-party",
    free: true,
    platforms: ["windows", "macos"],
    counters: ["--inspect", "ELECTRON_RUN_AS_NODE", "asar tampering"],
    modules: ["common.electron-exposure", "common.electron-fuses"],
  },
  {
    key: "binaryen",
    name: "Binaryen (wasm-opt)",
    repo: "https://github.com/WebAssembly/binaryen",
    summary:
      "WebAssembly optimiser/toolchain; `wasm-opt --strip-debug` (with `--strip-producers`) removes name and debug sections so modules stop leaking function and source names.",
    stage: "protect",
    vendor: "third-party",
    free: true,
    platforms: ["web"],
    counters: ["wasm2wat", "DWARF debugging", "DevTools Sources"],
    modules: ["web.wasm-exposure"],
  },

  // ── first-party platform attestation (server-verified trust) ──────────────
  {
    key: "play-integrity",
    name: "Play Integrity API",
    repo: "https://developer.android.com/google/play/integrity",
    summary:
      "Google's server-verified attestation of device, app and account integrity. The authoritative signal to pair with ARE's client root/repackage checks — verify the token on your backend.",
    stage: "monitor",
    vendor: "platform",
    free: true,
    platforms: ["android"],
    counters: ["root", "repackage", "emulator", "tampering"],
    modules: [
      "android.root-detection",
      "android.repackage-detection",
      "android.signing-scheme",
      "android.emulator-detection",
      "android.frida-detection",
      "android.play-integrity",
    ],
  },
  {
    key: "app-attest",
    name: "App Attest / DeviceCheck",
    repo: "https://developer.apple.com/documentation/devicecheck",
    summary:
      "Apple's server-verified attestation that a request comes from a genuine, unmodified instance of your app. The authoritative signal to pair with ARE's client jailbreak/debugger checks.",
    stage: "monitor",
    vendor: "platform",
    free: true,
    platforms: ["ios"],
    counters: ["jailbreak", "tampering", "cloned app"],
    modules: ["ios.jailbreak-detection", "ios.debugger-detection", "ios.app-attest"],
  },
  {
    key: "garble",
    name: "garble",
    repo: "https://github.com/burrowers/garble",
    summary:
      "Go obfuscator: renames packages/functions/types, strips build info and can encrypt string literals. Combine with -trimpath.",
    stage: "protect",
    vendor: "third-party",
    free: true,
    platforms: ["windows", "macos", "android", "ios", "common"],
    counters: ["GoReSym", "Ghidra", "strings"],
    modules: ["common.go-exposure"],
  },
  {
    key: "sqlcipher",
    name: "SQLCipher",
    repo: "https://github.com/sqlcipher/sqlcipher",
    summary:
      "Transparent 256-bit AES encryption of SQLite databases. Key it from the Keystore/Keychain, never a literal.",
    stage: "protect",
    vendor: "third-party",
    free: true,
    platforms: ["android", "ios", "macos", "windows"],
    counters: ["sqlite3", "backup extraction"],
    modules: ["common.sqlite-exposure"],
  },
  {
    key: "hermes",
    name: "Hermes (React Native)",
    repo: "https://github.com/facebook/hermes",
    summary:
      "Compiles React Native JS to bytecode so the bundle is not plain text. Not encryption; pair with obfuscation.",
    stage: "protect",
    vendor: "third-party",
    free: true,
    platforms: ["android", "ios"],
    counters: ["unzip + read", "static reading"],
    modules: ["common.hybrid-exposure"],
  },
  {
    key: "nuitka",
    name: "Nuitka",
    repo: "https://github.com/Nuitka/Nuitka",
    summary:
      "Compiles Python to C and then native code, removing the recoverable bytecode layer PyInstaller leaves behind.",
    stage: "protect",
    vendor: "third-party",
    free: true,
    platforms: ["windows", "macos"],
    counters: ["pyinstxtractor", "pycdc", "decompyle3"],
    modules: ["common.python-exposure"],
  },
  {
    key: "pyarmor",
    name: "PyArmor",
    repo: "https://github.com/dashingsoft/pyarmor",
    summary:
      "Encrypts Python bytecode and binds it to a runtime. Raises the cost over plain PyInstaller; unpackers exist.",
    stage: "protect",
    vendor: "third-party",
    free: false,
    platforms: ["windows", "macos"],
    counters: ["pycdc", "decompyle3"],
    modules: ["common.python-exposure"],
  },
  {
    key: "godot-pck-encryption",
    name: "Godot PCK encryption (built-in)",
    repo: "https://docs.godotengine.org/en/stable/contributing/development/compiling/compiling_with_script_encryption_key.html",
    summary:
      "Godot's own export-time encryption of the pack and its index, keyed by a script encryption key compiled into custom export templates. Raises cost; the key lives in the executable.",
    stage: "protect",
    vendor: "platform",
    free: true,
    platforms: ["windows", "macos", "android", "ios", "common"],
    counters: ["gdsdecomp", "pck extractors"],
    modules: ["common.godot-exposure"],
  },

  // ── HarmonyOS ─────────────────────────────────────────────────────────────
  {
    key: "arkguard",
    name: "ArkGuard (built into hvigor)",
    repo: "https://developer.huawei.com/consumer/en/doc/harmonyos-guides/source-obfuscation",
    summary:
      "HarmonyOS's own ArkTS obfuscator, run by the build: renames local, property, top-level, file and export names in the .abc. Enable per release build option and opt into the wider scopes.",
    stage: "protect",
    vendor: "platform",
    free: true,
    platforms: ["harmonyos"],
    counters: ["abc decompilers", "ark_disasm", "static analysis"],
    modules: ["harmonyos.arkguard-obfuscation"],
  },

  // ── embedded ──────────────────────────────────────────────────────────────
  {
    key: "mcuboot",
    name: "MCUboot",
    repo: "https://github.com/mcu-tools/mcuboot",
    summary:
      "Secure bootloader for MCUs (Zephyr, nRF Connect, Mbed, …): signed and optionally encrypted images, anti-rollback, swap-based updates. `imgtool` signs and encrypts.",
    stage: "protect",
    vendor: "third-party",
    free: true,
    platforms: ["embedded"],
    counters: ["firmware patching", "binwalk", "downgrade attacks"],
    modules: ["embedded.secure-boot", "embedded.firmware-encryption"],
  },
  {
    key: "esp-secure-boot",
    name: "ESP-IDF Secure Boot v2 & Flash Encryption",
    repo: "https://docs.espressif.com/projects/esp-idf/en/stable/esp32/security/security-features-enablement-workflows.html",
    summary:
      "Espressif's eFuse-anchored verified boot and transparent flash encryption, plus JTAG/ROM-download disable fuses for production.",
    stage: "protect",
    vendor: "platform",
    free: true,
    platforms: ["embedded"],
    counters: ["flash dump", "JTAG", "firmware patching"],
    modules: ["embedded.secure-boot", "embedded.firmware-encryption", "embedded.debug-port-lockdown"],
  },
  {
    key: "unblob",
    name: "unblob",
    repo: "https://github.com/onekey-sec/unblob",
    summary:
      "Firmware extraction suite (the modern binwalk -e). Run it on your own release image: whatever it carves out, an attacker gets too.",
    stage: "diagnose",
    vendor: "third-party",
    free: true,
    platforms: ["embedded"],
    counters: ["binwalk", "firmware extraction"],
    modules: ["embedded.firmware-encryption", "embedded.debug-surface"],
  },
];

/** Tools that apply to a platform (including `common` tools), optionally by stage. */
export function toolsFor(platform: Platform, stage?: ExternalTool["stage"]): ExternalTool[] {
  return TOOLBELT.filter(
    (t) =>
      (t.platforms.includes(platform) || t.platforms.includes("common")) &&
      (stage ? t.stage === stage : true),
  );
}

/** Tools that are a concrete remedy for a given ARE module id. */
export function toolsForModule(moduleId: string): ExternalTool[] {
  return TOOLBELT.filter((t) => t.modules.includes(moduleId));
}

export function tool(key: string): ExternalTool | undefined {
  return TOOLBELT.find((t) => t.key === key);
}

/** Render a tool as a one-line recommendation suitable for a manual step. */
export function recommend(key: string): string {
  const t = tool(key);
  if (!t) return `See the ARE toolbelt (\`are tools\`).`;
  return `${t.name} — ${t.summary} (${t.repo})`;
}
