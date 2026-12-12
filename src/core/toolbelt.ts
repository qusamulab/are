import type { Platform } from "./types.js";

/**
 * Toolbelt — a catalog of real, external hardening/analysis tools ARE knows how
 * to point you at.
 *
 * ARE's own `protect` modules emit lightweight, source-level checks to raise the
 * attacker's cost. For serious protection you then reach for purpose-built
 * tools: an LLVM obfuscator, an APK packer, a CI obfuscation gate, a runtime
 * anti-cheat backend. This catalog lets diagnose/protect recommend the right one
 * for a target instead of re-implementing it. These are the defensive
 * counterparts to the analysis engines REA drives.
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
  /** Platforms it meaningfully applies to. */
  platforms: Platform[];
  /** RE tools / techniques it raises the cost of. */
  counters: string[];
}

export const TOOLBELT: ExternalTool[] = [
  {
    key: "kagura",
    name: "Kagura",
    repo: "https://github.com/qusamulab/kagura",
    summary:
      "LLVM pass plugin for native code obfuscation & anti-tamper: string encryption, CFG flattening, bogus control flow, anti-debug, startup checksums, and a Protected<T> for in-memory values.",
    stage: "protect",
    platforms: ["ios", "android", "macos", "windows"],
    counters: ["Ghidra", "IDA", "Hopper", "strings", "Frida", "memory editor", "binary patching"],
  },
  {
    key: "fuin",
    name: "fuin",
    repo: "https://github.com/qusamulab/fuin",
    summary:
      "Android APK packer. Encrypts DEX bytecode, native libraries and assets with AES-256-GCM and decrypts in memory at launch; adds anti-tamper, root and emulator blocking. No source changes.",
    stage: "protect",
    platforms: ["android"],
    counters: ["jadx", "apktool", "dex2jar", "Frida", "Xposed", "static decompilation"],
  },
  {
    key: "android-obfuscheck",
    name: "android-obfuscheck",
    repo: "https://github.com/qusamulab/android-obfuscheck",
    summary:
      "CI gate that measures how much of your APK/AAB R8/ProGuard actually obfuscated (with a per-package breakdown) and verifies the toolchain via APKiD. Ships as a GitHub Action.",
    stage: "diagnose",
    platforms: ["android"],
    counters: ["jadx", "apktool", "weak obfuscation"],
  },
  {
    key: "shingan",
    name: "shingan",
    repo: "https://github.com/qusamulab/shingan",
    summary:
      "Static + dynamic security analysis for iOS and Android that maps reverse-engineering exposure to OWASP MASVS and exports terminal / HTML / SARIF reports.",
    stage: "diagnose",
    platforms: ["ios", "android"],
    counters: ["class-dump", "jadx", "Frida", "static analysis"],
  },
  {
    key: "kohaku",
    name: "Kohaku",
    repo: "https://github.com/qusamulab/kohaku",
    summary:
      "Cheat/tamper detection platform: client SDKs run root/jailbreak, emulator, tamper, hook and memory-injection detectors and report structured threat events to a server you triage — the server-side trust decision ARE's client checks should feed.",
    stage: "monitor",
    platforms: ["android", "ios", "common"],
    counters: ["Frida", "memory editor", "runtime tampering"],
  },
];

export function toolsFor(platform: Platform, stage?: ExternalTool["stage"]): ExternalTool[] {
  return TOOLBELT.filter(
    (t) =>
      (t.platforms.includes(platform) || t.platforms.includes("common")) &&
      (stage ? t.stage === stage : true),
  );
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
