import { promises as fs } from "node:fs";
import path from "node:path";
import { guardTarget, walkSource } from "../../engine/scan.js";
import type { DefenseModule, Finding, Target } from "../../core/types.js";

/**
 * macOS — code-signing / hardened-runtime check.
 *
 * `com.apple.security.get-task-allow` lets another process obtain the task port
 * and read/write the app's memory — exactly what a debugger or memory scanner
 * needs. It belongs only in debug builds. The Hardened Runtime also refuses
 * unsigned dylib injection and arbitrary task-port access. This module inspects
 * the app's entitlements for a shipped get-task-allow and for library-validation
 * being disabled.
 */

const THREATS = ["task port read", "dylib injection", "lldb", "memory scanner"];

export const macosCodesignCheck: DefenseModule = {
  id: "macos.codesign-check",
  name: "macOS code-signing check",
  platform: "macos",
  description:
    "Inspects entitlements for get-task-allow / disabled library-validation that weaken runtime protection.",
  threats: THREATS,

  appliesTo(target: Target): boolean {
    return target.platform === "macos";
  },

  async diagnose(target: Target): Promise<Finding[]> {
    const guard = await guardTarget(
      target,
      this.id,
      "macos",
      THREATS,
      "Point ARE at the source directory containing your .entitlements files.",
    );
    if (guard) return [guard];

    const files = (
      await walkSource(target.path, {
        extensions: new Set([".entitlements", ".plist"]),
      })
    ).filter(
      (f) =>
        f.endsWith(".entitlements") ||
        path.basename(f).toLowerCase().includes("entitlement"),
    );

    const findings: Finding[] = [];
    for (const file of files) {
      const text = (await fs.readFile(file, "utf8").catch(() => "")).toLowerCase();
      const rel = path.relative(target.path, file);
      // A key immediately followed by <true/> is the enabled form.
      if (/get-task-allow<\/key>\s*<true\/>/.test(text)) {
        findings.push({
          id: `${this.id}.get-task-allow`,
          title: "get-task-allow enabled in entitlements",
          platform: "macos",
          severity: "high",
          description:
            "com.apple.security.get-task-allow is set to true. Any process can then acquire the task port and read/write this app's memory — making debugging and memory scanning trivial. This must not ship in a release build.",
          threats: THREATS,
          evidence: [rel],
          remediation:
            "Remove get-task-allow from the release entitlements (keep it only in a debug-specific entitlements file).",
        });
      }
      if (/disable-library-validation<\/key>\s*<true\/>/.test(text)) {
        findings.push({
          id: `${this.id}.library-validation-off`,
          title: "Library validation disabled",
          platform: "macos",
          severity: "medium",
          description:
            "com.apple.security.cs.disable-library-validation is true, allowing unsigned / third-party dylibs (e.g. injected hooking libraries) to load into the process.",
          threats: THREATS,
          evidence: [rel],
          remediation:
            "Remove disable-library-validation unless a plugin architecture genuinely requires it; prefer signing your own plugins.",
        });
      }
    }

    if (findings.length === 0) {
      return [
        {
          id: `${this.id}.ok`,
          title: "No weakening entitlements found",
          platform: "macos",
          severity: "info",
          description:
            files.length === 0
              ? "No .entitlements files were found to inspect. Verify the Hardened Runtime is enabled and get-task-allow is absent from release builds."
              : "No shipped get-task-allow or disabled library-validation found in the entitlements. Also confirm the Hardened Runtime is enabled and the app is signed with a Developer ID for distribution.",
          threats: THREATS,
          evidence: files.map((f) => path.relative(target.path, f)).slice(0, 20),
        },
      ];
    }

    return findings;
  },
};
