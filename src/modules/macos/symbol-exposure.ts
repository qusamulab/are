import { promises as fs } from "node:fs";
import path from "node:path";
import { guardTarget, walkSource } from "../../engine/scan.js";
import type { DefenseModule, Finding, Target } from "../../core/types.js";

/**
 * macOS — symbol exposure.
 *
 * Decompilers (Ghidra/IDA/Hopper — all REA native engines) produce far more
 * readable output when a binary ships with its symbol table: function names,
 * local labels and type hints come for free. Release builds should strip
 * symbols. This module looks at the Xcode/build settings in the source tree for
 * whether stripping is configured.
 */

const THREATS = ["Ghidra", "IDA", "Hopper", "nm", "symbol table"];

/** Build settings that indicate symbol stripping is configured for release. */
const STRIP_INDICATORS = [
  "DEPLOYMENT_POSTPROCESSING = YES",
  "STRIP_INSTALLED_PRODUCT = YES",
  "STRIP_STYLE = all",
  "STRIP_STYLE = non-global",
  "COPY_PHASE_STRIP = YES",
  "-Wl,-s",
];

export const macosSymbolExposure: DefenseModule = {
  id: "macos.symbol-exposure",
  name: "macOS symbol exposure",
  platform: "macos",
  description:
    "Checks whether release build settings strip the symbol table (less to help a decompiler).",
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
      "Point ARE at the source directory containing your Xcode project / build settings.",
    );
    if (guard) return [guard];

    const files = await walkSource(target.path, {
      extensions: new Set([".pbxproj", ".xcconfig", ".txt", ".cmake", ".plist"]),
    });
    // .pbxproj has no listed extension; include project.pbxproj explicitly.
    const projFiles = await walkSource(target.path, {
      extensions: new Set([".pbxproj"]),
    });
    const all = [...new Set([...files, ...projFiles])];

    const evidence: string[] = [];
    for (const file of all) {
      const text = await fs.readFile(file, "utf8").catch(() => "");
      if (STRIP_INDICATORS.some((i) => text.includes(i))) {
        evidence.push(path.relative(target.path, file));
      }
    }

    if (evidence.length > 0) {
      return [
        {
          id: `${this.id}.stripped`,
          title: "Symbol stripping configured",
          platform: "macos",
          severity: "info",
          description:
            "Build settings indicate symbol stripping for release. Confirm it applies to the Release configuration and that the Hardened Runtime is on.",
          threats: THREATS,
          evidence,
        },
      ];
    }

    return [
      {
        id: `${this.id}.exposed`,
        title: "Symbols likely shipped unstripped",
        platform: "macos",
        severity: "medium",
        description:
          "No symbol-stripping build settings were found. If the binary ships with its symbol table, Ghidra/IDA/Hopper recover function names and labels, making the decompiled output substantially easier to read.",
        threats: THREATS,
        evidence: [`scanned ${all.length} build/config file(s), 0 matched`],
        remediation:
          "Set DEPLOYMENT_POSTPROCESSING = YES, STRIP_INSTALLED_PRODUCT = YES and STRIP_STYLE = all for the Release config; keep dSYMs separately for your own symbolication.",
      },
    ];
  },
};
