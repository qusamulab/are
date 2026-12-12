import { promises as fs } from "node:fs";
import path from "node:path";
import { guardTarget, walkSource } from "../../core/scan.js";
import type { DefenseModule, Finding, Target } from "../../core/types.js";

/**
 * Windows — .NET obfuscation check.
 *
 * .NET assemblies compile to CIL that carries full metadata, so tools like
 * dnSpy/ILSpy (and REA's managed-artifact CIL decoder) reconstruct near-source
 * C#. Without an obfuscator, method/field/type names and even the logic come
 * back verbatim. This module looks for an obfuscator in the build (project files
 * and solution), since that's the cheapest big win.
 */

const THREATS = ["dnSpy", "ILSpy", "dotPeek", "CIL decompilation", "REA managed decoder"];

/** PackageReference / target names that indicate a .NET obfuscator is wired in. */
const OBFUSCATOR_INDICATORS = [
  "obfuscar",
  "confuserex",
  "confuser",
  "dotfuscator",
  "babelfor.net",
  "eazfuscator",
  "agile.net",
  "<obfuscate",
  "obfuscateassembly",
];

export const windowsDotnetObfuscationCheck: DefenseModule = {
  id: "windows.dotnet-obfuscation-check",
  name: "Windows .NET obfuscation check",
  platform: "windows",
  description:
    "Checks whether a .NET project wires in an obfuscator (so dnSpy/ILSpy can't recover near-source C#).",
  threats: THREATS,

  appliesTo(target: Target): boolean {
    return target.platform === "windows";
  },

  async diagnose(target: Target): Promise<Finding[]> {
    const guard = await guardTarget(
      target,
      this.id,
      "windows",
      THREATS,
      "Point ARE at the source directory containing your .csproj / .sln.",
    );
    if (guard) return [guard];

    const files = await walkSource(target.path, {
      extensions: new Set([".csproj", ".vbproj", ".fsproj", ".sln", ".props", ".targets"]),
    });

    if (files.length === 0) {
      return [
        {
          id: `${this.id}.no-project`,
          title: "No .NET project files found",
          platform: "windows",
          severity: "info",
          description:
            "No .csproj/.sln were found to inspect. If this isn't a .NET target, this module does not apply.",
          threats: THREATS,
        },
      ];
    }

    const evidence: string[] = [];
    for (const file of files) {
      const text = (await fs.readFile(file, "utf8").catch(() => "")).toLowerCase();
      if (OBFUSCATOR_INDICATORS.some((i) => text.includes(i))) {
        evidence.push(path.relative(target.path, file));
      }
    }

    if (evidence.length > 0) {
      return [
        {
          id: `${this.id}.present`,
          title: ".NET obfuscator configured",
          platform: "windows",
          severity: "info",
          description:
            "An obfuscator reference was found in the build. Verify it runs on the release output, renames symbols, and ideally applies control-flow and string obfuscation.",
          threats: THREATS,
          evidence,
        },
      ];
    }

    return [
      {
        id: `${this.id}.missing`,
        title: "No .NET obfuscator configured",
        platform: "windows",
        severity: "high",
        description:
          "No obfuscator was found in the .NET build. CIL keeps full metadata, so dnSpy/ILSpy reconstruct near-source C# with original type, method and field names — making static analysis and re-implementation trivial.",
        threats: THREATS,
        evidence: [`scanned ${files.length} project/solution file(s), 0 matched`],
        remediation:
          "Wire in an obfuscator (e.g. Obfuscar, ConfuserEx) on the release build with renaming + control-flow + string protection; consider native AOT for the most sensitive code paths.",
      },
    ];
  },
};
