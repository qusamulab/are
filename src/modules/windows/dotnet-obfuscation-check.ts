import { findingKit } from "../../core/finding.js";
import { promises as fs } from "node:fs";
import path from "node:path";
import { requireSourceDir, inspectTarget, walkSource } from "../../engine/scan.js";
import { loadArtifact } from "../../formats/artifact.js";
import { inspectAssembly } from "../../formats/dotnet.js";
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

const ID = "windows.dotnet-obfuscation-check";
const THREATS = ["dnSpy", "ILSpy", "dotPeek", "CIL decompilation", "REA managed decoder"];
const kit = findingKit(ID, "windows", THREATS);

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

async function diagnoseAssembly(id: string, file: string): Promise<Finding[]> {
  const buf = await loadArtifact(file);
  const facts = inspectAssembly(buf);
  const name = path.basename(file);
  if (!facts.managed) {
    return [
      kit.make({
        suffix: "not-managed",
        inconclusive: true,
        title: "Not a .NET assembly",
        severity: "info",
        description: `${name} has no CLR header — it is native code. See common.binary-hardening instead.`,
      }),
    ];
  }
  const found = facts.protectors;
  if (found.length) {
    return [
      kit.make({
        suffix: "present",
        title: ".NET protector signature found",
        severity: "info",
        description:
          "The assembly carries markers of a known obfuscator. Open it in dnSpy/ILSpy once to confirm names and control flow are actually transformed.",
        evidence: found.map((m) => `${name}: ${m}`),
      }),
    ];
  }
  return [
    kit.make({
      suffix: "missing",
      title: "Managed assembly shows no obfuscator signature",
      severity: "high",
      description:
        "This is a .NET assembly with no known protector markers. Its CIL and metadata decompile to readable C# in dnSpy/ILSpy, including original type and method names.",
      evidence: [name],
      remediation:
        "Obfuscate the release assembly (ConfuserEx, Obfuscar, Dotfuscator…) with renaming + control-flow + string encryption, or move sensitive code to native AOT.",
    }),
  ];
}

export const windowsDotnetObfuscationCheck: DefenseModule = {
  id: ID,
  name: "Windows .NET obfuscation check",
  platform: "windows",
  description:
    "Checks whether a .NET project wires in an obfuscator (so dnSpy/ILSpy can't recover near-source C#).",
  threats: THREATS,

  appliesTo(target: Target): boolean {
    return target.platform === "windows";
  },

  async diagnose(target: Target): Promise<Finding[]> {
    const t = await inspectTarget(target.path);
    if (t.exists && t.kind === "pe") {
      return diagnoseAssembly(ID, target.path);
    }

    const guard = await requireSourceDir(target, kit, "Point ARE at the source directory containing your .csproj / .sln.");
    if (guard) return [guard];

    const files = await walkSource(target.path, {
      extensions: new Set([".csproj", ".vbproj", ".fsproj", ".sln", ".props", ".targets"]),
    });

    if (files.length === 0) {
      return [
        kit.make({
          suffix: "no-project",
          inconclusive: true,
          title: "No .NET project files found",
          severity: "info",
          description:
            "No .csproj/.sln were found to inspect. If this isn't a .NET target, this module does not apply.",
        }),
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
        kit.make({
          suffix: "present",
          title: ".NET obfuscator configured",
          severity: "info",
          description:
            "An obfuscator reference was found in the build. Verify it runs on the release output, renames symbols, and ideally applies control-flow and string obfuscation.",
          evidence,
        }),
      ];
    }

    return [
      kit.make({
        suffix: "missing",
        title: "No .NET obfuscator configured",
        severity: "high",
        description:
          "No obfuscator was found in the .NET build. CIL keeps full metadata, so dnSpy/ILSpy reconstruct near-source C# with original type, method and field names — making static analysis and re-implementation trivial.",
        evidence: [`scanned ${files.length} project/solution file(s), 0 matched`],
        remediation:
          "Wire in an obfuscator (e.g. Obfuscar, ConfuserEx) on the release build with renaming + control-flow + string protection; consider native AOT for the most sensitive code paths.",
      }),
    ];
  },
};
