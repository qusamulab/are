import { promises as fs } from "node:fs";
import path from "node:path";
import { guardTarget, walkSource } from "../../core/scan.js";
import { detectKind, extractStrings, loadArtifact } from "../../core/artifact.js";
import { peFacts } from "../../core/binfacts.js";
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

/** Marker strings left in assemblies by common .NET protectors. */
const BUILT_MARKERS = [
  "ConfusedByAttribute",
  "ConfuserEx",
  "Obfuscar",
  "DotfuscatorAttribute",
  "SmartAssembly",
  "BabelObfuscatorAttribute",
  "Eazfuscator",
  ".NET Reactor",
  "DNGuard",
  "Agile.NET",
  "ObfuscatedByGoliath",
];

async function diagnoseAssembly(id: string, file: string): Promise<Finding[]> {
  const buf = await loadArtifact(file);
  let dotnet = false;
  try {
    dotnet = peFacts(buf).dotnet === true;
  } catch {
    /* not a valid PE */
  }
  const name = path.basename(file);
  if (!dotnet) {
    return [
      {
        id: `${id}.not-managed`,
        title: "Not a .NET assembly",
        platform: "windows",
        severity: "info",
        description: `${name} has no CLR header — it is native code. See common.binary-hardening instead.`,
        threats: THREATS,
      },
    ];
  }
  const text = extractStrings(buf);
  const found = BUILT_MARKERS.filter((m) => text.includes(m));
  if (found.length) {
    return [
      {
        id: `${id}.present`,
        title: ".NET protector signature found",
        platform: "windows",
        severity: "info",
        description:
          "The assembly carries markers of a known obfuscator. Open it in dnSpy/ILSpy once to confirm names and control flow are actually transformed.",
        threats: THREATS,
        evidence: found.map((m) => `${name}: ${m}`),
      },
    ];
  }
  return [
    {
      id: `${id}.missing`,
      title: "Managed assembly shows no obfuscator signature",
      platform: "windows",
      severity: "high",
      description:
        "This is a .NET assembly with no known protector markers. Its CIL and metadata decompile to readable C# in dnSpy/ILSpy, including original type and method names.",
      threats: THREATS,
      evidence: [name],
      remediation:
        "Obfuscate the release assembly (ConfuserEx, Obfuscar, Dotfuscator…) with renaming + control-flow + string encryption, or move sensitive code to native AOT.",
    },
  ];
}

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
    const st = await fs.stat(target.path).catch(() => null);
    if (st?.isFile() && (await detectKind(target.path, false)) === "pe") {
      return diagnoseAssembly(this.id, target.path);
    }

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
