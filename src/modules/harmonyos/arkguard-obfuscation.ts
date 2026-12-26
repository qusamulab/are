import { promises as fs } from "node:fs";
import path from "node:path";
import { findingKit, protectHint } from "../../core/finding.js";
import type { DefenseModule, Finding, Target } from "../../core/types.js";
import { emitProtect, inspectTarget, walkSource } from "../../engine/scan.js";
import { extractStrings, openZip } from "../../formats/artifact.js";
import { ARKGUARD_SWITCHES, obfuscationSettings, type ObfuscationSetting } from "../../formats/harmony.js";
import { parseJson5 } from "../../formats/json5.js";

/**
 * HarmonyOS — ArkGuard obfuscation.
 *
 * ArkTS compiles to Ark bytecode (`.abc`), which keeps class, method, property
 * and source-file names; abc decompilers turn it back into readable ArkTS much
 * like jadx does for DEX. ArkGuard (built into the hvigor toolchain) renames
 * them, but only when enabled per build option, and property/top-level/
 * file-name/export obfuscation are separate opt-in switches.
 *
 * Source: reads each module's build-profile.json5 and its rule files.
 * Built .hap: measures how readable the module record paths in the bytecode
 * still are, and flags shipped source maps.
 */

const ID = "harmonyos.arkguard-obfuscation";
const THREATS = ["abc decompilers", "ark_disasm", "static analysis", "source map recovery"];
const kit = findingKit(ID, "harmonyos", THREATS);

const RECORD_PATH = /(?:^|[&@/\s])([\w-]+\/src\/main\/ets\/[\w/.-]+)/g;
const READABLE = /^[A-Za-z][A-Za-z0-9_]{2,}$/;

/** Share of path segments under ets/ that still look like real names. */
export function readableRecordRatio(paths: string[]): number {
  const segs = paths.flatMap((p) => p.split("/src/main/ets/")[1]?.split("/") ?? []).map((s) => s.replace(/\.\w+$/, ""));
  if (segs.length === 0) return 0;
  return segs.filter((s) => READABLE.test(s)).length / segs.length;
}

async function diagnoseHap(file: string): Promise<Finding[]> {
  const zip = await openZip(file);
  const findings: Finding[] = [];
  const maps = zip.entries.filter((e) => /(^|\/)sourceMaps?\.map$|^ets\/.+\.map$/i.test(e.name)).map((e) => e.name);
  if (maps.length) {
    findings.push(
      kit.make({
        suffix: "sourcemap-shipped",
        title: "Source map shipped in the HAP",
        severity: "medium",
        description: "The package contains ArkTS source maps, which map bytecode back to original file names, lines and often names — undoing obfuscation for anyone who unzips the HAP.",
        evidence: maps.slice(0, 10),
        remediation: "Exclude source maps from release packages; keep them in your crash-symbolication pipeline instead.",
      }),
    );
  }

  const abc = zip.entries.filter((e) => /\.abc$/i.test(e.name));
  if (abc.length === 0) {
    findings.push(kit.notice("no-bytecode", "No Ark bytecode (.abc) found", "This package has no ets/*.abc; nothing for ArkGuard to protect."));
    return findings;
  }
  const paths = new Set<string>();
  for (const e of abc) {
    const buf = await zip.readEntry(e);
    if (!buf) continue;
    for (const m of extractStrings(buf).matchAll(RECORD_PATH)) {
      paths.add(m[1]);
      if (paths.size >= 5000) break;
    }
  }
  const sample = [...paths].sort().slice(0, 12);
  const ratio = readableRecordRatio([...paths]);
  if (paths.size && ratio >= 0.6) {
    findings.push(
      kit.make({
        suffix: "readable-names",
        title: `Bytecode keeps readable source structure (${Math.round(ratio * 100)}% of path names)`,
        severity: "medium",
        description:
          "Module record paths in the .abc still carry real file and directory names, which suggests ArkGuard (or its file-name obfuscation) was not applied. A decompiler gets the app's structure, and usually its identifiers, for free.",
        evidence: sample,
        remediation: `Enable ArkGuard for release with -enable-filename-obfuscation and -enable-property-obfuscation. ${protectHint(ID)}`,
      }),
    );
  } else {
    findings.push(
      kit.info(
        "obfuscated",
        paths.size ? "Bytecode paths look obfuscated" : "No readable module paths in the bytecode",
        "Module record names in the .abc don't read like source file names. This is a heuristic: check the bytecode with a decompiler to confirm property and top-level names are renamed too.",
        sample,
      ),
    );
  }
  return findings;
}

async function diagnoseSource(root: string): Promise<Finding[]> {
  const profiles = (await walkSource(root, { extensions: new Set([".json5"]) })).filter((f) => path.basename(f) === "build-profile.json5");
  const configured: { where: string; dir: string; settings: ObfuscationSetting[] }[] = [];
  for (const f of profiles) {
    const settings = obfuscationSettings(parseJson5(await fs.readFile(f, "utf8").catch(() => "")));
    if (settings.length) configured.push({ where: path.relative(root, f), dir: path.dirname(f), settings });
  }
  if (profiles.length === 0) {
    return [kit.notice("no-build-profile", "No build-profile.json5 found", "Point ARE at the DevEco project root (with each module's build-profile.json5).")];
  }

  const enabled = configured.flatMap((c) => c.settings.filter((s) => s.enabled).map((s) => ({ ...c, setting: s })));
  if (enabled.length === 0) {
    return [
      kit.make({
        suffix: "disabled",
        title: "ArkGuard obfuscation is not enabled",
        severity: "high",
        description:
          "No build option enables arkOptions.obfuscation.ruleOptions. Release .abc bytecode keeps class, method, property and file names, and decompiles to readable ArkTS.",
        evidence: profiles.map((f) => path.relative(root, f)).slice(0, 10),
        remediation: `Set "enable": true under arkOptions.obfuscation.ruleOptions for the release build option. ${protectHint(ID)}`,
      }),
    ];
  }

  const rules = new Map<string, string>();
  for (const e of enabled) {
    for (const rel of e.setting.files) {
      const abs = path.resolve(e.dir, rel);
      if (!rules.has(abs)) rules.set(abs, await fs.readFile(abs, "utf8").catch(() => ""));
    }
  }
  const text = [...rules.values()].join("\n");
  const where = enabled.map((e) => `${e.where} (${e.setting.option})`);
  if (/^\s*-disable-obfuscation\b/m.test(text)) {
    return [
      kit.make({
        suffix: "disabled-by-rules",
        title: "ArkGuard is enabled but a rule file disables it",
        severity: "high",
        description: "A referenced rule file contains -disable-obfuscation, which turns ArkGuard off regardless of the build-profile switch.",
        evidence: [...rules.keys()].map((f) => path.relative(root, f)),
        remediation: "Remove -disable-obfuscation from release rule files.",
      }),
    ];
  }
  const missing = ARKGUARD_SWITCHES.filter((s) => !text.includes(s));
  if (missing.length) {
    return [
      kit.make({
        suffix: "narrow-rules",
        title: `ArkGuard enabled with default scope only (${missing.length} switch(es) off)`,
        severity: "low",
        description:
          "By default ArkGuard renames local names only. Property, top-level, file-name and export names stay readable unless their switches are on, and those carry most of an app's meaning.",
        evidence: [...where, ...missing.map((m) => `missing ${m}`)],
        remediation: `Add the missing switches to your release obfuscation-rules.txt and keep names that cross reflection/JSON boundaries with -keep-property-name. ${protectHint(ID)}`,
      }),
    ];
  }
  return [kit.info("enabled", "ArkGuard obfuscation enabled with full scope", "Release builds obfuscate local, property, top-level, file and export names.", where)];
}

const RULES = `# obfuscation-rules.txt — emitted by ARE for ArkGuard (release builds).
# Reference it from the module's build-profile.json5 (see BUILD-PROFILE.md).
-enable-property-obfuscation
-enable-toplevel-obfuscation
-enable-filename-obfuscation
-enable-export-obfuscation
-compact
-remove-log
-remove-comments

# Keep names that must survive: anything read via reflection, JSON field names,
# names referenced from native code or across HAR/HSP boundaries.
# -keep-property-name
#   userId
#   accessToken
# -keep-file-name
#   Index
`;

const BUILD_PROFILE = `# Enable ArkGuard for release (emitted by ARE)

In each module's \`build-profile.json5\`:

\`\`\`json5
{
  "buildOptionSet": [
    {
      "name": "release",
      "arkOptions": {
        "obfuscation": {
          "ruleOptions": {
            "enable": true,
            "files": ["./obfuscation-rules.txt"]
          },
          // HAR modules: rules consumers must apply when they depend on you.
          "consumerFiles": ["./consumer-rules.txt"]
        }
      }
    }
  ]
}
\`\`\`

Then build release and re-check: \`are diagnose entry/build/default/outputs/default/entry-default-signed.hap\`.
Do not ship \`sourceMaps.map\`; keep it for symbolicating crash reports.
`;

export const harmonyosArkguardObfuscation: DefenseModule = {
  id: ID,
  name: "HarmonyOS ArkGuard obfuscation",
  platform: "harmonyos",
  description: "Checks ArkGuard is enabled for release with property/top-level/file-name/export scope; on a HAP, measures readable names in the .abc and flags shipped source maps.",
  threats: THREATS,

  appliesTo: (t: Target) => t.platform === "harmonyos",

  async diagnose(target: Target): Promise<Finding[]> {
    const t = await inspectTarget(target.path);
    if (!t.exists) return [kit.targetMissing(target.path)];
    if (t.kind === "hap" || t.kind === "zip") return diagnoseHap(target.path);
    if (t.kind === "source-dir") return diagnoseSource(target.path);
    return [kit.needsArtifact("Point ARE at a built .hap or a DevEco project directory.")];
  },

  protect: emitProtect(ID, {
    subdir: ["harmonyos", "arkguard-obfuscation"],
    files: { "obfuscation-rules.txt": RULES, "BUILD-PROFILE.md": BUILD_PROFILE },
    summary: "Emitted ArkGuard release rules (full scope) and the build-profile.json5 wiring.",
    manualSteps: [
      "Copy obfuscation-rules.txt next to each module's build-profile.json5 and enable it for release.",
      "Add -keep-property-name entries for reflection/JSON names, then run the app's tests on a release build.",
    ],
  }),
};
