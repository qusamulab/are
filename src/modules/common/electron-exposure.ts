import { findingKit } from "../../core/finding.js";
import { parseAsar } from "../../formats/asar.js";
import { findMembers, listMembers } from "../../engine/members.js";
import { emitProtect } from "../../engine/scan.js";
import type { DefenseModule, Finding, Platform, Target } from "../../core/types.js";

/**
 * Common — Electron exposure.
 *
 * An Electron app *is* its JavaScript, and `app.asar` is just an archive:
 * `npx asar extract` returns every file verbatim. Source maps inside it hand
 * over the original TypeScript. Compiling to V8 bytecode (`.jsc`, e.g. bytenode)
 * is what raises the bar beyond that.
 */

const ID = "common.electron-exposure";
const THREATS = ["asar extract", "Electron DevTools", "source map recovery", "REA Electron analysis"];
const DESKTOP = new Set<Platform>(["windows", "macos"]);

const GUIDE = `# Electron hardening (emitted by ARE)

asar is packaging, not protection. In order of value:

1. **Move secrets and trust server-side.** Everything in app.asar is readable.
2. **Don't ship source maps.** Disable \`sourceMap\`/\`devtool\` for production and
   exclude \`*.map\` from the packaged files.
3. **Minify/obfuscate the main and preload bundles**, and for sensitive logic
   compile to V8 bytecode (\`.jsc\`, e.g. bytenode) loaded from a tiny bootstrap.
4. **Turn on Electron Fuses** (\`@electron/fuses\`):
   - \`EnableEmbeddedAsarIntegrityValidation\` + \`OnlyLoadAppFromAsar\`
   - \`RunAsNode: false\`, \`EnableNodeCliInspectArguments: false\`,
     \`EnableNodeOptionsEnvironmentVariable: false\`
   These stop \`--inspect\`, \`ELECTRON_RUN_AS_NODE\` and swapping the asar.
5. **Lock down the renderer**: \`contextIsolation: true\`, \`nodeIntegration: false\`,
   \`sandbox: true\`, and no \`webSecurity: false\`.
6. **Sign the app** (Developer ID / Authenticode) so a modified copy is detectable.
`;

export const commonElectronExposure: DefenseModule = {
  id: ID,
  name: "Electron exposure",
  platform: "common",
  description:
    "Detects Electron apps and checks the asar for shipped source maps, unpacked source and missing bytecode protection.",
  threats: THREATS,

  appliesTo(target: Target): boolean {
    return DESKTOP.has(target.platform);
  },

  async diagnose(target: Target): Promise<Finding[]> {
    const kit = findingKit(ID, target.platform, THREATS);
    const listing = await listMembers(target.path);
    if (!listing) {
      return [kit.targetMissing(target.path)];
    }

    const asars = findMembers(listing, /(^|\/)resources\/app\.asar$|(^|\/)app\.asar$/);
    const unpackedPkg = findMembers(listing, /(^|\/)resources\/app\/package\.json$/);
    if (asars.length === 0 && unpackedPkg.length === 0) return []; // not Electron

    const findings: Finding[] = [];

    if (unpackedPkg.length) {
      findings.push(
        kit.make({
          suffix: "unpacked-source",
          title: "Application source ships unpacked (resources/app)",
          severity: "high",
          description:
            "The app's JavaScript is a plain directory next to the executable — readable and editable with a text editor, no extraction step at all.",
          evidence: unpackedPkg.map((m) => m.name).slice(0, 5),
          remediation: "Package with asar (electron-builder/forge default) and add bytecode/obfuscation for sensitive code.",
        }),
      );
    }

    for (const m of asars.slice(0, 5)) {
      const buf = await m.read();
      const asar = buf ? parseAsar(buf) : null;
      if (!asar) {
        findings.push(
          kit.make({
            suffix: "asar-unreadable",
            inconclusive: true,
            title: "app.asar could not be parsed",
            severity: "info",
            description: `${m.name} is not a valid asar (it may be encrypted/custom-packed, which is good, or truncated).`,
            evidence: [m.name],
          }),
        );
        continue;
      }
      const maps = asar.entries.filter((e) => e.path.endsWith(".map"));
      const bytecode = asar.entries.filter((e) => e.path.endsWith(".jsc"));
      const jsCount = asar.entries.filter((e) => /\.(c|m)?js$/.test(e.path)).length;

      if (maps.length) {
        findings.push(
          kit.make({
            suffix: "source-maps",
            title: `Source maps shipped inside app.asar (${maps.length})`,
            severity: "high",
            description:
              "Source maps embed the original, un-minified source. Extracting the asar and loading them restores your TypeScript/JS with names and comments.",
            evidence: maps.slice(0, 8).map((e) => `${m.name}:${e.path}`),
            remediation: "Disable source maps for production builds and exclude *.map from the packaged files.",
          }),
        );
      }
      findings.push(
        bytecode.length
          ? kit.make({
              suffix: "bytecode",
              title: "V8 bytecode (.jsc) present in app.asar",
              severity: "info",
              description: "Some code is compiled to V8 bytecode, which is considerably harder to read than JavaScript. Verify sensitive logic is actually covered.",
              evidence: bytecode.slice(0, 5).map((e) => e.path),
            })
          : kit.make({
              suffix: "asar-plain",
              title: `app.asar is a plain archive (${jsCount} JS file(s))`,
              severity: "medium",
              description:
                "asar is packaging, not protection: `npx asar extract` yields every file verbatim, so the app's logic and any embedded values are readable.",
              evidence: [m.name],
              remediation:
                "Minify/obfuscate sensitive bundles or compile them to V8 bytecode, enable Electron Fuses, and keep secrets server-side. `are protect --module common.electron-exposure` emits a checklist.",
            }),
      );
    }
    return findings;
  },

  protect: emitProtect(ID, {
    subdir: ["common", "electron-exposure"],
    files: { "ELECTRON-HARDENING.md": GUIDE },
    summary: "Emitted an Electron hardening checklist (source maps, bytecode, Fuses, renderer lockdown).",
    manualSteps: ["Enable Electron Fuses and disable source maps in production builds."],
  }),
};
