import { promises as fs } from "node:fs";
import path from "node:path";
import { findingKit } from "../../core/finding.js";
import type { DefenseModule, Finding, Target } from "../../core/types.js";
import { emitProtect, inspectTarget, walkSource } from "../../engine/scan.js";
import { openZip } from "../../formats/artifact.js";
import { analyzeHarmonyConfig, analyzeNetworkConfig, exposedAbilities, type HarmonyConfigFacts } from "../../formats/harmony.js";
import { parseJson5 } from "../../formats/json5.js";

/**
 * HarmonyOS — app configuration exposure.
 *
 * The HarmonyOS counterpart of android.manifest-exposure. Reads the compiled
 * `module.json` from a built `.hap` (or `app.json5` + `module.json5` from a
 * DevEco project) and the network config, and flags what makes an analyst's
 * job easy: a debug build (`app.debug`) that `hdc` can attach to, abilities any
 * app can start without a permission, and cleartext traffic.
 */

const ID = "harmonyos.app-config";
const THREATS = ["hdc", "ArkTS debugger", "aa start (ability injection)", "abc decompilers", "MITM proxy"];
const kit = findingKit(ID, "harmonyos", THREATS);

/** Test/preview trees are not shipped. */
const IGNORED_PATH = /[\\/](ohosTest|test|mock|preview)[\\/]/;

interface Loaded {
  configs: { where: string; facts: HarmonyConfigFacts }[];
  network: { where: string; cleartext: boolean }[];
}

async function fromHap(file: string): Promise<Loaded> {
  const zip = await openZip(file);
  const out: Loaded = { configs: [], network: [] };
  const mod = await zip.read("module.json");
  if (mod) out.configs.push({ where: "module.json (compiled)", facts: analyzeHarmonyConfig(parseJson5(mod.toString("utf8"))) });
  for (const e of zip.entries.filter((e) => /^resources\/base\/profile\/network_config\.json$/.test(e.name))) {
    const b = await zip.readEntry(e);
    if (b) out.network.push({ where: e.name, ...analyzeNetworkConfig(parseJson5(b.toString("utf8"))) });
  }
  return out;
}

async function fromSource(root: string): Promise<Loaded> {
  const out: Loaded = { configs: [], network: [] };
  const files = (await walkSource(root, { extensions: new Set([".json5", ".json"]) })).filter((f) => !IGNORED_PATH.test(f));
  const read = async (f: string) => parseJson5(await fs.readFile(f, "utf8").catch(() => ""));
  for (const f of files) {
    const base = path.basename(f);
    const rel = path.relative(root, f);
    if (base === "module.json5" || base === "app.json5") out.configs.push({ where: rel, facts: analyzeHarmonyConfig(await read(f)) });
    else if (base === "network_config.json") out.network.push({ where: rel, ...analyzeNetworkConfig(await read(f)) });
  }
  return out;
}

const GUIDE = `# HarmonyOS app configuration hardening (emitted by ARE)

## Release builds are not debug builds
- Build with \`hvigorw assembleHap --mode module -p buildMode=release\` (or the
  release product in DevEco). Never ship a HAP whose module.json has
  \`"app": { "debug": true }\` — \`hdc\` can attach a debugger to it.

## Abilities: exported only when they must be
In \`module.json5\`, every UIAbility / ExtensionAbility that other apps do not
need to start should be \`"exported": false\` (the default). An ability that
must be reachable should require a permission only your apps hold:

\`\`\`json5
{
  "name": "SyncServiceAbility",
  "type": "service",
  "exported": true,
  "permissions": ["com.example.permission.INTERNAL"]
}
\`\`\`

## No cleartext traffic
\`resources/base/profile/network_config.json\` (see network_config.json next to
this guide) should not permit cleartext, and may pin your API keys; check pinning
with \`are diagnose --module harmonyos.ssl-pinning\`.
`;

const NETWORK_CONFIG = `{
  "network-security-config": {
    "base-config": { "cleartextTrafficPermitted": false },
    "domain-config": [
      {
        "cleartextTrafficPermitted": false,
        "domains": [{ "include-subdomains": true, "name": "api.example.com" }],
        "pin-set": {
          "expiration": "2027-12-31",
          "pin": [
            { "digest-algorithm": "sha256", "digest": "REPLACE_WITH_PRIMARY_SPKI_SHA256_BASE64=" },
            { "digest-algorithm": "sha256", "digest": "REPLACE_WITH_BACKUP_SPKI_SHA256_BASE64=" }
          ]
        }
      }
    ]
  }
}
`;

export const harmonyosAppConfig: DefenseModule = {
  id: ID,
  name: "HarmonyOS app configuration exposure",
  platform: "harmonyos",
  description: "Reads module.json (HAP) or app.json5/module.json5 for debug builds, exported abilities without permissions and cleartext traffic.",
  threats: THREATS,

  appliesTo: (t: Target) => t.platform === "harmonyos",

  async diagnose(target: Target): Promise<Finding[]> {
    const t = await inspectTarget(target.path);
    if (!t.exists) return [kit.targetMissing(target.path)];
    let loaded: Loaded;
    if (t.kind === "hap" || t.kind === "zip") loaded = await fromHap(target.path);
    else if (t.kind === "source-dir") loaded = await fromSource(target.path);
    else return [kit.needsArtifact("Point ARE at a built .hap or a DevEco project directory.")];
    if (loaded.configs.length === 0) {
      return [kit.notice("no-config", "No module.json / module.json5 found", "Point ARE at a built .hap or a DevEco project directory.")];
    }

    const findings: Finding[] = [];
    const debug = loaded.configs.filter((c) => c.facts.debug === true).map((c) => c.where);
    if (debug.length) {
      findings.push(
        kit.make({
          suffix: "debug",
          title: "Debug build (app.debug is true)",
          severity: "critical",
          description:
            "The app is built in debug mode. `hdc` can attach the ArkTS/native debugger, read the app sandbox and step through code on any device — no root needed.",
          evidence: debug,
          remediation: "Ship release builds (buildMode=release); never distribute a HAP with app.debug=true.",
        }),
      );
    }

    const exposed = loaded.configs.flatMap((c) =>
      exposedAbilities(c.facts).map((a) => `${a.kind === "extension" ? `${a.type ?? "extension"} ` : "ability "}${a.name} (${c.where})`),
    );
    if (exposed.length) {
      findings.push(
        kit.make({
          suffix: "exported-abilities",
          title: `Abilities any app can start (${exposed.length})`,
          severity: exposed.length > 3 ? "medium" : "low",
          description:
            "These abilities are exported without a required permission, so any installed app (or `hdc shell aa start`) can launch them with crafted Want parameters — an easy way to reach screens and logic past the normal flow.",
          evidence: exposed.slice(0, 20),
          remediation: 'Set "exported": false, or require a permission only your own apps hold.',
        }),
      );
    }

    const cleartext = loaded.network.filter((n) => n.cleartext).map((n) => n.where);
    if (cleartext.length) {
      findings.push(
        kit.make({
          suffix: "cleartext",
          title: "Cleartext HTTP traffic allowed",
          severity: "medium",
          description: "network_config.json permits cleartext, so the app may send plain HTTP that any proxy on the path can read and modify.",
          threats: [...THREATS, "MITM proxy"],
          evidence: cleartext,
          remediation: 'Set "cleartextTrafficPermitted": false in base-config and every domain-config.',
        }),
      );
    }

    if (findings.length === 0) {
      findings.push(
        kit.info(
          "ok",
          "App configuration looks hardened",
          "Not a debug build, no permission-less exported abilities, and no cleartext traffic permitted.",
          loaded.configs.map((c) => c.where),
        ),
      );
    }
    return findings;
  },

  protect: emitProtect(ID, {
    subdir: ["harmonyos", "app-config"],
    files: { "HARDENING.md": GUIDE, "network_config.json": NETWORK_CONFIG },
    summary: "Emitted a HarmonyOS config hardening guide and a network_config.json without cleartext and with a pin-set.",
    manualSteps: [
      "Set exported=false (or a permission) on abilities other apps don't need.",
      "Copy network_config.json to resources/base/profile/ and replace the placeholder pins.",
    ],
  }),
};
