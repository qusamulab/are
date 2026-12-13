import { promises as fs } from "node:fs";
import path from "node:path";
import { guardTarget, walkSource } from "../../engine/scan.js";
import type { DefenseModule, Finding, Target } from "../../core/types.js";

/**
 * Web — source-map exposure.
 *
 * A shipped source map (or a `//# sourceMappingURL=` pointing at one) hands a
 * reverse engineer your original, un-minified source — original names, comments,
 * file structure — turning "read the bundle" into "read the repo". REA has a
 * dedicated source-map recovery path for exactly this. This module looks for
 * shipped .map files, sourceMappingURL comments, and build configs that emit
 * source maps in production.
 */

const THREATS = ["source map recovery", "DevTools Sources", "REA sourceMaps"];

/** Build-config settings that emit source maps in a production build. */
const PROD_SOURCEMAP_CONFIG = [
  /sourcemap\s*:\s*true/i,          // vite / rollup
  /devtool\s*:\s*['"]?(?:eval-)?(?:cheap-)?(?:module-)?source-map/i, // webpack
  /productionsourcemap\s*:\s*true/i, // vue-cli
  /"sourcemap"\s*:\s*true/i,
];

export const webSourcemapExposure: DefenseModule = {
  id: "web.sourcemap-exposure",
  name: "Web source-map exposure",
  platform: "web",
  description:
    "Finds shipped source maps / sourceMappingURL comments / prod source-map build settings that leak original source.",
  threats: THREATS,

  appliesTo(target: Target): boolean {
    return target.platform === "web";
  },

  async diagnose(target: Target): Promise<Finding[]> {
    const guard = await guardTarget(
      target,
      this.id,
      "web",
      THREATS,
      "Point ARE at the built output directory (e.g. dist/) and/or your project source.",
    );
    if (guard) return [guard];

    const findings: Finding[] = [];

    // 1. Shipped .map files alongside assets.
    const mapFiles = await walkSource(target.path, {
      extensions: new Set([".map"]),
    });
    if (mapFiles.length > 0) {
      findings.push({
        id: `${this.id}.map-files`,
        title: "Source-map files present in output",
        platform: "web",
        severity: "high",
        description:
          "Source-map (.map) files were found. If these ship to production, anyone can reconstruct your original, un-minified source — including names and comments — directly from the browser.",
        threats: THREATS,
        evidence: mapFiles.map((f) => path.relative(target.path, f)).slice(0, 20),
        remediation:
          "Do not deploy .map files. Either disable source maps for the production build or upload them only to your error-tracking service (and block them at the CDN).",
      });
    }

    // 2. sourceMappingURL comments in shipped JS/CSS + prod source-map config.
    const codeFiles = await walkSource(target.path, {
      extensions: new Set([".js", ".mjs", ".cjs", ".css", ".ts", ".json"]),
    });
    const withComment: string[] = [];
    const prodConfig: string[] = [];
    for (const file of codeFiles) {
      const text = await fs.readFile(file, "utf8").catch(() => "");
      if (!text) continue;
      const rel = path.relative(target.path, file);
      const ext = path.extname(file).toLowerCase();
      if (/sourcemappingurl=/i.test(text) && (ext === ".js" || ext === ".mjs" || ext === ".cjs" || ext === ".css")) {
        // An inline (data:) map is as bad as a shipped file.
        if (/sourcemappingurl=data:/i.test(text)) {
          withComment.push(`${rel} (inline data: map)`);
        } else {
          withComment.push(rel);
        }
      }
      if (PROD_SOURCEMAP_CONFIG.some((re) => re.test(text))) {
        prodConfig.push(rel);
      }
    }

    if (withComment.length > 0) {
      findings.push({
        id: `${this.id}.mapping-url`,
        title: "sourceMappingURL comments in shipped assets",
        platform: "web",
        severity: "high",
        description:
          "Assets contain sourceMappingURL references (or inline data: maps). The browser DevTools will offer the original source whenever the referenced map is reachable.",
        threats: THREATS,
        evidence: withComment.slice(0, 20),
        remediation:
          "Strip sourceMappingURL from production assets (e.g. hidden source maps) and ensure the maps themselves are not deployed.",
      });
    }

    if (prodConfig.length > 0) {
      findings.push({
        id: `${this.id}.build-config`,
        title: "Build config emits source maps",
        platform: "web",
        severity: "medium",
        description:
          "A build configuration appears to emit source maps. Confirm this applies only to development, or use hidden source maps uploaded to your error tracker rather than deployed.",
        threats: THREATS,
        evidence: prodConfig.slice(0, 20),
        remediation:
          "Set the bundler's production source-map option to false or 'hidden' and upload maps out-of-band.",
      });
    }

    if (findings.length === 0) {
      return [
        {
          id: `${this.id}.clean`,
          title: "No shipped source maps detected",
          platform: "web",
          severity: "info",
          description:
            "No .map files, sourceMappingURL comments or production source-map build settings were found. Re-run against your actual build output (dist/) to confirm nothing leaks at deploy time.",
          threats: THREATS,
          evidence: [`scanned ${codeFiles.length} asset(s), ${mapFiles.length} map file(s)`],
        },
      ];
    }

    return findings;
  },
};
