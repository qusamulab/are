import { promises as fs } from "node:fs";
import path from "node:path";
import { guardTarget, walkSource } from "../../engine/scan.js";
import type { DefenseModule, Finding, Target } from "../../core/types.js";

/**
 * Web — JavaScript minification / obfuscation check.
 *
 * Unminified client JavaScript is as readable as source: REA's JS analysis (and
 * any beautifier) maps the whole app from the bundle. Minification is the
 * baseline; obfuscation (name mangling + string array + control-flow) raises the
 * bar further. This module heuristically checks whether shipped JS is minified
 * and whether a build config requests it.
 */

const THREATS = ["js-beautify", "DevTools", "REA javascript analysis", "static reading"];

const MINIFY_CONFIG = [
  /minify\s*:\s*true/i,
  /['"]minify['"]\s*:/i,
  /terser/i,
  /esbuild/i,
  /uglify/i,
  /javascript-obfuscator/i,
];

/**
 * Heuristic: a minified file has very long lines and a low newline ratio.
 * Returns true if the file looks minified.
 */
function looksMinified(text: string): boolean {
  if (text.length < 500) return false;
  const lines = text.split("\n");
  const newlineRatio = lines.length / text.length;
  const avgLineLen = text.length / lines.length;
  // Minified bundles: few newlines, very long average lines.
  return newlineRatio < 0.002 || avgLineLen > 300;
}

export const webJsObfuscationCheck: DefenseModule = {
  id: "web.js-obfuscation-check",
  name: "Web JS obfuscation check",
  platform: "web",
  description:
    "Heuristically checks whether shipped JavaScript is minified/obfuscated or ships as readable source.",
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
      "Point ARE at the built output directory (e.g. dist/) to judge what actually ships.",
    );
    if (guard) return [guard];

    // Only look at emitted JS, skipping obvious source dirs.
    const jsFiles = (
      await walkSource(target.path, { extensions: new Set([".js", ".mjs", ".cjs"]) })
    ).filter((f) => !/[\\/]src[\\/]/.test(f));

    const configFiles = await walkSource(target.path, {
      extensions: new Set([".json", ".js", ".mjs", ".cjs", ".ts"]),
    });

    let minified = 0;
    let readable = 0;
    const readableSamples: string[] = [];
    for (const file of jsFiles) {
      const text = await fs.readFile(file, "utf8").catch(() => "");
      if (!text) continue;
      if (looksMinified(text)) minified++;
      else {
        readable++;
        if (readableSamples.length < 20) readableSamples.push(path.relative(target.path, file));
      }
    }

    const configMatch: string[] = [];
    for (const file of configFiles) {
      const base = path.basename(file).toLowerCase();
      if (!(base.includes("config") || base.includes("vite") || base.includes("webpack") || base === "package.json")) {
        continue;
      }
      const text = await fs.readFile(file, "utf8").catch(() => "");
      if (MINIFY_CONFIG.some((re) => re.test(text))) {
        configMatch.push(path.relative(target.path, file));
      }
    }

    if (jsFiles.length === 0) {
      return [
        {
          id: `${this.id}.no-output`,
          title: "No emitted JavaScript found",
          platform: "web",
          severity: configMatch.length > 0 ? "info" : "low",
          description:
            configMatch.length > 0
              ? "No built JS to measure, but a minifier is configured in the build. Re-run against dist/ to confirm the output is actually minified."
              : "No built JS found and no minifier configured. Build the project and re-run against the output directory.",
          threats: THREATS,
          evidence: configMatch,
        },
      ];
    }

    if (readable > minified) {
      return [
        {
          id: `${this.id}.readable`,
          title: "Shipped JavaScript looks un-minified",
          platform: "web",
          severity: "medium",
          description:
            `${readable} of ${jsFiles.length} JS file(s) look un-minified. Readable client JS lets anyone map your app logic directly from the bundle. Minification is the baseline; name/string/control-flow obfuscation raises the bar for high-value logic.`,
          threats: THREATS,
          evidence: readableSamples,
          remediation:
            "Enable production minification (esbuild/terser). For sensitive logic add javascript-obfuscator (string array + control-flow flattening), or move the logic server-side / to WebAssembly.",
        },
      ];
    }

    return [
      {
        id: `${this.id}.minified`,
        title: "Shipped JavaScript is minified",
        platform: "web",
        severity: "info",
        description:
          `${minified} of ${jsFiles.length} JS file(s) look minified. Minification is the baseline; for high-value logic consider stronger obfuscation or moving it off the client.`,
        threats: THREATS,
        evidence: configMatch.length ? configMatch : undefined,
      },
    ];
  },
};
