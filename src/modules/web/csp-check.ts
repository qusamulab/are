import { extractPolicies, evaluatePolicy } from "../../analysis/csp.js";
import { loadTargetUnits } from "../../engine/scan.js";
import type { DefenseModule, Finding, Target } from "../../core/types.js";

/**
 * Web — Content-Security-Policy.
 *
 * CSP is mainly an injection defense, but it also decides whether a modified or
 * injected script — a userscript-style patch, a compromised third-party tag —
 * can run in your origin and read what your app holds. This module reads the
 * policy from <meta> tags and common server-config files. It cannot see headers
 * your CDN adds at runtime, and says so.
 */

const ID = "web.csp-check";
const THREATS = ["script injection", "tampered third-party script", "userscript / extension patching"];
const EXTENSIONS = new Set([".html", ".htm", ".json", ".toml", ".conf", ".js", ".mjs", ".cjs", ".ts", ".yml", ".yaml"]);
const CONFIG_NAMES = new Set(["_headers", ".htaccess", "nginx.conf"]);

export const webCspCheck: DefenseModule = {
  id: ID,
  name: "Web Content-Security-Policy",
  platform: "web",
  description: "Reads CSP from meta tags / server config and flags unsafe-inline, unsafe-eval and wildcard script sources.",
  threats: THREATS,

  appliesTo(target: Target): boolean {
    return target.platform === "web";
  },

  async diagnose(target: Target): Promise<Finding[]> {
    const loaded = await loadTargetUnits(target, { extensions: EXTENSIONS, includeName: (n) => CONFIG_NAMES.has(n) });
    if (loaded.kind === "missing") {
      return [{ id: `${ID}.target-missing`, title: "Target path not found", platform: "web", severity: "info", description: `Could not read target at ${target.path}.`, threats: THREATS }];
    }
    if (!loaded.scannable) {
      return [{ id: `${ID}.unsupported-target`, title: "Target could not be inspected", platform: "web", severity: "info", description: loaded.hint ?? "Point ARE at the web app source or build output.", threats: THREATS }];
    }

    const htmlFiles = loaded.units.filter((u) => /\.html?$/i.test(u.name));
    const policies: { where: string; policy: string }[] = [];
    for (const u of loaded.units) {
      for (const policy of extractPolicies(u.text)) policies.push({ where: u.name, policy });
    }

    if (policies.length === 0) {
      if (htmlFiles.length === 0) return []; // nothing page-like to apply a CSP to
      return [
        {
          id: `${ID}.missing`,
          title: "No Content-Security-Policy found in the project",
          platform: "web",
          severity: "low",
          description:
            "No CSP was found in any <meta> tag or server-config file. If your host or CDN adds the header at runtime ARE can't see it — verify with `curl -I`. Without a CSP, an injected or tampered script runs with full access to the page.",
          threats: THREATS,
          evidence: [`scanned ${htmlFiles.length} HTML file(s)`],
          remediation: "Send a strict CSP (nonce- or hash-based script-src, no 'unsafe-inline'/'unsafe-eval'), starting in Report-Only mode.",
        },
      ];
    }

    const findings: Finding[] = [];
    const byIssue = new Map<string, { detail: string; where: Set<string> }>();
    for (const { where, policy } of policies) {
      for (const issue of evaluatePolicy(policy)) {
        const e = byIssue.get(issue.id) ?? { detail: issue.detail, where: new Set<string>() };
        e.where.add(where);
        byIssue.set(issue.id, e);
      }
    }
    for (const [id, { detail, where }] of byIssue) {
      findings.push({
        id: `${ID}.${id}`,
        title: `Weak CSP: ${id}`,
        platform: "web",
        severity: id === "wildcard-script-src" || id === "unsafe-eval" ? "medium" : "low",
        description: `A CSP is present but ${detail}, which largely defeats its protection against injected or tampered scripts.`,
        threats: THREATS,
        evidence: [...where].slice(0, 10),
        remediation: "Use nonces or hashes (with 'strict-dynamic') instead; remove unsafe-* and broad host/scheme sources.",
      });
    }
    if (findings.length === 0) {
      findings.push({
        id: `${ID}.ok`,
        title: "CSP restricts script execution",
        platform: "web",
        severity: "info",
        description: "A CSP is configured and its script directive has no unsafe-inline, unsafe-eval or wildcard sources.",
        threats: THREATS,
        evidence: [...new Set(policies.map((p) => p.where))].slice(0, 10),
      });
    }
    return findings;
  },
};
