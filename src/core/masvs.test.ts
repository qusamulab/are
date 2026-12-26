import { describe, it, expect } from "vitest";
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { buildReport, toHtml, toMarkdown, toSarif } from "../ci/report.js";
import { diagnose } from "../engine/engine.js";
import { BUILTIN_MODULES } from "../modules/index.js";
import { findingKit } from "./finding.js";
import { MASVS_CONTROLS, MASVS_MAPPED_IDS, summarizeMasvs, type MasvsSummary } from "./masvs.js";
import { ModuleRegistry } from "./registry.js";
import type { DefenseModule, Finding, Platform, Target } from "./types.js";

const target = (platform: Platform): Target => ({ path: "/x/app", platform, kind: "source-dir" });
const status = (s: MasvsSummary | undefined, id: string) => s!.controls.find((c) => c.id === `MASVS-${id}`)!;
const manifest = findingKit("android.manifest-exposure", "android", ["t"]);
const cleartext = manifest.make({ suffix: "cleartext", title: "Cleartext", severity: "medium", description: "d" });
const pinning = findingKit("android.ssl-pinning", "android", ["t"]);

describe("the MASVS table", () => {
  it("covers every module that runs on a mobile target", () => {
    for (const platform of ["android", "ios", "harmonyos"] as const) {
      const missing = BUILTIN_MODULES.filter((m) => m.appliesTo(target(platform)) && !MASVS_MAPPED_IDS.includes(m.id)).map((m) => m.id);
      expect(missing).toEqual([]);
    }
  });

  it("names only modules and findings that exist", () => {
    const files = readdirSync("src", { recursive: true, encoding: "utf8" }).filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts") && f !== path.join("core", "masvs.ts"));
    const sources = files.map((f) => readFileSync(path.join("src", f), "utf8")).join("\n");
    const modules = new Set(BUILTIN_MODULES.map((m) => m.id));
    for (const id of MASVS_MAPPED_IDS) {
      const [platform, name, suffix] = id.split(".");
      expect(modules.has(`${platform}.${name}`), id).toBe(true);
      if (suffix) expect(sources.includes(`"${suffix}"`), id).toBe(true);
    }
  });
});

describe("summarizeMasvs", () => {
  it("separates gaps, accepted gaps, clean checks and what nothing looked at", () => {
    const missing = pinning.make({ suffix: "missing", title: "No pinning", severity: "medium", description: "d" });
    const s = summarizeMasvs([cleartext], [missing]);
    expect(s.controls.map((c) => c.id)).toEqual(Object.keys(MASVS_CONTROLS));
    expect(status(s, "NETWORK-1")).toMatchObject({ status: "gap", findings: ["android.manifest-exposure.cleartext"] });
    expect(status(s, "NETWORK-2")).toMatchObject({ status: "accepted", findings: ["android.ssl-pinning.missing"] });
    // The manifest module read the manifest, so its other controls were looked at too.
    expect(status(s, "PLATFORM-1").status).toBe("no-gap");
    expect(status(s, "PRIVACY-1").status).toBe("not-assessed");
  });

  it("never takes a check that couldn't judge the target for a clean result", () => {
    const s = summarizeMasvs([pinning.targetMissing("/x"), pinning.notice("error", "Module failed", "d"), pinning.needsSource("d")]);
    expect(new Set(s.controls.map((c) => c.status))).toEqual(new Set(["not-assessed"]));
  });
});

describe("reports", () => {
  const notice = pinning.needsSource("hint");
  const ok = findingKit("android.root-detection", "android", ["t"]).info("present", "Root detection present", "d");

  it("labels findings on mobile targets only", () => {
    const mobile = buildReport(target("android"), [cleartext, ok, notice], 3);
    expect(mobile.findings.map((f) => f.masvs)).toEqual([["MASVS-NETWORK-1"], ["MASVS-RESILIENCE-1"], undefined]);
    expect(cleartext.masvs).toBeUndefined();
    const desktop = buildReport(target("windows"), [cleartext], 1);
    expect(desktop.masvs).toBeUndefined();
    expect(desktop.findings[0].masvs).toBeUndefined();
  });

  it("shows controls in Markdown, HTML and SARIF, and keeps notices out of the confirmed defenses", () => {
    const report = buildReport(target("android"), [cleartext, ok, notice], 3);
    const md = toMarkdown(report);
    expect(md).toContain("1 defense(s) confirmed");
    expect(md).toContain("1 check(s) could not judge this target");
    expect(md).toContain("OWASP MASVS v2.1.0: gaps in 1 of 5 assessed control(s)");
    expect(md).toMatch(/\*\*MASVS-NETWORK-1\*\*.*🔴 Gap.*android\.manifest-exposure\.cleartext/);
    expect(toHtml(report)).toMatch(/OWASP MASVS v2\.1\.0[\s\S]*MASVS-NETWORK-1/);
    const sarif = toSarif(report) as { runs: { tool: { driver: { rules: { properties: { tags?: string[] } }[] } } }[] };
    expect(sarif.runs[0].tool.driver.rules.map((r) => r.properties.tags)).toEqual([["MASVS-NETWORK-1"], ["MASVS-RESILIENCE-1"], undefined]);
  });

  it("takes a plugin's own controls, and shows ignored findings as accepted", async () => {
    const custom: Finding = { ...cleartext, id: "android.my-check.weak", masvs: ["MASVS-CRYPTO-1"] };
    const module: DefenseModule = {
      id: "android.my-check", name: "n", platform: "android", description: "d", threats: ["t"],
      appliesTo: () => true, diagnose: async () => [custom],
    };
    const registry = new ModuleRegistry();
    registry.register(module);
    const open = await diagnose(registry, target("android"));
    expect(status(open.report.masvs, "CRYPTO-1").status).toBe("gap");
    const ignored = await diagnose(registry, target("android"), { ignore: ["android.my-check.*"] });
    expect(ignored.report.findings).toEqual([]);
    expect(status(ignored.report.masvs, "CRYPTO-1")).toMatchObject({ status: "accepted", findings: ["android.my-check.weak"] });
  });
});
