import { describe, it, expect } from "vitest";
import { buildReport, sortFindings, toSarif, toHtml } from "./report.js";
import type { Finding, Target } from "../core/types.js";

const target: Target = { path: "/app", platform: "android", kind: "apk" };

const findings: Finding[] = [
  {
    id: "android.frida-detection.missing",
    title: "No Frida detection found",
    platform: "android",
    severity: "high",
    description: "No Frida detection.",
    threats: ["Frida"],
    remediation: "Run protect.",
  },
  {
    id: "android.apk-packing.recommended",
    title: "Release APK not packed",
    platform: "android",
    severity: "low",
    description: "Not packed.",
    threats: ["apktool"],
  },
];

describe("report export", () => {
  it("sorts findings most-urgent first", () => {
    const sorted = sortFindings(findings);
    expect(sorted[0].severity).toBe("high");
    expect(sorted[1].severity).toBe("low");
  });

  it("builds SARIF 2.1.0 with correct levels and rules", () => {
    const report = buildReport(target, findings, 2);
    const sarif = toSarif(report) as any;
    expect(sarif.version).toBe("2.1.0");
    const run = sarif.runs[0];
    expect(run.tool.driver.name).toBe("ARE");
    expect(run.tool.driver.rules).toHaveLength(2);
    expect(run.results[0].ruleId).toBe("android.frida-detection.missing");
    expect(run.results[0].level).toBe("error"); // high -> error
    expect(run.results[1].level).toBe("note"); // low -> note
    expect(run.results[0].message.text).toContain("Remediation: Run protect.");
    expect(run.results[0].locations[0].physicalLocation.artifactLocation.uri).toBe("/app");
  });

  it("renders self-contained HTML with escaped content", () => {
    const evil: Finding = {
      id: "x.y.z",
      title: "<script>alert(1)</script>",
      platform: "web",
      severity: "medium",
      description: "a & b < c",
      threats: ["<x>"],
    };
    const html = toHtml(buildReport(target, [evil], 1));
    expect(html).toContain("<!doctype html>");
    expect(html).toContain("Exposure score: 3");
    expect(html).not.toContain("<script>alert(1)</script>");
    expect(html).toContain("&lt;script&gt;");
  });
});
