import { describe, it, expect } from "vitest";
import { mkdtemp, writeFile, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { gapModuleIds, parseDiagnosisReport, renderWiringGuide, DiagnosisFileError } from "./wiring.js";
import { androidPlayIntegrity } from "../modules/android/play-integrity.js";
import { iosAppAttest } from "../modules/ios/app-attest.js";
import type { Finding } from "../core/types.js";

const f = (id: string, severity: Finding["severity"]): Finding =>
  ({ id, severity, title: "t", platform: "android", description: "d", threats: [] });

describe("wiring", () => {
  it("derives gap modules from findings, ignoring info", () => {
    const gaps = gapModuleIds([f("android.root-detection.missing", "high"), f("android.frida-detection.present", "info"), f("common.secret-leak.credentials", "critical")]);
    expect([...gaps].sort()).toEqual(["android.root-detection", "common.secret-leak"]);
  });
  it("parses both bare and wrapped diagnosis JSON, rejects junk", () => {
    const fs = [f("a.b.missing", "low")];
    expect(parseDiagnosisReport(JSON.stringify({ report: { findings: fs } }))).toHaveLength(1);
    expect(parseDiagnosisReport(JSON.stringify({ findings: fs }))).toHaveLength(1);
    expect(() => parseDiagnosisReport("nope")).toThrow(DiagnosisFileError);
    expect(() => parseDiagnosisReport("{}")).toThrow(DiagnosisFileError);
    expect(() => parseDiagnosisReport('{"findings":[{"x":1}]}')).toThrow(DiagnosisFileError);
  });
  it("renders an index with files and todo checkboxes", () => {
    const md = renderWiringGuide({ path: "/app", platform: "android", kind: "source-dir" },
      [{ moduleId: "m.x", summary: "did x", written: ["/o/a.kt"], manualSteps: ["wire it"] }], { "m.x": "Mod X" });
    expect(md).toContain("## Mod X");
    expect(md).toContain("`/o/a.kt`");
    expect(md).toContain("- [ ] wire it");
  });
});

describe("attestation modules", () => {
  it("flag missing attestation in an empty source tree and emit client+server", async () => {
    const dir = await mkdtemp(path.join(tmpdir(), "are-att-"));
    await writeFile(path.join(dir, "Main.kt"), "fun main() {}\n");
    const target = { path: dir, platform: "android" as const, kind: "source-dir" };
    expect((await androidPlayIntegrity.diagnose(target))[0].id).toBe("android.play-integrity.missing");
    const r = await androidPlayIntegrity.protect!(target, { outDir: path.join(dir, "out") });
    expect(r.written.map((w) => path.basename(w)).sort()).toEqual(["PlayIntegrityClient.kt", "play-integrity-verify.ts"]);
    expect(await readFile(r.written[1], "utf8")).toContain("MEETS_DEVICE_INTEGRITY");
  });
  it("recognises existing App Attest usage", async () => {
    const dir = await mkdtemp(path.join(tmpdir(), "are-att-"));
    await writeFile(path.join(dir, "A.swift"), "let s = DCAppAttestService.shared\n");
    const out = await iosAppAttest.diagnose({ path: dir, platform: "ios", kind: "source-dir" });
    expect(out[0].id).toBe("ios.app-attest.present");
  });
});
