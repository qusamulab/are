import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  ConfigError,
  loadConfig,
  matchesAny,
  matchesPattern,
  parseIgnoreFile,
  parseSeverity,
  validateConfig,
} from "./config.js";
import { diagnose, resolveTarget, selectModules, TargetError } from "../engine/engine.js";
import { diffReports, evaluateGate, parseBaseline, parseReport, ReportFileError, severityAtLeast } from "./gate.js";
import { compareReports, diffToMarkdown, diffToText, verdict } from "./diff.js";
import { assertModule, loadPlugins, PluginError } from "./plugins.js";
import { initFiles, runInit } from "./init.js";
import { buildReport, toMarkdown } from "./report.js";
import { ModuleRegistry } from "../core/registry.js";
import { scanSource, withScanSession } from "../engine/scan.js";
import { registerBuiltins } from "../modules/index.js";
import { registry as globalRegistry } from "../core/registry.js";
import type { DefenseModule, Finding, Target } from "../core/types.js";

const finding = (id: string, severity: Finding["severity"]): Finding => ({
  id,
  title: id,
  platform: "android",
  severity,
  description: "d",
  threats: ["t"],
  remediation: "fix it",
});
const target: Target = { path: "/app", platform: "android", kind: "source-dir" };
const report = (...fs: Finding[]) => buildReport(target, fs, 1);

let dir: string;
beforeEach(async () => {
  dir = await fs.mkdtemp(path.join(os.tmpdir(), "are-ci-"));
});
afterEach(async () => {
  await fs.rm(dir, { recursive: true, force: true });
});

describe("config", () => {
  it("validates and rejects bad values", () => {
    expect(validateConfig({ platform: "web", failOn: "high", maxScore: 10, ignore: ["a.b"] })).toMatchObject({
      platform: "web",
      failOn: "high",
      maxScore: 10,
    });
    expect(() => validateConfig([])).toThrow(ConfigError);
    expect(() => validateConfig({ platform: "amiga" })).toThrow(/platform/);
    expect(() => validateConfig({ failOn: "severe" })).toThrow(/failOn/);
    expect(() => validateConfig({ maxScore: -1 })).toThrow(/maxScore/);
    expect(() => validateConfig({ ignore: "x" })).toThrow(/ignore/);
    expect(() => validateConfig({ plugins: [1] })).toThrow(/plugins/);
    expect(() => parseSeverity("nope")).toThrow(ConfigError);
  });

  it("matches ids by exact, module prefix and glob", () => {
    expect(matchesPattern("android.root-detection.missing", "android.root-detection.missing")).toBe(true);
    expect(matchesPattern("android.root-detection.missing", "android.root-detection")).toBe(true);
    expect(matchesPattern("android.root-detection.missing", "android.root")).toBe(false);
    expect(matchesPattern("web.sourcemap-exposure.map-files", "web.*")).toBe(true);
    expect(matchesPattern("android.x", "web.*")).toBe(false);
    expect(matchesAny("a.b", undefined)).toBe(false);
  });

  it("parses .areignore with comments and blanks", () => {
    expect(parseIgnoreFile("# c\n\nandroid.a.b  # why\nweb.*\n")).toEqual(["android.a.b", "web.*"]);
  });

  it("loads config + .areignore from a directory", async () => {
    await fs.writeFile(path.join(dir, "are.config.json"), JSON.stringify({ failOn: "medium" }));
    await fs.writeFile(path.join(dir, ".areignore"), "x.y\n");
    const l = await loadConfig(undefined, [dir]);
    expect(l.config.failOn).toBe("medium");
    expect(l.ignoreFromFile).toEqual(["x.y"]);
    await fs.writeFile(path.join(dir, "bad.json"), "{nope");
    await expect(loadConfig(path.join(dir, "bad.json"), [])).rejects.toThrow(/invalid JSON/);
  });
});

describe("gate", () => {
  it("orders severities", () => {
    expect(severityAtLeast("high", "medium")).toBe(true);
    expect(severityAtLeast("low", "medium")).toBe(false);
  });

  it("fails on threshold and score, ignoring info findings", () => {
    const r = report(finding("a.b.c", "high"), finding("a.b.ok", "info"));
    expect(evaluateGate(r, { failOn: "high" }).passed).toBe(false);
    expect(evaluateGate(r, { failOn: "critical" }).passed).toBe(true);
    expect(evaluateGate(r, { maxScore: 3 }).passed).toBe(false); // high = 7
    expect(evaluateGate(r, { maxScore: 7 }).passed).toBe(true);
    expect(evaluateGate(report(finding("a.b.ok", "info")), { failOn: "info" }).passed).toBe(true);
  });

  it("with a baseline, only regressions fail the gate", () => {
    const base = report(finding("a.b.legacy", "high"));
    // Same legacy gap → passes even though it is "high".
    expect(evaluateGate(report(finding("a.b.legacy", "high")), { failOn: "high", baseline: base }).passed).toBe(true);
    // A new high finding → fails.
    const worse = report(finding("a.b.legacy", "high"), finding("a.b.new", "high"));
    const g = evaluateGate(worse, { failOn: "high", baseline: base });
    expect(g.passed).toBe(false);
    expect(g.diff!.added.map((f) => f.id)).toEqual(["a.b.new"]);
    // Same id, worse severity → counts as a regression.
    const sev = evaluateGate(report(finding("a.b.legacy", "critical")), { failOn: "high", baseline: base });
    expect(sev.passed).toBe(false);
    expect(sev.diff!.worsened).toHaveLength(1);
  });

  it("a legacy score above the limit is not a regression", () => {
    const base = report(finding("a.b.legacy", "high"));
    const same = report(finding("a.b.legacy", "high"));
    expect(evaluateGate(same, { maxScore: 3, baseline: base }).passed).toBe(true);
    expect(evaluateGate(report(finding("a.b.legacy", "high"), finding("a.b.n", "medium")), { maxScore: 3, baseline: base }).passed).toBe(false);
  });

  it("reports resolved findings and score delta", () => {
    const d = diffReports(report(), report(finding("a.b.gone", "high")));
    expect(d.resolved).toHaveLength(1);
    expect(d.scoreDelta).toBe(-7);
  });

  it("validates baselines", () => {
    expect(() => parseBaseline("{nope")).toThrow(/valid JSON/);
    expect(() => parseBaseline("{}")).toThrow(/not an ARE report/);
    expect(parseBaseline(JSON.stringify(report())).exposureScore).toBe(0);
  });
});

describe("engine", () => {
  const stub = (id: string, fn: () => Promise<Finding[]>): DefenseModule => ({
    id,
    name: id,
    platform: "android",
    description: "d",
    threats: ["t"],
    appliesTo: () => true,
    diagnose: fn,
  });

  it("applies module include/exclude and ignore rules, and isolates module failures", async () => {
    const reg = new ModuleRegistry();
    reg.register(stub("android.one", async () => [finding("android.one.gap", "high")]));
    reg.register(stub("android.two", async () => [finding("android.two.gap", "medium")]));
    reg.register(stub("android.boom", async () => {
      throw new Error("kaput");
    }));

    expect(selectModules(reg, target, { modules: { exclude: ["android.two", "android.boom"] } }).map((m) => m.id)).toEqual(["android.one"]);
    expect(selectModules(reg, target, { modules: { include: ["android.t*"] } }).map((m) => m.id)).toEqual(["android.two"]);

    const { report: r, suppressed } = await diagnose(reg, target, { ignore: ["android.one.gap"] });
    expect(suppressed.map((f) => f.id)).toEqual(["android.one.gap"]);
    expect(r.findings.map((f) => f.id).sort()).toEqual(["android.boom.error", "android.two.gap"]);
    expect(r.findings.find((f) => f.id === "android.boom.error")!.description).toContain("kaput");
  });

  it("resolves targets, falling back to config platform", async () => {
    await expect(resolveTarget(path.join(dir, "nope"), {})).rejects.toThrow(TargetError);
    await expect(resolveTarget(dir, {})).rejects.toThrow(/infer platform/);
    const t = await resolveTarget(dir, { config: { platform: "web" } });
    expect(t.platform).toBe("web");
    expect((await resolveTarget(dir, { platform: "ios", config: { platform: "web" } })).platform).toBe("ios");
  });
});

describe("plugins", () => {
  it("validates module shape", () => {
    expect(() => assertModule({}, "p")).toThrow(PluginError);
    expect(() => assertModule({ id: "Bad ID" }, "p")).toThrow(/id/);
    const ok = { id: "web.mine", name: "n", platform: "web", description: "d", threats: [], appliesTo: () => true, diagnose: async () => [] };
    expect(() => assertModule(ok, "p")).not.toThrow();
    expect(() => assertModule({ ...ok, platform: "amiga" }, "p")).toThrow(/platform/);
    expect(() => assertModule({ ...ok, protect: 1 }, "p")).toThrow(/protect/);
  });

  it("loads modules from an ES module file, idempotently, and rejects id clashes", async () => {
    await fs.writeFile(
      path.join(dir, "plugin.mjs"),
      `export const modules = [{ id: "web.in-house", name: "In-house", platform: "web", description: "d", threats: ["x"], appliesTo: () => true, diagnose: async () => [] }];`,
    );
    const reg = new ModuleRegistry();
    expect(await loadPlugins(reg, ["plugin.mjs"], dir)).toEqual(["web.in-house"]);
    expect(reg.get("web.in-house")).toBeDefined();
    // Re-loading the same file (same module objects) is a no-op, e.g. per MCP call…
    expect(await loadPlugins(reg, ["plugin.mjs"], dir)).toEqual(["web.in-house"]);
    // …but a different module claiming the same id is a clash.
    await fs.writeFile(path.join(dir, "clash.mjs"), (await fs.readFile(path.join(dir, "plugin.mjs"), "utf8")));
    await expect(loadPlugins(reg, ["clash.mjs"], dir)).rejects.toThrow(/Duplicate/);

    await fs.writeFile(path.join(dir, "bad.mjs"), `export default 42;`);
    await expect(loadPlugins(new ModuleRegistry(), ["bad.mjs"], dir)).rejects.toThrow(/DefenseModule\[\]/);
    await expect(loadPlugins(new ModuleRegistry(), ["missing.mjs"], dir)).rejects.toThrow(/cannot load plugin/);
  });
});

describe("init", () => {
  it("scaffolds files and never overwrites without --force", async () => {
    const first = await runInit(dir, { platform: "android", artifactHint: "app.apk" });
    expect(first.written.sort()).toEqual([".areignore", ".github/workflows/are.yml", "are.config.json"]);
    const cfg = JSON.parse(await fs.readFile(path.join(dir, "are.config.json"), "utf8"));
    expect(cfg.platform).toBe("android");
    expect(() => validateConfig(cfg)).not.toThrow(); // scaffold must satisfy its own validator
    expect(await fs.readFile(path.join(dir, ".github/workflows/are.yml"), "utf8")).toContain("diagnose app.apk");

    await fs.writeFile(path.join(dir, "are.config.json"), "{}");
    const second = await runInit(dir, {});
    expect(second.skipped).toContain("are.config.json");
    expect(await fs.readFile(path.join(dir, "are.config.json"), "utf8")).toBe("{}");
    expect((await runInit(dir, { force: true })).written).toContain("are.config.json");

    const dry = await runInit(path.join(dir, "fresh"), { dryRun: true });
    expect(dry.written).toHaveLength(3);
    await expect(fs.stat(path.join(dir, "fresh"))).rejects.toThrow();
    expect(Object.keys(initFiles(undefined, "."))).toHaveLength(3);
  });
});

describe("markdown", () => {
  it("renders gaps, confirmed defenses, baseline diff and escapes pipes", () => {
    const r = report({ ...finding("a.b.gap", "high"), title: "pipe | in title", remediation: "do | this" }, finding("a.b.ok", "info"));
    const md = toMarkdown(r, { suppressed: 2, diff: { added: 1, resolved: 0, worsened: 0, scoreDelta: 7 } });
    expect(md).toContain("**Exposure score: 7**");
    expect(md).toContain("🔴 HIGH");
    expect(md).toContain("pipe \\| in title");
    expect(md).toContain("+7");
    expect(md).toContain("2 finding(s) suppressed");
    expect(md).toContain("1 defense(s) confirmed");
    expect(toMarkdown(report())).toContain("No gaps found");
  });
});

// Regression: ARE's own output (baselines, SARIF, config) quotes detector keywords
// like "frida"; scanning it made missing defenses look present.
describe("scanner ignores ARE's own files", () => {
  it("does not treat report/baseline/config text as evidence", async () => {
    await fs.writeFile(path.join(dir, "Main.kt"), "fun main() {}");
    const poison = JSON.stringify({ title: "No Frida detection found", id: "android.frida-detection.missing" });
    await fs.writeFile(path.join(dir, "base.json"), poison);
    await fs.writeFile(path.join(dir, "are.config.json"), poison);
    await fs.writeFile(path.join(dir, "out.sarif"), poison);
    await fs.writeFile(path.join(dir, ".areignore"), "frida");

    // Built-in names are skipped automatically…
    const auto = await scanSource(dir, ["frida"]);
    expect(auto.matched).toEqual(["base.json"]);
    // …and CLI-declared output files are skipped on request.
    const after = await withScanSession({ exclude: [path.join(dir, "base.json")] }, () => scanSource(dir, ["frida"]));
    expect(after.matched).toEqual([]);
    // Exclusions are scoped to their session, not leaked process-wide.
    expect((await scanSource(dir, ["frida"])).matched).toEqual(["base.json"]);
  });

  it("an end-to-end diagnose still flags the gap when a baseline sits in the tree", async () => {
    registerBuiltinsOnce();
    await fs.writeFile(path.join(dir, "Main.kt"), "fun main() {}");
    const t: Target = { path: dir, platform: "android", kind: "source-dir" };
    const first = (await diagnose(globalRegistry, t)).report;
    await fs.writeFile(path.join(dir, "base.json"), JSON.stringify(first));
    const second = (await diagnose(globalRegistry, t, { exclude: [path.join(dir, "base.json")] })).report;
    expect(second.exposureScore).toBe(first.exposureScore);
    expect(second.findings.map((f) => f.id)).toContain("android.frida-detection.missing");
  });
});

function registerBuiltinsOnce() {
  if (globalRegistry.all().length === 0) registerBuiltins();
}

describe("diff", () => {
  it("compares two reports: new, worsened, resolved, improved, unchanged", () => {
    const before = report(finding("a.x.gone", "high"), finding("a.x.worse", "low"), finding("a.x.better", "high"), finding("a.x.same", "medium"));
    const after = report(finding("a.x.worse", "high"), finding("a.x.better", "low"), finding("a.x.same", "medium"), finding("a.x.new", "medium"), finding("a.x.ok", "info"));
    const c = compareReports(before, after);
    expect(c.added.map((f) => f.id)).toEqual(["a.x.new"]); // info confirmations are not "new"
    expect(c.worsened).toEqual([{ finding: expect.objectContaining({ id: "a.x.worse" }), from: "low" }]);
    expect(c.resolved.map((f) => f.id)).toEqual(["a.x.gone"]);
    expect(c.improved).toEqual([{ finding: expect.objectContaining({ id: "a.x.better" }), from: "high" }]);
    expect(c.unchanged).toBe(1); // a.x.same; the new info confirmation is neither added nor unchanged
    expect(c.scoreDelta).toBe(after.exposureScore - before.exposureScore);
    expect(c.regressions.map((f) => f.id).sort()).toEqual(["a.x.new", "a.x.worse"]);
    expect(compareReports(before, after, "high").regressions.map((f) => f.id)).toEqual(["a.x.worse"]);
    expect(verdict(c)).toMatch(/^regressed/);
    expect(verdict(compareReports(before, before))).toBe("no change");
    expect(verdict(compareReports(before, report()))).toBe("improved");
  });

  it("renders text and markdown", () => {
    const c = compareReports(report(finding("a.x.gone", "high")), report(finding("a.x.new|pipe", "medium")));
    expect(diffToText(c).join("\n")).toMatch(/new \(1\)[\s\S]*resolved \(1\)/);
    const md = diffToMarkdown(c);
    expect(md).toContain("### New");
    expect(md).toContain("a.x.new|pipe");
    expect(md).toContain("**a.x.new\\|pipe**");
  });

  it("parseReport rejects things that aren't reports", () => {
    expect(() => parseReport("nope", "before")).toThrow(/before is not valid JSON/);
    expect(() => parseReport("{}", "after")).toThrow(ReportFileError);
  });
});
