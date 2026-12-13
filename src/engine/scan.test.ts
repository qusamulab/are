import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  walkSource,
  scanSource,
  presenceModule,
  emitFiles,
} from "./scan.js";
import type { Target } from "../core/types.js";

async function tmpDir(): Promise<string> {
  return fs.mkdtemp(path.join(os.tmpdir(), "are-scan-"));
}

const target = (p: string, platform: Target["platform"] = "android"): Target => ({
  path: p,
  platform,
  kind: "source-dir",
});

describe("walkSource", () => {
  let dir: string;
  beforeEach(async () => {
    dir = await tmpDir();
  });
  afterEach(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  it("collects source files and skips dependency/VCS dirs", async () => {
    await fs.writeFile(path.join(dir, "Main.kt"), "fun main() {}");
    await fs.mkdir(path.join(dir, "node_modules", "x"), { recursive: true });
    await fs.writeFile(path.join(dir, "node_modules", "x", "dep.kt"), "x");
    await fs.mkdir(path.join(dir, ".git"), { recursive: true });
    await fs.writeFile(path.join(dir, ".git", "config.txt"), "x");

    const files = await walkSource(dir);
    const rels = files.map((f) => path.relative(dir, f));
    expect(rels).toContain("Main.kt");
    expect(rels.some((r) => r.includes("node_modules"))).toBe(false);
    expect(rels.some((r) => r.includes(".git"))).toBe(false);
  });

  it("does NOT skip build-output dirs (dist/build) so web output is scanned", async () => {
    await fs.mkdir(path.join(dir, "dist"), { recursive: true });
    await fs.writeFile(path.join(dir, "dist", "app.js"), "var a=1;");
    const files = await walkSource(dir, { extensions: new Set([".js"]) });
    expect(files.map((f) => path.relative(dir, f))).toContain(
      path.join("dist", "app.js"),
    );
  });
});

describe("scanSource", () => {
  let dir: string;
  beforeEach(async () => {
    dir = await tmpDir();
  });
  afterEach(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  it("matches indicators case-insensitively and reports hits", async () => {
    await fs.writeFile(path.join(dir, "a.kt"), 'val p = "/data/local/tmp/FRIDA-server"');
    await fs.writeFile(path.join(dir, "b.kt"), "clean file");
    const res = await scanSource(dir, ["frida-server", "gmain"]);
    expect(res.filesScanned).toBe(2);
    expect(res.matched).toEqual(["a.kt"]);
    expect(res.hits).toContain("frida-server");
    expect(res.hits).not.toContain("gmain");
  });
});

describe("presenceModule factory", () => {
  let dir: string;
  beforeEach(async () => {
    dir = await tmpDir();
  });
  afterEach(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  const make = () =>
    presenceModule({
      id: "test.presence",
      name: "Test presence",
      platform: "common",
      description: "d",
      threats: ["X"],
      indicators: ["myDefenseMarker"],
      missingSeverity: "high",
      missingTitle: "missing",
      missingDescription: "md",
      presentTitle: "present",
      presentDescription: "pd",
      excludePlatforms: ["web"],
      emit: {
        subdir: ["test"],
        files: { "snippet.txt": "hello" },
        summary: "emitted",
        manualSteps: ["do a thing"],
      },
    });

  it("reports a missing finding with remediation when no indicator is found", async () => {
    await fs.writeFile(path.join(dir, "a.kt"), "nothing here");
    const findings = await make().diagnose(target(dir));
    expect(findings).toHaveLength(1);
    expect(findings[0].id).toBe("test.presence.missing");
    expect(findings[0].severity).toBe("high");
    expect(findings[0].remediation).toContain("are protect");
  });

  it("reports present (info) when an indicator is found", async () => {
    await fs.writeFile(path.join(dir, "a.kt"), "contains myDefenseMarker here");
    const findings = await make().diagnose(target(dir));
    expect(findings[0].id).toBe("test.presence.present");
    expect(findings[0].severity).toBe("info");
    expect(findings[0].evidence).toContain("a.kt");
  });

  it("emits files on protect and nothing on dry-run", async () => {
    const out = path.join(dir, "out");
    const real = await make().protect!(target(dir), { outDir: out });
    expect(real.written).toHaveLength(1);
    expect(await fs.readFile(real.written[0], "utf8")).toBe("hello");

    const out2 = path.join(dir, "out2");
    const dry = await make().protect!(target(dir), { outDir: out2, dryRun: true });
    expect(dry.written).toHaveLength(0);
    await expect(fs.stat(out2)).rejects.toThrow();
  });

  it("honours excludePlatforms in appliesTo", () => {
    const m = make();
    expect(m.appliesTo(target(dir, "android"))).toBe(true);
    expect(m.appliesTo(target(dir, "web"))).toBe(false);
  });

  it("short-circuits with an info finding when the target is missing", async () => {
    const findings = await make().diagnose(target(path.join(dir, "nope")));
    expect(findings[0].severity).toBe("info");
    expect(findings[0].id).toContain("target-missing");
  });
});

describe("emitFiles", () => {
  let dir: string;
  beforeEach(async () => {
    dir = await tmpDir();
  });
  afterEach(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  it("writes under outDir/subdir and returns absolute paths", async () => {
    const written = await emitFiles({ outDir: path.join(dir, "o") }, ["a", "b"], {
      "x.txt": "1",
      "y.txt": "2",
    });
    expect(written).toHaveLength(2);
    for (const w of written) expect(path.isAbsolute(w)).toBe(true);
    expect(await fs.readFile(path.join(dir, "o", "a", "b", "x.txt"), "utf8")).toBe("1");
  });
});
