import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import { webSourcemapExposure } from "./sourcemap-exposure.js";
import type { Target } from "../../core/types.js";

async function tmpDir(): Promise<string> {
  return fs.mkdtemp(path.join(os.tmpdir(), "are-web-"));
}

const target = (p: string): Target => ({ path: p, platform: "web", kind: "source-dir" });

describe("web.sourcemap-exposure", () => {
  let dir: string;
  beforeEach(async () => {
    dir = await tmpDir();
  });
  afterEach(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  it("flags shipped .map files and sourceMappingURL comments as high severity", async () => {
    const dist = path.join(dir, "dist");
    await fs.mkdir(dist, { recursive: true });
    await fs.writeFile(path.join(dist, "app.js"), "var a=1;\n//# sourceMappingURL=app.js.map\n");
    await fs.writeFile(path.join(dist, "app.js.map"), '{"version":3}');

    const findings = await webSourcemapExposure.diagnose(target(dir));
    const ids = findings.map((f) => f.id);
    expect(ids).toContain("web.sourcemap-exposure.map-files");
    expect(ids).toContain("web.sourcemap-exposure.mapping-url");
    expect(findings.every((f) => ["high", "medium"].includes(f.severity))).toBe(true);
  });

  it("flags a build config that emits source maps as medium", async () => {
    await fs.writeFile(
      path.join(dir, "vite.config.ts"),
      "export default { build: { sourcemap: true } }",
    );
    const findings = await webSourcemapExposure.diagnose(target(dir));
    const cfg = findings.find((f) => f.id === "web.sourcemap-exposure.build-config");
    expect(cfg).toBeDefined();
    expect(cfg!.severity).toBe("medium");
  });

  it("reports clean when nothing leaks", async () => {
    const dist = path.join(dir, "dist");
    await fs.mkdir(dist, { recursive: true });
    await fs.writeFile(path.join(dist, "app.js"), "var a=1;console.log(a);");
    const findings = await webSourcemapExposure.diagnose(target(dir));
    expect(findings).toHaveLength(1);
    expect(findings[0].id).toBe("web.sourcemap-exposure.clean");
    expect(findings[0].severity).toBe("info");
  });
});
