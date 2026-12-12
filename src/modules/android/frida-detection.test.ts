import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import { androidFridaDetection } from "./frida-detection.js";
import type { Target } from "../../core/types.js";

async function tmpDir(): Promise<string> {
  return fs.mkdtemp(path.join(os.tmpdir(), "are-test-"));
}

describe("android.frida-detection", () => {
  let dir: string;

  beforeEach(async () => {
    dir = await tmpDir();
  });

  afterEach(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  const target = (p: string): Target => ({ path: p, platform: "android", kind: "source-dir" });

  it("flags a source tree with no Frida detection as high severity", async () => {
    await fs.writeFile(path.join(dir, "Main.kt"), "fun main() { println(\"hi\") }");
    const findings = await androidFridaDetection.diagnose(target(dir));
    expect(findings).toHaveLength(1);
    expect(findings[0].id).toBe("android.frida-detection.missing");
    expect(findings[0].severity).toBe("high");
  });

  it("reports detection as present when indicators exist", async () => {
    await fs.writeFile(
      path.join(dir, "Sec.kt"),
      'val p = "/data/local/tmp/frida-server"',
    );
    const findings = await androidFridaDetection.diagnose(target(dir));
    expect(findings[0].id).toBe("android.frida-detection.present");
    expect(findings[0].evidence).toContain("Sec.kt");
  });

  it("emits Kotlin and native snippets on protect", async () => {
    const out = path.join(dir, "out");
    const result = await androidFridaDetection.protect!(target(dir), { outDir: out });
    expect(result.written).toHaveLength(2);
    for (const file of result.written) {
      const content = await fs.readFile(file, "utf8");
      expect(content.length).toBeGreaterThan(0);
    }
  });

  it("writes nothing on dry-run", async () => {
    const out = path.join(dir, "out2");
    const result = await androidFridaDetection.protect!(target(dir), { outDir: out, dryRun: true });
    expect(result.written).toHaveLength(0);
    await expect(fs.stat(out)).rejects.toThrow();
  });
});
