import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import { ModuleRegistry } from "../core/registry.js";
import { registerBuiltins } from "./index.js";
import type { DefenseModule, Platform, Target } from "../core/types.js";

// registerBuiltins() registers onto the shared singleton; importing it twice
// must not throw. We also build a private registry view for invariants by
// re-importing the modules through the public registry after registration.
import { registry } from "../core/registry.js";

const VALID_PLATFORMS: Platform[] = [
  "android",
  "ios",
  "windows",
  "macos",
  "web",
  "common",
];

async function tmpDir(): Promise<string> {
  return fs.mkdtemp(path.join(os.tmpdir(), "are-reg-"));
}

// Register once for the whole suite (idempotency is covered separately).
let modules: DefenseModule[];
beforeEach(() => {
  if (registry.all().length === 0) registerBuiltins();
  modules = registry.all();
});

describe("registerBuiltins", () => {
  it("registers a broad set of modules across every platform", () => {
    expect(modules.length).toBeGreaterThanOrEqual(18);
    for (const p of VALID_PLATFORMS) {
      expect(modules.some((m) => m.platform === p)).toBe(true);
    }
  });

  it("is idempotent (throws on duplicate id if re-registered on a fresh registry)", () => {
    const fresh = new ModuleRegistry();
    for (const m of modules) fresh.register(m);
    // Re-registering the same module id must throw.
    expect(() => fresh.register(modules[0])).toThrow(/Duplicate/);
  });

  it("gives every module a valid, unique id/platform and non-empty metadata", () => {
    const ids = new Set<string>();
    for (const m of modules) {
      expect(m.id).toMatch(/^[a-z]+\.[a-z0-9-]+$/);
      expect(ids.has(m.id)).toBe(false);
      ids.add(m.id);
      expect(VALID_PLATFORMS).toContain(m.platform);
      expect(m.name.length).toBeGreaterThan(0);
      expect(m.description.length).toBeGreaterThan(0);
      expect(m.threats.length).toBeGreaterThan(0);
      // id namespace should match the platform (except common integrations).
      if (m.platform !== "common") {
        expect(m.id.startsWith(`${m.platform}.`)).toBe(true);
      }
    }
  });
});

describe("every module behaves on a clean target", () => {
  let dir: string;
  beforeEach(async () => {
    dir = await tmpDir();
    await fs.writeFile(path.join(dir, "Main.kt"), "fun main() {}");
  });
  afterEach(async () => {
    await fs.rm(dir, { recursive: true, force: true });
  });

  it("diagnose returns well-formed findings for each applicable module", async () => {
    for (const platform of VALID_PLATFORMS) {
      const target: Target = { path: dir, platform, kind: "source-dir" };
      for (const m of registry.applicableTo(target)) {
        const findings = await m.diagnose(target);
        expect(Array.isArray(findings)).toBe(true);
        for (const f of findings) {
          expect(f.id.startsWith(m.id)).toBe(true);
          expect(VALID_PLATFORMS).toContain(f.platform);
          expect(f.title.length).toBeGreaterThan(0);
          expect(f.threats.length).toBeGreaterThan(0);
        }
      }
    }
  });

  it("protect-capable modules emit at least one file and write nothing on dry-run", async () => {
    for (const platform of VALID_PLATFORMS) {
      const target: Target = { path: dir, platform, kind: "source-dir" };
      for (const m of registry.applicableTo(target)) {
        if (!m.protect) continue;
        const out = path.join(dir, "out", platform, m.id);
        const real = await m.protect(target, { outDir: out });
        expect(real.moduleId).toBe(m.id);
        expect(real.written.length).toBeGreaterThan(0);
        for (const w of real.written) {
          expect((await fs.readFile(w, "utf8")).length).toBeGreaterThan(0);
        }
        const dry = await m.protect(target, {
          outDir: path.join(dir, "dry", platform, m.id),
          dryRun: true,
        });
        expect(dry.written).toHaveLength(0);
      }
    }
  });
});
