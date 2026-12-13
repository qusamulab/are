import { describe, it, expect } from "vitest";
import { TOOLBELT, toolsFor, toolsForModule, tool, recommend } from "./index.js";
import { registry } from "../core/registry.js";
import { registerBuiltins } from "../modules/index.js";

describe("toolbelt", () => {
  it("has well-formed entries", () => {
    const keys = new Set<string>();
    for (const t of TOOLBELT) {
      expect(t.key).toMatch(/^[a-z0-9-]+$/);
      expect(keys.has(t.key)).toBe(false);
      keys.add(t.key);
      expect(t.repo).toMatch(/^https:\/\//);
      expect(t.platforms.length).toBeGreaterThan(0);
      expect(t.counters.length).toBeGreaterThan(0);
      expect(t.modules.length).toBeGreaterThan(0);
      expect(["protect", "diagnose", "monitor"]).toContain(t.stage);
      expect(["qusamulab", "third-party", "platform"]).toContain(t.vendor);
      expect(typeof t.free).toBe("boolean");
    }
  });

  it("only references module ids that actually exist", () => {
    if (registry.all().length === 0) registerBuiltins();
    const ids = new Set(registry.all().map((m) => m.id));
    for (const t of TOOLBELT) {
      for (const m of t.modules) {
        expect(ids.has(m), `${t.key} -> unknown module ${m}`).toBe(true);
      }
    }
  });

  it("maps modules back to tools", () => {
    expect(toolsForModule("android.dex-obfuscation-check").map((t) => t.key)).toEqual(
      expect.arrayContaining(["fuin", "android-obfuscheck", "r8"]),
    );
    expect(toolsForModule("web.js-obfuscation-check").map((t) => t.key)).toContain(
      "javascript-obfuscator",
    );
    expect(toolsForModule("nope.nope")).toHaveLength(0);
  });

  it("filters by platform (including common tools) and stage", () => {
    const androidProtect = toolsFor("android", "protect").map((t) => t.key);
    expect(androidProtect).toContain("kagura");
    expect(androidProtect).toContain("fuin");
    // kohaku is platform common → shows for android too, but is a monitor tool.
    expect(toolsFor("android", "protect").map((t) => t.key)).not.toContain("kohaku");
    expect(toolsFor("android", "monitor").map((t) => t.key)).toContain("kohaku");

    // fuin is android-only; must not surface for web.
    expect(toolsFor("web").map((t) => t.key)).not.toContain("fuin");
  });

  it("recommend() renders a one-line pointer with the repo", () => {
    expect(recommend("kagura")).toContain("https://github.com/qusamulab/kagura");
    expect(recommend("nonexistent")).toContain("are tools");
  });

  it("tool() looks up by key", () => {
    expect(tool("kagura")?.name).toBe("Kagura");
    expect(tool("nope")).toBeUndefined();
  });
});
