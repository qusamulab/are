import { describe, it, expect } from "vitest";
import { TOOLBELT, toolsFor, tool, recommend } from "./toolbelt.js";

describe("toolbelt", () => {
  it("has well-formed entries", () => {
    for (const t of TOOLBELT) {
      expect(t.key).toMatch(/^[a-z0-9-]+$/);
      expect(t.repo).toMatch(/^https:\/\//);
      expect(t.platforms.length).toBeGreaterThan(0);
      expect(t.counters.length).toBeGreaterThan(0);
      expect(["protect", "diagnose", "monitor"]).toContain(t.stage);
    }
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
