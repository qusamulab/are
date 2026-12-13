import { describe, it, expect } from "vitest";
import { readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Layering rules: a layer may import only the layers listed here. Keeps the
 * parsers/analysers free of CLI and module concerns and prevents import cycles
 * from creeping back in. `cli` and `test` are unrestricted entry points.
 */
const ALLOWED: Record<string, string[]> = {
  core: [],
  formats: ["core"],
  analysis: ["core", "formats"],
  ci: ["core"],
  toolbelt: ["core"],
  monitor: ["core"],
  protect: ["core"],
  engine: ["core", "formats", "ci"],
  verify: ["core", "formats", "analysis", "engine"],
  modules: ["core", "formats", "analysis", "engine", "toolbelt"],
  mcp: ["core", "ci", "engine", "modules", "monitor", "protect", "toolbelt", "verify"],
};

const src = path.resolve(path.dirname(fileURLToPath(import.meta.url)));

function walk(dir: string): string[] {
  return readdirSync(dir).flatMap((n) => {
    const p = path.join(dir, n);
    return statSync(p).isDirectory() ? walk(p) : p.endsWith(".ts") ? [p] : [];
  });
}

describe("architecture", () => {
  it("every src layer has declared rules", () => {
    const layers = readdirSync(src).filter((n) => statSync(path.join(src, n)).isDirectory());
    for (const l of layers) expect(Object.keys(ALLOWED).concat(["cli", "test"]), `undeclared layer ${l}`).toContain(l);
  });

  it("production code only imports allowed layers", () => {
    const violations: string[] = [];
    for (const file of walk(src)) {
      if (file.endsWith(".test.ts")) continue;
      const layer = path.relative(src, file).split(path.sep)[0];
      const allowed = ALLOWED[layer];
      if (!allowed) continue;
      for (const m of readFileSync(file, "utf8").matchAll(/from\s+"(\.[^"]+)"/g)) {
        const target = path.relative(src, path.resolve(path.dirname(file), m[1])).split(path.sep)[0];
        if (target !== layer && !allowed.includes(target)) violations.push(`${path.relative(src, file)} -> ${target}`);
      }
    }
    expect(violations).toEqual([]);
  });
});
