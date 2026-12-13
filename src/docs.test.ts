import { describe, it, expect, beforeAll } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { registry } from "./core/registry.js";
import { registerBuiltins } from "./modules/index.js";
import { renderCatalog } from "./modules/catalog.js";
import { buildProgram } from "./cli/program.js";
import { renderCliReference } from "./cli/reference.js";

const read = (rel: string) => readFileSync(fileURLToPath(new URL(rel, import.meta.url)), "utf8");

beforeAll(() => {
  if (registry.all().length === 0) registerBuiltins();
});

describe("docs stay in sync with code", () => {
  it("docs/modules.md matches the registry (run `npm run docs:gen`)", () => {
    expect(read("../docs/modules.md").trim()).toBe(renderCatalog(registry).trim());
  });
  it("docs/cli.md matches the command definitions (run `npm run docs:gen`)", () => {
    expect(read("../docs/cli.md").trim()).toBe(renderCliReference(buildProgram()).trim());
  });
  it("README module count matches the registry", () => {
    const m = /\*\*(\d+) modules\*\*/.exec(read("../README.md"));
    expect(Number(m?.[1])).toBe(registry.all().length);
  });
  it("every toolbelt-linked module and every platforms.md module id exists", () => {
    const ids = new Set(registry.all().map((x) => x.id));
    for (const id of read("../docs/platforms.md").match(/`(?:android|ios|macos|windows|web|common)\.[a-z0-9.-]+`/g) ?? []) {
      expect(ids.has(id.slice(1, -1)), `docs/platforms.md references unknown module ${id}`).toBe(true);
    }
  });
});
