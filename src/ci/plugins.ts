import path from "node:path";
import { pathToFileURL } from "node:url";
import { UserError } from "../core/errors.js";
import type { ModuleRegistry } from "../core/registry.js";
import { isPlatform, type DefenseModule } from "../core/types.js";

/**
 * Plugin API. A plugin is an ES module (`.mjs`/`.js`) that exports either
 * `modules: DefenseModule[]`, `default: DefenseModule[]`, or a default function
 * returning one — letting teams ship private, in-house checks (a proprietary
 * packer, an internal SDK) without forking ARE.
 *
 * Plugins run with full privileges, exactly like any code you `import`; only
 * list plugins you trust in `are.config.json`.
 */

export class PluginError extends UserError {}

/** Check that an unknown value structurally satisfies DefenseModule. */
export function assertModule(m: unknown, source: string): asserts m is DefenseModule {
  const o = m as Partial<DefenseModule> | null;
  const bad = (why: string) => {
    throw new PluginError(`${source}: invalid module${o && typeof o.id === "string" ? ` "${o.id}"` : ""} — ${why}`);
  };
  if (!o || typeof o !== "object") return bad("not an object");
  if (typeof o.id !== "string" || !/^[a-z0-9]+\.[a-z0-9.-]+$/.test(o.id)) return bad('id must look like "platform.name"');
  if (typeof o.name !== "string" || !o.name) return bad("name is required");
  if (!isPlatform(o.platform)) return bad("platform is invalid");
  if (typeof o.description !== "string") return bad("description is required");
  if (!Array.isArray(o.threats)) return bad("threats must be an array");
  if (typeof o.appliesTo !== "function") return bad("appliesTo() is required");
  if (typeof o.diagnose !== "function") return bad("diagnose() is required");
  if (o.protect !== undefined && typeof o.protect !== "function") return bad("protect must be a function");
}

async function modulesFrom(exported: Record<string, unknown>, source: string): Promise<DefenseModule[]> {
  let candidate: unknown = exported.modules ?? exported.default;
  if (typeof candidate === "function") candidate = await (candidate as () => unknown)();
  if (!Array.isArray(candidate)) {
    throw new PluginError(`${source}: must export \`modules\` (or a default) as DefenseModule[]`);
  }
  for (const m of candidate) assertModule(m, source);
  return candidate as DefenseModule[];
}

/** Load plugin files (paths relative to `baseDir`) and register their modules. */
export async function loadPlugins(
  registry: ModuleRegistry,
  files: string[],
  baseDir: string,
): Promise<string[]> {
  const registered: string[] = [];
  for (const file of files) {
    const abs = path.resolve(baseDir, file);
    let ns: Record<string, unknown>;
    try {
      ns = (await import(pathToFileURL(abs).href)) as Record<string, unknown>;
    } catch (e) {
      throw new PluginError(`cannot load plugin ${file}: ${(e as Error).message}`);
    }
    for (const m of await modulesFrom(ns, file)) {
      // The same file loaded twice yields the same objects (ESM cache): not a clash.
      if (registry.get(m.id) !== m) registry.register(m); // throws on duplicate ids
      registered.push(m.id);
    }
  }
  return registered;
}
