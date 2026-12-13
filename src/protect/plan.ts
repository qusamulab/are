import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import type { DefenseModule, ProtectResult, Target } from "../core/types.js";
import { renderWiringGuide } from "./wiring.js";

/**
 * The protect workflow shared by the CLI and the MCP server: choose which
 * modules to run, run them, and write the wiring guide. Keeping it here means
 * both front ends select and emit identically.
 */

export class ProtectSelectionError extends Error {}

export interface Selection {
  /** Only this module id. */
  module?: string;
  /** Only modules whose id is in this set (modules with diagnosed gaps). */
  gaps?: Set<string>;
}

/** Narrow protect-capable candidates by module id and/or diagnosed gaps. */
export function selectProtectModules(candidates: DefenseModule[], sel: Selection = {}): DefenseModule[] {
  let modules = candidates.filter((m) => m.protect);
  if (sel.module !== undefined) {
    modules = modules.filter((m) => m.id === sel.module);
    if (modules.length === 0) throw new ProtectSelectionError(`No applicable protect-capable module with id "${sel.module}".`);
  }
  if (sel.gaps) modules = modules.filter((m) => sel.gaps!.has(m.id));
  return modules;
}

export interface ProtectRun {
  results: ProtectResult[];
  /** Path of the written WIRING.md (absent for dry runs or when nothing ran). */
  wiringGuide?: string;
}

/** Run `protect` for each module; unless `dryRun`, also write `<outDir>/WIRING.md`. */
export async function runProtect(
  target: Target,
  modules: DefenseModule[],
  opts: { outDir: string; dryRun?: boolean; onResult?: (r: ProtectResult) => void },
): Promise<ProtectRun> {
  const results: ProtectResult[] = [];
  for (const m of modules) {
    const r = await m.protect!(target, { outDir: opts.outDir, dryRun: opts.dryRun });
    results.push(r);
    opts.onResult?.(r);
  }
  if (opts.dryRun || results.length === 0) return { results };
  const wiringGuide = path.resolve(opts.outDir, "WIRING.md");
  await mkdir(path.dirname(wiringGuide), { recursive: true });
  await writeFile(wiringGuide, renderWiringGuide(target, results, Object.fromEntries(modules.map((m) => [m.id, m.name]))), "utf8");
  return { results, wiringGuide };
}
