import { promises as fs } from "node:fs";
import path from "node:path";
import type { ProtectOptions, ProtectResult } from "../core/types.js";

/** Write a set of named files under `outDir/subdir`, honouring dry-run. */
export async function emitFiles(options: ProtectOptions, subdir: string[], files: Record<string, string>): Promise<string[]> {
  if (options.dryRun) return [];
  const dir = path.resolve(options.outDir, ...subdir);
  await fs.mkdir(dir, { recursive: true });
  const written: string[] = [];
  for (const [name, content] of Object.entries(files)) {
    const dest = path.join(dir, name);
    await fs.writeFile(dest, content, "utf8");
    written.push(dest);
  }
  return written;
}

export interface EmitSpec {
  subdir: string[];
  files: Record<string, string>;
  summary: string;
  manualSteps: string[];
}

/** A `protect` implementation that writes a fixed set of files. */
export function emitProtect(moduleId: string, spec: EmitSpec) {
  return async (_target: unknown, options: ProtectOptions): Promise<ProtectResult> => ({
    moduleId,
    summary: spec.summary,
    written: await emitFiles(options, spec.subdir, spec.files),
    manualSteps: spec.manualSteps,
  });
}
