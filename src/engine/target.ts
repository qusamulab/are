import { promises as fs } from "node:fs";
import { detectKind, type ArtifactKind } from "../formats/artifact.js";
import { memo } from "./session.js";

/** What a target path is: missing, a directory, or an artifact of a given kind. */
export type TargetInfo =
  | { exists: false }
  | { exists: true; isDirectory: boolean; kind: ArtifactKind; size: number };

/**
 * Stat + classify a target path (memoised per scan session). Every module used
 * to repeat `fs.stat` → `detectKind`; this is the one place that does it.
 */
export function inspectTarget(targetPath: string): Promise<TargetInfo> {
  return memo(`inspect:${targetPath}`, async () => {
    const st = await fs.stat(targetPath).catch(() => null);
    if (!st) return { exists: false };
    const isDirectory = st.isDirectory();
    return { exists: true, isDirectory, kind: await detectKind(targetPath, isDirectory), size: st.size };
  });
}
