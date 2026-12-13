import { promises as fs, type Dirent } from "node:fs";
import path from "node:path";
import { isExcluded } from "./session.js";

/** Source-ish extensions worth scanning by default. */
export const SOURCE_EXTENSIONS = new Set([
  ".kt", ".java", ".smali",
  ".c", ".cc", ".cpp", ".cxx", ".m", ".mm", ".h", ".hpp",
  ".swift",
  ".cs", ".fs", ".vb",
  ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte",
  ".ets", // ArkTS (HarmonyOS)
  ".gradle", ".kts",
  ".pro", // proguard rules
  ".csproj", ".vbproj", ".fsproj",
  ".plist", ".json", ".json5", ".txt",
]);

/**
 * Directories never worth walking into: dependencies, VCS, IDE/build caches and
 * ARE's own output. NOTE we deliberately do NOT skip build-output dirs like
 * `dist`/`build`/`out` — for web (and some native) targets the emitted output is
 * exactly what we need to inspect (shipped source maps, minification, …).
 */
const SKIP_DIRS = new Set([
  "node_modules", "oh_modules",
  ".git", ".svn", ".hg",
  ".are-out",
  ".gradle", ".idea", ".hvigor",
  "Pods", "Carthage", "DerivedData",
]);

/**
 * ARE's own files. They quote the very strings detectors look for ("frida",
 * "root detection", …), so scanning them would report defenses that don't exist.
 */
const ARE_OWN_FILES = new Set(["are.config.json", ".areignore"]);

function isOwnFile(full: string, name: string): boolean {
  return ARE_OWN_FILES.has(name) || name.endsWith(".sarif") || isExcluded(full);
}

export const DEFAULT_MAX_FILES = 8000;

export interface WalkOptions {
  extensions?: Set<string>;
  maxFiles?: number;
  /** Collect every file regardless of extension (e.g. extension-less binaries). */
  allFiles?: boolean;
  /** Also include files whose bare name matches (e.g. extension-less `.env`). */
  includeName?: (name: string) => boolean;
  /** For packaged artifacts, also read text resources (assets/, res/raw, www/, app-bundle configs). */
  includeResources?: boolean;
}

/** Recursively collect source files under `dir`, honouring skip-lists and limits. */
export async function walkSource(dir: string, options: WalkOptions = {}): Promise<string[]> {
  const extensions = options.extensions ?? SOURCE_EXTENSIONS;
  const maxFiles = options.maxFiles ?? DEFAULT_MAX_FILES;
  const acc: string[] = [];

  const wanted = (name: string) =>
    options.allFiles || extensions.has(path.extname(name).toLowerCase()) || !!options.includeName?.(name);

  async function recurse(current: string): Promise<void> {
    let entries: Dirent[];
    try {
      entries = await fs.readdir(current, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (acc.length >= maxFiles) return;
      if (SKIP_DIRS.has(entry.name)) continue;
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) await recurse(full);
      else if (entry.isFile() && !isOwnFile(full, entry.name) && wanted(entry.name)) acc.push(full);
    }
  }

  await recurse(dir);
  return acc;
}

// Predicates are keyed by identity: two closures can share source text but not behaviour.
const predicateIds = new WeakMap<(name: string) => boolean, number>();
let nextPredicateId = 1;
function predicateKey(fn: ((name: string) => boolean) | undefined): string {
  if (!fn) return "";
  let id = predicateIds.get(fn);
  if (id === undefined) {
    id = nextPredicateId++;
    predicateIds.set(fn, id);
  }
  return `fn${id}`;
}

/** A cache key for a set of walk options (equal options → equal key, within one process). */
export function walkKey(o: WalkOptions): string {
  const ext = o.extensions ? [...o.extensions].sort().join(",") : "default";
  return [ext, o.maxFiles ?? DEFAULT_MAX_FILES, o.allFiles ? 1 : 0, predicateKey(o.includeName), o.includeResources ? 1 : 0].join("|");
}
