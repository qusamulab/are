import { promises as fs, type Dirent } from "node:fs";
import path from "node:path";
import {
  detectKind,
  readArtifactUnits,
  type ArtifactKind,
  type ScanUnit,
} from "../formats/artifact.js";
import type {
  DefenseModule,
  Finding,
  Platform,
  ProtectOptions,
  ProtectResult,
  Severity,
  Target,
} from "../core/types.js";

/**
 * Shared scanning + module-building helpers.
 *
 * Most ARE modules follow the same shape: walk the target's source tree, look
 * for whether a given class of defense is already present, and (optionally) emit
 * ready-to-wire hardening snippets. This module factors that out so each defense
 * is a small declaration rather than a copy of the same filesystem plumbing —
 * mirroring how REA registers one analysis provider per tool.
 */

/** Source-ish extensions worth scanning by default. */
export const SOURCE_EXTENSIONS = new Set([
  ".kt",
  ".java",
  ".smali",
  ".c",
  ".cc",
  ".cpp",
  ".cxx",
  ".m",
  ".mm",
  ".h",
  ".hpp",
  ".swift",
  ".cs",
  ".fs",
  ".vb",
  ".js",
  ".mjs",
  ".cjs",
  ".jsx",
  ".ts",
  ".tsx",
  ".vue",
  ".svelte",
  ".gradle",
  ".kts",
  ".pro",        // proguard rules
  ".csproj",
  ".vbproj",
  ".fsproj",
  ".plist",
  ".json",
  ".txt",
]);

/**
 * Directories never worth walking into: dependencies, VCS, IDE/build caches and
 * ARE's own output. NOTE we deliberately do NOT skip build-output dirs like
 * `dist`/`build`/`out` — for web (and some native) targets the emitted output is
 * exactly what we need to inspect (shipped source maps, minification, …).
 */
const SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  ".are-out",
  ".gradle",
  ".idea",
  ".svn",
  ".hg",
  "Pods",
  "Carthage",
  "DerivedData",
]);

/**
 * ARE's own files. They quote the very strings detectors look for ("frida",
 * "root detection", …), so scanning them would report defenses that don't exist.
 */
const ARE_OWN_FILES = new Set(["are.config.json", ".areignore"]);
const excludedPaths = new Set<string>();

/**
 * Exclude specific files (report/baseline outputs the CLI writes or reads) from
 * every scan. Paths are resolved to absolute.
 */
export function excludeFromScan(...files: (string | undefined)[]): void {
  for (const f of files) if (f) excludedPaths.add(path.resolve(f));
}

export function resetScanExclusions(): void {
  excludedPaths.clear();
}

function isOwnFile(full: string, name: string): boolean {
  return ARE_OWN_FILES.has(name) || name.endsWith(".sarif") || excludedPaths.has(full);
}

const DEFAULT_MAX_FILES = 8000;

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
export async function walkSource(
  dir: string,
  options: WalkOptions = {},
): Promise<string[]> {
  const extensions = options.extensions ?? SOURCE_EXTENSIONS;
  const maxFiles = options.maxFiles ?? DEFAULT_MAX_FILES;
  const acc: string[] = [];

  async function recurse(current: string): Promise<void> {
    if (acc.length >= maxFiles) return;
    let entries: Dirent[];
    try {
      entries = await fs.readdir(current, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (acc.length >= maxFiles) return;
      if (entry.name.startsWith(".") && entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
      }
      if (SKIP_DIRS.has(entry.name)) continue;
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) {
        await recurse(full);
      } else if (isOwnFile(full, entry.name)) {
        continue;
      } else if (
        entry.isFile() &&
        (options.allFiles ||
          extensions.has(path.extname(entry.name).toLowerCase()) ||
          options.includeName?.(entry.name))
      ) {
        acc.push(full);
      }
    }
  }

  await recurse(dir);
  return acc;
}

export interface ScanResult {
  /** Every file that was read. */
  filesScanned: number;
  /** Relative paths of files that matched at least one indicator. */
  matched: string[];
  /** Indicators that fired, de-duplicated. */
  hits: string[];
}

/** Match a set of pre-loaded scan units against case-insensitive indicators. */
export function matchUnits(units: ScanUnit[], indicators: string[]): ScanResult {
  const needles = indicators.map((i) => i.toLowerCase());
  const matched: string[] = [];
  const hits = new Set<string>();
  for (const unit of units) {
    const text = unit.text.toLowerCase();
    if (!text) continue;
    let unitMatched = false;
    for (let i = 0; i < needles.length; i++) {
      if (text.includes(needles[i])) {
        hits.add(indicators[i]);
        unitMatched = true;
      }
    }
    if (unitMatched) matched.push(unit.name);
  }
  return { filesScanned: units.length, matched, hits: [...hits] };
}

async function readSourceUnits(root: string, files: string[]): Promise<ScanUnit[]> {
  const units: ScanUnit[] = [];
  for (const file of files) {
    const text = await fs.readFile(file, "utf8").catch(() => "");
    if (text) units.push({ name: path.relative(root, file), text });
  }
  return units;
}

/**
 * Scan a source tree for case-insensitive `indicators`. Returns which files
 * matched and which indicators fired. Used both to confirm a defense is present
 * and to locate exposure (e.g. leaked source-map comments).
 */
export async function scanSource(
  root: string,
  indicators: string[],
  options: WalkOptions = {},
): Promise<ScanResult> {
  const files = await walkSource(root, options);
  return matchUnits(await readSourceUnits(root, files), indicators);
}

export interface TargetScan {
  /** Resolved artifact kind ("source-dir" for a directory). */
  kind: ArtifactKind | "missing";
  /** True when the target could actually be inspected. */
  scannable: boolean;
  result: ScanResult;
  /** Optional reason the target couldn't be scanned. */
  hint?: string;
}

const EMPTY_RESULT: ScanResult = { filesScanned: 0, matched: [], hits: [] };

/**
 * Scan a {@link Target} for indicators, transparently handling a source
 * directory OR a packaged artifact (APK/AAB/IPA/PE/Mach-O/ELF). This is what
 * lets detection modules work against a built artifact, not just source.
 */
export async function scanTarget(
  target: Target,
  indicators: string[],
  options: WalkOptions = {},
): Promise<TargetScan> {
  const loaded = await loadTargetUnits(target, options);
  if (!loaded.scannable) {
    return { kind: loaded.kind, scannable: false, result: EMPTY_RESULT, hint: loaded.hint };
  }
  return { kind: loaded.kind, scannable: true, result: matchUnits(loaded.units, indicators) };
}

export interface LoadedUnits {
  kind: ArtifactKind | "missing";
  scannable: boolean;
  units: ScanUnit[];
  hint?: string;
}

/**
 * Load the scannable text of a target: source files for a directory, or
 * extracted strings of the relevant members for a packaged artifact.
 */
export async function loadTargetUnits(
  target: Target,
  options: WalkOptions = {},
): Promise<LoadedUnits> {
  const stat = await fs.stat(target.path).catch(() => null);
  if (!stat) return { kind: "missing", scannable: false, units: [] };

  const kind = await detectKind(target.path, stat.isDirectory());
  if (kind === "source-dir") {
    const files = await walkSource(target.path, options);
    return { kind, scannable: true, units: await readSourceUnits(target.path, files) };
  }
  if (kind === "unknown") return { kind, scannable: false, units: [] };
  try {
    return { kind, scannable: true, units: await readArtifactUnits(target.path, kind, { includeResources: options.includeResources }) };
  } catch (err) {
    return {
      kind,
      scannable: false,
      units: [],
      hint: err instanceof Error ? err.message : String(err),
    };
  }
}

/** Human label for what was scanned, for finding evidence. */
export function scannedLabel(scan: TargetScan): string {
  const unit = scan.kind === "source-dir" ? "source file" : `${scan.kind} member`;
  return `scanned ${scan.result.filesScanned} ${unit}(s)`;
}

/** Classify a target path; returns a short-circuit Finding when it can't be scanned. */
export async function guardTarget(
  target: Target,
  moduleId: string,
  platform: Platform,
  threats: string[],
  nonDirHint: string,
): Promise<Finding | null> {
  const stat = await fs.stat(target.path).catch(() => null);
  if (!stat) {
    return {
      id: `${moduleId}.target-missing`,
      title: "Target path not found",
      platform,
      severity: "info",
      description: `Could not read target at ${target.path}.`,
      threats,
    };
  }
  if (!stat.isDirectory()) {
    return {
      id: `${moduleId}.needs-source`,
      title: "Point ARE at the source directory",
      platform,
      severity: "info",
      description: nonDirHint,
      threats,
    };
  }
  return null;
}

/** Write a set of named files under `outDir/subdir`, honouring dry-run. */
export async function emitFiles(
  options: ProtectOptions,
  subdir: string[],
  files: Record<string, string>,
): Promise<string[]> {
  const dir = path.resolve(options.outDir, ...subdir);
  const written: string[] = [];
  if (!options.dryRun) await fs.mkdir(dir, { recursive: true });
  for (const [name, content] of Object.entries(files)) {
    const dest = path.join(dir, name);
    if (!options.dryRun) await fs.writeFile(dest, content, "utf8");
    written.push(dest);
  }
  return options.dryRun ? [] : written;
}

/**
 * Declarative config for the most common ARE pattern: "does this source tree
 * already contain a given class of client-side defense, and if not, emit it?"
 */
export interface PresenceModuleConfig {
  id: string;
  name: string;
  platform: Platform;
  description: string;
  threats: string[];
  /** Substrings whose presence means the defense already exists. */
  indicators: string[];
  /** Severity reported when NO indicator is found. */
  missingSeverity: Severity;
  missingTitle: string;
  missingDescription: string;
  presentTitle: string;
  presentDescription: string;
  /** Hint shown when the target isn't a directory. */
  nonDirHint?: string;
  /** Platforms this module should NOT apply to (only meaningful for `common`). */
  excludePlatforms?: Platform[];
  extensions?: Set<string>;
  /** When provided, the module gains a `protect` that writes these files. */
  emit?: {
    subdir: string[];
    files: Record<string, string>;
    summary: string;
    manualSteps: string[];
  };
}

/**
 * Build a {@link DefenseModule} for the "is this defense present?" pattern.
 * Keeps each concrete module to a short declaration.
 */
export function presenceModule(config: PresenceModuleConfig): DefenseModule {
  const nonDirHint =
    config.nonDirHint ??
    "Point ARE at the app's source directory. Inspecting a packaged artifact directly is planned.";

  const module: DefenseModule = {
    id: config.id,
    name: config.name,
    platform: config.platform,
    description: config.description,
    threats: config.threats,

    appliesTo(target: Target): boolean {
      if (config.excludePlatforms?.includes(target.platform)) return false;
      return (
        target.platform === config.platform || config.platform === "common"
      );
    },

    async diagnose(target: Target): Promise<Finding[]> {
      const scan = await scanTarget(target, config.indicators, {
        extensions: config.extensions,
      });

      if (scan.kind === "missing") {
        return [
          {
            id: `${config.id}.target-missing`,
            title: "Target path not found",
            platform: config.platform,
            severity: "info",
            description: `Could not read target at ${target.path}.`,
            threats: config.threats,
          },
        ];
      }
      if (!scan.scannable) {
        return [
          {
            id: `${config.id}.unsupported-target`,
            title: "Target could not be inspected",
            platform: config.platform,
            severity: "info",
            description: scan.hint
              ? `Could not inspect ${scan.kind} artifact: ${scan.hint}. ${nonDirHint}`
              : nonDirHint,
            threats: config.threats,
          },
        ];
      }

      if (scan.result.matched.length === 0) {
        return [
          {
            id: `${config.id}.missing`,
            title: config.missingTitle,
            platform: config.platform,
            severity: config.missingSeverity,
            description: config.missingDescription,
            threats: config.threats,
            evidence: [`${scannedLabel(scan)}, 0 matched`],
            remediation: config.emit
              ? `Run \`are protect --module ${config.id}\`.`
              : undefined,
          },
        ];
      }

      return [
        {
          id: `${config.id}.present`,
          title: config.presentTitle,
          platform: config.platform,
          severity: "info",
          description: config.presentDescription,
          threats: config.threats,
          evidence: scan.result.matched.slice(0, 20),
        },
      ];
    },
  };

  if (config.emit) {
    const emit = config.emit;
    module.protect = async (
      _target: Target,
      options: ProtectOptions,
    ): Promise<ProtectResult> => {
      const written = await emitFiles(options, emit.subdir, emit.files);
      return {
        moduleId: config.id,
        summary: emit.summary,
        written,
        manualSteps: emit.manualSteps,
      };
    };
  }

  return module;
}
