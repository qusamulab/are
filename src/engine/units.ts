import { promises as fs } from "node:fs";
import path from "node:path";
import { errorMessage } from "../core/text.js";
import { extractStrings, looksTextual, readArtifactUnits, type ArtifactKind, type ScanUnit } from "../formats/artifact.js";
import type { Target } from "../core/types.js";
import { loadFirmware, rootfsFiles } from "./firmware.js";
import { memo } from "./session.js";
import { inspectTarget } from "./target.js";
import { walkKey, walkSource, type WalkOptions } from "./walk.js";

/**
 * Scan units: the text of a target, as source files (for a directory) or as
 * extracted strings of the relevant members (for a packaged artifact), plus
 * case-insensitive indicator matching over them.
 */

export interface ScanResult {
  /** Every file that was read. */
  filesScanned: number;
  /** Relative paths of files that matched at least one indicator. */
  matched: string[];
  /** Indicators that fired, de-duplicated. */
  hits: string[];
}

// Lower-casing a multi-megabyte DEX string table for every module adds up;
// units are shared within a session, so cache their folded text too.
const folded = new WeakMap<ScanUnit, string>();
function lower(unit: ScanUnit): string {
  let t = folded.get(unit);
  if (t === undefined) {
    t = unit.text.toLowerCase();
    folded.set(unit, t);
  }
  return t;
}

/** Match a set of pre-loaded scan units against case-insensitive indicators. */
export function matchUnits(units: ScanUnit[], indicators: string[]): ScanResult {
  const needles = indicators.map((i) => i.toLowerCase());
  const matched: string[] = [];
  const hits = new Set<string>();
  for (const unit of units) {
    if (!unit.text) continue;
    const text = lower(unit);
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
 * matched and which indicators fired.
 */
export async function scanSource(root: string, indicators: string[], options: WalkOptions = {}): Promise<ScanResult> {
  const units = await memo(`source-units:${root}:${walkKey(options)}`, async () =>
    readSourceUnits(root, await walkSource(root, options)),
  );
  return matchUnits(units, indicators);
}

const MAX_ROOTFS_UNIT_BYTES = 16 * 1024 * 1024;

/**
 * A firmware image's units: the image's own strings plus one unit per file of
 * every carved SquashFS/CramFS (text as-is, binaries as extracted strings), so
 * indicator and secret scans see /etc, init scripts and daemons that are
 * compressed — and therefore invisible — in the raw image.
 */
async function firmwareUnits(targetPath: string): Promise<ScanUnit[]> {
  const view = await loadFirmware(targetPath);
  const units: ScanUnit[] = [{ name: path.basename(targetPath), text: extractStrings(view.decoded.image) }];
  for (const f of rootfsFiles(view)) {
    if (f.entry.size === 0 || f.entry.size > MAX_ROOTFS_UNIT_BYTES) continue;
    const bytes = f.entry.read();
    if (!bytes) continue;
    units.push({ name: f.name, text: looksTextual(bytes) ? bytes.toString("utf8") : extractStrings(bytes) });
  }
  return units;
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
 * Memoised per scan session.
 */
export function loadTargetUnits(target: Target, options: WalkOptions = {}): Promise<LoadedUnits> {
  // Artifacts ignore walk options except includeResources.
  return memo(`units:${target.path}:${walkKey(options)}`, async (): Promise<LoadedUnits> => {
    const info = await inspectTarget(target.path);
    if (!info.exists) return { kind: "missing", scannable: false, units: [] };
    const { kind } = info;
    if (kind === "source-dir") {
      const files = await walkSource(target.path, options);
      return { kind, scannable: true, units: await readSourceUnits(target.path, files) };
    }
    if (kind === "unknown") return { kind, scannable: false, units: [] };
    try {
      if (kind === "firmware") return { kind, scannable: true, units: await firmwareUnits(target.path) };
      return { kind, scannable: true, units: await readArtifactUnits(target.path, kind, { includeResources: options.includeResources }) };
    } catch (err) {
      return { kind, scannable: false, units: [], hint: errorMessage(err) };
    }
  });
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
 * directory OR a packaged artifact. This is what lets detection modules work
 * against a built artifact, not just source.
 */
export async function scanTarget(target: Target, indicators: string[], options: WalkOptions = {}): Promise<TargetScan> {
  const loaded = await loadTargetUnits(target, options);
  if (!loaded.scannable) return { kind: loaded.kind, scannable: false, result: EMPTY_RESULT, hint: loaded.hint };
  return { kind: loaded.kind, scannable: true, result: matchUnits(loaded.units, indicators) };
}

/** Human label for what was scanned, for finding evidence. */
export function scannedLabel(scan: TargetScan): string {
  const unit = scan.kind === "source-dir" ? "source file" : `${scan.kind} member`;
  return `scanned ${scan.result.filesScanned} ${unit}(s)`;
}
