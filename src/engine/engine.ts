import path from "node:path";
import { errorMessage } from "../core/text.js";
import { UserError } from "../core/errors.js";
import { platformForKind } from "../formats/artifact.js";
import { matchesAny, type AreConfig } from "../ci/config.js";
import { buildReport, sortFindings } from "../ci/report.js";
import type { ModuleRegistry } from "../core/registry.js";
import { findingKit } from "../core/finding.js";
import type { DefenseModule, Finding, Platform, Report, Target } from "../core/types.js";
import { withScanSession } from "./session.js";
import { inspectTarget } from "./target.js";

/**
 * Diagnosis engine: resolve a target, pick modules, run them, apply the
 * project's suppressions, and build a scored report. The CLI and tests both go
 * through here so behaviour is identical.
 */

export class TargetError extends UserError {}

export interface DiagnoseOptions {
  platform?: Platform;
  kind?: string;
  config?: AreConfig;
  /** Extra finding-id patterns to suppress (e.g. from .areignore). */
  ignore?: string[];
  /** Files never to read as evidence (reports/baselines this run writes or reads). */
  exclude?: (string | undefined)[];
  /** Extra findings to merge in (e.g. from a packet capture); subject to ignore rules. */
  extraFindings?: Finding[];
}

/** Resolve path/platform/kind, auto-detecting from the artifact when needed. */
export async function resolveTarget(
  targetPath: string,
  opts: { platform?: Platform; kind?: string; config?: AreConfig },
): Promise<Target> {
  const resolved = path.resolve(targetPath);
  const info = await inspectTarget(resolved);
  if (!info.exists) throw new TargetError(`Target not found: ${targetPath}`);
  const detected = info.kind;
  const platform = opts.platform ?? platformForKind(detected) ?? opts.config?.platform;
  if (!platform) {
    throw new TargetError(
      `Could not infer platform from "${targetPath}" (kind=${detected}). Pass --platform or set "platform" in are.config.json.`,
    );
  }
  return { path: resolved, platform, kind: opts.kind ?? detected };
}

/** Apply modules.include / modules.exclude from config. */
export function selectModules(
  registry: ModuleRegistry,
  target: Target,
  config?: AreConfig,
): DefenseModule[] {
  let mods = registry.applicableTo(target);
  const inc = config?.modules?.include;
  const exc = config?.modules?.exclude;
  if (inc?.length) mods = mods.filter((m) => matchesAny(m.id, inc));
  if (exc?.length) mods = mods.filter((m) => !matchesAny(m.id, exc));
  return mods;
}

export interface DiagnosisResult {
  report: Report;
  /** Findings removed by ignore rules. */
  suppressed: Finding[];
}

/** Run every selected module against the target and build the report. */
export async function diagnose(
  registry: ModuleRegistry,
  target: Target,
  opts: DiagnoseOptions = {},
): Promise<DiagnosisResult> {
  const modules = selectModules(registry, target, opts.config);
  const ignore = [...(opts.config?.ignore ?? []), ...(opts.ignore ?? [])];
  const findings = await withScanSession({ exclude: opts.exclude }, async () => {
    const all: Finding[] = [];
    for (const m of modules) all.push(...(await runModule(m, target)));
    return all;
  });
  findings.push(...(opts.extraFindings ?? []));
  const kept: Finding[] = [];
  const suppressed: Finding[] = [];
  for (const f of findings) (matchesAny(f.id, ignore) ? suppressed : kept).push(f);
  return { report: buildReport(target, sortFindings(kept), modules.length, suppressed), suppressed };
}

/** Run one module; a module that throws becomes an info finding instead of failing the run. */
async function runModule(m: DefenseModule, target: Target): Promise<Finding[]> {
  try {
    return await m.diagnose(target);
  } catch (err) {
    const why = errorMessage(err);
    return [findingKit(m.id, m.platform, m.threats).notice("error", "Module failed", `${m.id} threw while diagnosing: ${why}`)];
  }
}
