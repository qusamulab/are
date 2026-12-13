import { promises as fs } from "node:fs";
import path from "node:path";
import { detectKind, platformForKind } from "../formats/artifact.js";
import { matchesAny, type AreConfig } from "../ci/config.js";
import { buildReport, sortFindings } from "../ci/report.js";
import type { ModuleRegistry } from "../core/registry.js";
import type { DefenseModule, Finding, Platform, Report, Target } from "../core/types.js";

/**
 * Diagnosis engine: resolve a target, pick modules, run them, apply the
 * project's suppressions, and build a scored report. The CLI and tests both go
 * through here so behaviour is identical.
 */

export class TargetError extends Error {}

export interface DiagnoseOptions {
  platform?: Platform;
  kind?: string;
  config?: AreConfig;
  /** Extra finding-id patterns to suppress (e.g. from .areignore). */
  ignore?: string[];
}

/** Resolve path/platform/kind, auto-detecting from the artifact when needed. */
export async function resolveTarget(
  targetPath: string,
  opts: { platform?: Platform; kind?: string; config?: AreConfig },
): Promise<Target> {
  const resolved = path.resolve(targetPath);
  const st = await fs.stat(resolved).catch(() => null);
  if (!st) throw new TargetError(`Target not found: ${targetPath}`);
  const detected = await detectKind(resolved, st.isDirectory());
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
  const kept: Finding[] = [];
  const suppressed: Finding[] = [];
  for (const m of modules) {
    let findings: Finding[];
    try {
      findings = await m.diagnose(target);
    } catch (err) {
      // One broken module must not take down the whole report.
      findings = [
        {
          id: `${m.id}.error`,
          title: "Module failed",
          platform: m.platform,
          severity: "info",
          description: `${m.id} threw while diagnosing: ${err instanceof Error ? err.message : String(err)}`,
          threats: m.threats,
        },
      ];
    }
    for (const f of findings) (matchesAny(f.id, ignore) ? suppressed : kept).push(f);
  }
  return { report: buildReport(target, sortFindings(kept), modules.length), suppressed };
}
