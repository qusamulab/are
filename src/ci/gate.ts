import type { Finding, Report, Severity } from "../core/types.js";
import { SEVERITY_WEIGHT } from "../core/types.js";

/**
 * CI gate. Decides pass/fail from a report, optionally relative to a baseline
 * report so a legacy app with known gaps can still gate on *regressions*.
 */

const ORDER: Severity[] = ["info", "low", "medium", "high", "critical"];

export function severityAtLeast(sev: Severity, min: Severity): boolean {
  return ORDER.indexOf(sev) >= ORDER.indexOf(min);
}

export interface GateOptions {
  failOn?: Severity;
  maxScore?: number;
  /** A previously saved report (`are diagnose --json`). */
  baseline?: Report;
}

export interface BaselineDiff {
  /** In the current report but not in the baseline. */
  added: Finding[];
  /** In the baseline but gone now. */
  resolved: Finding[];
  /** In both. */
  unchanged: Finding[];
  /** Same id, but now worse than in the baseline. */
  worsened: Finding[];
  scoreDelta: number;
}

export interface GateResult {
  passed: boolean;
  reasons: string[];
  diff?: BaselineDiff;
}

/** Findings that represent a *gap* (info findings only confirm a defense). */
function actionable(f: Finding): boolean {
  return f.severity !== "info";
}

export function diffReports(current: Report, baseline: Report): BaselineDiff {
  const baseById = new Map(baseline.findings.map((f) => [f.id, f]));
  const curById = new Map(current.findings.map((f) => [f.id, f]));
  const added: Finding[] = [];
  const unchanged: Finding[] = [];
  const worsened: Finding[] = [];
  for (const f of current.findings) {
    const prev = baseById.get(f.id);
    if (!prev) {
      if (actionable(f)) added.push(f);
    } else if (SEVERITY_WEIGHT[f.severity] > SEVERITY_WEIGHT[prev.severity]) {
      worsened.push(f);
    } else {
      unchanged.push(f);
    }
  }
  const resolved = baseline.findings.filter((f) => actionable(f) && !curById.has(f.id));
  return {
    added,
    resolved,
    unchanged,
    worsened,
    scoreDelta: current.exposureScore - baseline.exposureScore,
  };
}

/** Evaluate the gate. With a baseline, only regressions can fail it. */
export function evaluateGate(report: Report, opts: GateOptions): GateResult {
  const reasons: string[] = [];
  let candidates: Finding[] = report.findings.filter(actionable);
  let diff: BaselineDiff | undefined;

  if (opts.baseline) {
    diff = diffReports(report, opts.baseline);
    candidates = [...diff.added, ...diff.worsened];
  }

  if (opts.failOn) {
    const offending = candidates.filter((f) => severityAtLeast(f.severity, opts.failOn!));
    if (offending.length) {
      const what = opts.baseline ? "new or worsened" : "present";
      reasons.push(
        `${offending.length} ${what} finding(s) at or above "${opts.failOn}": ${offending
          .slice(0, 5)
          .map((f) => f.id)
          .join(", ")}${offending.length > 5 ? ", …" : ""}`,
      );
    }
  }

  if (opts.maxScore !== undefined) {
    // With a baseline, a legacy score already over the limit isn't a regression.
    const over = report.exposureScore > opts.maxScore && (!diff || diff.scoreDelta > 0);
    if (over) {
      reasons.push(`exposure score ${report.exposureScore} exceeds the limit of ${opts.maxScore}`);
    }
  }

  return { passed: reasons.length === 0, reasons, diff };
}

/** Parse a saved report, validating just enough to trust it as a baseline. */
export function parseBaseline(text: string): Report {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new Error("baseline is not valid JSON");
  }
  const r = raw as Partial<Report>;
  if (!r || !Array.isArray(r.findings) || typeof r.exposureScore !== "number") {
    throw new Error("baseline is not an ARE report (expected findings[] and exposureScore)");
  }
  return r as Report;
}
