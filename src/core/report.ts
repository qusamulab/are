import type { Finding, Report, Target } from "./types.js";
import { SEVERITY_WEIGHT } from "./types.js";

/** Build a scored report from the findings produced for a target. */
export function buildReport(
  target: Target,
  findings: Finding[],
  modulesRun: number,
): Report {
  const exposureScore = findings.reduce(
    (sum, f) => sum + SEVERITY_WEIGHT[f.severity],
    0,
  );
  return {
    target,
    generatedAt: new Date().toISOString(),
    findings,
    exposureScore,
    modulesRun,
  };
}

const SEVERITY_ORDER: Finding["severity"][] = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
];

/** Sort findings most-urgent first for display. */
export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort(
    (a, b) =>
      SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity),
  );
}
