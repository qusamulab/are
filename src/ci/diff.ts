import { SEVERITY_WEIGHT, severityAtLeast, type Finding, type Report, type Severity } from "../core/types.js";
import { diffReports, type BaselineDiff } from "./gate.js";
import { MD_BADGE, mdCell } from "./report.js";

/**
 * `are diff` — compare two saved reports (before → after) independently of a
 * gate run: what a hardening change fixed, what it broke, and how the score
 * moved. Built on the same {@link diffReports} the baseline gate uses, so
 * "regression" means the same thing in both places.
 */

export interface ReportComparison {
  before: { path: string; platform: string; score: number; findings: number; generatedAt?: string };
  after: { path: string; platform: string; score: number; findings: number; generatedAt?: string };
  scoreDelta: number;
  added: Finding[];
  worsened: { finding: Finding; from: Severity }[];
  resolved: Finding[];
  improved: { finding: Finding; from: Severity }[];
  unchanged: number;
  /** Regressions (added + worsened) at or above `failOn`. */
  regressions: Finding[];
}

export function compareReports(before: Report, after: Report, failOn: Severity = "low"): ReportComparison {
  const d: BaselineDiff = diffReports(after, before);
  const prev = new Map(before.findings.map((f) => [f.id, f.severity]));
  const side = (r: Report) => ({
    path: r.target?.path ?? "?",
    platform: r.target?.platform ?? "?",
    score: r.exposureScore,
    findings: r.findings.length,
    generatedAt: r.generatedAt,
  });
  return {
    before: side(before),
    after: side(after),
    scoreDelta: d.scoreDelta,
    added: d.added,
    worsened: d.worsened.map((f) => ({ finding: f, from: prev.get(f.id)! })),
    resolved: d.resolved,
    improved: d.improved.map((f) => ({ finding: f, from: prev.get(f.id)! })),
    unchanged: d.unchanged.length,
    regressions: [...d.added, ...d.worsened].filter((f) => severityAtLeast(f.severity, failOn)),
  };
}

const bySeverity = (a: Finding, b: Finding) => SEVERITY_WEIGHT[b.severity] - SEVERITY_WEIGHT[a.severity];
const signed = (n: number) => (n > 0 ? `+${n}` : String(n));

/** One-line verdict. */
export function verdict(c: ReportComparison): string {
  if (c.regressions.length) return `regressed: ${c.regressions.length} new or worsened finding(s)`;
  if (c.resolved.length || c.improved.length || c.scoreDelta < 0) return "improved";
  return "no change";
}

/** Plain-text rendering (no colours; the CLI adds them). */
export function diffToText(c: ReportComparison): string[] {
  const lines: string[] = [];
  lines.push(`score ${c.before.score} → ${c.after.score} (${signed(c.scoreDelta)})  ·  ${verdict(c)}`);
  const section = (title: string, items: string[]) => {
    if (!items.length) return;
    lines.push("", `${title} (${items.length})`);
    for (const i of items) lines.push(`  ${i}`);
  };
  section("new", [...c.added].sort(bySeverity).map((f) => `[${f.severity}] ${f.title}  ${f.id}`));
  section("worsened", c.worsened.map((w) => `[${w.from} → ${w.finding.severity}] ${w.finding.title}  ${w.finding.id}`));
  section("resolved", [...c.resolved].sort(bySeverity).map((f) => `[${f.severity}] ${f.title}  ${f.id}`));
  section("improved", c.improved.map((w) => `[${w.from} → ${w.finding.severity}] ${w.finding.title}  ${w.finding.id}`));
  lines.push("", `${c.unchanged} unchanged`);
  return lines;
}

/** GitHub-flavoured Markdown, for a PR comment or `$GITHUB_STEP_SUMMARY`. */
export function diffToMarkdown(c: ReportComparison): string {
  const lines: string[] = [];
  const icon = c.regressions.length ? "❌" : c.scoreDelta < 0 || c.resolved.length ? "✅" : "➖";
  lines.push(`## ${icon} ARE diff — exposure score ${c.before.score} → ${c.after.score} (**${signed(c.scoreDelta)}**)`);
  lines.push("");
  lines.push(`${c.added.length} new · ${c.worsened.length} worsened · ${c.resolved.length} resolved · ${c.improved.length} improved · ${c.unchanged} unchanged`);
  const table = (title: string, rows: { sev: Severity; title: string; id: string; note?: string }[]) => {
    if (!rows.length) return;
    lines.push("", `### ${title}`, "", "| Severity | Finding | |", "|---|---|---|");
    for (const r of rows) lines.push(`| ${MD_BADGE[r.sev]} | **${mdCell(r.title)}**<br><code>${r.id}</code> | ${mdCell(r.note ?? "")} |`);
  };
  table("New", [...c.added].sort(bySeverity).map((f) => ({ sev: f.severity, title: f.title, id: f.id, note: f.remediation })));
  table("Worsened", c.worsened.map((w) => ({ sev: w.finding.severity, title: w.finding.title, id: w.finding.id, note: `was ${w.from}` })));
  table("Resolved", [...c.resolved].sort(bySeverity).map((f) => ({ sev: f.severity, title: f.title, id: f.id })));
  table("Improved", c.improved.map((w) => ({ sev: w.finding.severity, title: w.finding.title, id: w.finding.id, note: `was ${w.from}` })));
  lines.push("");
  return lines.join("\n");
}
