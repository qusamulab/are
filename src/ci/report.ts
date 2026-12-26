import { isMasvsPlatform, MASVS_CONTROLS, MASVS_VERSION, shortControl, summarizeMasvs, withMasvs, type MasvsStatus, type MasvsSummary } from "../core/masvs.js";
import { SEVERITY_WEIGHT, severityRank, type Finding, type Report, type Target } from "../core/types.js";

/**
 * Build a scored report from the findings produced for a target. `suppressed`
 * (findings removed by ignore rules) only shows up in the MASVS summary, where
 * an accepted gap must not read as "no gap".
 */
export function buildReport(
  target: Target,
  findings: Finding[],
  modulesRun: number,
  suppressed: Finding[] = [],
): Report {
  const exposureScore = findings.reduce(
    (sum, f) => sum + SEVERITY_WEIGHT[f.severity],
    0,
  );
  const report: Report = { target, generatedAt: new Date().toISOString(), findings, exposureScore, modulesRun };
  if (isMasvsPlatform(target.platform)) {
    report.findings = withMasvs(findings);
    report.masvs = summarizeMasvs(findings, suppressed);
  }
  return report;
}

/** Sort findings most-urgent first for display (stable within a severity). */
export function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => severityRank(b.severity) - severityRank(a.severity));
}

/** SARIF severity level for a finding. */
function sarifLevel(severity: Finding["severity"]): "error" | "warning" | "note" {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

/**
 * Render a report as SARIF 2.1.0 so it can be uploaded to GitHub Code Scanning
 * or any SARIF viewer (the same destination shingan targets).
 */
export function toSarif(report: Report): unknown {
  const ruleMap = new Map<string, Finding>();
  for (const f of report.findings) if (!ruleMap.has(f.id)) ruleMap.set(f.id, f);
  const rules = [...ruleMap.values()].map((f) => ({
    id: f.id,
    name: f.title,
    shortDescription: { text: f.title },
    fullDescription: { text: f.description },
    defaultConfiguration: { level: sarifLevel(f.severity) },
    properties: { threats: f.threats, platform: f.platform, ...(f.masvs ? { tags: f.masvs } : {}) },
  }));
  return {
    version: "2.1.0",
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    runs: [
      {
        tool: {
          driver: {
            name: "ARE",
            informationUri: "https://github.com/qusamulab/are",
            rules,
          },
        },
        results: report.findings.map((f) => ({
          ruleId: f.id,
          level: sarifLevel(f.severity),
          message: {
            text:
              f.description + (f.remediation ? `\n\nRemediation: ${f.remediation}` : ""),
          },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: report.target.path },
              },
            },
          ],
          properties: { severity: f.severity, threats: f.threats, evidence: f.evidence },
        })),
      },
    ],
  };
}

function esc(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

const SEVERITY_HTML_COLOR: Record<Finding["severity"], string> = {
  critical: "#b00020",
  high: "#d32f2f",
  medium: "#ed6c02",
  low: "#0288d1",
  info: "#757575",
};

const MASVS_STATUS: Record<Exclude<MasvsStatus, "not-assessed">, { label: string; badge: string; color: string }> = {
  gap: { label: "Gap", badge: "🔴 Gap", color: "#d32f2f" },
  accepted: { label: "Accepted", badge: "🟡 Accepted", color: "#8d6e00" },
  "no-gap": { label: "No gap found", badge: "🟢 No gap found", color: "#2e7d32" },
};

const MASVS_NOTE = "This maps ARE's findings to OWASP MASVS. It covers only what ARE checks and is not a compliance assessment.";

interface MasvsRow {
  id: string;
  statement: string;
  status: (typeof MASVS_STATUS)[keyof typeof MASVS_STATUS];
  findings: string[];
}

/** Controls worth a table row, and the ids of those nothing was checked for. */
function masvsRows(summary: MasvsSummary): { rows: MasvsRow[]; notAssessed: string[] } {
  const rows: MasvsRow[] = [];
  const notAssessed: string[] = [];
  for (const c of summary.controls) {
    if (c.status === "not-assessed") notAssessed.push(shortControl(c.id));
    else rows.push({ id: c.id, statement: MASVS_CONTROLS[c.id], status: MASVS_STATUS[c.status], findings: c.findings });
  }
  return { rows, notAssessed };
}

function masvsHtml(summary: MasvsSummary): string {
  const { rows, notAssessed } = masvsRows(summary);
  const body = rows
    .map(
      (r) => `<tr>
  <td><strong>${r.id}</strong><br>${esc(r.statement)}</td>
  <td><span class="sev" style="background:${r.status.color}">${r.status.label}</span></td>
  <td>${r.findings.map((id) => `<code>${esc(id)}</code>`).join("<br>")}</td>
</tr>`,
    )
    .join("\n");
  return `
  <h2>OWASP MASVS v${summary.version}</h2>
  <p class="meta">${esc(MASVS_NOTE)}</p>
  <table>
    <thead><tr><th>Control</th><th>Status</th><th>Findings</th></tr></thead>
    <tbody>
${body}
    </tbody>
  </table>
  <p class="meta">Not assessed: ${notAssessed.join(", ") || "none"}</p>`;
}

function masvsMarkdown(summary: MasvsSummary): string[] {
  const { rows, notAssessed } = masvsRows(summary);
  const gaps = rows.filter((r) => r.status === MASVS_STATUS.gap).length;
  return [
    "",
    `<details><summary>OWASP MASVS v${summary.version}: gaps in ${gaps} of ${rows.length} assessed control(s)</summary>\n`,
    `_${MASVS_NOTE}_\n`,
    "| Control | Status | Findings |",
    "|---|---|---|",
    ...rows.map((r) => `| **${r.id}**<br>${mdCell(r.statement)} | ${r.status.badge} | ${r.findings.map((id) => `<code>${id}</code>`).join("<br>")} |`),
    "",
    `Not assessed: ${notAssessed.join(", ") || "none"}`,
    "\n</details>",
  ];
}

/** One line for the terminal: "OWASP MASVS v2.1.0: gaps in 3 of 9 assessed controls (…)". */
export function masvsLine(summary: MasvsSummary): string {
  const { rows } = masvsRows(summary);
  const gaps = rows.filter((r) => r.status === MASVS_STATUS.gap);
  return `OWASP MASVS v${MASVS_VERSION}: gaps in ${gaps.length} of ${rows.length} assessed control(s)${gaps.length ? ` (${gaps.map((r) => shortControl(r.id)).join(", ")})` : ""}`;
}

/** Render a report as a self-contained HTML page. */
export function toHtml(report: Report): string {
  const rows = report.findings
    .map((f) => {
      const color = SEVERITY_HTML_COLOR[f.severity];
      return `<tr>
  <td><span class="sev" style="background:${color}">${f.severity.toUpperCase()}</span></td>
  <td><strong>${esc(f.title)}</strong><br><code>${esc(f.id)}</code>${f.masvs ? `<br><code>${f.masvs.map(esc).join(", ")}</code>` : ""}</td>
  <td>${esc(f.description)}${f.remediation ? `<br><em class="fix">fix: ${esc(f.remediation)}</em>` : ""}</td>
  <td class="threats">${f.threats.map((t) => `<span>${esc(t)}</span>`).join(" ")}</td>
</tr>`;
    })
    .join("\n");
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ARE report — ${esc(report.target.path)}</title>
<style>
  :root { color-scheme: light dark; }
  body { font: 15px/1.5 system-ui, sans-serif; margin: 2rem auto; max-width: 1000px; padding: 0 1rem; }
  h1 { font-size: 1.4rem; margin-bottom: .25rem; }
  h2 { font-size: 1.15rem; margin: 2rem 0 .25rem; }
  .meta { color: #777; margin-bottom: 1.5rem; }
  .score { font-size: 1.1rem; font-weight: 700; margin: 1rem 0; }
  table { border-collapse: collapse; width: 100%; }
  th, td { text-align: left; vertical-align: top; padding: .6rem .5rem; border-bottom: 1px solid #8884; }
  th { font-size: .8rem; text-transform: uppercase; letter-spacing: .04em; color: #888; }
  code { font-size: .85em; color: #888; }
  .sev { color: #fff; border-radius: 4px; padding: .1rem .4rem; font-size: .75rem; font-weight: 700; white-space: nowrap; }
  .fix { color: #2e7d32; }
  .threats span { display: inline-block; background: #8882; border-radius: 4px; padding: .05rem .35rem; font-size: .75rem; margin: .1rem 0; }
</style></head>
<body>
  <h1>ARE — Anti Reverse Engineering report</h1>
  <div class="meta">${esc(report.target.path)}<br>platform=${report.target.platform} · kind=${esc(report.target.kind)} · ${report.modulesRun} module(s) · ${esc(report.generatedAt)}</div>
  <div class="score">Exposure score: ${report.exposureScore} <span style="color:#888;font-weight:400">(lower is better)</span></div>
  <table>
    <thead><tr><th>Severity</th><th>Finding</th><th>Description</th><th>Threats</th></tr></thead>
    <tbody>
${rows || '<tr><td colspan="4">No findings.</td></tr>'}
    </tbody>
  </table>${report.masvs ? masvsHtml(report.masvs) : ""}
</body></html>
`;
}

export const MD_BADGE: Record<Finding["severity"], string> = {
  critical: "🟣 CRITICAL",
  high: "🔴 HIGH",
  medium: "🟠 MEDIUM",
  low: "🔵 LOW",
  info: "⚪ INFO",
};

export function mdCell(s: string): string {
  return s.replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

/**
 * Render a report as GitHub-flavoured Markdown, suitable for a PR comment or
 * `$GITHUB_STEP_SUMMARY`. Gaps first; confirmed defenses are collapsed.
 */
export function toMarkdown(
  report: Report,
  extra?: { suppressed?: number; diff?: { added: number; resolved: number; worsened: number; scoreDelta: number } },
): string {
  const gaps = report.findings.filter((f) => f.severity !== "info");
  const ok = report.findings.filter((f) => f.severity === "info" && !f.inconclusive);
  const unjudged = report.findings.filter((f) => f.severity === "info" && f.inconclusive);
  const lines: string[] = [];
  lines.push(`## ARE report — \`${report.target.path}\``);
  lines.push("");
  lines.push(
    `**Exposure score: ${report.exposureScore}** (lower is better) · platform \`${report.target.platform}\` · kind \`${report.target.kind}\` · ${report.modulesRun} module(s)`,
  );
  if (extra?.diff) {
    const d = extra.diff;
    const sign = d.scoreDelta > 0 ? "+" : "";
    lines.push("");
    lines.push(
      `vs baseline: **${sign}${d.scoreDelta}** score · ${d.added} new · ${d.worsened} worsened · ${d.resolved} resolved`,
    );
  }
  if (extra?.suppressed) lines.push(`\n_${extra.suppressed} finding(s) suppressed by ignore rules._`);
  lines.push("");

  if (gaps.length === 0) {
    lines.push("✅ No gaps found.");
  } else {
    lines.push("| Severity | Finding | Fix |");
    lines.push("|---|---|---|");
    for (const f of gaps) {
      lines.push(
        `| ${MD_BADGE[f.severity]} | **${mdCell(f.title)}**<br><code>${f.id}</code> | ${mdCell(f.remediation ?? "")} |`,
      );
    }
  }
  const collapsed = (summary: string, findings: Finding[]) => {
    if (findings.length === 0) return;
    lines.push("", `<details><summary>${summary}</summary>\n`);
    for (const f of findings) lines.push(`- ${mdCell(f.title)} (\`${f.id}\`)`);
    lines.push("\n</details>");
  };
  collapsed(`${ok.length} defense(s) confirmed`, ok);
  collapsed(`${unjudged.length} check(s) could not judge this target`, unjudged);
  if (report.masvs) lines.push(...masvsMarkdown(report.masvs));
  lines.push("");
  return lines.join("\n");
}
