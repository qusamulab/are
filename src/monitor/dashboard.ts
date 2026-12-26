import { summarize, type ThreatEvent } from "./events.js";
import { eventSeverity, findAnomalies } from "./analysis.js";

function esc(s: string): string {
  return s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

/** Minimal self-contained dashboard (no scripts, auto-refresh via meta). */
export function dashboardHtml(events: readonly ThreatEvent[]): string {
  const s = summarize(events);
  const rows = (m: Record<string, number>) =>
    Object.entries(m)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 15)
      .map(([k, n]) => `<tr><td>${esc(k)}</td><td>${n}</td></tr>`)
      .join("");
  const recent = events
    .slice(-25)
    .reverse()
    .map(
      (e) =>
        `<tr><td>${esc(e.ts)}</td><td>${eventSeverity(e)}</td><td>${esc(e.app)}</td><td>${esc(e.module)}</td><td>${esc(e.indicators.join(", "))}</td></tr>`,
    )
    .join("");
  const an = findAnomalies(events)
    .map((a) => `<li>${a.kind}: ${esc(a.key)} — ${a.count} events from ${esc(a.windowStart)}</li>`)
    .join("");
  return `<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="10"><title>ARE monitor</title>
<style>body{font:14px system-ui;margin:2rem;max-width:960px}td,th{padding:2px 10px;text-align:left}</style>
<h1>ARE monitor</h1><p>${s.total} events · ${s.distinctDevices} devices</p>
${an ? `<h2>Anomalies</h2><ul>${an}</ul>` : ""}
<h2>Top indicators</h2><table>${rows(s.byIndicator)}</table>
<h2>By app</h2><table>${rows(s.byApp)}</table>
<h2>Recent</h2><table>${recent}</table>`;
}

