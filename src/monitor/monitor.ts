import { createHmac, timingSafeEqual } from "node:crypto";
import type { Platform, Severity } from "../core/types.js";

/**
 * Monitor — the third ARE pillar (diagnose / protect / **monitor**).
 *
 * The snippets ARE's `protect` emits all end the same way: "report the hit to
 * your server and make the trust decision there." `are monitor` is a minimal
 * reference ingest + aggregation for exactly those reports, so you can see what
 * the client-side checks are firing in the field without first standing up a
 * backend. For production, forward the same events into a real backend such as
 * Kohaku (see the toolbelt).
 *
 * This module holds only the pure logic (validation + aggregation); the HTTP
 * wiring lives in the CLI so it stays trivially testable.
 */

const PLATFORMS = new Set<Platform>([
  "android",
  "ios",
  "windows",
  "macos",
  "web",
  "common",
]);

/** A single runtime detection reported by an instrumented app. */
export interface ThreatEvent {
  /** App identifier (package name / bundle id / host). */
  app: string;
  platform: Platform;
  /** ARE module id that the client check corresponds to, e.g. "android.frida-detection". */
  module: string;
  /** Indicators that fired (as returned by the emitted check functions). */
  indicators: string[];
  /** Optional opaque device/session id for grouping (never PII). */
  deviceId?: string;
  /** Optional app version string. */
  appVersion?: string;
  /** ISO-8601 timestamp; defaulted to receipt time when absent. */
  ts: string;
}

export class EventValidationError extends Error {}

function str(v: unknown): string | undefined {
  return typeof v === "string" && v.length > 0 ? v : undefined;
}

/**
 * Validate and normalise an untrusted payload into a {@link ThreatEvent}.
 * Throws {@link EventValidationError} with a readable message on bad input.
 */
export function parseEvent(raw: unknown, receivedAt: Date = new Date()): ThreatEvent {
  if (typeof raw !== "object" || raw === null) {
    throw new EventValidationError("event must be a JSON object");
  }
  const o = raw as Record<string, unknown>;

  const app = str(o.app);
  if (!app) throw new EventValidationError("`app` is required");

  const platform = o.platform;
  if (typeof platform !== "string" || !PLATFORMS.has(platform as Platform)) {
    throw new EventValidationError(
      `\`platform\` must be one of: ${[...PLATFORMS].join(", ")}`,
    );
  }

  const module = str(o.module);
  if (!module) throw new EventValidationError("`module` is required");

  if (!Array.isArray(o.indicators) || o.indicators.length === 0) {
    throw new EventValidationError("`indicators` must be a non-empty array");
  }
  const indicators = o.indicators.map((i) => {
    if (typeof i !== "string") {
      throw new EventValidationError("`indicators` must be an array of strings");
    }
    return i;
  });

  // Timestamp: accept a provided ISO string, else stamp receipt time.
  let ts = receivedAt.toISOString();
  if (o.ts !== undefined) {
    const provided = str(o.ts);
    const parsed = provided ? Date.parse(provided) : NaN;
    if (Number.isNaN(parsed)) {
      throw new EventValidationError("`ts` must be an ISO-8601 string when provided");
    }
    ts = new Date(parsed).toISOString();
  }

  return {
    app,
    platform: platform as Platform,
    module,
    indicators,
    deviceId: str(o.deviceId),
    appVersion: str(o.appVersion),
    ts,
  };
}

export interface MonitorSummary {
  total: number;
  distinctDevices: number;
  byModule: Record<string, number>;
  byIndicator: Record<string, number>;
  byApp: Record<string, number>;
  byPlatform: Record<string, number>;
  firstTs?: string;
  lastTs?: string;
}

function bump(map: Record<string, number>, key: string): void {
  map[key] = (map[key] ?? 0) + 1;
}

/** Aggregate a batch of events into counts for display. */
export function summarize(events: ThreatEvent[]): MonitorSummary {
  const summary: MonitorSummary = {
    total: events.length,
    distinctDevices: 0,
    byModule: {},
    byIndicator: {},
    byApp: {},
    byPlatform: {},
  };
  const devices = new Set<string>();
  for (const e of events) {
    bump(summary.byModule, e.module);
    bump(summary.byApp, e.app);
    bump(summary.byPlatform, e.platform);
    for (const i of e.indicators) bump(summary.byIndicator, `${e.module}:${i}`);
    if (e.deviceId) devices.add(e.deviceId);
    if (!summary.firstTs || e.ts < summary.firstTs) summary.firstTs = e.ts;
    if (!summary.lastTs || e.ts > summary.lastTs) summary.lastTs = e.ts;
  }
  summary.distinctDevices = devices.size;
  return summary;
}

/** Serialise an event as one JSON Lines record. */
export function toJsonl(event: ThreatEvent): string {
  return JSON.stringify(event);
}

/** Parse a JSON Lines buffer into events, skipping blank lines. */
export function parseJsonl(text: string, receivedAt?: Date): ThreatEvent[] {
  const out: ThreatEvent[] = [];
  for (const line of text.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    out.push(parseEvent(JSON.parse(trimmed), receivedAt));
  }
  return out;
}

/** Render a summary as display lines (most-frequent first within each group). */
export function formatSummary(summary: MonitorSummary): string[] {
  const lines: string[] = [];
  lines.push(`events: ${summary.total}  distinct devices: ${summary.distinctDevices}`);
  if (summary.firstTs && summary.lastTs) {
    lines.push(`window: ${summary.firstTs} → ${summary.lastTs}`);
  }
  const section = (title: string, map: Record<string, number>, limit = 10) => {
    const entries = Object.entries(map).sort((a, b) => b[1] - a[1]).slice(0, limit);
    if (entries.length === 0) return;
    lines.push("");
    lines.push(title);
    for (const [k, n] of entries) lines.push(`  ${String(n).padStart(6)}  ${k}`);
  };
  section("by app", summary.byApp);
  section("by platform", summary.byPlatform);
  section("by module", summary.byModule);
  section("top indicators", summary.byIndicator, 15);
  return lines;
}

// ---------------------------------------------------------------------------
// v0.6 — monitor depth: auth, signed events, severity, anomalies, forwarding,
// dashboard. All pure/injectable so they test without sockets.
// ---------------------------------------------------------------------------

export interface AuthOptions {
  /** Shared bearer token (`Authorization: Bearer <token>`). */
  token?: string;
  /** HMAC secret; requires `X-ARE-Signature: sha256=<hex of HMAC(body)>`. */
  secret?: string;
}

function safeEqual(a: string, b: string): boolean {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

/** Compute the signature header value a client must send for `body`. */
export function signBody(body: string, secret: string): string {
  return "sha256=" + createHmac("sha256", secret).update(body).digest("hex");
}

/**
 * Check a request. Every configured mechanism must pass (token AND signature);
 * with neither configured the ingest is open (loopback-only by default).
 */
export function authorize(
  headers: Record<string, string | string[] | undefined>,
  body: string,
  opts: AuthOptions,
): { ok: true } | { ok: false; reason: string } {
  const h = (k: string) => {
    const v = headers[k];
    return Array.isArray(v) ? v[0] : v;
  };
  if (opts.token) {
    const m = /^Bearer\s+(.+)$/i.exec(h("authorization") ?? "");
    if (!m || !safeEqual(m[1], opts.token)) return { ok: false, reason: "invalid token" };
  }
  if (opts.secret) {
    const sig = h("x-are-signature");
    if (!sig || !safeEqual(sig, signBody(body, opts.secret))) {
      return { ok: false, reason: "invalid signature" };
    }
  }
  return { ok: true };
}

const SEV_ORDER: Severity[] = ["info", "low", "medium", "high", "critical"];

/** Severity of a single event: by what fired, raised a level for multi-signal hits. */
export function eventSeverity(e: ThreatEvent): Severity {
  const id = `${e.module} ${e.indicators.join(" ")}`.toLowerCase();
  let level = 1; // low
  if (/root|jailbreak|emulator|simulator|automation|webdriver/.test(id)) level = 2;
  if (/frida|hook|xposed|substrate|debugger|inject|repackag|tamper|signature|integrity/.test(id)) level = 3;
  if (e.indicators.length >= 3) level += 1;
  return SEV_ORDER[Math.min(level, 4)];
}

export interface Anomaly {
  kind: "device-burst" | "app-spike";
  key: string;
  count: number;
  windowStart: string;
}

export interface AnomalyOptions {
  windowMs?: number;
  deviceThreshold?: number;
  appThreshold?: number;
}

/** Surface devices/apps whose event count in any sliding window exceeds a threshold. */
export function findAnomalies(events: ThreatEvent[], opts: AnomalyOptions = {}): Anomaly[] {
  const windowMs = opts.windowMs ?? 5 * 60_000;
  const deviceT = opts.deviceThreshold ?? 10;
  const appT = opts.appThreshold ?? 50;
  const out: Anomaly[] = [];
  const scan = (kind: Anomaly["kind"], keyOf: (e: ThreatEvent) => string | undefined, limit: number) => {
    const groups = new Map<string, number[]>();
    for (const e of events) {
      const k = keyOf(e);
      if (k) (groups.get(k) ?? groups.set(k, []).get(k)!).push(Date.parse(e.ts));
    }
    for (const [key, times] of groups) {
      times.sort((a, b) => a - b);
      let lo = 0;
      let best = 0;
      let bestStart = 0;
      for (let hi = 0; hi < times.length; hi++) {
        while (times[hi] - times[lo] > windowMs) lo++;
        if (hi - lo + 1 > best) {
          best = hi - lo + 1;
          bestStart = times[lo];
        }
      }
      if (best > limit) out.push({ kind, key, count: best, windowStart: new Date(bestStart).toISOString() });
    }
  };
  scan("device-burst", (e) => e.deviceId, deviceT);
  scan("app-spike", (e) => e.app, appT);
  return out.sort((a, b) => b.count - a.count);
}

export type FetchLike = (
  url: string,
  init: { method: string; headers: Record<string, string>; body: string },
) => Promise<{ ok: boolean; status: number }>;

/** Forward an event to a webhook (e.g. a Kohaku ingest), signed when a secret is set. */
export async function forwardEvent(
  url: string,
  event: ThreatEvent,
  opts: { secret?: string; token?: string; fetchFn?: FetchLike } = {},
): Promise<void> {
  const body = JSON.stringify({ ...event, severity: eventSeverity(event) });
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (opts.token) headers.authorization = `Bearer ${opts.token}`;
  if (opts.secret) headers["x-are-signature"] = signBody(body, opts.secret);
  const f = opts.fetchFn ?? ((u, i) => fetch(u, i));
  const res = await f(url, { method: "POST", headers, body });
  if (!res.ok) throw new Error(`forward failed: HTTP ${res.status}`);
}

function esc(s: string): string {
  return s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}

/** Minimal self-contained dashboard (no scripts, auto-refresh via meta). */
export function dashboardHtml(events: ThreatEvent[]): string {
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
