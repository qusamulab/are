import type { Platform } from "../core/types.js";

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

