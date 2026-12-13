import type { Severity } from "../core/types.js";
import type { ThreatEvent } from "./events.js";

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

