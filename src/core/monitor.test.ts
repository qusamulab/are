import { describe, it, expect } from "vitest";
import {
  parseEvent,
  parseJsonl,
  summarize,
  formatSummary,
  toJsonl,
  EventValidationError,
} from "./monitor.js";

const valid = {
  app: "com.example.app",
  platform: "android",
  module: "android.frida-detection",
  indicators: ["frida-in-maps", "frida-port-27042"],
  deviceId: "dev-1",
  ts: "2026-01-01T00:00:00.000Z",
};

describe("parseEvent", () => {
  it("accepts and normalises a valid event", () => {
    const e = parseEvent(valid);
    expect(e.app).toBe("com.example.app");
    expect(e.platform).toBe("android");
    expect(e.indicators).toHaveLength(2);
    expect(e.ts).toBe("2026-01-01T00:00:00.000Z");
  });

  it("stamps receipt time when ts is absent", () => {
    const at = new Date("2030-05-05T10:00:00.000Z");
    const { ts, ...rest } = valid;
    const e = parseEvent(rest, at);
    expect(e.ts).toBe("2030-05-05T10:00:00.000Z");
  });

  it("rejects bad input", () => {
    expect(() => parseEvent(null)).toThrow(EventValidationError);
    expect(() => parseEvent({ ...valid, app: "" })).toThrow(/app/);
    expect(() => parseEvent({ ...valid, platform: "nintendo" })).toThrow(/platform/);
    expect(() => parseEvent({ ...valid, module: undefined })).toThrow(/module/);
    expect(() => parseEvent({ ...valid, indicators: [] })).toThrow(/indicators/);
    expect(() => parseEvent({ ...valid, indicators: [1, 2] })).toThrow(/strings/);
    expect(() => parseEvent({ ...valid, ts: "not-a-date" })).toThrow(/ts/);
  });
});

describe("summarize", () => {
  it("aggregates counts, distinct devices and time window", () => {
    const events = [
      parseEvent(valid),
      parseEvent({ ...valid, deviceId: "dev-2", ts: "2026-01-02T00:00:00.000Z" }),
      parseEvent({
        ...valid,
        module: "android.root-detection",
        indicators: ["su-binary"],
        deviceId: "dev-1",
        ts: "2026-01-03T00:00:00.000Z",
      }),
    ];
    const s = summarize(events);
    expect(s.total).toBe(3);
    expect(s.distinctDevices).toBe(2);
    expect(s.byModule["android.frida-detection"]).toBe(2);
    expect(s.byModule["android.root-detection"]).toBe(1);
    expect(s.byApp["com.example.app"]).toBe(3);
    expect(s.byIndicator["android.root-detection:su-binary"]).toBe(1);
    expect(s.firstTs).toBe("2026-01-01T00:00:00.000Z");
    expect(s.lastTs).toBe("2026-01-03T00:00:00.000Z");
  });

  it("handles an empty batch", () => {
    const s = summarize([]);
    expect(s.total).toBe(0);
    expect(s.firstTs).toBeUndefined();
    expect(formatSummary(s)[0]).toContain("events: 0");
  });
});

describe("jsonl round-trip", () => {
  it("serialises and reparses events, skipping blank lines", () => {
    const e = parseEvent(valid);
    const text = `${toJsonl(e)}\n\n${toJsonl(e)}\n`;
    const back = parseJsonl(text);
    expect(back).toHaveLength(2);
    expect(back[0].app).toBe("com.example.app");
  });
});
