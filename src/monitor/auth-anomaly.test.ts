import { describe, it, expect } from "vitest";
import {
  authorize, signBody, eventSeverity, findAnomalies, forwardEvent, dashboardHtml,
  type ThreatEvent, type FetchLike,
} from "./monitor.js";

const ev = (o: Partial<ThreatEvent> = {}): ThreatEvent => ({
  app: "a", platform: "android", module: "android.frida-detection",
  indicators: ["frida-in-maps"], ts: "2026-01-01T00:00:00.000Z", ...o,
});

describe("monitor auth", () => {
  it("open when nothing configured", () => {
    expect(authorize({}, "x", {}).ok).toBe(true);
  });
  it("requires matching bearer token", () => {
    expect(authorize({}, "x", { token: "t" }).ok).toBe(false);
    expect(authorize({ authorization: "Bearer bad" }, "x", { token: "t" }).ok).toBe(false);
    expect(authorize({ authorization: "Bearer t" }, "x", { token: "t" }).ok).toBe(true);
  });
  it("verifies HMAC signature over the body", () => {
    const sig = signBody("body", "s");
    expect(authorize({ "x-are-signature": sig }, "body", { secret: "s" }).ok).toBe(true);
    expect(authorize({ "x-are-signature": sig }, "tampered", { secret: "s" }).ok).toBe(false);
  });
  it("requires both when both configured", () => {
    const sig = signBody("b", "s");
    expect(authorize({ "x-are-signature": sig }, "b", { token: "t", secret: "s" }).ok).toBe(false);
    expect(authorize({ authorization: "Bearer t", "x-are-signature": sig }, "b", { token: "t", secret: "s" }).ok).toBe(true);
  });
});

describe("severity & anomalies", () => {
  it("scores hooking higher than emulator, multi-signal raises a level", () => {
    expect(eventSeverity(ev())).toBe("high");
    expect(eventSeverity(ev({ module: "android.emulator-detection", indicators: ["qemu"] }))).toBe("medium");
    expect(eventSeverity(ev({ indicators: ["a", "b", "c"] }))).toBe("critical");
  });
  it("flags a device burst within the window only", () => {
    const burst = Array.from({ length: 12 }, (_, i) =>
      ev({ deviceId: "d1", ts: new Date(Date.UTC(2026, 0, 1, 0, 0, i)).toISOString() }));
    const spread = Array.from({ length: 12 }, (_, i) =>
      ev({ deviceId: "d2", ts: new Date(Date.UTC(2026, 0, 1, i, 0, 0)).toISOString() }));
    const a = findAnomalies([...burst, ...spread]);
    expect(a.map((x) => x.key)).toEqual(["d1"]);
    expect(a[0].count).toBe(12);
  });
});

describe("forwarding & dashboard", () => {
  it("posts a signed event with severity", async () => {
    let seen: { headers: Record<string, string>; body: string } | undefined;
    const fetchFn: FetchLike = async (_u, i) => { seen = i; return { ok: true, status: 200 }; };
    await forwardEvent("http://x", ev(), { secret: "s", token: "t", fetchFn });
    expect(JSON.parse(seen!.body).severity).toBe("high");
    expect(seen!.headers["x-are-signature"]).toBe(signBody(seen!.body, "s"));
    expect(seen!.headers.authorization).toBe("Bearer t");
  });
  it("throws on non-2xx", async () => {
    await expect(forwardEvent("http://x", ev(), { fetchFn: async () => ({ ok: false, status: 500 }) })).rejects.toThrow(/500/);
  });
  it("dashboard escapes event content", () => {
    expect(dashboardHtml([ev({ app: "<script>x</script>" })])).not.toContain("<script>x");
  });
});
