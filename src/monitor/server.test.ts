import { afterEach, describe, expect, it } from "vitest";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { createMonitorServer, signBody, type MonitorServer, type MonitorServerOptions, type ThreatEvent } from "./index.js";

const event = { app: "com.example.アプリ", platform: "android", module: "android.frida-detection", indicators: ["frida-in-maps"] };

let monitor: MonitorServer | undefined;
afterEach(() => {
  monitor?.server.closeAllConnections();
  monitor?.server.close();
});

async function start(opts: Partial<MonitorServerOptions> = {}) {
  const stored: ThreatEvent[] = [];
  monitor = createMonitorServer({ onEvent: async (e) => void stored.push(e), ...opts });
  await new Promise<void>((r) => monitor!.server.listen(0, "127.0.0.1", r));
  return { stored, port: (monitor.server.address() as AddressInfo).port };
}

/** Send a request whose body arrives as the given separate chunks. */
function send(port: number, method: string, path = "/", chunks: Buffer[] = [], headers: Record<string, string> = {}) {
  return new Promise<{ status: number; body: string }>((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, method, path, headers }, (res) => {
      const parts: Buffer[] = [];
      res.on("data", (c) => parts.push(c));
      res.on("end", () => resolve({ status: res.statusCode!, body: Buffer.concat(parts).toString("utf8") }));
    });
    req.on("error", reject);
    (async () => {
      for (const c of chunks) {
        req.write(c);
        await new Promise((r) => setTimeout(r, 30)); // force separate reads on the server
      }
      req.end();
    })();
  });
}
const json = (v: unknown) => [Buffer.from(JSON.stringify(v))];

describe("monitor server", () => {
  it("stores a valid event before accepting it, and counts it", async () => {
    const { port, stored } = await start();
    expect(await send(port, "POST", "/", json(event))).toEqual({ status: 202, body: '{"ok":true}' });
    expect(stored).toMatchObject([event]);
    expect((await send(port, "GET")).body).toContain("received so far: 1");
  });

  it("accepts a signed body whose multi-byte character is split across chunks", async () => {
    const { port, stored } = await start({ secret: "s" });
    const text = JSON.stringify(event);
    const body = Buffer.from(text);
    const cut = body.indexOf(Buffer.from("ア")) + 1;
    const res = await send(port, "POST", "/", [body.subarray(0, cut), body.subarray(cut)], { "x-are-signature": signBody(text, "s") });
    expect(res.status).toBe(202);
    expect(stored[0].app).toBe(event.app);
  });

  it("rejects bad signatures, malformed events, oversized bodies and other methods", async () => {
    const { port, stored } = await start({ secret: "s" });
    expect((await send(port, "POST", "/", json(event), { "x-are-signature": "sha256=00" })).status).toBe(401);
    const signed = (text: string) => ({ "x-are-signature": signBody(text, "s") });
    expect(await send(port, "POST", "/", [Buffer.from("{")], signed("{"))).toEqual({ status: 400, body: '{"error":"invalid JSON"}' });
    expect((await send(port, "POST", "/", json({}), signed("{}"))).body).toContain("`app` is required");
    expect((await send(port, "POST", "/", [Buffer.alloc(1_000_001, 0x20)])).status).toBe(413);
    expect((await send(port, "PUT")).status).toBe(405);
    expect(stored).toEqual([]);
  });

  it("answers 500, not 400, when a valid event can't be stored", async () => {
    const { port } = await start({ onEvent: () => Promise.reject(new Error("disk full")) });
    expect((await send(port, "POST", "/", json(event))).status).toBe(500);
    expect((await send(port, "GET")).body).toContain("received so far: 0");
  });

  it("puts the dashboard behind the token", async () => {
    const { port } = await start({ token: "t" });
    expect((await send(port, "GET", "/dashboard")).status).toBe(401);
    const ok = await send(port, "GET", "/dashboard", [], { authorization: "Bearer t" });
    expect(ok.status).toBe(200);
    expect(ok.body).toContain("<h1>ARE monitor</h1>");
  });
});
