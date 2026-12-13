import { describe, it, expect } from "vitest";
import { mkdtemp, writeFile, readdir } from "node:fs/promises";
import { existsSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import { handleMessage, serveStdio, TOOLS } from "./server.js";

const call = (name: string, args: object, opts = {}, id = 1) =>
  handleMessage({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } }, opts) as Promise<any>;
const text = (r: any) => r.result.content[0].text as string;

async function app() {
  const d = await mkdtemp(path.join(tmpdir(), "are-mcp-"));
  await writeFile(path.join(d, "Main.kt"), "fun main() {}\n");
  return d;
}

describe("mcp protocol", () => {
  it("negotiates protocol version and advertises tools", async () => {
    const r: any = await handleMessage({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05" } });
    expect(r.result.protocolVersion).toBe("2024-11-05");
    expect(r.result.serverInfo.name).toBe("are");
    const l: any = await handleMessage({ jsonrpc: "2.0", id: 2, method: "tools/list" });
    expect(l.result.tools.map((t: any) => t.name)).toEqual(TOOLS.map((t) => t.name));
    expect(l.result.tools.every((t: any) => t.inputSchema && t.annotations)).toBe(true);
  });
  it("notifications get no reply; unknown methods error", async () => {
    expect(await handleMessage({ jsonrpc: "2.0", method: "notifications/initialized" })).toBeNull();
    expect(((await handleMessage({ jsonrpc: "2.0", id: 3, method: "nope" })) as any).error.code).toBe(-32601);
    expect(((await handleMessage({ foo: 1 })) as any).error.code).toBe(-32600);
  });
});

describe("mcp tools", () => {
  it("diagnoses and returns a schema-versioned report; tool errors are isError results", async () => {
    const d = await app();
    const j = JSON.parse(text(await call("are_diagnose", { path: d, platform: "android", failOn: "high" })));
    expect(j.schemaVersion).toBe(1);
    expect(j.gate.passed).toBe(false);
    const bad = await call("are_diagnose", { path: path.join(d, "missing"), platform: "android" });
    expect(bad.result.isError).toBe(true);
    expect((await call("are_diagnose", {})).result.isError).toBe(true);
  });
  it("protect is a dry run by default and writes only when asked", async () => {
    const d = await app();
    const dry = JSON.parse(text(await call("are_protect", { path: d, platform: "android", module: "android.root-detection" }, { cwd: d })));
    expect(dry.dryRun).toBe(true);
    expect(existsSync(path.join(d, ".are-out"))).toBe(false);
    const real = JSON.parse(text(await call("are_protect", { path: d, platform: "android", module: "android.root-detection", dryRun: false }, { cwd: d })));
    expect(real.modules[0].written.length).toBeGreaterThan(0);
    expect(existsSync(path.join(d, ".are-out/WIRING.md"))).toBe(true);
  });
  it("confines paths to the root and refuses output escapes", async () => {
    const d = await app();
    const outside = await mkdtemp(path.join(tmpdir(), "are-out-"));
    expect((await call("are_diagnose", { path: outside, platform: "android" }, { root: d, cwd: d })).result.isError).toBe(true);
    const esc = await call("are_protect", { path: d, platform: "android", outDir: "../escape", dryRun: false }, { cwd: d });
    expect(esc.result.isError).toBe(true);
    expect(text(esc)).toMatch(/outside the allowed root/);
    expect(await readdir(path.dirname(d)).then((x) => x.includes("escape"))).toBe(false);
  });
  it("lists modules and tools", async () => {
    const mods = JSON.parse(text(await call("are_list_modules", { platform: "android" })));
    expect(mods.some((m: any) => m.id === "android.play-integrity")).toBe(true);
    const tools = JSON.parse(text(await call("are_tools", { module: "common.go-exposure" })));
    expect(tools.map((t: any) => t.key)).toContain("garble");
  });
});

describe("stdio framing", () => {
  it("answers requests line by line, in order, and reports parse errors", async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    const lines: any[] = [];
    output.on("data", (c) => c.toString().split("\n").filter(Boolean).forEach((l: string) => lines.push(JSON.parse(l))));
    const done = serveStdio(input, output);
    input.write('{"jsonrpc":"2.0","id":1,"method":"ping"}\n');
    input.write("not json\n");
    input.write('{"jsonrpc":"2.0","id":2,"method":"tools/list"}\n');
    input.end();
    await done;
    expect(lines.map((l) => l.id)).toEqual([1, null, 2]);
    expect(lines[1].error.code).toBe(-32700);
  });
});
