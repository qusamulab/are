import { describe, it, expect, beforeAll } from "vitest";
import { spawn, execFileSync } from "node:child_process";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const cli = path.join(root, "dist/cli/main.js");

beforeAll(() => {
  execFileSync(process.execPath, [path.join(root, "node_modules/typescript/bin/tsc"), "-p", root], { stdio: "inherit" });
}, 120_000);

/** Talk to the real `are mcp` process over stdio. */
async function session(requests: object[]): Promise<any[]> {
  const child = spawn(process.execPath, [cli, "mcp"], { stdio: ["pipe", "pipe", "pipe"] });
  let out = "";
  child.stdout.on("data", (d) => (out += d));
  for (const r of requests) child.stdin.write(JSON.stringify(r) + "\n");
  child.stdin.end();
  await new Promise((res) => child.on("close", res));
  return out.split("\n").filter(Boolean).map((l) => JSON.parse(l)); // every stdout line must be valid JSON-RPC
}

describe("are mcp over real stdio", () => {
  it("initialize → tools/list → tools/call, with a clean stdout", async () => {
    const d = await mkdtemp(path.join(tmpdir(), "are-mcp-e2e-"));
    await writeFile(path.join(d, "Main.kt"), "fun main() {}\n");
    const replies = await session([
      { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "0" } } },
      { jsonrpc: "2.0", method: "notifications/initialized" },
      { jsonrpc: "2.0", id: 2, method: "tools/list" },
      { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "are_diagnose", arguments: { path: d, platform: "android" } } },
    ]);
    expect(replies.map((r) => r.id)).toEqual([1, 2, 3]);
    expect(replies[1].result.tools.length).toBeGreaterThanOrEqual(6);
    const report = JSON.parse(replies[2].result.content[0].text);
    expect(report.findings.length).toBeGreaterThan(0);
  });
});
