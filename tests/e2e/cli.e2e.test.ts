import { describe, it, expect, beforeAll } from "vitest";
import { spawnSync, execFileSync } from "node:child_process";
import { mkdtemp, mkdir, writeFile, readFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const cli = path.join(root, "dist/cli/main.js");
const pkg = JSON.parse(await readFile(path.join(root, "package.json"), "utf8"));

function are(args: string[], cwd?: string) {
  const r = spawnSync(process.execPath, [cli, ...args], { cwd, encoding: "utf8" });
  return { code: r.status, out: r.stdout, err: r.stderr };
}

async function app(files: Record<string, string>): Promise<string> {
  const dir = await mkdtemp(path.join(tmpdir(), "are-e2e-"));
  for (const [name, body] of Object.entries(files)) {
    await mkdir(path.dirname(path.join(dir, name)), { recursive: true });
    await writeFile(path.join(dir, name), body);
  }
  return dir;
}

beforeAll(() => {
  // Always build: e2e must test the shipped output, not stale artifacts.
  execFileSync(process.execPath, [path.join(root, "node_modules/typescript/bin/tsc"), "-p", root], { stdio: "inherit" });
  expect(existsSync(cli)).toBe(true);
}, 120_000);

describe("CLI end to end", () => {
  it("reports the package.json version", () => {
    expect(are(["--version"]).out.trim()).toBe(pkg.version);
  });

  it("emits schema-versioned JSON", async () => {
    const dir = await app({ "Main.kt": "fun main() {}\n" });
    const r = are(["diagnose", dir, "-p", "android", "--json"]);
    expect(r.code).toBe(0);
    const j = JSON.parse(r.out);
    expect(j.schemaVersion).toBe(1);
    expect(j.tool.version).toBe(pkg.version);
    expect(j.findings.length).toBeGreaterThan(0);
    expect(typeof j.exposureScore).toBe("number");
  });

  it("exit codes: 1 for a failed gate, 2 for usage errors", async () => {
    const dir = await app({ "Main.kt": "fun main() {}\n" });
    expect(are(["diagnose", dir, "-p", "android", "--fail-on", "high"]).code).toBe(1);
    expect(are(["diagnose", path.join(dir, "nope"), "-p", "android"]).code).toBe(2);
    expect(are(["diagnose", dir, "-p", "android", "--fail-on", "bogus"]).code).toBe(2);
  });

  it("baseline round trip: unchanged passes, a regression fails", async () => {
    const dir = await app({ "Main.kt": "fun main() {}\n" });
    const base = path.join(await mkdtemp(path.join(tmpdir(), "are-base-")), "base.json");
    expect(are(["diagnose", dir, "-p", "android", "--save-baseline", base, "--fail-on", "high"]).code).toBe(0);
    expect(are(["diagnose", dir, "-p", "android", "--baseline", base, "--fail-on", "high"]).code).toBe(0);
    await mkdir(path.join(dir, "app/src/main"), { recursive: true });
    await writeFile(path.join(dir, "app/src/main/AndroidManifest.xml"),
      '<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application android:debuggable="true"/></manifest>');
    expect(are(["diagnose", dir, "-p", "android", "--baseline", base, "--fail-on", "high"]).code).toBe(1);
  });

  it("protect --from-diagnosis emits only gaps and writes WIRING.md", async () => {
    const dir = await app({ "Main.kt": "fun main() {}\n" });
    const out = await mkdtemp(path.join(tmpdir(), "are-out-"));
    const d = path.join(out, "d.json");
    await writeFile(d, are(["diagnose", dir, "-p", "android", "--json"]).out);
    const r = are(["protect", dir, "-p", "android", "--from-diagnosis", d, "-o", path.join(out, "o")]);
    expect(r.code).toBe(0);
    expect(existsSync(path.join(out, "o/WIRING.md"))).toBe(true);
    expect(await readFile(path.join(out, "o/WIRING.md"), "utf8")).toContain("# ARE wiring guide");
  });

  it("init scaffolds config, ignore file and workflow", async () => {
    const dir = await app({});
    expect(are(["init", dir]).code).toBe(0);
    for (const f of ["are.config.json", ".areignore", ".github/workflows/are.yml"]) expect(existsSync(path.join(dir, f))).toBe(true);
  });

  it("setup writes a project-scoped MCP config (never the user's home)", async () => {
    const dir = await app({});
    expect(are(["setup", "claude-code", "--dry-run"], dir).code).toBe(0);
    expect(existsSync(path.join(dir, ".mcp.json"))).toBe(false);
    expect(are(["setup", "claude-code"], dir).code).toBe(0);
    expect(JSON.parse(await readFile(path.join(dir, ".mcp.json"), "utf8")).mcpServers.are.command).toBe("npx");
    expect(are(["setup", "nope"], dir).code).toBe(2);
  });

  it("monitor refuses a non-loopback bind without auth", () => {
    expect(are(["monitor", "-H", "0.0.0.0", "-P", "7993"]).code).toBe(2);
  });
});
