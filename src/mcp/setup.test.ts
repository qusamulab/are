import { describe, it, expect } from "vitest";
import { mkdtemp, readFile, writeFile, mkdir } from "node:fs/promises";
import { existsSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { clientSpec, setupClient, SetupError } from "./setup.js";

const tmp = () => mkdtemp(path.join(tmpdir(), "are-setup-"));

describe("clientSpec", () => {
  it("resolves per-client files and schema keys", () => {
    const cwd = "/p";
    expect(clientSpec("claude-code", { cwd }).file).toBe("/p/.mcp.json");
    expect(clientSpec("vscode", { cwd }).key).toBe("servers");
    expect(clientSpec("cursor", { cwd }).file).toBe("/p/.cursor/mcp.json");
    expect(clientSpec("claude-desktop", { cwd, home: "/h", platform: "darwin" }).file).toBe("/h/Library/Application Support/Claude/claude_desktop_config.json");
    expect(clientSpec("claude-desktop", { cwd, home: "/h", platform: "linux" }).file).toBe("/h/.config/Claude/claude_desktop_config.json");
  });
});

describe("setupClient", () => {
  it("creates a config, and is idempotent", async () => {
    const cwd = await tmp();
    const spec = clientSpec("claude-code", { cwd });
    const a = await setupClient(spec, { root: "/work" });
    expect(a.action).toBe("created");
    expect(JSON.parse(await readFile(spec.file, "utf8")).mcpServers.are.args).toEqual(["-y", "are", "mcp", "--root", "/work"]);
    expect((await setupClient(spec, { root: "/work" })).action).toBe("unchanged");
  });

  it("preserves other servers and keys, and backs up the original", async () => {
    const cwd = await tmp();
    const spec = clientSpec("cursor", { cwd });
    await mkdir(path.dirname(spec.file), { recursive: true });
    await writeFile(spec.file, JSON.stringify({ theme: "x", mcpServers: { other: { command: "o" } } }));
    const r = await setupClient(spec);
    const j = JSON.parse(await readFile(spec.file, "utf8"));
    expect(j.theme).toBe("x");
    expect(j.mcpServers.other).toEqual({ command: "o" });
    expect(j.mcpServers.are.command).toBe("npx");
    expect(existsSync(r.backup!)).toBe(true);
    expect(JSON.parse(await readFile(r.backup!, "utf8")).mcpServers.are).toBeUndefined();
  });

  it("does not clobber a different existing entry without --force", async () => {
    const cwd = await tmp();
    const spec = clientSpec("claude-code", { cwd });
    await writeFile(spec.file, JSON.stringify({ mcpServers: { are: { command: "mine" } } }));
    expect((await setupClient(spec)).action).toBe("conflict");
    expect(JSON.parse(await readFile(spec.file, "utf8")).mcpServers.are.command).toBe("mine");
    expect((await setupClient(spec, { force: true })).action).toBe("updated");
  });

  it("dry run writes nothing; unparseable files are refused untouched", async () => {
    const cwd = await tmp();
    const spec = clientSpec("claude-code", { cwd });
    const d = await setupClient(spec, { dryRun: true });
    expect(d.action).toBe("created");
    expect(existsSync(spec.file)).toBe(false);
    await writeFile(spec.file, '{ // comment\n "mcpServers": {} }');
    await expect(setupClient(spec)).rejects.toThrow(SetupError);
    expect(await readFile(spec.file, "utf8")).toContain("// comment");
  });
});
