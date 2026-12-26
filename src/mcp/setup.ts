import { mkdir, readFile, writeFile, copyFile, stat } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { UserError } from "../core/errors.js";

/**
 * `are setup`: register the ARE MCP server with an agent client by merging one
 * entry into that client's JSON config. Existing entries are preserved, the old
 * file is backed up, and `dryRun` shows the result without touching anything.
 */

export type Client = "claude-code" | "cursor" | "vscode" | "claude-desktop";
export const CLIENTS: Client[] = ["claude-code", "cursor", "vscode", "claude-desktop"];

export interface ClientSpec {
  client: Client;
  /** Config file for the given scope. */
  file: string;
  /** Top-level key that holds the server map. */
  key: "mcpServers" | "servers";
  scope: "project" | "user";
}

export class SetupError extends UserError {}

export function clientSpec(client: Client, opts: { cwd: string; home?: string; platform?: NodeJS.Platform }): ClientSpec {
  const home = opts.home ?? os.homedir();
  const platform = opts.platform ?? process.platform;
  switch (client) {
    case "claude-code":
      return { client, file: path.join(opts.cwd, ".mcp.json"), key: "mcpServers", scope: "project" };
    case "cursor":
      return { client, file: path.join(opts.cwd, ".cursor", "mcp.json"), key: "mcpServers", scope: "project" };
    case "vscode":
      return { client, file: path.join(opts.cwd, ".vscode", "mcp.json"), key: "servers", scope: "project" };
    case "claude-desktop": {
      const file =
        platform === "darwin"
          ? path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json")
          : platform === "win32"
            ? path.join(process.env.APPDATA ?? path.join(home, "AppData", "Roaming"), "Claude", "claude_desktop_config.json")
            : path.join(home, ".config", "Claude", "claude_desktop_config.json");
      return { client, file, key: "mcpServers", scope: "user" };
    }
  }
}

export interface SetupOptions {
  root?: string;
  /** Pin a command instead of `npx -y are` (e.g. a local build). */
  command?: string;
  args?: string[];
  dryRun?: boolean;
  /** Overwrite an existing, different `are` entry. */
  force?: boolean;
}

export interface SetupResult {
  file: string;
  action: "created" | "updated" | "unchanged" | "conflict";
  backup?: string;
  /** The JSON that is (or, in a dry run, would be) written. */
  content: string;
}

export function serverEntry(opts: SetupOptions): Record<string, unknown> {
  const args = opts.args ?? ["-y", "are", "mcp"];
  return { command: opts.command ?? "npx", args: [...args, ...(opts.root ? ["--root", opts.root] : [])] };
}

export async function setupClient(spec: ClientSpec, opts: SetupOptions = {}): Promise<SetupResult> {
  let existing: Record<string, unknown> = {};
  let existed = false;
  try {
    const text = await readFile(spec.file, "utf8");
    existed = true;
    try {
      const parsed: unknown = text.trim() ? JSON.parse(text) : {};
      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) throw new Error("not an object");
      existing = parsed as Record<string, unknown>;
    } catch {
      // Never overwrite a file we can't parse: it may be JSON-with-comments the user cares about.
      throw new SetupError(`${spec.file} is not plain JSON; add the entry by hand (see \`are mcp --print-config\`).`);
    }
  } catch (e) {
    if (e instanceof SetupError) throw e;
    if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw new SetupError(`cannot read ${spec.file}: ${(e as Error).message}`);
  }

  const servers = (existing[spec.key] ?? {}) as Record<string, unknown>;
  if (typeof servers !== "object" || servers === null || Array.isArray(servers)) {
    throw new SetupError(`"${spec.key}" in ${spec.file} is not an object.`);
  }
  const entry = serverEntry(opts);
  const prev = servers.are;
  const merged = { ...existing, [spec.key]: { ...servers, are: entry } };
  const content = JSON.stringify(merged, null, 2) + "\n";

  if (prev !== undefined && JSON.stringify(prev) === JSON.stringify(entry)) return { file: spec.file, action: "unchanged", content };
  if (prev !== undefined && !opts.force) return { file: spec.file, action: "conflict", content };
  if (opts.dryRun) return { file: spec.file, action: existed ? "updated" : "created", content };

  await mkdir(path.dirname(spec.file), { recursive: true });
  let backup: string | undefined;
  if (existed && (await stat(spec.file)).isFile()) {
    backup = `${spec.file}.are-backup`;
    await copyFile(spec.file, backup);
  }
  await writeFile(spec.file, content, "utf8");
  return { file: spec.file, action: existed ? "updated" : "created", backup, content };
}
