import type { Command } from "commander";
import pc from "picocolors";
import path from "node:path";
import { serveStdio } from "../../mcp/server.js";

export function registerMcp(program: Command): void {
  program
    .command("mcp")
    .description("Run ARE as an MCP server over stdio (for coding agents)")
    .option("--root <dir>", "confine every path the agent supplies to this directory (or set ARE_MCP_ROOT)")
    .option("--print-config", "print an MCP client config snippet and exit")
    .action(async (opts: { root?: string; printConfig?: boolean }) => {
      if (opts.printConfig) {
        const entry = { command: "npx", args: ["-y", "are", "mcp", ...(opts.root ? ["--root", opts.root] : [])] };
        console.log(JSON.stringify({ mcpServers: { are: entry } }, null, 2));
        console.log(pc.gray("\nClaude Code: claude mcp add are -- npx -y are mcp"));
        return;
      }
      // stdout is the protocol channel: all human output must go to stderr.
      console.log = console.error;
      await serveStdio(process.stdin, process.stdout, { root: opts.root ?? process.env.ARE_MCP_ROOT });
    });
}
