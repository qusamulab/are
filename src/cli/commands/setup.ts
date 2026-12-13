import type { Command } from "commander";
import path from "node:path";
import pc from "picocolors";
import { CLIENTS, clientSpec, setupClient, SetupError, type Client } from "../../mcp/setup.js";

export function registerSetup(program: Command): void {
  program
    .command("setup")
    .description("Register the ARE MCP server with an agent client (merges one entry into its JSON config)")
    .argument("[client]", `one of: ${CLIENTS.join(", ")}`, "claude-code")
    .option("--root <dir>", "confine every path the agent supplies to this directory")
    .option("--command <cmd>", "launch command (default: npx -y are mcp)")
    .option("--dry-run", "show the resulting config without writing")
    .option("--force", "replace an existing, different `are` entry")
    .action(async (client: string, opts: { root?: string; command?: string; dryRun?: boolean; force?: boolean }) => {
      if (!(CLIENTS as string[]).includes(client)) throw new SetupError(`Unknown client "${client}". Use one of: ${CLIENTS.join(", ")}`);
      const spec = clientSpec(client as Client, { cwd: process.cwd() });
      // `--command "node /abs/dist/cli/main.js"` pins a local build.
      const parts = opts.command?.split(/\s+/).filter(Boolean);
      const result = await setupClient(spec, {
        root: opts.root ? path.resolve(opts.root) : undefined,
        command: parts?.[0],
        args: parts ? [...parts.slice(1), "mcp"] : undefined,
        dryRun: opts.dryRun,
        force: opts.force,
      });
      if (result.action === "conflict") {
        console.error(pc.yellow(`${result.file} already has a different "are" entry; re-run with --force to replace it.`));
        process.exitCode = 1;
        return;
      }
      if (opts.dryRun) {
        console.log(pc.bold(`would write ${result.file} (${spec.scope} scope):\n`));
        console.log(result.content);
        return;
      }
      console.log(pc.green(`${result.action} ${result.file}`) + (result.backup ? pc.gray(`  (backup: ${result.backup})`) : ""));
      if (result.action !== "unchanged") console.log(pc.gray("Restart the client so it picks up the server."));
    });
}
