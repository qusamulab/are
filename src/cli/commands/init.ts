import type { Command } from "commander";
import pc from "picocolors";
import path from "node:path";
import { diagnose } from "../../core/engine.js";
import { runInit } from "../../ci/init.js";
import { parsePlatform } from "../shared.js";

export function registerInit(program: Command): void {
  program
    .command("init")
    .description("Scaffold are.config.json, .areignore and a GitHub Actions workflow")
    .argument("[dir]", "project directory", ".")
    .option("-p, --platform <platform>", "pin the platform in the config")
    .option("-a, --artifact <path>", "what the CI job should diagnose", ".")
    .option("--force", "overwrite existing files")
    .option("--dry-run", "show what would be written")
    .action(async (dir: string, opts: { platform?: string; artifact: string; force?: boolean; dryRun?: boolean }) => {
      const result = await runInit(path.resolve(dir), {
        platform: opts.platform ? parsePlatform(opts.platform) : undefined,
        artifactHint: opts.artifact,
        force: opts.force,
        dryRun: opts.dryRun,
      });
      for (const f of result.written) console.log(pc.green(`${opts.dryRun ? "would write" : "wrote"} ${f}`));
      for (const f of result.skipped) console.log(pc.yellow(`skipped ${f} (exists; use --force)`));
      if (!opts.dryRun && result.written.length) {
        console.log(pc.gray("\nNext: edit are.config.json, then run `are diagnose <artifact>`."));
      }
    });
}
