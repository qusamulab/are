import type { Command } from "commander";
import pc from "picocolors";
import { registry } from "../../core/registry.js";
import { parsePlatform } from "../shared.js";

export function registerList(program: Command): void {
  program
    .command("list")
    .description("List available defense modules")
    .option("-p, --platform <platform>", "filter by platform")
    .action((opts: { platform?: string }) => {
      const mods = opts.platform
        ? registry.byPlatform(parsePlatform(opts.platform))
        : registry.all();
      if (mods.length === 0) {
        console.log(pc.gray("No modules registered."));
        return;
      }
      for (const m of mods) {
        console.log(`${pc.bold(m.id)}  ${pc.gray(`(${m.platform})`)}`);
        console.log(`  ${m.description}`);
        console.log(pc.gray(`  threats: ${m.threats.join(", ")}`));
        console.log();
      }
    });
}
