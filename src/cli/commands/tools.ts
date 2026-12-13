import type { Command } from "commander";
import pc from "picocolors";
import { diagnose } from "../../core/engine.js";
import { TOOLBELT, toolsFor } from "../../toolbelt/index.js";
import type { ExternalTool } from "../../toolbelt/index.js";
import { parsePlatform } from "../shared.js";

export function registerTools(program: Command): void {
  program
    .command("tools")
    .description("List external hardening/analysis tools ARE can point you at")
    .option("-p, --platform <platform>", "filter by platform")
    .action((opts: { platform?: string }) => {
      const tools = opts.platform
        ? toolsFor(parsePlatform(opts.platform))
        : TOOLBELT;
      if (tools.length === 0) {
        console.log(pc.gray("No tools match that platform."));
        return;
      }
      const stageColor: Record<string, (s: string) => string> = {
        protect: pc.green,
        diagnose: pc.cyan,
        monitor: pc.magenta,
      };
      const vendorLabel: Record<ExternalTool["vendor"], string> = {
        qusamulab: "qusamulab stack",
        "third-party": "third-party",
        platform: "platform attestation",
      };
      const vendors: ExternalTool["vendor"][] = ["qusamulab", "third-party", "platform"];
      for (const vendor of vendors) {
        const group = tools.filter((t) => t.vendor === vendor);
        if (group.length === 0) continue;
        console.log(pc.bold(pc.underline(`\n${vendorLabel[vendor]}`)));
        for (const t of group) {
          const cost = t.free ? pc.gray("free") : pc.yellow("commercial");
          console.log(
            `${pc.bold(t.name)} ${stageColor[t.stage](`[${t.stage}]`)} ${cost} ${pc.gray(`(${t.platforms.join(", ")})`)}`,
          );
          console.log(`  ${t.summary}`);
          console.log(pc.gray(`  counters: ${t.counters.join(", ")}`));
          console.log(pc.gray(`  modules:  ${t.modules.join(", ")}`));
          console.log(pc.blue(`  ${t.repo}`));
          console.log();
        }
      }
    });
}
