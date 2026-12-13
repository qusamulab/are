import type { Command } from "commander";
import pc from "picocolors";
import path from "node:path";
import { readFile } from "node:fs/promises";
import { registry } from "../../core/registry.js";
import { diagnose, resolveTarget, selectModules } from "../../engine/engine.js";
import { gapModuleIds, parseDiagnosisReport } from "../../protect/wiring.js";
import { selectProtectModules, runProtect, ProtectSelectionError } from "../../protect/plan.js";
import { parsePlatform, setup } from "../shared.js";

export function registerProtect(program: Command): void {
  program
    .command("protect")
    .description("Emit hardening for a target using one or more modules")
    .argument("<path>", "path to the app source dir or artifact")
    .option("-p, --platform <platform>", "target platform (auto-detected for known artifacts)")
    .option("-k, --kind <kind>", "target kind")
    .option("-c, --config <file>", "path to are.config.json")
    .option("-m, --module <id>", "run only this module (default: all applicable with protect)")
    .option("--only-missing", "emit only for modules whose diagnosis found a gap")
    .option("--from-diagnosis <file>", "emit only for modules with gaps in a saved `are diagnose --json` report (no re-scan)")
    .option("-o, --out <dir>", "output directory for generated hardening", ".are-out")
    .option("--dry-run", "describe actions without writing files")
    .action(
      async (
        targetPath: string,
        opts: {
          platform?: string;
          kind?: string;
          config?: string;
          module?: string;
          onlyMissing?: boolean;
          fromDiagnosis?: string;
          out: string;
          dryRun?: boolean;
        },
      ) => {
        const loaded = await setup(targetPath, opts.config);
        const target = await resolveTarget(targetPath, {
          platform: opts.platform ? parsePlatform(opts.platform) : undefined,
          kind: opts.kind,
          config: loaded.config,
        });
        let gaps: Set<string> | undefined;
        if (opts.onlyMissing) {
          const { report } = await diagnose(registry, target, { config: loaded.config, ignore: loaded.ignoreFromFile });
          gaps = gapModuleIds(report.findings);
        }
        if (opts.fromDiagnosis) {
          const fromFile = gapModuleIds(parseDiagnosisReport(await readFile(path.resolve(opts.fromDiagnosis), "utf8")));
          gaps = gaps ? new Set([...gaps].filter((id) => fromFile.has(id))) : fromFile;
        }
        let modules;
        try {
          modules = selectProtectModules(selectModules(registry, target, loaded.config), { module: opts.module, gaps });
        } catch (e) {
          if (!(e instanceof ProtectSelectionError)) throw e;
          console.error(pc.red(e.message));
          process.exitCode = 1;
          return;
        }
        if (gaps) console.log(pc.gray(`${modules.length} module(s) have gaps to fix.\n`));
        if (modules.length === 0) {
          console.log(pc.gray("No protect-capable modules apply to this target."));
          return;
        }
        const run = await runProtect(target, modules, {
          outDir: opts.out,
          dryRun: opts.dryRun,
          onResult(result) {
            console.log(`${pc.bold(result.moduleId)}: ${result.summary}`);
            for (const w of result.written) console.log(pc.green(`  wrote ${w}`));
            for (const step of result.manualSteps ?? []) console.log(pc.yellow(`  todo: ${step}`));
            console.log();
          },
        });
        if (run.wiringGuide) console.log(pc.bold(`Wiring guide: ${run.wiringGuide}`));
      },
    );
}
