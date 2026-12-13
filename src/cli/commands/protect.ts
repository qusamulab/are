import type { Command } from "commander";
import pc from "picocolors";
import path from "node:path";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { registry } from "../../core/registry.js";
import { diagnose, resolveTarget, selectModules } from "../../core/engine.js";
import { gapModuleIds, parseDiagnosisReport, renderWiringGuide } from "../../protect/wiring.js";
import type { ProtectResult } from "../../core/types.js";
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
        let modules = selectModules(registry, target, loaded.config).filter((m) => m.protect);
        if (opts.module) {
          modules = modules.filter((m) => m.id === opts.module);
          if (modules.length === 0) {
            console.error(pc.red(`No applicable protect-capable module with id "${opts.module}".`));
            process.exitCode = 1;
            return;
          }
        }
        if (opts.onlyMissing) {
          const { report } = await diagnose(registry, target, { config: loaded.config, ignore: loaded.ignoreFromFile });
          const gapModules = new Set(
            report.findings.filter((f) => f.severity !== "info").map((f) => f.id.split(".").slice(0, 2).join(".")),
          );
          modules = modules.filter((m) => gapModules.has(m.id));
          console.log(pc.gray(`--only-missing: ${modules.length} module(s) have gaps to fix.\n`));
        }
        if (opts.fromDiagnosis) {
          const text = await readFile(path.resolve(opts.fromDiagnosis), "utf8");
          const gaps = gapModuleIds(parseDiagnosisReport(text));
          modules = modules.filter((m) => gaps.has(m.id));
          console.log(pc.gray(`--from-diagnosis: ${modules.length} module(s) have gaps to fix.\n`));
        }
        if (modules.length === 0) {
          console.log(pc.gray("No protect-capable modules apply to this target."));
          return;
        }
        const results: ProtectResult[] = [];
        for (const m of modules) {
          const result = await m.protect!(target, { outDir: opts.out, dryRun: opts.dryRun });
          results.push(result);
          console.log(`${pc.bold(result.moduleId)}: ${result.summary}`);
          for (const w of result.written) console.log(pc.green(`  wrote ${w}`));
          for (const step of result.manualSteps ?? []) console.log(pc.yellow(`  todo: ${step}`));
          console.log();
        }
        if (!opts.dryRun) {
          const names = Object.fromEntries(modules.map((m) => [m.id, m.name]));
          const guide = path.resolve(opts.out, "WIRING.md");
          await mkdir(path.dirname(guide), { recursive: true });
          await writeFile(guide, renderWiringGuide(target, results, names), "utf8");
          console.log(pc.bold(`Wiring guide: ${guide}`));
        }
      },
    );
}
