import type { Command } from "commander";
import pc from "picocolors";
import path from "node:path";
import { readFile, writeFile } from "node:fs/promises";
import { registry } from "../../core/registry.js";
import { toSarif, toHtml, toMarkdown } from "../../ci/report.js";
import { diagnose, resolveTarget } from "../../engine/engine.js";
import { parseSeverity, ConfigError, type AreConfig } from "../../ci/config.js";
import { evaluateGate, parseBaseline } from "../../ci/gate.js";
import { excludeFromScan } from "../../engine/scan.js";
import { envelope } from "../../core/version.js";
import { toolsFor } from "../../toolbelt/index.js";
import { parsePlatform, printFinding, setup, writeReportFile } from "../shared.js";

export function registerDiagnose(program: Command): void {
  program
    .command("diagnose")
    .description("Scan a target and report how exposed it is to RE tooling")
    .argument("<path>", "path to the app source dir or artifact (.apk/.ipa/.exe/.so/…)")
    .option("-p, --platform <platform>", "target platform (auto-detected for known artifacts)")
    .option("-k, --kind <kind>", "target kind (apk, ipa, source-dir, ...)")
    .option("-c, --config <file>", "path to are.config.json (default: searched in target dir, then cwd)")
    .option("--json", "output the report as JSON")
    .option("--sarif <file>", "write a SARIF 2.1.0 report to <file>")
    .option("--html <file>", "write an HTML report to <file>")
    .option("--markdown <file>", "write a Markdown report (appended if it is $GITHUB_STEP_SUMMARY)")
    .option("--fail-on <severity>", "exit 1 if a finding at/above this severity is present (info|low|medium|high|critical)")
    .option("--max-score <n>", "exit 1 if the exposure score exceeds <n>")
    .option("--baseline <file>", "compare to a saved report; the gate then fails only on regressions")
    .option("--save-baseline <file>", "save this run's report as JSON for later --baseline use (gate is not enforced on this run)")
    .action(
      async (
        targetPath: string,
        opts: {
          platform?: string;
          kind?: string;
          config?: string;
          json?: boolean;
          sarif?: string;
          html?: string;
          markdown?: string;
          failOn?: string;
          maxScore?: string;
          baseline?: string;
          saveBaseline?: string;
        },
      ) => {
        // With --json, stdout must stay machine-readable: chatter goes to stderr.
        const say = opts.json ? console.error : console.log;

        const loaded = await setup(targetPath, opts.config);
        const cfg: AreConfig = loaded.config;
        // Reports/baselines we read or write must never be scanned as evidence.
        excludeFromScan(opts.sarif, opts.html, opts.markdown, opts.saveBaseline, opts.baseline, opts.config);
        const target = await resolveTarget(targetPath, {
          platform: opts.platform ? parsePlatform(opts.platform) : undefined,
          kind: opts.kind,
          config: cfg,
        });
        const { report, suppressed } = await diagnose(registry, target, {
          config: cfg,
          ignore: loaded.ignoreFromFile,
        });

        // Gate settings: flags override config.
        const failOn = opts.failOn ? parseSeverity(opts.failOn) : cfg.failOn;
        let maxScore = cfg.maxScore;
        if (opts.maxScore !== undefined) {
          maxScore = Number(opts.maxScore);
          if (!Number.isFinite(maxScore) || maxScore < 0) throw new ConfigError(`--max-score must be a non-negative number`);
        }
        const baseline = opts.baseline
          ? parseBaseline(await readFile(path.resolve(opts.baseline), "utf8"))
          : undefined;
        const gate = evaluateGate(report, { failOn, maxScore, baseline });

        if (opts.sarif) {
          await writeFile(path.resolve(opts.sarif), JSON.stringify(toSarif(report), null, 2), "utf8");
          say(pc.green(`wrote SARIF report to ${opts.sarif}`));
        }
        if (opts.html) {
          await writeFile(path.resolve(opts.html), toHtml(report), "utf8");
          say(pc.green(`wrote HTML report to ${opts.html}`));
        }
        if (opts.markdown) {
          const d = gate.diff;
          await writeReportFile(
            opts.markdown,
            toMarkdown(report, {
              suppressed: suppressed.length,
              diff: d && {
                added: d.added.length,
                resolved: d.resolved.length,
                worsened: d.worsened.length,
                scoreDelta: d.scoreDelta,
              },
            }),
          );
          say(pc.green(`wrote Markdown report to ${opts.markdown}`));
        }
        if (opts.saveBaseline) {
          await writeFile(path.resolve(opts.saveBaseline), JSON.stringify(envelope(report), null, 2), "utf8");
          say(pc.green(`saved baseline to ${opts.saveBaseline}`));
        }

        if (opts.json) {
          console.log(JSON.stringify(envelope(report), null, 2));
        } else {
          console.log(pc.bold(`\nARE diagnosis — ${target.path}`));
          console.log(pc.gray(`platform=${target.platform} kind=${target.kind} modules=${report.modulesRun}\n`));
          if (report.findings.length === 0) console.log(pc.gray("No findings.\n"));
          else report.findings.forEach(printFinding);
          console.log(
            pc.bold(`Exposure score: ${report.exposureScore}`) +
              pc.gray(`  (lower is better; from ${report.modulesRun} module(s))`),
          );
          if (suppressed.length) console.log(pc.gray(`${suppressed.length} finding(s) suppressed by ignore rules.`));
          if (gate.diff) {
            const d = gate.diff;
            console.log(
              pc.gray(
                `vs baseline: ${d.scoreDelta >= 0 ? "+" : ""}${d.scoreDelta} score, ${d.added.length} new, ${d.worsened.length} worsened, ${d.resolved.length} resolved`,
              ),
            );
          }
          const tools = toolsFor(target.platform);
          if (tools.length > 0) {
            console.log(
              pc.gray(`\nHardening tools for ${target.platform}: ${tools.map((t) => t.name).join(", ")}  (see \`are tools -p ${target.platform}\`)`),
            );
          }
        }

        if (!gate.passed && opts.saveBaseline) {
          // Recording a baseline is not a verdict on the build.
          say(pc.yellow(`gate not enforced while saving a baseline (${gate.reasons.length} issue(s) recorded)`));
        } else if (!gate.passed) {
          for (const r of gate.reasons) console.error(pc.red(`✗ gate failed: ${r}`));
          process.exitCode = 1;
        } else if (failOn || maxScore !== undefined) {
          say(pc.green("✓ gate passed"));
        }
      },
    );
}
