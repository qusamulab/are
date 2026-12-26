import type { Command } from "commander";
import pc from "picocolors";
import path from "node:path";
import { readFile, writeFile } from "node:fs/promises";
import { registry } from "../../core/registry.js";
import { masvsLine, toSarif, toHtml, toMarkdown } from "../../ci/report.js";
import { diagnose, resolveTarget } from "../../engine/engine.js";
import { parseSeverity, ConfigError, type AreConfig } from "../../ci/config.js";
import { evaluateGate, parseBaseline, type GateResult } from "../../ci/gate.js";
import { envelope } from "../../core/version.js";
import { toolsFor } from "../../toolbelt/index.js";
import { capturePinningFindings } from "../../verify/pinning.js";
import type { Finding, Report, Severity, Target } from "../../core/types.js";
import { parsePlatform, printFinding, setup, writeReportFile } from "../shared.js";

interface DiagnoseFlags {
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
  capture?: string;
  host?: string[];
}

export function registerDiagnose(program: Command): void {
  program
    .command("diagnose")
    .description("Scan a target and report how exposed it is to RE tooling")
    .argument("<path>", "path to the app source dir or artifact (.apk/.ipa/.hap/.exe/.so/firmware/…)")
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
    .option("--capture <file>", "add certificate-pinning evidence from a pcap/pcapng recorded through an intercepting proxy")
    .option("--host <pattern...>", "with --capture: only judge TLS connections to these hosts (`*` wildcard)")
    .action(async (targetPath: string, opts: DiagnoseFlags) => {
      // With --json, stdout must stay machine-readable: chatter goes to stderr.
      const say = opts.json ? console.error : console.log;

      const project = await setup(targetPath, opts.config);
      const cfg: AreConfig = project.config;
      const target = await resolveTarget(targetPath, {
        platform: opts.platform ? parsePlatform(opts.platform) : undefined,
        kind: opts.kind,
        config: cfg,
      });
      const extraFindings = opts.capture
        ? await capturePinningFindings(path.resolve(opts.capture), target.platform, { hosts: opts.host })
        : [];
      const { report, suppressed } = await diagnose(registry, target, {
        config: cfg,
        ignore: project.ignoreFromFile,
        // Reports/baselines we read or write must never be scanned as evidence.
        exclude: [opts.sarif, opts.html, opts.markdown, opts.saveBaseline, opts.baseline, opts.config, opts.capture],
        extraFindings,
      });

      const gateOpts = await gateOptions(opts, cfg);
      const gate = evaluateGate(report, gateOpts);
      await writeOutputs(opts, report, suppressed.length, gate, say);

      if (opts.json) console.log(JSON.stringify(envelope(report), null, 2));
      else printReport(target, report, suppressed, gate);

      if (!gate.passed && opts.saveBaseline) {
        // Recording a baseline is not a verdict on the build.
        say(pc.yellow(`gate not enforced while saving a baseline (${gate.reasons.length} issue(s) recorded)`));
      } else if (!gate.passed) {
        for (const r of gate.reasons) console.error(pc.red(`✗ gate failed: ${r}`));
        process.exitCode = 1;
      } else if (gateOpts.failOn || gateOpts.maxScore !== undefined) {
        say(pc.green("✓ gate passed"));
      }
    });
}

/** Gate settings: flags override config. */
async function gateOptions(
  opts: DiagnoseFlags,
  cfg: AreConfig,
): Promise<{ failOn?: Severity; maxScore?: number; baseline?: Report }> {
  const failOn = opts.failOn ? parseSeverity(opts.failOn) : cfg.failOn;
  let maxScore = cfg.maxScore;
  if (opts.maxScore !== undefined) {
    maxScore = Number(opts.maxScore);
    if (!Number.isFinite(maxScore) || maxScore < 0) throw new ConfigError(`--max-score must be a non-negative number`);
  }
  const baseline = opts.baseline ? parseBaseline(await readFile(path.resolve(opts.baseline), "utf8")) : undefined;
  return { failOn, maxScore, baseline };
}

async function writeOutputs(
  opts: DiagnoseFlags,
  report: Report,
  suppressed: number,
  gate: GateResult,
  say: (msg: string) => void,
): Promise<void> {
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
    const diff = d && { added: d.added.length, resolved: d.resolved.length, worsened: d.worsened.length, scoreDelta: d.scoreDelta };
    await writeReportFile(opts.markdown, toMarkdown(report, { suppressed, diff }));
    say(pc.green(`wrote Markdown report to ${opts.markdown}`));
  }
  if (opts.saveBaseline) {
    await writeFile(path.resolve(opts.saveBaseline), JSON.stringify(envelope(report), null, 2), "utf8");
    say(pc.green(`saved baseline to ${opts.saveBaseline}`));
  }
}

function printReport(target: Target, report: Report, suppressed: Finding[], gate: GateResult): void {
  console.log(pc.bold(`\nARE diagnosis — ${target.path}`));
  console.log(pc.gray(`platform=${target.platform} kind=${target.kind} modules=${report.modulesRun}\n`));
  if (report.findings.length === 0) console.log(pc.gray("No findings.\n"));
  else report.findings.forEach(printFinding);
  console.log(pc.bold(`Exposure score: ${report.exposureScore}`) + pc.gray(`  (lower is better; from ${report.modulesRun} module(s))`));
  if (report.masvs) console.log(pc.gray(masvsLine(report.masvs)));
  if (suppressed.length) console.log(pc.gray(`${suppressed.length} finding(s) suppressed by ignore rules.`));
  if (gate.diff) {
    const d = gate.diff;
    const sign = d.scoreDelta >= 0 ? "+" : "";
    console.log(pc.gray(`vs baseline: ${sign}${d.scoreDelta} score, ${d.added.length} new, ${d.worsened.length} worsened, ${d.resolved.length} resolved`));
  }
  const tools = toolsFor(target.platform);
  if (tools.length > 0) {
    console.log(pc.gray(`\nHardening tools for ${target.platform}: ${tools.map((t) => t.name).join(", ")}  (see \`are tools -p ${target.platform}\`)`));
  }
}
