import type { Command } from "commander";
import pc from "picocolors";
import path from "node:path";
import { readFile } from "node:fs/promises";
import { parseSeverity } from "../../ci/config.js";
import { compareReports, diffToMarkdown, diffToText } from "../../ci/diff.js";
import { parseReport } from "../../ci/gate.js";
import { envelope } from "../../core/version.js";
import { writeReportFile } from "../shared.js";

export function registerDiff(program: Command): void {
  program
    .command("diff")
    .description("Compare two saved diagnose reports (before → after): new, worsened, resolved and improved findings")
    .argument("<before>", "earlier report (`are diagnose --json` / --save-baseline output)")
    .argument("<after>", "later report")
    .option("--json", "output the comparison as JSON")
    .option("--markdown <file>", "write a Markdown summary (appended if it is $GITHUB_STEP_SUMMARY)")
    .option("--fail-on-regression", "exit 1 if any finding is new or worsened")
    .option("--fail-on <severity>", "with --fail-on-regression: only count regressions at/above this severity", "low")
    .action(async (beforeFile: string, afterFile: string, opts: { json?: boolean; markdown?: string; failOnRegression?: boolean; failOn: string }) => {
      const load = async (f: string, what: string) => parseReport(await readFile(path.resolve(f), "utf8"), `${what} (${f})`);
      const c = compareReports(await load(beforeFile, "before"), await load(afterFile, "after"), parseSeverity(opts.failOn));

      if (opts.markdown) {
        await writeReportFile(opts.markdown, diffToMarkdown(c));
        (opts.json ? console.error : console.log)(pc.green(`wrote Markdown diff to ${opts.markdown}`));
      }
      if (opts.json) {
        console.log(JSON.stringify(envelope(c), null, 2));
      } else {
        const [head, ...rest] = diffToText(c);
        console.log(pc.bold(head));
        for (const line of rest) {
          if (/^(new|worsened) \(/.test(line)) console.log(pc.red(line));
          else if (/^(resolved|improved) \(/.test(line)) console.log(pc.green(line));
          else console.log(line.startsWith("  ") ? line : pc.gray(line));
        }
      }
      if (opts.failOnRegression && c.regressions.length) {
        console.error(pc.red(`✗ ${c.regressions.length} regression(s) at or above "${opts.failOn}"`));
        process.exitCode = 1;
      }
    });
}
