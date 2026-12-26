import type { Command } from "commander";
import pc from "picocolors";
import { resolveTarget } from "../../engine/engine.js";
import { envelope } from "../../core/version.js";
import { runJadx, runNm, type JadxResult, type NmResult } from "../../verify/adversary.js";
import {
  compareMetrics,
  formatMetrics,
  measureRecoverability,
  type RecoverabilityMetrics,
  type Verdict,
  type VerifyComparison,
} from "../../verify/verify.js";
import { parsePlatform } from "../shared.js";

interface VerifyFlags {
  before?: string;
  platform?: string;
  external?: boolean;
  json?: boolean;
}

const VERDICT_COLOR: Record<Verdict, (s: string) => string> = { improved: pc.green, regressed: pc.red, same: pc.gray };

export function registerVerify(program: Command): void {
  program
    .command("verify")
    .description("Measure what a reverse engineer can still recover from a built artifact (optionally vs a 'before' build)")
    .argument("<after>", "the hardened build (.apk/.ipa/.exe/.so/Mach-O/dir)")
    .option("-b, --before <path>", "the un-hardened build; exit 1 if any recoverability metric got worse")
    .option("-p, --platform <platform>", "target platform (auto-detected for known artifacts)")
    .option("--external", "also run installed adversary tools (jadx for APKs, nm for native binaries); skipped if absent")
    .option("--json", "output as JSON")
    .action(async (afterPath: string, opts: VerifyFlags) => {
      const platform = opts.platform ? parsePlatform(opts.platform) : undefined;
      const target = await resolveTarget(afterPath, { platform });
      const after = await measureRecoverability(target);
      const before = opts.before ? await measureRecoverability(await resolveTarget(opts.before, { platform })) : undefined;
      const comparison = before ? compareMetrics(before, after) : undefined;
      const jadx = opts.external && after.kind === "apk" ? await runJadx(target.path) : undefined;
      const nm = opts.external && (after.kind === "macho" || after.kind === "elf") ? await runNm(target.path) : undefined;

      if (opts.json) {
        console.log(JSON.stringify(envelope({ target, after, before, comparison, jadx, nm }), null, 2));
      } else {
        console.log(pc.bold(`\nARE verify — ${target.path}`));
        printMetrics(after);
        if (comparison) printComparison(comparison);
        if (jadx) printJadx(jadx);
        if (nm) printNm(nm);
        console.log(pc.gray("\nThese are cheap-attacker proxies, not proof of resistance."));
      }
      if (comparison?.regressed) {
        for (const d of comparison.deltas.filter((x) => x.verdict === "regressed")) console.error(pc.red(`✗ regressed: ${d.metric} ${d.before} → ${d.after}`));
        process.exitCode = 1;
      }
    });
}

function printMetrics(m: RecoverabilityMetrics): void {
  if (m.kind === "source-dir") console.log(pc.yellow("source directory: everything is readable by definition; verify is meant for built artifacts."));
  console.log(pc.gray("What a reverse engineer recovers with strings, class tables and headers alone:\n"));
  for (const l of formatMetrics(m)) console.log("  " + l);
}

function printComparison(c: VerifyComparison): void {
  console.log(pc.bold("\nvs before:"));
  for (const d of c.deltas) {
    console.log(`  ${VERDICT_COLOR[d.verdict](d.verdict.padEnd(9))} ${d.metric}: ${d.before} → ${d.after}`);
  }
  if (c.improved === 0 && !c.regressed) console.log(pc.yellow("\nNo metric improved: the hardening did not measurably reduce recoverability."));
}

function printJadx(r: JadxResult): void {
  console.log(pc.bold("\njadx:"));
  console.log(
    r.status === "ok"
      ? `  decompiled classes: ${r.decompiledClasses ?? "unknown"}, errors: ${r.decompileErrors}`
      : `  ${r.status}: ${r.reason}`,
  );
}

function printNm(r: NmResult): void {
  console.log(pc.bold("\nnm:"));
  console.log(r.status === "ok" ? `  defined symbols: ${r.definedSymbols}${r.reason ? ` (${r.reason})` : ""}` : `  ${r.status}: ${r.reason}`);
}
