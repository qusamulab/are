import type { Command } from "commander";
import pc from "picocolors";
import { resolveTarget } from "../../engine/engine.js";
import { envelope } from "../../core/version.js";
import { measureRecoverability, compareMetrics, formatMetrics, runJadx, runNm } from "../../verify/verify.js";
import { parsePlatform } from "../shared.js";

export function registerVerify(program: Command): void {
  program
    .command("verify")
    .description("Measure what a reverse engineer can still recover from a built artifact (optionally vs a 'before' build)")
    .argument("<after>", "the hardened build (.apk/.ipa/.exe/.so/Mach-O/dir)")
    .option("-b, --before <path>", "the un-hardened build; exit 1 if any recoverability metric got worse")
    .option("-p, --platform <platform>", "target platform (auto-detected for known artifacts)")
    .option("--external", "also run installed adversary tools (jadx for APKs, nm for native binaries); skipped if absent")
    .option("--json", "output as JSON")
    .action(async (after: string, opts: { before?: string; platform?: string; external?: boolean; json?: boolean }) => {
      const say = opts.json ? console.error : console.log;
      const tgt = async (p: string) =>
        resolveTarget(p, { platform: opts.platform ? parsePlatform(opts.platform) : undefined });
      const afterTarget = await tgt(after);
      const afterM = await measureRecoverability(afterTarget);
      const beforeM = opts.before ? await measureRecoverability(await tgt(opts.before)) : undefined;
      const cmp = beforeM ? compareMetrics(beforeM, afterM) : undefined;
      const jadx = opts.external && afterM.kind === "apk" ? await runJadx(afterTarget.path) : undefined;
      const nm = opts.external && (afterM.kind === "macho" || afterM.kind === "elf") ? await runNm(afterTarget.path) : undefined;

      if (opts.json) {
        console.log(JSON.stringify(envelope({ target: afterTarget, after: afterM, before: beforeM, comparison: cmp, jadx, nm }), null, 2));
      } else {
        say(pc.bold(`\nARE verify — ${afterTarget.path}`));
        if (afterM.kind === "source-dir") say(pc.yellow("source directory: everything is readable by definition; verify is meant for built artifacts."));
        say(pc.gray("What a reverse engineer recovers with strings, class tables and headers alone:\n"));
        for (const l of formatMetrics(afterM)) say("  " + l);
        if (cmp) {
          say(pc.bold("\nvs before:"));
          for (const d of cmp.deltas) {
            const color = d.verdict === "improved" ? pc.green : d.verdict === "regressed" ? pc.red : pc.gray;
            say(`  ${color(d.verdict.padEnd(9))} ${d.metric}: ${d.before} → ${d.after}`);
          }
          if (cmp.improved === 0 && !cmp.regressed) say(pc.yellow("\nNo metric improved: the hardening did not measurably reduce recoverability."));
        }
        if (jadx) {
          say(pc.bold("\njadx:"));
          say(jadx.status === "ok"
            ? `  decompiled classes: ${jadx.decompiledClasses ?? "unknown"}, errors: ${jadx.decompileErrors}`
            : `  ${jadx.status}: ${jadx.reason}`);
        }
        if (nm) {
        say(pc.bold("\nnm:"));
        say(nm.status === "ok" ? `  defined symbols: ${nm.definedSymbols}${nm.reason ? ` (${nm.reason})` : ""}` : `  ${nm.status}: ${nm.reason}`);
      }
      say(pc.gray("\nThese are cheap-attacker proxies, not proof of resistance."));
      }
      if (cmp?.regressed) {
        for (const d of cmp.deltas.filter((x) => x.verdict === "regressed")) console.error(pc.red(`✗ regressed: ${d.metric} ${d.before} → ${d.after}`));
        process.exitCode = 1;
      }
    });
}
