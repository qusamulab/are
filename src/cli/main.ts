#!/usr/bin/env node
import { Command } from "commander";
import pc from "picocolors";
import path from "node:path";
import { createServer } from "node:http";
import { appendFile, mkdir, readFile, stat, writeFile } from "node:fs/promises";
import {
  parseEvent,
  parseJsonl,
  summarize,
  formatSummary,
  toJsonl,
  authorize,
  eventSeverity,
  findAnomalies,
  forwardEvent,
  dashboardHtml,
  EventValidationError,
  type ThreatEvent,
} from "../monitor/monitor.js";
import { registry } from "../core/registry.js";
import { registerBuiltins } from "../modules/index.js";
import { toSarif, toHtml, toMarkdown } from "../ci/report.js";
import { diagnose, resolveTarget, selectModules, TargetError } from "../core/engine.js";
import {
  loadConfig,
  parseSeverity,
  ConfigError,
  type AreConfig,
  type LoadedConfig,
} from "../ci/config.js";
import { evaluateGate, parseBaseline } from "../ci/gate.js";
import { loadPlugins, PluginError } from "../ci/plugins.js";
import { excludeFromScan } from "../core/scan.js";
import { runInit } from "../ci/init.js";
import { serveStdio } from "../mcp/server.js";
import { VERSION, envelope } from "../core/version.js";
import { measureRecoverability, compareMetrics, formatMetrics, runJadx } from "../verify/verify.js";
import { gapModuleIds, parseDiagnosisReport, renderWiringGuide, DiagnosisFileError } from "../protect/wiring.js";
import type { ProtectResult } from "../core/types.js";
import { TOOLBELT, toolsFor, toolsForModule } from "../toolbelt/index.js";
import type { ExternalTool } from "../toolbelt/index.js";
import type { Finding, Platform, Target } from "../core/types.js";

registerBuiltins();

const PLATFORMS: Platform[] = [
  "android",
  "ios",
  "windows",
  "macos",
  "web",
  "common",
];

function parsePlatform(value: string): Platform {
  if ((PLATFORMS as string[]).includes(value)) return value as Platform;
  throw new Error(`Unknown platform "${value}". Use one of: ${PLATFORMS.join(", ")}`);
}

const SEVERITY_COLOR: Record<Finding["severity"], (s: string) => string> = {
  critical: pc.red,
  high: pc.red,
  medium: pc.yellow,
  low: pc.cyan,
  info: pc.gray,
};

function printFinding(f: Finding): void {
  const tag = SEVERITY_COLOR[f.severity](`[${f.severity.toUpperCase()}]`);
  console.log(`${tag} ${pc.bold(f.title)}  ${pc.gray(f.id)}`);
  console.log(`  ${f.description}`);
  if (f.threats.length) console.log(pc.gray(`  threats: ${f.threats.join(", ")}`));
  if (f.evidence?.length) console.log(pc.gray(`  evidence: ${f.evidence.join(", ")}`));
  if (f.remediation) console.log(pc.green(`  fix: ${f.remediation}`));
  // Surface concrete tools that remedy this finding's module (actionable only
  // when there's something to fix, so we skip info-level confirmations).
  if (f.severity !== "info") {
    const moduleId = f.id.split(".").slice(0, 2).join(".");
    const tools = toolsForModule(moduleId);
    if (tools.length) {
      console.log(pc.blue(`  tools: ${tools.map((t) => t.name).join(", ")}`));
    }
  }
  console.log();
}

const program = new Command();
program
  .name("are")
  .description(
    "ARE — Anti Reverse Engineering. Diagnose, harden, and monitor your own apps against RE tooling.",
  )
  .version(VERSION);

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

/** Load config + .areignore and register any plugin modules. */
async function setup(targetPath: string | undefined, explicitConfig?: string): Promise<LoadedConfig> {
  const dirs: string[] = [];
  if (targetPath) {
    const abs = path.resolve(targetPath);
    const st = await stat(abs).catch(() => null);
    if (st) dirs.push(st.isDirectory() ? abs : path.dirname(abs));
  }
  dirs.push(process.cwd());
  const loaded = await loadConfig(explicitConfig, dirs);
  if (loaded.config.plugins?.length) {
    const base = loaded.path ? path.dirname(loaded.path) : process.cwd();
    const ids = await loadPlugins(registry, loaded.config.plugins, base);
    if (ids.length) console.error(pc.gray(`loaded ${ids.length} plugin module(s): ${ids.join(", ")}`));
  }
  return loaded;
}

/** Write a report file; GitHub's step summary must be appended, not replaced. */
async function writeReportFile(file: string, content: string): Promise<void> {
  const abs = path.resolve(file);
  const summary = process.env.GITHUB_STEP_SUMMARY;
  if (summary && path.resolve(summary) === abs) await appendFile(abs, content, "utf8");
  else await writeFile(abs, content, "utf8");
}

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

function isLoopback(host: string): boolean {
  return host === "127.0.0.1" || host === "::1" || host === "localhost";
}

program
  .command("verify")
  .description("Measure what a reverse engineer can still recover from a built artifact (optionally vs a 'before' build)")
  .argument("<after>", "the hardened build (.apk/.ipa/.exe/.so/Mach-O/dir)")
  .option("-b, --before <path>", "the un-hardened build; exit 1 if any recoverability metric got worse")
  .option("-p, --platform <platform>", "target platform (auto-detected for known artifacts)")
  .option("--external", "also run installed adversary tools (jadx for APKs); skipped if absent")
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

    if (opts.json) {
      console.log(JSON.stringify(envelope({ target: afterTarget, after: afterM, before: beforeM, comparison: cmp, jadx }), null, 2));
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
      say(pc.gray("\nThese are cheap-attacker proxies, not proof of resistance."));
    }
    if (cmp?.regressed) {
      for (const d of cmp.deltas.filter((x) => x.verdict === "regressed")) console.error(pc.red(`✗ regressed: ${d.metric} ${d.before} → ${d.after}`));
      process.exitCode = 1;
    }
  });

program
  .command("mcp")
  .description("Run ARE as an MCP server over stdio (for coding agents)")
  .option("--root <dir>", "confine every path the agent supplies to this directory (or set ARE_MCP_ROOT)")
  .option("--print-config", "print an MCP client config snippet and exit")
  .action(async (opts: { root?: string; printConfig?: boolean }) => {
    if (opts.printConfig) {
      const entry = { command: "npx", args: ["-y", "are", "mcp", ...(opts.root ? ["--root", opts.root] : [])] };
      console.log(JSON.stringify({ mcpServers: { are: entry } }, null, 2));
      console.log(pc.gray("\nClaude Code: claude mcp add are -- npx -y are mcp"));
      return;
    }
    // stdout is the protocol channel: all human output must go to stderr.
    console.log = console.error;
    await serveStdio(process.stdin, process.stdout, { root: opts.root ?? process.env.ARE_MCP_ROOT });
  });

program
  .command("monitor")
  .description(
    "Collect & aggregate runtime detection events reported by instrumented apps",
  )
  .option("-P, --port <n>", "ingest port for POSTed events", "7879")
  .option("-H, --host <host>", "bind address", "127.0.0.1")
  .option("-o, --out <file>", "append received events as JSON Lines", ".are-out/events.jsonl")
  .option("--token <token>", "require `Authorization: Bearer <token>` (or ARE_MONITOR_TOKEN / config monitor.token)")
  .option("--secret <secret>", "require HMAC-SHA256 `X-ARE-Signature` (or ARE_MONITOR_SECRET / config monitor.secret)")
  .option("--forward <url>", "also POST each event (signed) to a backend webhook, e.g. Kohaku")
  .option("--config <file>", "path to are.config.json")
  .option("--report <file>", "print an aggregated report from a saved JSONL file and exit")
  .action(
    async (opts: { port: string; host: string; out: string; report?: string; token?: string; secret?: string; forward?: string; config?: string }) => {
      // Offline report mode: summarise a previously captured file.
      if (opts.report) {
        const text = await readFile(path.resolve(opts.report), "utf8");
        const events = parseJsonl(text);
        console.log(pc.bold(`\nARE monitor report — ${opts.report}\n`));
        for (const line of formatSummary(summarize(events))) console.log(line);
        for (const a of findAnomalies(events)) {
          console.log(pc.yellow(`anomaly: ${a.kind} ${a.key} — ${a.count} events from ${a.windowStart}`));
        }
        console.log();
        return;
      }

      const cfg = (await loadConfig(opts.config, [process.cwd()])).config.monitor ?? {};
      const token = opts.token ?? process.env.ARE_MONITOR_TOKEN ?? cfg.token;
      const secret = opts.secret ?? process.env.ARE_MONITOR_SECRET ?? cfg.secret;
      const forward = opts.forward ?? cfg.forward;
      if (!isLoopback(opts.host) && !token && !secret) {
        console.error(pc.red("Refusing to bind a non-loopback address without --token or --secret."));
        process.exitCode = 2;
        return;
      }

      const port = Number(opts.port);
      if (!Number.isInteger(port) || port <= 0 || port > 65535) {
        console.error(pc.red(`Invalid port "${opts.port}".`));
        process.exitCode = 1;
        return;
      }
      const outPath = path.resolve(opts.out);
      await mkdir(path.dirname(outPath), { recursive: true });

      const events: ThreatEvent[] = [];

      const server = createServer((req, res) => {
        if (req.method === "GET" && req.url === "/dashboard") {
          if (token && !authorize(req.headers, "", { token }).ok) {
            res.writeHead(401).end("unauthorized");
            return;
          }
          res.writeHead(200, { "content-type": "text/html; charset=utf-8" }).end(dashboardHtml(events));
          return;
        }
        if (req.method === "GET") {
          res.writeHead(200, { "content-type": "text/plain" });
          res.end(
            `ARE monitor\nPOST runtime detection events here as JSON:\n` +
              `{ "app": "com.example", "platform": "android", "module": "android.frida-detection", "indicators": ["frida-in-maps"], "deviceId": "opaque", "ts": "ISO-8601" }\n` +
              `received so far: ${events.length}\n`,
          );
          return;
        }
        if (req.method !== "POST") {
          res.writeHead(405).end("method not allowed");
          return;
        }
        let body = "";
        let tooBig = false;
        req.on("data", (chunk) => {
          body += chunk;
          if (body.length > 1_000_000) {
            tooBig = true;
            res.writeHead(413).end('{"error":"payload too large"}');
            req.destroy();
          }
        });
        req.on("end", async () => {
          if (tooBig) return;
          const auth = authorize(req.headers, body, { token, secret });
          if (!auth.ok) {
            res.writeHead(401, { "content-type": "application/json" }).end(JSON.stringify({ error: auth.reason }));
            return;
          }
          try {
            const event = parseEvent(JSON.parse(body));
            events.push(event);
            await appendFile(outPath, toJsonl(event) + "\n", "utf8");
            const sev = eventSeverity(event);
            const color = SEVERITY_COLOR[sev];
            if (forward) {
              forwardEvent(forward, event, { token, secret }).catch((e) =>
                console.error(pc.yellow(`forward failed: ${e instanceof Error ? e.message : e}`)),
              );
            }
            console.log(
              `${color(`[${sev}/${event.platform}]`)} ${pc.bold(event.app)} ${pc.gray(event.module)} ← ${event.indicators.join(", ")}` +
                (event.deviceId ? pc.gray(`  (${event.deviceId})`) : ""),
            );
            res.writeHead(202, { "content-type": "application/json" }).end('{"ok":true}');
          } catch (err) {
            const msg = err instanceof EventValidationError ? err.message : "invalid JSON";
            res.writeHead(400, { "content-type": "application/json" }).end(
              JSON.stringify({ error: msg }),
            );
          }
        });
      });

      const shutdown = () => {
        console.log(pc.bold(`\n\nARE monitor summary (${events.length} event(s)):\n`));
        for (const line of formatSummary(summarize(events))) console.log(line);
        console.log(pc.gray(`\nsaved to ${outPath}`));
        server.close(() => process.exit(0));
      };
      process.on("SIGINT", shutdown);
      process.on("SIGTERM", shutdown);

      server.listen(port, opts.host, () => {
        console.log(
          pc.bold(`ARE monitor listening on http://${opts.host}:${port}`) +
            pc.gray(`  (Ctrl-C for summary; appending to ${outPath})`),
        );
        console.log(
          pc.gray(
            "Point your app's detection callbacks here, or forward events to a real backend (see `are tools`, e.g. Kohaku).\n",
          ),
        );
      });
    },
  );

program.parseAsync(process.argv).catch((err) => {
  const known = err instanceof DiagnosisFileError || err instanceof TargetError || err instanceof ConfigError || err instanceof PluginError;
  console.error(pc.red(err instanceof Error ? err.message : String(err)));
  if (!known && process.env.ARE_DEBUG && err instanceof Error) console.error(err.stack);
  // Exit codes: 1 = CI gate failed, 2 = usage/config/tool error.
  process.exitCode = 2;
});
