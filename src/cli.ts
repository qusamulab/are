#!/usr/bin/env node
import { Command } from "commander";
import pc from "picocolors";
import path from "node:path";
import { createServer } from "node:http";
import { appendFile, mkdir, readFile, writeFile, stat as st } from "node:fs/promises";
import {
  parseEvent,
  parseJsonl,
  summarize,
  formatSummary,
  toJsonl,
  EventValidationError,
  type ThreatEvent,
} from "./core/monitor.js";
import { registry } from "./core/registry.js";
import { registerBuiltins } from "./modules/index.js";
import { buildReport, sortFindings, toSarif, toHtml } from "./core/report.js";
import { detectKind, platformForKind } from "./core/artifact.js";
import { TOOLBELT, toolsFor, toolsForModule } from "./core/toolbelt.js";
import type { ExternalTool } from "./core/toolbelt.js";
import type { Finding, Platform, Target } from "./core/types.js";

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
  .version("0.0.1");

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

program
  .command("diagnose")
  .description("Scan a target and report how exposed it is to RE tooling")
  .argument("<path>", "path to the app source dir or artifact (.apk/.ipa/.exe/.so/…)")
  .option("-p, --platform <platform>", "target platform (auto-detected for known artifacts)")
  .option("-k, --kind <kind>", "target kind (apk, ipa, source-dir, ...)")
  .option("--json", "output the report as JSON")
  .option("--sarif <file>", "write a SARIF 2.1.0 report to <file>")
  .option("--html <file>", "write an HTML report to <file>")
  .action(
    async (
      targetPath: string,
      opts: {
        platform?: string;
        kind?: string;
        json?: boolean;
        sarif?: string;
        html?: string;
      },
    ) => {
    const resolvedPath = path.resolve(targetPath);

    // Auto-detect platform/kind from the artifact when not given.
    const stat = await st(resolvedPath).catch(() => null);
    const detectedKind = stat ? await detectKind(resolvedPath, stat.isDirectory()) : "unknown";
    let platform: Platform;
    if (opts.platform) {
      platform = parsePlatform(opts.platform);
    } else {
      const inferred = platformForKind(detectedKind);
      if (!inferred) {
        console.error(
          pc.red(
            `Could not infer platform from "${targetPath}" (kind=${detectedKind}). Pass --platform.`,
          ),
        );
        process.exitCode = 1;
        return;
      }
      platform = inferred;
    }

    const target: Target = {
      path: resolvedPath,
      platform,
      kind: opts.kind ?? detectedKind,
    };
    const modules = registry.applicableTo(target);
    const findings: Finding[] = [];
    for (const m of modules) {
      findings.push(...(await m.diagnose(target)));
    }
    const report = buildReport(target, sortFindings(findings), modules.length);

    if (opts.sarif) {
      await writeFile(path.resolve(opts.sarif), JSON.stringify(toSarif(report), null, 2), "utf8");
      console.log(pc.green(`wrote SARIF report to ${opts.sarif}`));
    }
    if (opts.html) {
      await writeFile(path.resolve(opts.html), toHtml(report), "utf8");
      console.log(pc.green(`wrote HTML report to ${opts.html}`));
    }
    if (opts.json) {
      console.log(JSON.stringify(report, null, 2));
      return;
    }
    if ((opts.sarif || opts.html) && findings.length === 0) {
      // reports already written; still print a short summary below
    }
    console.log(pc.bold(`\nARE diagnosis — ${target.path}`));
    console.log(pc.gray(`platform=${target.platform} kind=${target.kind} modules=${modules.length}\n`));
    if (findings.length === 0) {
      console.log(pc.gray("No applicable modules produced findings.\n"));
    } else {
      report.findings.forEach(printFinding);
    }
    console.log(
      pc.bold(`Exposure score: ${report.exposureScore}`) +
        pc.gray(`  (lower is better; from ${report.modulesRun} module(s))`),
    );

    const tools = toolsFor(target.platform);
    if (tools.length > 0) {
      console.log(
        pc.gray(
          `\nHardening tools for ${target.platform}: ${tools
            .map((t) => t.name)
            .join(", ")}  (see \`are tools -p ${target.platform}\`)`,
        ),
      );
    }
  });

program
  .command("protect")
  .description("Emit hardening for a target using one or more modules")
  .argument("<path>", "path to the app source dir or artifact")
  .requiredOption("-p, --platform <platform>", "target platform")
  .option("-k, --kind <kind>", "target kind", "source-dir")
  .option("-m, --module <id>", "run only this module (default: all applicable with protect)")
  .option("-o, --out <dir>", "output directory for generated hardening", ".are-out")
  .option("--dry-run", "describe actions without writing files")
  .action(
    async (
      targetPath: string,
      opts: { platform: string; kind: string; module?: string; out: string; dryRun?: boolean },
    ) => {
      const target: Target = {
        path: path.resolve(targetPath),
        platform: parsePlatform(opts.platform),
        kind: opts.kind,
      };
      let modules = registry.applicableTo(target).filter((m) => m.protect);
      if (opts.module) {
        modules = modules.filter((m) => m.id === opts.module);
        if (modules.length === 0) {
          console.error(pc.red(`No applicable protect-capable module with id "${opts.module}".`));
          process.exitCode = 1;
          return;
        }
      }
      if (modules.length === 0) {
        console.log(pc.gray("No protect-capable modules apply to this target."));
        return;
      }
      for (const m of modules) {
        const result = await m.protect!(target, { outDir: opts.out, dryRun: opts.dryRun });
        console.log(`${pc.bold(result.moduleId)}: ${result.summary}`);
        for (const w of result.written) console.log(pc.green(`  wrote ${w}`));
        for (const s of result.manualSteps ?? []) console.log(pc.yellow(`  todo: ${s}`));
        console.log();
      }
    },
  );

program
  .command("monitor")
  .description(
    "Collect & aggregate runtime detection events reported by instrumented apps",
  )
  .option("-P, --port <n>", "ingest port for POSTed events", "7879")
  .option("-H, --host <host>", "bind address", "127.0.0.1")
  .option("-o, --out <file>", "append received events as JSON Lines", ".are-out/events.jsonl")
  .option("--report <file>", "print an aggregated report from a saved JSONL file and exit")
  .action(
    async (opts: { port: string; host: string; out: string; report?: string }) => {
      // Offline report mode: summarise a previously captured file.
      if (opts.report) {
        const text = await readFile(path.resolve(opts.report), "utf8");
        const events = parseJsonl(text);
        console.log(pc.bold(`\nARE monitor report — ${opts.report}\n`));
        for (const line of formatSummary(summarize(events))) console.log(line);
        console.log();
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
          try {
            const event = parseEvent(JSON.parse(body));
            events.push(event);
            await appendFile(outPath, toJsonl(event) + "\n", "utf8");
            const color = SEVERITY_COLOR.high;
            console.log(
              `${color(`[${event.platform}]`)} ${pc.bold(event.app)} ${pc.gray(event.module)} ← ${event.indicators.join(", ")}` +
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
  console.error(pc.red(err instanceof Error ? err.message : String(err)));
  process.exitCode = 1;
});
