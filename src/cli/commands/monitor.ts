import type { Command } from "commander";
import pc from "picocolors";
import path from "node:path";
import { appendFile, mkdir, readFile } from "node:fs/promises";
import { loadConfig } from "../../ci/config.js";
import { errorMessage } from "../../core/text.js";
import {
  createMonitorServer,
  eventSeverity,
  findAnomalies,
  formatSummary,
  forwardEvent,
  parseJsonl,
  summarize,
  toJsonl,
  type ThreatEvent,
} from "../../monitor/index.js";
import { SEVERITY_COLOR } from "../shared.js";

interface MonitorFlags {
  port: string;
  host: string;
  out: string;
  report?: string;
  token?: string;
  secret?: string;
  forward?: string;
  config?: string;
}

function isLoopback(host: string): boolean {
  return host === "127.0.0.1" || host === "::1" || host === "localhost";
}

export function registerMonitor(program: Command): void {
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
    .action((opts: MonitorFlags) => (opts.report ? printSavedReport(opts.report) : serve(opts)));
}

/** Offline mode: summarise a previously captured file. */
async function printSavedReport(file: string): Promise<void> {
  const events = parseJsonl(await readFile(path.resolve(file), "utf8"));
  console.log(pc.bold(`\nARE monitor report — ${file}\n`));
  for (const line of formatSummary(summarize(events))) console.log(line);
  for (const a of findAnomalies(events)) {
    console.log(pc.yellow(`anomaly: ${a.kind} ${a.key} — ${a.count} events from ${a.windowStart}`));
  }
  console.log();
}

function printEvent(event: ThreatEvent): void {
  const sev = eventSeverity(event);
  console.log(
    `${SEVERITY_COLOR[sev](`[${sev}/${event.platform}]`)} ${pc.bold(event.app)} ${pc.gray(event.module)} ← ${event.indicators.join(", ")}` +
      (event.deviceId ? pc.gray(`  (${event.deviceId})`) : ""),
  );
}

/** Live mode: run the ingest until interrupted. */
async function serve(opts: MonitorFlags): Promise<void> {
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

  const { server, events } = createMonitorServer({
    token,
    secret,
    async onEvent(event) {
      try {
        await appendFile(outPath, toJsonl(event) + "\n", "utf8");
      } catch (e) {
        console.error(pc.red(`could not write ${outPath}: ${errorMessage(e)}`));
        throw e;
      }
      if (forward) {
        // Not awaited: a slow backend must not hold up the reporting app.
        forwardEvent(forward, event, { token, secret }).catch((e) => console.error(pc.yellow(`forward failed: ${errorMessage(e)}`)));
      }
      printEvent(event);
    },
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
}
