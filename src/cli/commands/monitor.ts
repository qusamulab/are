import type { Command } from "commander";
import pc from "picocolors";
import path from "node:path";
import { createServer } from "node:http";
import { appendFile, mkdir, readFile } from "node:fs/promises";
import { parseEvent, parseJsonl, summarize, formatSummary, toJsonl, authorize, eventSeverity, findAnomalies, forwardEvent, dashboardHtml, EventValidationError, type ThreatEvent } from "../../monitor/index.js";
import { loadConfig } from "../../ci/config.js";
import { SEVERITY_COLOR } from "../shared.js";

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
}
