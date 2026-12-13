import path from "node:path";
import { readFile, stat, mkdir, writeFile } from "node:fs/promises";
import type { Readable, Writable } from "node:stream";
import { registry } from "../core/registry.js";
import { registerBuiltins } from "../modules/index.js";
import { diagnose, resolveTarget, selectModules } from "../core/engine.js";
import { loadConfig } from "../ci/config.js";
import { loadPlugins } from "../ci/plugins.js";
import { TOOLBELT, toolsFor, toolsForModule } from "../toolbelt/index.js";
import { measureRecoverability, compareMetrics } from "../verify/verify.js";
import { gapModuleIds, parseDiagnosisReport, renderWiringGuide } from "../protect/wiring.js";
import { parseJsonl, summarize, findAnomalies } from "../monitor/monitor.js";
import { envelope, VERSION } from "../core/version.js";
import { evaluateGate } from "../ci/gate.js";
import { SEVERITIES } from "../ci/config.js";
import type { Platform, ProtectResult, Severity } from "../core/types.js";

/**
 * ARE as an MCP server (stdio, newline-delimited JSON-RPC 2.0), so an agent can
 * diagnose, verify and harden the user's own apps. Zero dependencies: the
 * protocol surface we need (initialize, tools/list, tools/call, ping) is small.
 *
 * Safety defaults for agent use:
 *  - `are_protect` is a dry run unless the agent passes `dryRun:false`.
 *  - All paths must stay inside `ARE_MCP_ROOT` when set (else the cwd for output).
 *  - Output paths for protect can never escape the working directory / root.
 */

const PLATFORMS = ["android", "ios", "windows", "macos", "web", "common"] as const;
const SUPPORTED_PROTOCOLS = ["2025-06-18", "2025-03-26", "2024-11-05"];
const MAX_TEXT = 200_000;

export interface McpOptions {
  /** Confine every path argument to this directory. */
  root?: string;
  /** Base for relative paths and for protect output. Defaults to process.cwd(). */
  cwd?: string;
}

class ToolError extends Error {}

function within(base: string, p: string): string {
  const abs = path.resolve(base, p);
  const rel = path.relative(base, abs);
  if (rel.startsWith("..") || path.isAbsolute(rel)) throw new ToolError(`Path "${p}" is outside the allowed root ${base}.`);
  return abs;
}

function pathArg(opts: McpOptions, p: unknown, name: string): string {
  if (typeof p !== "string" || !p) throw new ToolError(`\`${name}\` is required (string).`);
  const cwd = opts.cwd ?? process.cwd();
  return opts.root ? within(path.resolve(opts.root), path.resolve(cwd, p)) : path.resolve(cwd, p);
}

function platformArg(v: unknown): Platform | undefined {
  if (v === undefined) return undefined;
  if (typeof v === "string" && (PLATFORMS as readonly string[]).includes(v)) return v as Platform;
  throw new ToolError(`\`platform\` must be one of: ${PLATFORMS.join(", ")}.`);
}

let ready: Promise<void> | undefined;
function ensureBuiltins(): Promise<void> {
  ready ??= Promise.resolve().then(() => {
    if (registry.all().length === 0) registerBuiltins();
  });
  return ready;
}

async function loadFor(opts: McpOptions, targetPath: string) {
  const st = await stat(targetPath).catch(() => null);
  const dirs = [st?.isDirectory() ? targetPath : path.dirname(targetPath), opts.cwd ?? process.cwd()];
  const loaded = await loadConfig(undefined, dirs);
  if (loaded.config.plugins?.length) {
    // Plugins run arbitrary code: only when the operator opted in, since the agent picks the path.
    if (process.env.ARE_MCP_ALLOW_PLUGINS === "1") {
      await loadPlugins(registry, loaded.config.plugins, loaded.path ? path.dirname(loaded.path) : process.cwd()).catch(() => []);
    }
  }
  return loaded;
}

interface ToolDef {
  name: string;
  description: string;
  inputSchema: object;
  annotations: { readOnlyHint: boolean; destructiveHint?: boolean; idempotentHint?: boolean; openWorldHint: boolean };
  run(args: Record<string, unknown>, opts: McpOptions): Promise<unknown>;
}

const pathProp = { type: "string", description: "Path to an app source/build directory or a packaged artifact (.apk/.aab/.ipa/.exe/.dll/.so/Mach-O)." };
const platformProp = { enum: [...PLATFORMS], description: "Target platform; auto-detected for known artifacts." };

export const TOOLS: ToolDef[] = [
  {
    name: "are_list_modules",
    description: "List ARE defense modules (what each checks and which RE tools it counters).",
    inputSchema: { type: "object", properties: { platform: platformProp } },
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
    async run(a) {
      await ensureBuiltins();
      const p = platformArg(a.platform);
      return (p ? registry.byPlatform(p) : registry.all()).map((m) => ({
        id: m.id, name: m.name, platform: m.platform, description: m.description, threats: m.threats, canProtect: !!m.protect,
      }));
    },
  },
  {
    name: "are_diagnose",
    description:
      "Diagnose how exposed the user's OWN app is to reverse-engineering tooling. Returns findings (severity, evidence, remediation) and an exposure score (lower is better). Secrets are always redacted.",
    inputSchema: {
      type: "object",
      required: ["path"],
      properties: {
        path: pathProp, platform: platformProp,
        failOn: { enum: [...SEVERITIES], description: "Also report whether the gate would fail at this severity." },
      },
    },
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
    async run(a, opts) {
      await ensureBuiltins();
      const p = pathArg(opts, a.path, "path");
      const loaded = await loadFor(opts, p);
      const target = await resolveTarget(p, { platform: platformArg(a.platform), config: loaded.config });
      const { report, suppressed } = await diagnose(registry, target, { config: loaded.config, ignore: loaded.ignoreFromFile });
      const out: Record<string, unknown> = { ...envelope(report), suppressed: suppressed.length };
      if (a.failOn !== undefined) {
        if (!SEVERITIES.includes(a.failOn as Severity)) throw new ToolError(`failOn must be one of: ${SEVERITIES.join(", ")}`);
        const gate = evaluateGate(report, { failOn: a.failOn as Severity });
        out.gate = { passed: gate.passed, reasons: gate.reasons };
      }
      return out;
    },
  },
  {
    name: "are_verify",
    description:
      "Measure what a reverse engineer can still recover from a BUILT artifact (readable identifiers, URLs, leaked paths, redacted secrets, class-name obfuscation, native symbols). With `before`, reports improved/same/regressed per metric.",
    inputSchema: { type: "object", required: ["after"], properties: { after: pathProp, before: pathProp, platform: platformProp } },
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
    async run(a, opts) {
      const pl = platformArg(a.platform);
      const mk = async (v: unknown, n: string) => resolveTarget(pathArg(opts, v, n), { platform: pl });
      const after = await measureRecoverability(await mk(a.after, "after"));
      const before = a.before === undefined ? undefined : await measureRecoverability(await mk(a.before, "before"));
      return { after, before, comparison: before ? compareMetrics(before, after) : undefined };
    },
  },
  {
    name: "are_protect",
    description:
      "Emit hardening code/guidance for the user's own app into an output directory. DRY RUN by default: set dryRun=false to write files. Optionally restrict to one module, or to modules with gaps in a saved diagnosis (fromDiagnosis).",
    inputSchema: {
      type: "object",
      required: ["path"],
      properties: {
        path: pathProp, platform: platformProp,
        module: { type: "string", description: "Only this module id (see are_list_modules)." },
        fromDiagnosis: { type: "string", description: "Path to a saved are_diagnose JSON; emit only for modules with gaps." },
        outDir: { type: "string", description: "Output directory, relative to the working directory (default .are-out)." },
        dryRun: { type: "boolean", description: "Default true. Set false to write files." },
      },
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    async run(a, opts) {
      await ensureBuiltins();
      const p = pathArg(opts, a.path, "path");
      const cwd = path.resolve(opts.root ?? opts.cwd ?? process.cwd());
      const outDir = within(cwd, typeof a.outDir === "string" ? a.outDir : ".are-out");
      const dryRun = a.dryRun !== false;
      const loaded = await loadFor(opts, p);
      const target = await resolveTarget(p, { platform: platformArg(a.platform), config: loaded.config });
      let modules = selectModules(registry, target, loaded.config).filter((m) => m.protect);
      if (typeof a.module === "string") {
        modules = modules.filter((m) => m.id === a.module);
        if (!modules.length) throw new ToolError(`No applicable protect-capable module "${a.module}".`);
      }
      if (typeof a.fromDiagnosis === "string") {
        const gaps = gapModuleIds(parseDiagnosisReport(await readFile(pathArg(opts, a.fromDiagnosis, "fromDiagnosis"), "utf8")));
        modules = modules.filter((m) => gaps.has(m.id));
      }
      const results: ProtectResult[] = [];
      for (const m of modules) results.push(await m.protect!(target, { outDir, dryRun }));
      let wiring: string | undefined;
      if (!dryRun && results.length) {
        await mkdir(outDir, { recursive: true });
        wiring = path.join(outDir, "WIRING.md");
        await writeFile(wiring, renderWiringGuide(target, results, Object.fromEntries(modules.map((m) => [m.id, m.name]))), "utf8");
      }
      return { dryRun, outDir, wiringGuide: wiring, modules: results.map((r) => ({ moduleId: r.moduleId, summary: r.summary, written: r.written, manualSteps: r.manualSteps })) };
    },
  },
  {
    name: "are_tools",
    description: "External hardening tools (qusamulab, third-party, platform) ARE recommends, optionally for a platform or a module id.",
    inputSchema: { type: "object", properties: { platform: platformProp, module: { type: "string" } } },
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
    async run(a) {
      const list = typeof a.module === "string" ? toolsForModule(a.module) : platformArg(a.platform) ? toolsFor(platformArg(a.platform)!) : TOOLBELT;
      return list.map((t) => ({ key: t.key, name: t.name, repo: t.repo, summary: t.summary, stage: t.stage, vendor: t.vendor, free: t.free, platforms: t.platforms, modules: t.modules }));
    },
  },
  {
    name: "are_monitor_report",
    description: "Summarise a saved `are monitor` JSONL capture: counts by app/module/indicator plus anomalies.",
    inputSchema: { type: "object", required: ["file"], properties: { file: { type: "string", description: "Path to the events JSONL file." } } },
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
    async run(a, opts) {
      const events = parseJsonl(await readFile(pathArg(opts, a.file, "file"), "utf8"));
      return { summary: summarize(events), anomalies: findAnomalies(events) };
    },
  },
];

type Json = Record<string, unknown>;
interface Request { jsonrpc: "2.0"; id?: string | number | null; method: string; params?: Json }

function ok(id: Request["id"], result: unknown) { return { jsonrpc: "2.0", id, result }; }
function err(id: Request["id"], code: number, message: string) { return { jsonrpc: "2.0", id: id ?? null, error: { code, message } }; }

function truncate(text: string): string {
  return text.length <= MAX_TEXT ? text : text.slice(0, MAX_TEXT) + `\n…[truncated ${text.length - MAX_TEXT} chars; narrow the request]`;
}

/** Handle one parsed JSON-RPC message. Returns null for notifications (no reply). */
export async function handleMessage(msg: unknown, opts: McpOptions = {}): Promise<object | null> {
  if (typeof msg !== "object" || msg === null || (msg as Request).jsonrpc !== "2.0" || typeof (msg as Request).method !== "string") {
    return err((msg as Request | null)?.id, -32600, "Invalid Request");
  }
  const req = msg as Request;
  const isNotification = req.id === undefined;

  switch (req.method) {
    case "initialize": {
      const asked = String(req.params?.protocolVersion ?? "");
      return ok(req.id, {
        protocolVersion: SUPPORTED_PROTOCOLS.includes(asked) ? asked : SUPPORTED_PROTOCOLS[0],
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "are", version: VERSION },
        instructions:
          "ARE diagnoses and hardens software the user owns against reverse engineering. Only point it at the user's own apps. Client-side defenses raise attacker cost; trust decisions belong on the server. are_protect is a dry run unless dryRun=false.",
      });
    }
    case "ping":
      return ok(req.id, {});
    case "tools/list":
      return ok(req.id, { tools: TOOLS.map(({ run: _run, ...t }) => t) });
    case "tools/call": {
      const name = String(req.params?.name ?? "");
      const tool = TOOLS.find((t) => t.name === name);
      if (!tool) return err(req.id, -32602, `Unknown tool: ${name}`);
      try {
        const result = await tool.run((req.params?.arguments as Json) ?? {}, opts);
        return ok(req.id, { content: [{ type: "text", text: truncate(JSON.stringify(result, null, 2)) }] });
      } catch (e) {
        // Tool failures are results the model can read and act on, not protocol errors.
        return ok(req.id, { content: [{ type: "text", text: e instanceof Error ? e.message : String(e) }], isError: true });
      }
    }
    default:
      if (isNotification || req.method.startsWith("notifications/")) return null;
      return err(req.id, -32601, `Method not found: ${req.method}`);
  }
}

/** Serve newline-delimited JSON-RPC on the given streams until input ends. */
export async function serveStdio(input: Readable, output: Writable, opts: McpOptions = {}): Promise<void> {
  let buffer = "";
  let chain: Promise<void> = Promise.resolve();
  const send = (m: object) => output.write(JSON.stringify(m) + "\n");

  const process_ = async (line: string) => {
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      send(err(null, -32700, "Parse error"));
      return;
    }
    const items = Array.isArray(parsed) ? parsed : [parsed];
    for (const item of items) {
      const reply = await handleMessage(item, opts);
      if (reply) send(reply);
    }
  };

  for await (const chunk of input) {
    buffer += chunk.toString("utf8");
    let nl: number;
    while ((nl = buffer.indexOf("\n")) !== -1) {
      const line = buffer.slice(0, nl).trim();
      buffer = buffer.slice(nl + 1);
      // Sequential: tools share process-wide scan state (e.g. excluded paths).
      if (line) chain = chain.then(() => process_(line));
    }
  }
  if (buffer.trim()) chain = chain.then(() => process_(buffer.trim()));
  await chain;
}
