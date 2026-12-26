import path from "node:path";
import { readFile } from "node:fs/promises";
import { registry } from "../core/registry.js";
import { registerBuiltins } from "../modules/index.js";
import { diagnose, resolveTarget, selectModules } from "../engine/engine.js";
import { loadProject } from "../ci/project.js";
import { PluginError } from "../ci/plugins.js";
import { TOOLBELT, toolsFor, toolsForModule } from "../toolbelt/index.js";
import { measureRecoverability, compareMetrics } from "../verify/verify.js";
import { gapModuleIds, parseDiagnosisReport } from "../protect/wiring.js";
import { selectProtectModules, runProtect, ProtectSelectionError } from "../protect/plan.js";
import { parseJsonl, summarize, findAnomalies } from "../monitor/index.js";
import { envelope } from "../core/version.js";
import { evaluateGate, parseReport } from "../ci/gate.js";
import { compareReports } from "../ci/diff.js";
import { analyzeCaptureFile, capturePinningFindings, verdictsByHost } from "../verify/pinning.js";
import { PLATFORMS, SEVERITIES, isPlatform, isSeverity, type Platform, type Severity } from "../core/types.js";

/**
 * The tools ARE offers over MCP: argument validation plus a call into the same
 * functions the CLI uses. Path confinement lives here too, since every path
 * comes from the agent (see `server.ts` for the safety defaults).
 */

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
  if (isPlatform(v)) return v;
  throw new ToolError(`\`platform\` must be one of: ${PLATFORMS.join(", ")}.`);
}

function severityArg(v: unknown, name: string): Severity | undefined {
  if (v === undefined) return undefined;
  if (isSeverity(v)) return v;
  throw new ToolError(`\`${name}\` must be one of: ${SEVERITIES.join(", ")}.`);
}

function loadFor(opts: McpOptions, targetPath: string) {
  // Plugins run arbitrary code: only when the operator opted in, since the agent picks the path.
  return loadProject(registry, targetPath, { cwd: opts.cwd, allowPlugins: process.env.ARE_MCP_ALLOW_PLUGINS === "1" }).catch(
    async (e) => {
      if (e instanceof PluginError) return loadProject(registry, targetPath, { cwd: opts.cwd, allowPlugins: false });
      throw e;
    },
  );
}

interface ToolDef {
  name: string;
  description: string;
  inputSchema: object;
  annotations: { readOnlyHint: boolean; destructiveHint?: boolean; idempotentHint?: boolean; openWorldHint: boolean };
  run(args: Record<string, unknown>, opts: McpOptions): Promise<unknown>;
}

const pathProp = { type: "string", description: "Path to an app source/build directory or a packaged artifact (.apk/.aab/.ipa/.hap/.exe/.dll/.so/Mach-O/firmware image)." };
const platformProp = { enum: [...PLATFORMS], description: "Target platform; auto-detected for known artifacts." };

export const TOOLS: ToolDef[] = [
  {
    name: "are_list_modules",
    description: "List ARE defense modules (what each checks and which RE tools it counters).",
    inputSchema: { type: "object", properties: { platform: platformProp } },
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
    async run(a) {
      registerBuiltins();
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
        capture: { type: "string", description: "Optional pcap/pcapng recorded through an intercepting proxy; adds certificate-pinning evidence." },
      },
    },
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
    async run(a, opts) {
      registerBuiltins();
      const p = pathArg(opts, a.path, "path");
      const loaded = await loadFor(opts, p);
      const target = await resolveTarget(p, { platform: platformArg(a.platform), config: loaded.config });
      const failOn = severityArg(a.failOn, "failOn");
      const capture = a.capture === undefined ? undefined : pathArg(opts, a.capture, "capture");
      const { report, suppressed } = await diagnose(registry, target, {
        config: loaded.config,
        ignore: loaded.ignoreFromFile,
        exclude: [capture],
        extraFindings: capture ? await capturePinningFindings(capture, target.platform) : [],
      });
      const out: Record<string, unknown> = { ...envelope(report), suppressed: suppressed.length };
      if (failOn) {
        const gate = evaluateGate(report, { failOn });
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
    name: "are_pinning",
    description:
      "Judge certificate pinning from a pcap/pcapng recorded while the user's app ran through an intercepting proxy: per host, whether traffic flowed through the proxy (bypassed), the client refused (enforced), or it is inconclusive. Reads plaintext TLS framing only; nothing is decrypted.",
    inputSchema: {
      type: "object",
      required: ["capture"],
      properties: {
        capture: { type: "string", description: "Path to the .pcap/.pcapng file." },
        hosts: { type: "array", items: { type: "string" }, description: "Only judge these hosts (SNI or address; `*` wildcard)." },
      },
    },
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
    async run(a, opts) {
      const hosts = Array.isArray(a.hosts) ? a.hosts.filter((h): h is string => typeof h === "string") : undefined;
      const analysis = await analyzeCaptureFile(pathArg(opts, a.capture, "capture"), { hosts });
      return { hosts: verdictsByHost(analysis), packets: analysis.packets, tcpConnections: analysis.tcpConnections, cleartext: analysis.cleartext };
    },
  },
  {
    name: "are_diff",
    description: "Compare two saved are_diagnose reports (before → after): new, worsened, resolved and improved findings and the score change.",
    inputSchema: {
      type: "object",
      required: ["before", "after"],
      properties: {
        before: { type: "string", description: "Path to the earlier report JSON." },
        after: { type: "string", description: "Path to the later report JSON." },
        failOn: { enum: [...SEVERITIES], description: "Count regressions at/above this severity (default low)." },
      },
    },
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
    async run(a, opts) {
      const failOn = severityArg(a.failOn, "failOn");
      const load = async (k: string) => parseReport(await readFile(pathArg(opts, a[k], k), "utf8"), k);
      return compareReports(await load("before"), await load("after"), failOn);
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
      registerBuiltins();
      const p = pathArg(opts, a.path, "path");
      const cwd = path.resolve(opts.root ?? opts.cwd ?? process.cwd());
      const outDir = within(cwd, typeof a.outDir === "string" ? a.outDir : ".are-out");
      const dryRun = a.dryRun !== false;
      const loaded = await loadFor(opts, p);
      const target = await resolveTarget(p, { platform: platformArg(a.platform), config: loaded.config });
      let gaps: Set<string> | undefined;
      if (typeof a.fromDiagnosis === "string") {
        gaps = gapModuleIds(parseDiagnosisReport(await readFile(pathArg(opts, a.fromDiagnosis, "fromDiagnosis"), "utf8")));
      }
      let modules;
      try {
        modules = selectProtectModules(selectModules(registry, target, loaded.config), { module: typeof a.module === "string" ? a.module : undefined, gaps });
      } catch (e) {
        throw e instanceof ProtectSelectionError ? new ToolError(e.message) : e;
      }
      const run = await runProtect(target, modules, { outDir, dryRun });
      return { dryRun, outDir, wiringGuide: run.wiringGuide, modules: run.results.map((r) => ({ moduleId: r.moduleId, summary: r.summary, written: r.written, manualSteps: r.manualSteps })) };
    },
  },
  {
    name: "are_tools",
    description: "External hardening tools (qusamulab, third-party, platform) ARE recommends, optionally for a platform or a module id.",
    inputSchema: { type: "object", properties: { platform: platformProp, module: { type: "string" } } },
    annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
    async run(a) {
      const platform = platformArg(a.platform);
      const list = typeof a.module === "string" ? toolsForModule(a.module) : platform ? toolsFor(platform) : TOOLBELT;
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
