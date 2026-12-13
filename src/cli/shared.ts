import pc from "picocolors";
import path from "node:path";
import { appendFile, stat, writeFile } from "node:fs/promises";
import { registry } from "../core/registry.js";
import { loadConfig, type LoadedConfig } from "../ci/config.js";
import { loadPlugins } from "../ci/plugins.js";
import { toolsForModule } from "../toolbelt/index.js";
import type { Finding, Platform } from "../core/types.js";

export const PLATFORMS: Platform[] = [
  "android",
  "ios",
  "windows",
  "macos",
  "web",
  "common",
];

export function parsePlatform(value: string): Platform {
  if ((PLATFORMS as string[]).includes(value)) return value as Platform;
  throw new Error(`Unknown platform "${value}". Use one of: ${PLATFORMS.join(", ")}`);
}

export const SEVERITY_COLOR: Record<Finding["severity"], (s: string) => string> = {
  critical: pc.red,
  high: pc.red,
  medium: pc.yellow,
  low: pc.cyan,
  info: pc.gray,
};

export function printFinding(f: Finding): void {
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

/** Load config + .areignore and register any plugin modules. */
export async function setup(targetPath: string | undefined, explicitConfig?: string): Promise<LoadedConfig> {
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
export async function writeReportFile(file: string, content: string): Promise<void> {
  const abs = path.resolve(file);
  const summary = process.env.GITHUB_STEP_SUMMARY;
  if (summary && path.resolve(summary) === abs) await appendFile(abs, content, "utf8");
  else await writeFile(abs, content, "utf8");
}

