import pc from "picocolors";
import path from "node:path";
import { appendFile, writeFile } from "node:fs/promises";
import { shortControl } from "../core/masvs.js";
import { moduleOfFinding } from "../core/finding.js";
import { registry } from "../core/registry.js";
import { loadProject, type Project } from "../ci/project.js";
import { toolsForModule } from "../toolbelt/index.js";
import { PLATFORMS, isPlatform, type Finding, type Platform } from "../core/types.js";

export { PLATFORMS };

export function parsePlatform(value: string): Platform {
  if (isPlatform(value)) return value;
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
  if (f.masvs && f.severity !== "info") console.log(pc.gray(`  masvs: ${f.masvs.map(shortControl).join(", ")}`));
  // Surface concrete tools that remedy this finding's module (actionable only
  // when there's something to fix, so we skip info-level confirmations).
  if (f.severity !== "info") {
    const tools = toolsForModule(moduleOfFinding(f));
    if (tools.length) {
      console.log(pc.blue(`  tools: ${tools.map((t) => t.name).join(", ")}`));
    }
  }
  console.log();
}

/** Load config + .areignore and register any plugin modules. */
export async function setup(targetPath: string | undefined, explicitConfig?: string): Promise<Project> {
  const project = await loadProject(registry, targetPath, { config: explicitConfig });
  if (project.plugins.length) console.error(pc.gray(`loaded ${project.plugins.length} plugin module(s): ${project.plugins.join(", ")}`));
  return project;
}

/** Write a report file; GitHub's step summary must be appended, not replaced. */
export async function writeReportFile(file: string, content: string): Promise<void> {
  const abs = path.resolve(file);
  const summary = process.env.GITHUB_STEP_SUMMARY;
  if (summary && path.resolve(summary) === abs) await appendFile(abs, content, "utf8");
  else await writeFile(abs, content, "utf8");
}

