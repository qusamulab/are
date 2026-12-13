import { promises as fs } from "node:fs";
import path from "node:path";
import type { ModuleRegistry } from "../core/registry.js";
import { loadConfig, type LoadedConfig } from "./config.js";
import { loadPlugins } from "./plugins.js";

/**
 * Project context for a target: its `are.config.json`, `.areignore` patterns
 * and plugin modules. The CLI and the MCP server both start every run here, so
 * config discovery behaves identically in both.
 */

export interface ProjectOptions {
  /** Explicit config path (CLI `--config`); otherwise searched for. */
  config?: string;
  /** Working directory searched after the target's own directory. */
  cwd?: string;
  /** Load `plugins` listed in the config (arbitrary code — callers decide). Default true. */
  allowPlugins?: boolean;
}

export interface Project extends LoadedConfig {
  /** Plugin module ids registered by this load. */
  plugins: string[];
}

/** Directories to search for config: the target's dir (or its parent for a file), then cwd. */
async function searchDirs(targetPath: string | undefined, cwd: string): Promise<string[]> {
  const dirs: string[] = [];
  if (targetPath) {
    const abs = path.resolve(cwd, targetPath);
    const st = await fs.stat(abs).catch(() => null);
    if (st) dirs.push(st.isDirectory() ? abs : path.dirname(abs));
  }
  dirs.push(cwd);
  return dirs;
}

/** Load config + .areignore for a target and register any plugin modules. */
export async function loadProject(
  registry: ModuleRegistry,
  targetPath: string | undefined,
  opts: ProjectOptions = {},
): Promise<Project> {
  const cwd = opts.cwd ?? process.cwd();
  const loaded = await loadConfig(opts.config, await searchDirs(targetPath, cwd));
  let plugins: string[] = [];
  if (loaded.config.plugins?.length && opts.allowPlugins !== false) {
    const base = loaded.path ? path.dirname(loaded.path) : cwd;
    plugins = await loadPlugins(registry, loaded.config.plugins, base);
  }
  return { ...loaded, plugins };
}
