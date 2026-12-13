import { promises as fs } from "node:fs";
import path from "node:path";
import type { Platform, Severity } from "../core/types.js";

/**
 * `are.config.json` + `.areignore`.
 *
 * Lets a project pin its platform, choose modules, set CI thresholds, silence
 * accepted findings, load private plugin modules and configure the monitor —
 * so `are diagnose .` in CI needs no flags. CLI flags always win over config.
 */

export const CONFIG_FILE = "are.config.json";
export const IGNORE_FILE = ".areignore";

const PLATFORMS: Platform[] = ["android", "ios", "windows", "macos", "web", "common"];
export const SEVERITIES: Severity[] = ["info", "low", "medium", "high", "critical"];

export interface AreConfig {
  /** Default platform when it can't be auto-detected. */
  platform?: Platform;
  /** Module-id patterns to run / skip (`*` wildcard). */
  modules?: { include?: string[]; exclude?: string[] };
  /** Finding-id patterns to suppress (accepted risks). */
  ignore?: string[];
  /** Fail (exit 1) when a finding at or above this severity is present/new. */
  failOn?: Severity;
  /** Fail when the exposure score exceeds this value. */
  maxScore?: number;
  /** Paths (relative to the config file) of extra module files to load. */
  plugins?: string[];
  /** `are monitor` defaults. */
  monitor?: { token?: string; secret?: string; forward?: string; port?: number };
}

export class ConfigError extends Error {}

function isStringArray(v: unknown): v is string[] {
  return Array.isArray(v) && v.every((x) => typeof x === "string");
}

/** Validate an untrusted parsed config object. */
export function validateConfig(raw: unknown, source = CONFIG_FILE): AreConfig {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new ConfigError(`${source}: must be a JSON object`);
  }
  const o = raw as Record<string, unknown>;
  const cfg: AreConfig = {};
  if (o.platform !== undefined) {
    if (!PLATFORMS.includes(o.platform as Platform)) {
      throw new ConfigError(`${source}: "platform" must be one of ${PLATFORMS.join(", ")}`);
    }
    cfg.platform = o.platform as Platform;
  }
  if (o.modules !== undefined) {
    const m = o.modules as Record<string, unknown>;
    if (typeof m !== "object" || m === null) throw new ConfigError(`${source}: "modules" must be an object`);
    if (m.include !== undefined && !isStringArray(m.include)) throw new ConfigError(`${source}: "modules.include" must be a string array`);
    if (m.exclude !== undefined && !isStringArray(m.exclude)) throw new ConfigError(`${source}: "modules.exclude" must be a string array`);
    cfg.modules = { include: m.include as string[] | undefined, exclude: m.exclude as string[] | undefined };
  }
  if (o.ignore !== undefined) {
    if (!isStringArray(o.ignore)) throw new ConfigError(`${source}: "ignore" must be a string array`);
    cfg.ignore = o.ignore;
  }
  if (o.failOn !== undefined) {
    if (!SEVERITIES.includes(o.failOn as Severity)) {
      throw new ConfigError(`${source}: "failOn" must be one of ${SEVERITIES.join(", ")}`);
    }
    cfg.failOn = o.failOn as Severity;
  }
  if (o.maxScore !== undefined) {
    if (typeof o.maxScore !== "number" || o.maxScore < 0) throw new ConfigError(`${source}: "maxScore" must be a non-negative number`);
    cfg.maxScore = o.maxScore;
  }
  if (o.plugins !== undefined) {
    if (!isStringArray(o.plugins)) throw new ConfigError(`${source}: "plugins" must be a string array`);
    cfg.plugins = o.plugins;
  }
  if (o.monitor !== undefined) {
    const m = o.monitor as Record<string, unknown>;
    if (typeof m !== "object" || m === null) throw new ConfigError(`${source}: "monitor" must be an object`);
    if (m.token !== undefined && typeof m.token !== "string") throw new ConfigError(`${source}: "monitor.token" must be a string`);
    if (m.secret !== undefined && typeof m.secret !== "string") throw new ConfigError(`${source}: "monitor.secret" must be a string`);
    if (m.forward !== undefined && typeof m.forward !== "string") throw new ConfigError(`${source}: "monitor.forward" must be a string`);
    if (m.port !== undefined && typeof m.port !== "number") throw new ConfigError(`${source}: "monitor.port" must be a number`);
    cfg.monitor = { token: m.token as string | undefined, secret: m.secret as string | undefined, forward: m.forward as string | undefined, port: m.port as number | undefined };
  }
  return cfg;
}

export interface LoadedConfig {
  config: AreConfig;
  /** Absolute path of the config file used, if any. */
  path?: string;
  /** Patterns read from .areignore, if any. */
  ignoreFromFile: string[];
}

/** Read `.areignore` lines (comments with #, blank lines skipped). */
export function parseIgnoreFile(text: string): string[] {
  return text
    .split("\n")
    .map((l) => l.replace(/#.*$/, "").trim())
    .filter(Boolean);
}

/**
 * Load config: an explicit path, else the first `are.config.json` found in
 * `searchDirs` (e.g. the target dir, then cwd). `.areignore` is read from the
 * same set of directories.
 */
export async function loadConfig(explicit: string | undefined, searchDirs: string[]): Promise<LoadedConfig> {
  let configPath: string | undefined;
  if (explicit) {
    configPath = path.resolve(explicit);
  } else {
    for (const d of searchDirs) {
      const p = path.join(d, CONFIG_FILE);
      if (await fs.stat(p).then((s) => s.isFile()).catch(() => false)) {
        configPath = p;
        break;
      }
    }
  }
  let config: AreConfig = {};
  if (configPath) {
    let text: string;
    try {
      text = await fs.readFile(configPath, "utf8");
    } catch {
      throw new ConfigError(`cannot read config ${configPath}`);
    }
    let raw: unknown;
    try {
      raw = JSON.parse(text);
    } catch (e) {
      throw new ConfigError(`${configPath}: invalid JSON (${(e as Error).message})`);
    }
    config = validateConfig(raw, configPath);
  }

  const ignoreFromFile: string[] = [];
  const seen = new Set<string>();
  for (const d of [configPath ? path.dirname(configPath) : undefined, ...searchDirs]) {
    if (!d || seen.has(d)) continue;
    seen.add(d);
    const text = await fs.readFile(path.join(d, IGNORE_FILE), "utf8").catch(() => null);
    if (text) ignoreFromFile.push(...parseIgnoreFile(text));
  }
  return { config, path: configPath, ignoreFromFile };
}

/** Glob-ish match: `*` matches any run of characters; otherwise exact or prefix-with-dot. */
export function matchesPattern(id: string, pattern: string): boolean {
  if (pattern.includes("*")) {
    const re = new RegExp(
      "^" + pattern.split("*").map((s) => s.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*") + "$",
    );
    return re.test(id);
  }
  return id === pattern || id.startsWith(pattern + ".");
}

export function matchesAny(id: string, patterns: string[] | undefined): boolean {
  return !!patterns?.some((p) => matchesPattern(id, p));
}

export function parseSeverity(v: string): Severity {
  if (!SEVERITIES.includes(v as Severity)) {
    throw new ConfigError(`unknown severity "${v}" (use ${SEVERITIES.join(", ")})`);
  }
  return v as Severity;
}
